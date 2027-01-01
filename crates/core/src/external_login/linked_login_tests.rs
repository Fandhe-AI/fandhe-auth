//! 本人の引き当ての試験（`PLG-19`・`PLG-40`・`PLG-32`・`IDLK-2`）。保存の口は呼び出しを記録する代替〔モック〕。

use std::future::{Future, poll_fn, ready};
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use super::accepted_login::{AcceptedLogin, AcceptedUser};
use super::complete::{CompletePorts, CompleteRequest};
use super::complete_error::CompleteRejectReason as R;
use super::complete_tests::{Call, Env, TagHttp, oauth_env, rejections};
use super::connection_secrets_tests::poll_once;
use super::evidence_match_tests::{
    CONN, ISSUER, matching_assertion, with_matched, with_matched_for,
};
use super::flow_store_tests::{presented, run};
use super::linked_login::{ExternalLinkedLogin, complete_linked_login};
use super::source_scan_tests::{calls_by_file, crate_sources};
use super::{CompleteError, ConnectionId, FlowPurpose};
use crate::db_contract::{
    ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, PresentedRecoveryCode, PresentedReinvitation,
    PrincipalId, Recorded, RecoveryCompletion, RecoveryStart, ReinvitationRedemption, Rejection,
    StoreError,
};
use crate::external_assertion::{AssertionIssuer, ExternalSubject};
use crate::host_authorizer::{Decision, HostAuthorized};
use crate::recovery_code_redeem::{
    RecoveryConfirmationAccepted, RecoveryRequestId, VerifiedRecoveryCode,
};
use crate::recovery_means::RecoveryMeans;

type Answer = Result<Option<PrincipalId>, StoreError>;

/// 引き当ての答えを固定し、渡された鍵と書き込みの回数を記録する代替。
struct Links<'e> {
    env: &'e Env,
    answer: Answer,
    /// `Some` なら、この鍵に完全一致したときだけ `answer` を返し、ほかは行なし。
    only_for: Option<ExternalIdentityKey>,
    /// 答える前に `Pending` を返す回数。`usize::MAX` は応答しない。
    waits: usize,
    looked_up: Mutex<Vec<ExternalIdentityKey>>,
    writes: AtomicUsize,
}

impl<'e> Links<'e> {
    fn new(env: &'e Env, answer: Answer) -> Self {
        Self {
            env,
            answer,
            only_for: None,
            waits: 0,
            looked_up: Mutex::new(Vec::new()),
            writes: AtomicUsize::new(0),
        }
    }

    fn lookups(&self) -> usize {
        self.looked_up.lock().unwrap().len()
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
}

// 属性は残す。監査の走査はファイル名で試験と見なさず、外すと戻り値の内部 ID が R1a に当たる。
#[cfg(test)]
impl IdentityLinkStore for Links<'_> {
    fn link_external_identity(
        &self,
        _link: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        self.writes.fetch_add(1, Ordering::SeqCst);
        ready(Ok(IdentityLinkOutcome::Linked))
    }

    fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Answer> + Send {
        self.env.log.push("find");
        self.looked_up.lock().unwrap().push(key.clone());
        let mut answer = Some(match &self.only_for {
            Some(row) if row != key => Ok(None),
            _ => self.answer.clone(),
        });
        let mut waits = self.waits;
        poll_fn(move |cx| {
            if waits == 0 {
                return Poll::Ready(answer.take().expect("polled after completion"));
            }
            if waits != usize::MAX {
                waits -= 1;
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
    }

    fn list_external_identities(
        &self,
        _principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
        ready(Ok(Vec::new()))
    }

    fn unlink_external_identity(
        &self,
        _unlink: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        self.writes.fetch_add(1, Ordering::SeqCst);
        ready(Ok(IdentityUnlinkOutcome::NotLinked))
    }
}

const STEPS: [&str; 8] = [
    "consume", "binding", "status", "secret", "open", "plugin", "nonce", "find",
];

fn login(env: &Env, links: &Links<'_>, call: &Call<'_>) -> Result<AcceptedLogin, CompleteError> {
    let (request, ports) = env.parts(call);
    run(complete_linked_login(request, ports, links)).map(ExternalLinkedLogin::into_login)
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![7]).unwrap()
}

// 保存の口の境界は `IdentityLinkStore` だけ（本人・セッション・許可を作る口を要求しない）。future は `Send`。
const _: () = {
    fn _bounds<'a, L: IdentityLinkStore>(
        request: CompleteRequest<'a>,
        ports: CompletePorts<'a, Env, Env, Env, TagHttp, TagHttp>,
        links: &'a L,
    ) -> impl Future<Output = Result<ExternalLinkedLogin, CompleteError>> + Send + 'a {
        complete_linked_login(request, ports, links)
    }
};

#[test]
fn plg19_unlinked_identity_yields_no_linked_user_and_writes_nothing() {
    let env = Env::new();
    let out = env.start();
    let state = presented(&out);
    let links = Links::new(&env, Ok(None));
    let accepted = login(&env, &links, &Call::good(&state)).expect("accepted");
    assert!(matches!(accepted.user(), AcceptedUser::NoLinkedUser));
    assert_eq!(env.log.take(), STEPS);
    assert_eq!(links.lookups(), 1);
    assert_eq!(links.writes(), 0);
}

#[test]
fn plg19_repeated_logins_stay_unlinked() {
    let env = Env::new();
    let links = Links::new(&env, Ok(None));
    for attempt in 0..2 {
        let out = env.start_for(super::FlowPurpose::Login);
        let state = presented(&out);
        let accepted = login(&env, &links, &Call::good(&state)).expect("accepted");
        assert!(
            matches!(accepted.user(), AcceptedUser::NoLinkedUser),
            "{attempt}"
        );
    }
    assert_eq!(links.lookups(), 2);
    assert_eq!(links.writes(), 0);
}

#[test]
fn idlk2_linked_identity_yields_the_principal() {
    let env = Env::new();
    let out = env.start();
    let state = presented(&out);
    let links = Links::new(&env, Ok(Some(principal())));
    let accepted = login(&env, &links, &Call::good(&state)).expect("accepted");
    assert!(matches!(accepted.user(), AcceptedUser::Linked(id) if *id == principal()));
    let looked_up = links.looked_up.lock().unwrap();
    let want = matching_assertion("unused").identity_key();
    assert!(*looked_up == [want]);
    assert_eq!(looked_up[0].connection_id().as_str(), CONN);
    assert_eq!(looked_up[0].issuer().as_str(), ISSUER);
    assert_eq!(links.writes(), 0);
}

// IDLK-22: 完了の戻り値に並ぶ鍵は、引き当てに使った鍵と同じ。本人なしでは鍵を持たない。
#[test]
fn idlk_22_the_completion_pairs_the_principal_with_the_looked_up_key() {
    for linked in [Some(principal()), None] {
        let env = Env::new();
        let out = env.start();
        let state = presented(&out);
        let links = Links::new(&env, Ok(linked.clone()));
        let call = Call::good(&state);
        let (request, ports) = env.parts(&call);
        let done = run(complete_linked_login(request, ports, &links)).expect("accepted");
        let looked_up = links.looked_up.lock().unwrap();
        assert_eq!(looked_up.len(), 1);
        match (done.login().user(), linked) {
            (AcceptedUser::Linked(id), Some(want)) => {
                assert!(*id == want);
                assert!(done.linked_identity() == Some(&looked_up[0]));
            }
            (AcceptedUser::NoLinkedUser, None) => assert!(done.linked_identity().is_none()),
            _ => panic!("user does not follow the lookup"),
        }
    }
}

// IDLK-22: 鍵を並べる型も、ログイン以外の目的の印からは作れない。`Login` は陽性対照。
#[test]
fn idlk_22_only_a_login_purpose_yields_the_linked_result() {
    for (purpose, admitted) in [
        (FlowPurpose::Login, true),
        (FlowPurpose::Link, false),
        (FlowPurpose::StepUp, false),
    ] {
        let got = with_matched_for(purpose, "subject", |m| {
            ExternalLinkedLogin::for_test(m, Some(principal()))
        });
        match got {
            Ok(_) => assert!(admitted, "{purpose:?}"),
            Err(e) => {
                assert!(!admitted, "{purpose:?}");
                assert_eq!(e.reason(), R::PurposeMismatch);
            }
        }
    }
}

// PLG-18: 欄は外部ログインの結果と引き当てた鍵だけ。欄を足すと `into_fields_for_test` のコンパイルが落ちる。
#[test]
fn plg_18_linked_result_has_only_the_login_and_the_key() {
    let (done, key) = with_matched("subject", |m| {
        let key = m.assertion().identity_key();
        let done = ExternalLinkedLogin::for_test(m, Some(principal())).expect("login");
        (done, key)
    });
    let (login, linked_identity): (AcceptedLogin, Option<ExternalIdentityKey>) =
        done.into_fields_for_test();
    assert!(matches!(login.user(), AcceptedUser::Linked(id) if *id == principal()));
    assert!(linked_identity == Some(key));
}

// IDLK-18・SECR-23: `Debug` は本人・鍵・本人の有無を出さない。
#[test]
fn idlk_18_linked_result_debug_hides_principal_and_identity() {
    const SUBJECT: &str = "subj-marker-4b7a";
    let (linked, unlinked) = with_matched(SUBJECT, |m| {
        (
            ExternalLinkedLogin::for_test(m, Some(principal())).expect("login"),
            ExternalLinkedLogin::for_test(m, None).expect("login"),
        )
    });
    for (a, b) in [
        (format!("{linked:?}"), format!("{unlinked:?}")),
        (format!("{linked:#?}"), format!("{unlinked:#?}")),
    ] {
        assert_eq!(a, b);
        assert!(a.contains("Oidc"));
        for marker in [SUBJECT, ISSUER, CONN] {
            assert!(!a.contains(marker), "{marker}");
        }
    }
}

// 実装があると候補が 2 つになり推論できずコンパイルが落ちる。
macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

// PLG-18・PLG-43・IDLK-16: 許可・復旧の入力へ変換できず、印を経ずに作る口も直列化の口も持たない。
macro_rules! assert_linked_result_is_closed {
    ($($t:ty),+) => {$(
        assert_not_impl!($t: Into<Decision>);
        assert_not_impl!($t: Into<HostAuthorized<'static>>);
        assert_not_impl!($t: Into<bool>);
        assert_not_impl!($t: TryInto<PresentedRecoveryCode>);
        assert_not_impl!($t: TryInto<PresentedReinvitation>);
        assert_not_impl!($t: TryInto<ReinvitationRedemption>);
        assert_not_impl!($t: TryInto<RecoveryStart>);
        assert_not_impl!($t: TryInto<RecoveryCompletion>);
        assert_not_impl!($t: TryInto<RecoveryMeans>);
        assert_not_impl!($t: TryInto<VerifiedRecoveryCode>);
        assert_not_impl!($t: TryInto<RecoveryConfirmationAccepted>);
        assert_not_impl!($t: TryInto<RecoveryRequestId>);
    )+};
}
assert_linked_result_is_closed!(ExternalLinkedLogin, &'static ExternalLinkedLogin);
assert_not_impl!(ExternalLinkedLogin: Default);
// IDLK-22: 再発行の口は値で受ける。複製できると 1 つの完了から 2 回呼べる。
assert_not_impl!(ExternalLinkedLogin: Clone);
assert_not_impl!(ExternalLinkedLogin: From<AcceptedLogin>);
assert_not_impl!(ExternalLinkedLogin: core::fmt::Display);
assert_not_impl!(ExternalLinkedLogin: serde::Serialize);
assert_not_impl!(ExternalLinkedLogin: serde::de::DeserializeOwned);

/// wildcard なしの `match` と配列を同じ並びから作る。列挙子の足し忘れはコンパイルの失敗になる。
macro_rules! every_variant {
    ($ty:ident: $($v:ident),+ $(,)?) => {{
        let _ = |x: $ty| match x { $($ty::$v => ()),+ };
        [$($ty::$v),+]
    }};
}

/// [`every_variant`] の値を持つ列挙向け。腕ごとに、その種類の値を一覧へ足す。
macro_rules! every_store_error {
    ($($kind:pat => $values:expr),+ $(,)?) => {{
        let _ = |x: StoreError| match x { $($kind => ()),+ };
        let mut all = Vec::new();
        $(
            let before = all.len();
            all.extend($values);
            assert!(all.len() > before, "no value: {}", stringify!($kind));
        )+
        all
    }};
}

/// 引き当ての口が型の上で返せる失敗の全部。
fn lookup_failures() -> Vec<StoreError> {
    let rejections = every_variant!(
        Rejection: AlreadyRegistered,
        AlreadyConsumed,
        Expired,
        Reused,
        CapacityReached,
        AlreadyLinked,
        LastLoginMethod,
        Collision,
        ActorNotAccepted,
        DifferentLedger,
        UnregisteredLedger,
        LedgerRecordRequired,
        StateMismatch,
    );
    every_store_error!(
        StoreError::Retryable => [StoreError::Retryable],
        StoreError::Unknown => [StoreError::Unknown],
        StoreError::Rejected(_) => rejections.map(StoreError::Rejected),
    )
}

// PLG-19・AUDB-28: 引き当ての失敗は本人なしに畳まない。
#[test]
fn plg19_lookup_failure_is_not_no_linked_user() {
    let outside = super::secrecy_scan::error_surface(&CompleteError::new(R::StateMissing));
    for failure in lookup_failures() {
        let env = Env::new();
        let out = env.start();
        let state = presented(&out);
        let links = Links::new(&env, Err(failure));
        let error = login(&env, &links, &Call::good(&state)).expect_err("rejected");
        assert_eq!(error.reason(), R::DependencyUnavailable, "{failure:?}");
        assert_eq!(super::secrecy_scan::error_surface(&error), outside);
        assert_eq!(env.log.take(), STEPS, "{failure:?}");
        assert_eq!(links.lookups(), 1, "{failure:?}");
        assert_eq!(links.writes(), 0, "{failure:?}");
        let replay = login(&env, &links, &Call::good(&state));
        assert_eq!(replay.unwrap_err().reason(), R::StateConsumed);
        assert_eq!(links.lookups(), 1, "{failure:?}");
    }
}

// OAuth 2.0 の流れは `nonce` の段が無い。
const OAUTH_STEPS: [&str; 7] = [
    "consume", "binding", "status", "secret", "open", "plugin", "find",
];

// PLG-19・IDLK-2: OAuth 2.0 の根拠でも引き当てを通し、連結なしだけを本人なしにする。
#[test]
fn plg19_unlinked_oauth_identity_yields_no_linked_user() {
    let attempt = |answer: Answer| {
        let env = oauth_env();
        let out = env.start();
        let state = presented(&out);
        let links = Links::new(&env, answer);
        let result = login(&env, &links, &Call::good(&state));
        assert_eq!(env.log.take(), OAUTH_STEPS);
        assert_eq!(links.lookups(), 1);
        assert_eq!(links.writes(), 0);
        let key = links.looked_up.lock().unwrap()[0].clone();
        assert!(key.connection_id().as_str() == CONN);
        assert!(key.issuer().as_str() == ISSUER);
        assert!(key.subject().as_str() == "subject");
        result
    };
    let unlinked = attempt(Ok(None)).expect("accepted");
    assert!(matches!(unlinked.user(), AcceptedUser::NoLinkedUser));
    let linked = attempt(Ok(Some(principal()))).expect("accepted");
    assert!(matches!(linked.user(), AcceptedUser::Linked(id) if *id == principal()));
    for failure in lookup_failures() {
        let error = attempt(Err(failure)).expect_err("rejected");
        assert_eq!(error.reason(), R::DependencyUnavailable, "{failure:?}");
    }
}

// PLG-19・AUDB-28: 引き当ての答えが届くまで結果を出さず、届いた答えに従う。
#[test]
fn plg19_unanswered_lookup_is_not_no_linked_user() {
    let env = Env::new();
    let out = env.start();
    let state = presented(&out);
    let mut links = Links::new(&env, Ok(None));
    links.waits = usize::MAX;
    let call = Call::good(&state);
    let (request, ports) = env.parts(&call);
    let mut pending = pin!(complete_linked_login(request, ports, &links));
    for _ in 0..8 {
        assert!(poll_once(pending.as_mut()).is_pending());
    }
    assert_eq!(env.log.take(), STEPS);
    assert_eq!(links.lookups(), 1);
    assert_eq!(links.writes(), 0);

    let late = |answer: Answer| {
        let env = Env::new();
        let out = env.start();
        let state = presented(&out);
        let mut links = Links::new(&env, answer);
        links.waits = 3;
        let result = login(&env, &links, &Call::good(&state));
        assert_eq!(links.lookups(), 1);
        assert_eq!(links.writes(), 0);
        result
    };
    let error = late(Err(StoreError::Unknown)).expect_err("rejected");
    assert_eq!(error.reason(), R::DependencyUnavailable);
    let linked = late(Ok(Some(principal()))).expect("accepted");
    assert!(matches!(linked.user(), AcceptedUser::Linked(id) if *id == principal()));
    let unlinked = late(Ok(None)).expect("accepted");
    assert!(matches!(unlinked.user(), AcceptedUser::NoLinkedUser));
}

// PLG-19・IDLK-1・IDLK-2: 完了の側は鍵を加工せず、表記だけ違う行の本人に引き当てない。
// ここは subject。保存先の側の完全一致は `crates/db-tests` の `AUDB-74/exact-match` が見る。
#[test]
fn plg19_identity_differing_only_in_form_is_not_the_linked_user() {
    // （場合の名前、届く subject、連結の行の subject）
    let cases = [
        ("upper in the assertion", "Subject-A", "subject-a"),
        ("upper in the row", "subject-a", "SUBJECT-A"),
        ("trailing space in the assertion", "subject-a ", "subject-a"),
        ("leading space in the assertion", " subject-a", "subject-a"),
        (
            "composed in the assertion",
            "subject-\u{00e9}",
            "subject-e\u{0301}",
        ),
        (
            "decomposed in the assertion",
            "subject-e\u{0301}",
            "subject-\u{00e9}",
        ),
        (
            "fullwidth in the assertion",
            "subject-\u{ff41}",
            "subject-a",
        ),
        ("fullwidth in the row", "subject-a", "subject-\u{ff41}"),
    ];
    let methods = [("oidc", Env::new as fn() -> Env), ("oauth", oauth_env)];
    for ((method, env_of), (name, arrived, row)) in
        methods.into_iter().flat_map(|m| cases.map(|c| (m, c)))
    {
        for (row_subject, linked) in [(row, false), (arrived, true)] {
            let env = env_of();
            env.set_subject(arrived);
            let out = env.start();
            let state = presented(&out);
            let mut links = Links::new(&env, Ok(Some(principal())));
            links.only_for = Some(ExternalIdentityKey::new(
                ConnectionId::new(CONN).unwrap(),
                AssertionIssuer::new(ISSUER).unwrap(),
                ExternalSubject::new(row_subject).unwrap(),
            ));
            let accepted = login(&env, &links, &Call::good(&state)).expect(name);
            let name = format!("{method} {name}");
            let got = match accepted.user() {
                AcceptedUser::Linked(id) => *id == principal(),
                AcceptedUser::NoLinkedUser => false,
            };
            assert!(got == linked, "{name}");
            let unlinked = matches!(accepted.user(), AcceptedUser::NoLinkedUser);
            assert!(unlinked != linked, "{name}");
            let looked_up = links.looked_up.lock().unwrap();
            assert!(looked_up.len() == 1, "{name}");
            assert!(looked_up[0].subject().as_str() == arrived, "{name}");
            assert!(links.writes() == 0, "{name}");
        }
    }
}

fn row_key(connection: &str, issuer: &str) -> ExternalIdentityKey {
    ExternalIdentityKey::new(
        ConnectionId::new(connection).unwrap(),
        AssertionIssuer::new(issuer).unwrap(),
        ExternalSubject::new("subject").unwrap(),
    )
}

/// 行を `row` だけにして完了まで流し、期待の本人に引き当たったかを返す。
/// 引き当ての鍵は、届いた値の `arrived` のまま。
fn linked_by_row(
    env: &Env,
    row: ExternalIdentityKey,
    arrived: &ExternalIdentityKey,
    name: &str,
) -> bool {
    let out = env.start();
    let state = presented(&out);
    let mut links = Links::new(env, Ok(Some(principal())));
    links.only_for = Some(row);
    let call = Call::good(&state).with_connection(arrived.connection_id().as_str());
    let accepted = login(env, &links, &call).expect(name);
    let looked_up = links.looked_up.lock().unwrap();
    assert!(looked_up.len() == 1 && looked_up[0] == *arrived, "{name}");
    assert!(links.writes() == 0, "{name}");
    match accepted.user() {
        AcceptedUser::Linked(id) => {
            assert!(*id == principal(), "{name}");
            true
        }
        AcceptedUser::NoLinkedUser => false,
    }
}

// PLG-19・IDLK-1・IDLK-2: issuer か接続 ID の表記だけ違う行の本人に引き当てない（行の側の違い）。
#[test]
fn plg19_issuer_or_connection_differing_only_in_form_is_not_the_linked_user() {
    let issuers = [
        ("issuer upper", ISSUER.to_uppercase()),
        ("issuer trailing space", format!("{ISSUER} ")),
        ("issuer leading space", format!(" {ISSUER}")),
        ("issuer composed accent", ISSUER.replace('e', "\u{e9}")),
        ("issuer decomposed accent", ISSUER.replace('e', "e\u{301}")),
        ("issuer fullwidth", ISSUER.replacen('t', "\u{ff54}", 1)),
    ];
    let connections = [
        ("connection upper", CONN.to_uppercase()),
        ("connection trailing space", format!("{CONN} ")),
        ("connection leading space", format!(" {CONN}")),
        ("connection composed accent", CONN.replace('o', "\u{f3}")),
        (
            "connection decomposed accent",
            CONN.replace('o', "o\u{301}"),
        ),
        ("connection fullwidth", CONN.replacen('c', "\u{ff43}", 1)),
    ];
    let mut rows = vec![("same form", row_key(CONN, ISSUER), true)];
    for (name, issuer) in &issuers {
        assert!(issuer != ISSUER, "{name}");
        rows.push((name, row_key(CONN, issuer), false));
    }
    for (name, connection) in &connections {
        assert!(connection != CONN, "{name}");
        rows.push((name, row_key(connection, ISSUER), false));
    }
    for (name, row, linked) in rows {
        let arrived = row_key(CONN, ISSUER);
        assert!(
            linked_by_row(&Env::new(), row, &arrived, name) == linked,
            "{name}"
        );
    }
}

// PLG-19・IDLK-1・IDLK-2: 届く接続 ID の表記を、引き当ての鍵でも保つ。
#[test]
fn plg19_arrived_connection_id_keeps_its_form() {
    // （場合の名前、届く接続 ID、表記だけ違う連結の行の接続 ID）
    let cases = [
        ("upper", "Corp-IdP", CONN),
        ("trailing space", "corp-idp ", CONN),
        ("leading space", " corp-idp", CONN),
        ("composed accent", "c\u{f3}rp-idp", "co\u{301}rp-idp"),
        ("decomposed accent", "co\u{301}rp-idp", "c\u{f3}rp-idp"),
        ("fullwidth", "\u{ff43}orp-idp", CONN),
    ];
    for (name, id, other) in cases {
        for (row_id, linked) in [(other, false), (id, true)] {
            let mut env = Env::new();
            env.set_connection(id);
            let arrived = row_key(id, ISSUER);
            let got = linked_by_row(&env, row_key(row_id, ISSUER), &arrived, name);
            assert!(got == linked, "{name}");
        }
    }
}

// PLG-19・IDLK-1・IDLK-2: 届く issuer の表記（経路とホストの大文字・既定のポート・% 符号化）を、
// 引き当ての鍵でも保つ。末尾の `/` は、この準備では接続の登録が拒否するので流せない。
// 限界: 空白・アクセント・全角を含む issuer と末尾の `/` は流せず、issuer のそれらだけを畳む加工は見えない。
#[test]
fn plg19_arrived_issuer_keeps_its_form() {
    // （場合の名前、届く issuer、表記だけ違う連結の行の issuer）
    let cases = [
        ("path upper", "https://idp.example/Tenant", ISSUER),
        ("host upper", "https://IDP.example/tenant", ISSUER),
        ("default port", "https://idp.example:443/tenant", ISSUER),
        ("percent encoded", "https://idp.example/%74enant", ISSUER),
    ];
    for (name, issuer, other) in cases {
        for (row_issuer, linked) in [(other, false), (issuer, true)] {
            let mut env = Env::new();
            env.set_issuer(issuer);
            let arrived = row_key(CONN, issuer);
            let got = linked_by_row(&env, row_key(CONN, row_issuer), &arrived, name);
            assert!(got == linked, "{name}");
        }
    }
}

#[test]
fn plg40_rejected_completion_never_looks_up() {
    for c in rejections() {
        let env = Env::new();
        let out = env.start_for(c.purpose);
        let state = presented(&out);
        (c.setup)(&env);
        let mut call = Call::good(&state);
        (c.call)(&mut call);
        let links = Links::new(&env, Ok(Some(principal())));
        let error = login(&env, &links, &call).expect_err(c.name);
        assert_eq!(error.reason(), c.want, "{}", c.name);
        assert_eq!(links.lookups(), 0, "{}", c.name);
        assert_eq!(links.writes(), 0, "{}", c.name);
    }
}

// PLG-40: 引き当て・結果の組み立て・根拠の照合の本番の呼び出し箇所を固定する。
// 限界: 見るのは `crates/core/src` だけで、ほかの crate の呼び出しは見ない。字句の走査で、別名の取り込み・マクロ・
// 関数の値渡し・改行をまたぐ呼び出しも見ない。
#[test]
fn plg40_lookup_has_one_production_call_site() {
    const CHECKS: [(&[&str], &str); 3] = [
        (
            &[".find_linked_principal(", "::find_linked_principal("],
            "external_login/linked_login.rs",
        ),
        (&["AcceptedLogin::new("], "external_login/linked_login.rs"),
        (&["verify_evidence("], "external_login/complete.rs"),
    ];
    let mut sources = crate_sources();
    for (needles, file) in CHECKS {
        assert_eq!(calls_by_file(&sources, needles), [(file, 1)], "{needles:?}");
    }
    // 陽性対照: 別のファイルに足した呼び出しを見つける。
    sources.push((
        "planted.rs".to_string(),
        "links.find_linked_principal(&k);\nAcceptedLogin::new(m, None);\nverify_evidence(&b);"
            .to_string(),
    ));
    for (needles, file) in CHECKS {
        assert_eq!(
            calls_by_file(&sources, needles),
            [(file, 1), ("planted.rs", 1)],
            "{needles:?}"
        );
    }
}
