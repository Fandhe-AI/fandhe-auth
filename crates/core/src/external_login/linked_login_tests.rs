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
use super::evidence_match_tests::{CONN, ISSUER, matching_assertion};
use super::flow_store_tests::{presented, run};
use super::linked_login::complete_linked_login;
use super::source_scan_tests::{calls_by_file, crate_sources};
use super::{CompleteError, ConnectionId};
use crate::db_contract::{
    ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, PrincipalId, Recorded, Rejection, StoreError,
};
use crate::external_assertion::{AssertionIssuer, ExternalSubject};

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
    run(complete_linked_login(request, ports, links))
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
    ) -> impl Future<Output = Result<AcceptedLogin, CompleteError>> + Send + 'a {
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
    for flow in ["flow-1", "flow-2"] {
        let out = env.start_for(flow, super::FlowPurpose::Login);
        let state = presented(&out);
        let accepted = login(&env, &links, &Call::good(&state)).expect("accepted");
        assert!(
            matches!(accepted.user(), AcceptedUser::NoLinkedUser),
            "{flow}"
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

/// 引き当ての口が型の上で返せる失敗の全部。
fn lookup_failures() -> Vec<StoreError> {
    // wildcard なしの match。種類を足すと止まるので、下の一覧も見直す。
    let rejected = |r: Rejection| match r {
        Rejection::AlreadyRegistered
        | Rejection::AlreadyConsumed
        | Rejection::Expired
        | Rejection::Reused
        | Rejection::CapacityReached
        | Rejection::AlreadyLinked
        | Rejection::LastLoginMethod
        | Rejection::Collision
        | Rejection::ActorNotAccepted => StoreError::Rejected(r),
    };
    let variants = [
        Rejection::AlreadyRegistered,
        Rejection::AlreadyConsumed,
        Rejection::Expired,
        Rejection::Reused,
        Rejection::CapacityReached,
        Rejection::AlreadyLinked,
        Rejection::LastLoginMethod,
        Rejection::Collision,
        Rejection::ActorNotAccepted,
    ];
    let mut failures = vec![StoreError::Retryable, StoreError::Unknown];
    failures.extend(variants.map(rejected));
    failures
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
    assert!(matches!(linked.user(), AcceptedUser::Linked(_)));
    for failure in [StoreError::Retryable, StoreError::Unknown] {
        let error = attempt(Err(failure)).expect_err("rejected");
        assert_eq!(error.reason(), R::DependencyUnavailable);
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
    assert!(matches!(linked.user(), AcceptedUser::Linked(_)));
    let unlinked = late(Ok(None)).expect("accepted");
    assert!(matches!(unlinked.user(), AcceptedUser::NoLinkedUser));
}

// PLG-19・IDLK-1・IDLK-2: 完了の側は鍵を加工せず、表記だけ違う行の本人に引き当てない。
// 保存先は、`crates/db-tests` が大文字小文字の違いだけを見る。前後の空白と Unicode の表記の違いは未確認。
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
    for (name, arrived, row) in cases {
        for (row_subject, linked) in [(row, false), (arrived, true)] {
            let env = Env::new();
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
            let got = matches!(accepted.user(), AcceptedUser::Linked(_));
            assert!(got == linked, "{name}");
            let looked_up = links.looked_up.lock().unwrap();
            assert!(looked_up.len() == 1, "{name}");
            assert!(looked_up[0].subject().as_str() == arrived, "{name}");
            assert!(links.writes() == 0, "{name}");
        }
    }
}

#[test]
fn plg40_rejected_completion_never_looks_up() {
    for c in rejections() {
        let env = Env::new();
        let out = env.start_for("flow-1", c.purpose);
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
