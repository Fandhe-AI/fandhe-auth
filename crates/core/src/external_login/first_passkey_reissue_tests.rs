//! 再発行の口の試験（`IDLK-22`・`IDLK-25`・`AUDB-28`）。保存の口は代替〔モック〕で、期限の長さは試験の値。
//! 合格は行を満たした根拠にしない（`ACPT-7`・`LIB-6`）。

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::FlowPurpose;
use super::accepted_login::AcceptedLogin;
use super::evidence_match_tests::{with_matched, with_matched_for};
use super::first_passkey_reissue::{
    GrantReissueError, NewLoginSession, ValidGrantTtl, reissue_first_passkey_grant,
};
use super::flow_store_tests::run;
use super::source_scan_tests::{calls_by_file, crate_sources};
use crate::auth_config::{AuthConfig, ValidConfig};
use crate::db_contract::{
    AuthenticatedSession, ChangeKind, CredentialAddition, CredentialEnrollment, EnrollmentStore,
    ExternalIdentityKey, FirstPasskeyGrantId, FirstPasskeyGrantRedemption, NewFirstPasskeyGrant,
    PendingFirstPasskeyGrant, PresentedReinvitation, PrincipalId, Recorded, RecoveryCompletion,
    RecoveryStart, ReinvitationRedemption, Rejection, SessionId, SessionReauthentication,
    StoreError,
};
use crate::first_enrollment::{FirstEnrollmentError, FirstEnrollmentRejectReason};
use crate::ports::fixed::{FixedClock, ScriptedRng};
use crate::ports::{Clock, Rng, RngError};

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

// IDLK-22: 許可の型は、追加の登録・再認証の入力に変換できない（用途は最初の登録だけ）。
macro_rules! assert_grant_is_not_other_input {
    ($($from:ty),+) => {$(
        assert_not_impl!($from: TryInto<CredentialAddition>);
        assert_not_impl!($from: TryInto<SessionReauthentication>);
    )+};
}
assert_grant_is_not_other_input!(
    NewFirstPasskeyGrant,
    FirstPasskeyGrantRedemption,
    PendingFirstPasskeyGrant,
    FirstPasskeyGrantId,
    &'static NewFirstPasskeyGrant,
    &'static FirstPasskeyGrantRedemption,
    &'static PendingFirstPasskeyGrant,
    &'static FirstPasskeyGrantId
);

// IDLK-16・IDLK-22: 復旧と再招待の入力にも変換できない（識別子の分は `external_recovery_tests` が持つ）。
macro_rules! assert_grant_is_not_recovery_input {
    ($($from:ty),+) => {$(
        assert_not_impl!($from: TryInto<RecoveryStart>);
        assert_not_impl!($from: TryInto<RecoveryCompletion>);
        assert_not_impl!($from: TryInto<PresentedReinvitation>);
        assert_not_impl!($from: TryInto<ReinvitationRedemption>);
    )+};
}
assert_grant_is_not_recovery_input!(
    NewFirstPasskeyGrant,
    FirstPasskeyGrantRedemption,
    PendingFirstPasskeyGrant,
    &'static NewFirstPasskeyGrant,
    &'static FirstPasskeyGrantRedemption,
    &'static PendingFirstPasskeyGrant
);

assert_not_impl!(NewLoginSession: Clone);
assert_not_impl!(NewLoginSession: Default);
assert_not_impl!(NewLoginSession: From<AuthenticatedSession>);
// 期限の長さは検査済みの設定からしか作れない。
assert_not_impl!(ValidGrantTtl: Default);
assert_not_impl!(ValidGrantTtl: From<i64>);
assert_not_impl!(ValidGrantTtl: From<Duration>);

const NOW: i64 = 1_000_000;
const SUBJECT: &str = "subj-reissue";
const SID: &str = "sid-marker-7c1d";
const ID_BYTES: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf1, 0x02,
];
const TTL: Duration = Duration::from_secs(10 * 60);

/// 保存に渡った値。
struct RecordedGrantInput {
    id: Vec<u8>,
    principal: PrincipalId,
    identity: ExternalIdentityKey,
    /// `sid` は値を持たず、渡したものと一致したかだけを残す（`SECR-30`）。
    sid_matches: bool,
    expires_at_ms: i64,
    kinds: Vec<ChangeKind>,
}

struct GrantStoreDouble {
    enrollment: Result<Option<CredentialEnrollment>, StoreError>,
    answer: Result<(), StoreError>,
    reads: AtomicUsize,
    issued: Mutex<Vec<RecordedGrantInput>>,
}

impl GrantStoreDouble {
    fn new() -> Self {
        Self {
            enrollment: Ok(Some(CredentialEnrollment::NotEnrolled)),
            answer: Ok(()),
            reads: AtomicUsize::new(0),
            issued: Mutex::new(Vec::new()),
        }
    }

    fn issues(&self) -> usize {
        self.issued.lock().expect("lock").len()
    }
}

impl EnrollmentStore for GrantStoreDouble {
    async fn credential_enrollment(
        &self,
        _: &PrincipalId,
    ) -> Result<Option<CredentialEnrollment>, StoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.enrollment
    }

    async fn issue_first_passkey_grant(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
    ) -> Result<(), StoreError> {
        let (input, records) = grant.into_parts();
        self.issued.lock().expect("lock").push(RecordedGrantInput {
            id: input.id().as_bytes().to_vec(),
            principal: input.principal().clone(),
            identity: input.identity().clone(),
            sid_matches: input.sid().expose() == SID,
            expires_at_ms: input.expires_at_ms(),
            kinds: records.iter().map(|r| r.kind()).collect(),
        });
        self.answer
    }
}

/// 呼び出しを数える乱数。
struct CountingRng {
    inner: Result<ScriptedRng, RngError>,
    calls: AtomicUsize,
}

impl CountingRng {
    fn new() -> Self {
        Self {
            inner: Ok(ScriptedRng::new(&ID_BYTES)),
            calls: AtomicUsize::new(0),
        }
    }

    fn failing(error: RngError) -> Self {
        Self {
            inner: Err(error),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Rng for CountingRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &self.inner {
            Ok(rng) => rng.fill(buf),
            Err(e) => Err(*e),
        }
    }
}

fn config(ttl: Duration) -> ValidConfig {
    let minute = Duration::from_secs(60);
    AuthConfig::new()
        .with_max_partition(minute)
        .with_first_passkey_grant_ttl(ttl)
        .with_status_probe_interval(minute)
        .with_status_snapshot_max_age(minute * 2)
        .with_external_login_flow_ttl(minute * 5)
        .with_outbox_lease(minute)
        .with_rp_iat_future_tolerance(minute)
        .with_client_assertion_max_lifetime(minute)
        .validate()
        .expect("valid config")
}

fn principal(marker: &str) -> PrincipalId {
    PrincipalId::new(marker.as_bytes().to_vec()).expect("principal")
}

fn me() -> PrincipalId {
    principal("princ-me")
}

fn login(linked: Option<PrincipalId>) -> (AcceptedLogin, ExternalIdentityKey) {
    with_matched(SUBJECT, |matched| {
        let key = matched.assertion().identity_key();
        (AcceptedLogin::new(matched, linked).expect("login"), key)
    })
}

fn session_of(owner: PrincipalId) -> NewLoginSession {
    let sid = SessionId::new(SID.to_owned()).expect("sid");
    NewLoginSession::for_test(AuthenticatedSession::new(sid, owner))
}

fn reissue(
    store: &GrantStoreDouble,
    rng: &CountingRng,
    now: i64,
    ttl: Duration,
    linked: Option<PrincipalId>,
    owner: PrincipalId,
) -> Result<(), GrantReissueError> {
    let (accepted, _) = login(linked);
    run(reissue_first_passkey_grant(
        store,
        rng,
        &FixedClock::new(now),
        ValidGrantTtl::from_config(&config(ttl))?,
        &accepted,
        session_of(owner),
    ))
}

/// 通る入力での再発行。
fn good(store: &GrantStoreDouble, rng: &CountingRng) -> Result<(), GrantReissueError> {
    reissue(store, rng, NOW, TTL, Some(me()), me())
}

// 引数は保存・乱数・時計・検査済みの期限の長さ・完了の結果・ログイン状態だけで、識別子・時刻・期限・`sid` は渡せない。
fn _reissue_signature<'a>(
    store: &'a GrantStoreDouble,
    rng: &'a dyn Rng,
    clock: &'a dyn Clock,
    ttl: ValidGrantTtl,
    login: &'a AcceptedLogin,
    session: NewLoginSession,
) -> impl Future<Output = Result<(), GrantReissueError>> + Send + 'a {
    reissue_first_passkey_grant(store, rng, clock, ttl, login, session)
}

#[test]
fn idlk_22_the_stored_grant_is_built_from_the_inputs_only() {
    let (store, rng) = (GrantStoreDouble::new(), CountingRng::new());
    let (_, key) = login(Some(me()));
    assert_eq!(good(&store, &rng), Ok(()));
    let issued = store.issued.lock().expect("lock");
    let [one] = issued.as_slice() else {
        panic!("expected one issue");
    };
    assert_eq!(one.id, ID_BYTES);
    assert_eq!(one.principal, me());
    assert!(one.identity == key);
    assert!(one.sid_matches);
    assert_eq!(one.expires_at_ms, NOW + 600_000);
    assert_eq!(one.kinds, [ChangeKind::FirstPasskeyGrantIssuance]);
}

#[test]
fn idlk_22_expiry_follows_the_configured_length() {
    for (minutes, want_ms) in [(7, 420_000), (45, 2_700_000)] {
        let (store, rng) = (GrantStoreDouble::new(), CountingRng::new());
        let ttl = Duration::from_secs(minutes * 60);
        assert_eq!(reissue(&store, &rng, NOW, ttl, Some(me()), me()), Ok(()));
        let issued = store.issued.lock().expect("lock");
        assert_eq!(issued[0].expires_at_ms, NOW + want_ms);
    }
}

#[test]
fn idlk_25_refusals_draw_no_randomness_and_store_nothing() {
    use GrantReissueError as E;
    let rejected = |r| E::Enrollment(FirstEnrollmentError::Rejected(r));
    let other = || principal("princ-other");
    let cases = [
        ("no linked user", None, me(), None, E::NoLinkedUser, 0),
        (
            "other principal's session",
            Some(me()),
            other(),
            None,
            E::SessionMismatch,
            0,
        ),
        (
            "enrolled",
            Some(me()),
            me(),
            Some(Ok(Some(CredentialEnrollment::Enrolled))),
            rejected(FirstEnrollmentRejectReason::AlreadyEnrolled),
            1,
        ),
        (
            "unknown principal",
            Some(me()),
            me(),
            Some(Ok(None)),
            rejected(FirstEnrollmentRejectReason::PrincipalUnknown),
            1,
        ),
        (
            "unreadable",
            Some(me()),
            me(),
            Some(Err(StoreError::Unknown)),
            E::Enrollment(FirstEnrollmentError::Store(StoreError::Unknown)),
            1,
        ),
    ];
    for (name, linked, owner, enrollment, want, reads) in cases {
        let mut store = GrantStoreDouble::new();
        if let Some(enrollment) = enrollment {
            store.enrollment = enrollment;
        }
        let rng = CountingRng::new();
        let got = reissue(&store, &rng, NOW, TTL, linked, owner);
        assert_eq!(got, Err(want), "{name}");
        assert_eq!(store.reads.load(Ordering::SeqCst), reads, "{name}");
        assert_eq!((rng.calls(), store.issues()), (0, 0), "{name}");
    }
}

#[test]
fn idlk_22_an_unrepresentable_expiry_stores_nothing() {
    let (store, rng) = (GrantStoreDouble::new(), CountingRng::new());
    let got = reissue(&store, &rng, i64::MAX, TTL, Some(me()), me());
    assert_eq!(got, Err(GrantReissueError::Expiry));
    assert_eq!((rng.calls(), store.issues()), (0, 0));
}

#[test]
fn host_2_a_failing_rng_stores_nothing_and_is_not_retried() {
    for error in [RngError::Unavailable, RngError::Timeout] {
        let (store, rng) = (GrantStoreDouble::new(), CountingRng::failing(error));
        assert_eq!(good(&store, &rng), Err(GrantReissueError::Random(error)));
        assert_eq!((rng.calls(), store.issues()), (1, 0));
    }
}

// AUDB-28・AUDB-79: 保存の失敗はそのまま返し、呼ぶのは 1 回。事前の確認の後の競合も成功にしない。
#[test]
fn audb_28_a_store_failure_is_returned_without_retry() {
    for error in [
        StoreError::Retryable,
        StoreError::Unknown,
        StoreError::Rejected(Rejection::AlreadyRegistered),
        StoreError::Rejected(Rejection::AlreadyConsumed),
    ] {
        let mut store = GrantStoreDouble::new();
        store.answer = Err(error);
        let rng = CountingRng::new();
        assert_eq!(good(&store, &rng), Err(GrantReissueError::Store(error)));
        assert_eq!((rng.calls(), store.issues()), (1, 1), "{error:?}");
    }
}

// SECR-23: 誤りとログイン状態の印の `Debug` は値を出さない。
#[test]
fn secr_23_debug_shows_no_value() {
    let session = session_of(me());
    assert_eq!(format!("{session:?}"), "NewLoginSession(..)");
    let mut store = GrantStoreDouble::new();
    store.answer = Err(StoreError::Unknown);
    let error = good(&store, &CountingRng::new()).expect_err("store failure");
    let shown = format!("{session:#?}{error:?}{error:#?}");
    for marker in [SID, "princ-me", SUBJECT] {
        assert!(!shown.contains(marker), "{marker}");
    }
}

// IDLK-22: ログイン以外の目的の完了は、この口の入力になる値を作れない。
#[test]
fn idlk_22_link_and_step_up_completions_cannot_be_the_input() {
    for purpose in [FlowPurpose::Link, FlowPurpose::StepUp] {
        let got = with_matched_for(purpose, SUBJECT, |m| AcceptedLogin::new(m, Some(me())));
        assert!(got.is_err(), "{purpose:?}");
    }
}

// PLG-40 の走査と同じ形。限界: `crates/core/src` の字句だけを見て、別名・マクロ・関数の値渡しは見ない。
#[test]
fn idlk_22_the_grant_is_issued_from_one_production_call_site() {
    const HERE: &str = "external_login/first_passkey_reissue.rs";
    const ISSUE: &[&str] = &[
        ".issue_first_passkey_grant(",
        "::issue_first_passkey_grant(",
    ];
    const NEW: &[&str] = &["NewFirstPasskeyGrant::new("];
    // 結線（#8337）までは呼び出し元が無い。結線するときは意図して直す。
    const CALLER: &[&str] = &[
        "reissue_first_passkey_grant(",
        "reissue_first_passkey_grant::<",
    ];
    let mut sources = crate_sources();
    assert_eq!(calls_by_file(&sources, ISSUE), [(HERE, 1)]);
    assert_eq!(calls_by_file(&sources, NEW), [(HERE, 1)]);
    assert_eq!(calls_by_file(&sources, CALLER), []);
    // 陽性対照: 別のファイルに足した呼び出しを見つける。
    sources.push((
        "planted.rs".to_string(),
        "s.issue_first_passkey_grant(g);\nNewFirstPasskeyGrant::new(a);\nreissue_first_passkey_grant(a);"
            .to_string(),
    ));
    assert_eq!(
        calls_by_file(&sources, ISSUE),
        [(HERE, 1), ("planted.rs", 1)]
    );
    assert_eq!(calls_by_file(&sources, NEW), [(HERE, 1), ("planted.rs", 1)]);
    assert_eq!(calls_by_file(&sources, CALLER), [("planted.rs", 1)]);
}
