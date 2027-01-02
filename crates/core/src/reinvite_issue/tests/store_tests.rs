//! 再招待の値の生成と保存の試験（`LIFE-40`・`LIFE-17`・`SESS-38`・`SECR-23`・`SECR-34`・`HOST-2`）。
//! 保存先・乱数・認可は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use std::sync::atomic::AtomicUsize;

use super::super::{
    IssuedReinvitation, ReinvitationStoreIssueError, ReinvitationWriteError,
    issue_and_store_reinvitation,
};
use super::*;
use crate::attempt_gate::AttemptDecision;
use crate::attempt_gate::fake::{FakeAttemptGate, Injected as GateInjected};
use crate::db_contract::{
    ChangeKind, InvitationRedemption, InvitationStore, PresentedInvitation, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationIssuance, ReinvitationRedemption,
    Rejection, StoreError,
};
use crate::invitation::{InviteRecord, check_value_reason};
use crate::ports::{Rng, RngError};

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

/// 呼ぶたびに違う値で埋める。`fail` なら失敗する。
#[derive(Default)]
struct CountingRng {
    calls: AtomicUsize,
    fail: bool,
}

impl Rng for CountingRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(RngError::Unavailable);
        }
        buf.fill(n as u8 + 1);
        Ok(())
    }
}

/// 再招待の発行だけを受ける模擬の保存先。受けた値は比較にだけ使う。
struct IssueStore {
    result: Result<(), StoreError>,
    received: Mutex<Vec<ReinvitationIssuance>>,
    kinds: Mutex<Vec<Vec<ChangeKind>>>,
}

impl IssueStore {
    fn returning(result: Result<(), StoreError>) -> Self {
        Self {
            result,
            received: Mutex::default(),
            kinds: Mutex::default(),
        }
    }

    fn calls(&self) -> usize {
        self.received.lock().unwrap().len()
    }
}

#[cfg(test)]
impl InvitationStore for IssueStore {
    fn issue_reinvitation(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (issuance, records) = issuance.into_parts();
        let kinds = records.iter().map(|r| r.kind()).collect();
        self.kinds.lock().unwrap().push(kinds);
        self.received.lock().unwrap().push(issuance);
        std::future::ready(self.result)
    }
    async fn redeem_invitation(
        &self,
        _: Recorded<InvitationRedemption>,
        _: i64,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> Result<PrincipalId, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn find_invitation(&self, _: &PresentedInvitation) -> Result<InviteRecord, StoreError> {
        Err(StoreError::Unknown)
    }
}

/// 呼び出しの条件。`ok` は通る条件。
struct Args<'a> {
    sessions: &'a FakeSessions,
    host: Injected,
    confirmed: Option<bool>,
    target: u8,
    now_ms: i64,
    window: Option<Duration>,
}

impl<'a> Args<'a> {
    fn ok(sessions: &'a FakeSessions) -> Self {
        Self {
            sessions,
            host: ALLOW,
            confirmed: Some(true),
            target: TARGET,
            now_ms: FRESH,
            window: WINDOW,
        }
    }
}

fn issue(
    args: Args<'_>,
    store: &IssueStore,
    rng: &CountingRng,
) -> Result<IssuedReinvitation, ReinvitationStoreIssueError> {
    let host = FakeHostAuthorizer::always(args.host);
    issue_asking(&host, args, store, rng)
}

/// 認可の口を呼び出し側が持つ形。問い合わせの件数を見る。`args.host` は使わない。
fn issue_asking(
    host: &FakeHostAuthorizer,
    args: Args<'_>,
    store: &IssueStore,
    rng: &CountingRng,
) -> Result<IssuedReinvitation, ReinvitationStoreIssueError> {
    let sink = FakeAuthEventSink::always(SinkInjected::Accept);
    let presented = presented();
    let request = ReinviteIssueRequest {
        presented: &presented,
        target: principal(args.target),
        body: body(
            args.confirmed,
            Some(HumanConfirmationMethod::InPerson),
            Some("tst-attestation"),
        ),
        now_ms: args.now_ms,
        window: args.window,
    };
    let deps = AdminAuditDeps {
        host,
        sink: &sink,
        clock: &FixedClock,
    };
    block_on(issue_and_store_reinvitation(
        args.sessions,
        &deps,
        request,
        store,
        rng,
    ))
}

fn issue_allowed(
    store: &IssueStore,
    rng: &CountingRng,
) -> Result<IssuedReinvitation, ReinvitationStoreIssueError> {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    issue(Args::ok(&sessions), store, rng)
}

fn write_error(
    got: Result<IssuedReinvitation, ReinvitationStoreIssueError>,
) -> ReinvitationWriteError {
    match got {
        Err(ReinvitationStoreIssueError::Write(error)) => error,
        _ => panic!("not a write error"),
    }
}

// LIFE-40・LIFE-17・SECR-34: 保存は 1 回で、返した平文は保存先が受けた値と同じ 43 文字の base64url。毎回違う。
#[test]
fn a_successful_issue_returns_the_stored_value_once() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    let values: Vec<_> = (0..2)
        .map(|_| {
            let issued = issue_allowed(&store, &rng).expect("issued");
            assert_eq!(format!("{issued:?}"), "IssuedReinvitation(..)");
            issued.into_plaintext()
        })
        .collect();
    let received = store.received.lock().unwrap();
    assert!(received.len() == 2);
    for (value, issuance) in values.iter().zip(received.iter()) {
        assert!(value.expose() == issuance.reinvitation().secret().expose());
        assert!(value.expose().len() == 43);
        // 正準形: 末尾の余りの 2 ビットが 0（32 バイトを指す文字列が 1 通り）。
        assert!(value.expose().ends_with(|c| "AEIMQUYcgkosw048".contains(c)));
        // 招待の値の受け取りの形の検査（乱数部 256 ビットの正準な base64url）と同じ形。
        let gate = FakeAttemptGate::always(GateInjected::Respond(AttemptDecision::Allow));
        assert!(block_on(check_value_reason(&gate, Some(value))).is_ok());
        assert!(issuance.expires_at_ms() == FRESH + DAY_MS);
        assert!(issuance.target() == &principal(TARGET));
        assert!(issuance.acting_session().principal() == &principal(WHO));
        assert!(issuance.acting_session().at_ms() == FRESH);
    }
    assert!(values[0].expose() != values[1].expose());
    assert_eq!(
        *store.kinds.lock().unwrap(),
        vec![vec![ChangeKind::AdministratorReinvitationIssuance]; 2]
    );
}

// SESS-38・LIFE-40: 本文・関門・認可・自己対象のどの拒否でも、値を作らず保存先を呼ばない。
#[test]
fn a_refused_request_draws_no_value_and_writes_nothing() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    let refused = |got: Result<IssuedReinvitation, ReinvitationStoreIssueError>| match got {
        Err(ReinvitationStoreIssueError::Refused(error)) => {
            matches!(error, ReinviteIssueError::Refused(_))
        }
        _ => false,
    };
    for case in refusals(WHO) {
        let args = Args {
            now_ms: case.now_ms,
            window: case.window,
            ..Args::ok(&case.sessions)
        };
        let host = FakeHostAuthorizer::always(ALLOW);
        let got = issue_asking(&host, args, &store, &rng);
        assert!(
            matches!(
                got,
                Err(ReinvitationStoreIssueError::Refused(ReinviteIssueError::Refused(error)))
                    if error.gate_refusal() == Some(case.want)
            ),
            "{}",
            case.label
        );
        // 認可を問うのは窓切れだけ。復旧セッションは問う前に拒否する（`LIFE-29`）。
        let asked = usize::from(case.want == ReauthGateRefusal::ReauthRequired);
        assert!(host.requests().len() == asked, "{}", case.label);
    }
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    for host in ALL_FAILURES {
        let args = Args {
            host,
            ..Args::ok(&sessions)
        };
        assert!(refused(issue(args, &store, &rng)));
    }
    let args = Args {
        confirmed: None,
        ..Args::ok(&sessions)
    };
    assert!(matches!(
        issue(args, &store, &rng),
        Err(ReinvitationStoreIssueError::Refused(
            ReinviteIssueError::Entry(_)
        ))
    ));
    let args = Args {
        target: WHO,
        ..Args::ok(&sessions)
    };
    assert!(refused(issue(args, &store, &rng)));
    assert!(store.calls() == 0 && rng.calls.load(Ordering::SeqCst) == 0);
}

// HOST-2: 乱数の失敗では保存先を呼ばない。
#[test]
fn an_rng_failure_writes_nothing() {
    let store = IssueStore::returning(Ok(()));
    let rng = CountingRng {
        fail: true,
        ..CountingRng::default()
    };
    let got = write_error(issue_allowed(&store, &rng));
    assert!(got == ReinvitationWriteError::Random(RngError::Unavailable));
    assert!(store.calls() == 0);
}

// AUDB-28: 保存の拒否・成否不明では平文を返さず、再試行しない。誤りに値が出ない。
#[test]
fn a_store_failure_returns_no_value_and_is_not_retried() {
    for failure in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyConsumed),
    ] {
        let (store, rng) = (IssueStore::returning(Err(failure)), CountingRng::default());
        let got = issue_allowed(&store, &rng);
        let shown = format!("{got:?}");
        assert!(write_error(got) == ReinvitationWriteError::Store(failure));
        assert!(store.calls() == 1);
        let received = store.received.lock().unwrap();
        assert!(!shown.contains(received[0].reinvitation().secret().expose()));
    }
}
