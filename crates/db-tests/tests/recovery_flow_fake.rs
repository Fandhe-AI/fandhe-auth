//! AUDB-54 の完了の失敗の注入のケースを、試験専用の偽の実装で確かめる（TASK-621 3/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `AUDB-54` の確定にも数えない（ACPT-7）。
//! 陰性対照は、各段を別々の確定にする・戻さない・注入が効かない実装が不合格になること。

use fandhe_auth_core::db_contract::{
    Recorded, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::recovery_flow::{
    CompleteInjection, RecoveryFlowInterruptedComplete, RecoveryFlowReadBack, RecoveryFlowSeed,
    RecoveryObservation, RecoverySeedPlan,
};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 各段を即時に反映する（別々のトランザクション）。
    SplitCommit,
    /// 失敗しても復旧セッションの使用済みの印だけ戻さない。
    KeepUsedMark,
    /// 失敗したら旧い passkey の失効を戻さない。
    KeepRevoked,
    /// 注入が効かず成功を返す。
    IgnoreInjection,
}

#[derive(Clone, Default)]
struct Counts {
    valid: usize,
    rows: usize,
    unused: usize,
    consumed: usize,
    revoked: usize,
    other: usize,
    recovery: usize,
    notices: usize,
    records: usize,
}

struct Fake {
    mode: Mode,
    state: Mutex<HashMap<Vec<u8>, Counts>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::new(HashMap::new()),
        }
    }

    fn complete(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: Option<CompleteInjection>,
    ) -> Result<(), StoreError> {
        let (c, _) = completion.into_parts();
        let key = c.credential().principal().as_bytes().to_vec();
        let mut all = self.state.lock().expect("lock");
        let live = all.entry(key).or_default();
        let mut work = live.clone();
        let split = self.mode == Mode::SplitCommit;
        let stop = |p: CompleteInjection| at == Some(p) && self.mode != Mode::IgnoreInjection;
        type Step = (CompleteInjection, fn(&mut Counts) -> bool);
        let steps: [Step; 6] = [
            (CompleteInjection::AfterMarkUsed, |s| {
                if s.recovery == 0 {
                    return false;
                }
                s.recovery -= 1;
                s.records += 1;
                true
            }),
            (CompleteInjection::AfterRevokeCredentials, |s| {
                s.valid = 0;
                true
            }),
            (CompleteInjection::AfterRegisterCredential, |s| {
                s.valid += 1;
                s.rows += 1;
                true
            }),
            (CompleteInjection::AfterRevokeCodes, |s| {
                s.revoked += s.unused;
                s.unused = 0;
                true
            }),
            (CompleteInjection::AfterReissueCodes, |s| {
                s.unused = 8;
                s.records += 1;
                true
            }),
            (CompleteInjection::AfterRevocation, |s| {
                s.other = 0;
                s.notices += 1;
                s.records += 1;
                true
            }),
        ];
        for (p, f) in steps {
            if !f(&mut work) {
                return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
            }
            if split {
                *live = work.clone();
            }
            if stop(p) {
                match self.mode {
                    Mode::KeepUsedMark => live.recovery = work.recovery,
                    Mode::KeepRevoked => live.valid = work.valid,
                    _ => {}
                }
                return Err(StoreError::Unknown);
            }
        }
        if stop(CompleteInjection::BeforeCommit) {
            return Err(StoreError::Unknown);
        }
        *live = work;
        Ok(())
    }
}

impl RecoveryFlowStore for Fake {
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (s, _) = start.into_parts();
        let key = s.code().principal().as_bytes().to_vec();
        let mut all = self.state.lock().expect("lock");
        let c = all.entry(key).or_default();
        let r = if c.unused == 0 {
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        } else {
            c.unused -= 1;
            c.consumed += 1;
            c.recovery += 1;
            c.records += 1;
            Ok(())
        };
        std::future::ready(r)
    }

    fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.complete(completion, None))
    }
}

impl RecoveryFlowSeed for Fake {
    fn seed_recovery_flow(
        &self,
        plan: RecoverySeedPlan,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut all = self.state.lock().expect("lock");
        let c = all.entry(plan.principal.as_bytes().to_vec()).or_default();
        c.valid = plan.credentials.len();
        c.rows = plan.credentials.len();
        c.unused = plan.codes.len();
        c.other = 1;
        std::future::ready(Ok(()))
    }
}

impl RecoveryFlowInterruptedComplete for Fake {
    fn complete_recovery_interrupted(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: CompleteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.complete(completion, Some(at)))
    }
}

impl RecoveryFlowReadBack for Fake {
    fn observe_recovery(
        &self,
        principal: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl Future<Output = Result<RecoveryObservation, StoreError>> + Send {
        let all = self.state.lock().expect("lock");
        let c = all.get(principal.as_bytes()).cloned().unwrap_or_default();
        std::future::ready(Ok(RecoveryObservation {
            valid_credentials: c.valid,
            credential_rows: c.rows,
            unused_codes: c.unused,
            consumed_codes: c.consumed,
            revoked_codes: c.revoked,
            active_other_sessions: c.other,
            active_recovery_sessions: c.recovery,
            notices: c.notices,
            records: c.records,
        }))
    }
}

fn run(mode: Mode) -> Report {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::recovery_flow::cases(),
    ))
}

fn failed_at(r: &Report) -> Vec<usize> {
    assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure.is_some())
        .map(|(i, _)| i)
        .collect()
}

fn reason(r: &Report, i: usize) -> String {
    r.outcomes[i].failure.clone().unwrap_or_default()
}

#[test]
fn correct_store_passes_both_cases() {
    assert_eq!(failed_at(&run(Mode::Correct)), Vec::<usize>::new());
}

#[test]
fn split_commit_is_detected() {
    let r = run(Mode::SplitCommit);
    assert_eq!(failed_at(&r), vec![1]);
    assert!(reason(&r, 1).contains("not rolled back"));
}

#[test]
fn kept_used_mark_is_detected() {
    let r = run(Mode::KeepUsedMark);
    assert_eq!(failed_at(&r), vec![1]);
    assert!(reason(&r, 1).contains("recovery_session_used"));
}

#[test]
fn kept_revocation_is_detected() {
    let r = run(Mode::KeepRevoked);
    assert_eq!(failed_at(&r), vec![1]);
    assert!(reason(&r, 1).contains("valid_credentials"));
}

#[test]
fn ignored_injection_is_detected() {
    let r = run(Mode::IgnoreInjection);
    assert_eq!(failed_at(&r), vec![1]);
    assert!(reason(&r, 1).contains("injection not effective"));
}
