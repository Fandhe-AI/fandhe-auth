//! AUDB-54 の完了の失敗の注入・再試行・始め直しのケースを、試験専用の偽の実装で確かめる（TASK-621 3/6・4/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `AUDB-54` の確定にも数えない（ACPT-7）。
//! 陰性対照は、各段を別々の確定にする・戻さない・注入が効かない・使ったコードが戻る・コードを使い切る・期限を見ない実装が不合格になること。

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
    /// 使用済みのコードでの開始を通す。
    ReuseConsumedCode,
    /// 開始が残りのコードも全部使えなくする。
    BurnAllCodesOnStart,
    /// 切れた復旧セッションでの完了を通す。
    IgnoreExpiry,
    /// 成功の完了で失効の通知を記録しない。
    DropNotice,
    /// 失敗した完了で通知の増分だけ戻さない。
    NoticeSurvivesRollback,
}

/// 値を持たず、同じ値の比較だけに使う（秘密値を保持しない）。
fn digest(s: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

#[derive(Clone, Default)]
struct Counts {
    valid: usize,
    rows: usize,
    unused: usize,
    consumed: usize,
    revoked: usize,
    other: usize,
    notices: usize,
    records: usize,
    /// 復旧セッションの（値の要約, 期限）。
    sessions: Vec<(u64, i64)>,
    /// 未使用のコードの識別部。
    unused_ids: Vec<Vec<u8>>,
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
        let notices0 = live.notices;
        let sid = digest(c.session().expose());
        let alive = work.sessions.iter().position(|(d, exp)| {
            *d == sid && (self.mode == Mode::IgnoreExpiry || c.at_ms() < *exp)
        });
        let Some(pos) = alive else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        work.sessions.remove(pos);
        let split = self.mode == Mode::SplitCommit;
        let stop = |p: CompleteInjection| at == Some(p) && self.mode != Mode::IgnoreInjection;
        type Step = (CompleteInjection, fn(&mut Counts) -> bool);
        let steps: [Step; 6] = [
            (CompleteInjection::AfterMarkUsed, |s| {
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
                s.unused_ids.clear();
                true
            }),
            (CompleteInjection::AfterReissueCodes, |s| {
                s.unused = 8;
                s.records += 1;
                true
            }),
            (CompleteInjection::AfterRevocation, |s| {
                s.other = 0;
                s.sessions.clear();
                s.notices += 1;
                s.records += 1;
                true
            }),
        ];
        for (p, f) in steps {
            if !f(&mut work) {
                return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
            }
            if self.mode == Mode::DropNotice {
                work.notices = notices0;
            }
            if split {
                *live = work.clone();
            }
            if stop(p) {
                match self.mode {
                    Mode::KeepUsedMark => live.sessions = work.sessions.clone(),
                    Mode::KeepRevoked => live.valid = work.valid,
                    Mode::NoticeSurvivesRollback => live.notices = work.notices,
                    _ => {}
                }
                return Err(StoreError::Unknown);
            }
        }
        if stop(CompleteInjection::BeforeCommit) {
            if self.mode == Mode::NoticeSurvivesRollback {
                live.notices = work.notices;
            }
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
        let code_id = s.code().id().as_bytes().to_vec();
        let known = c.unused_ids.contains(&code_id);
        let r = if !known && self.mode != Mode::ReuseConsumedCode {
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        } else {
            if known {
                c.unused_ids.retain(|i| *i != code_id);
                c.unused -= 1;
                c.consumed += 1;
            }
            if self.mode == Mode::BurnAllCodesOnStart {
                c.unused_ids.clear();
                c.unused = 0;
            }
            c.records += 1;
            c.sessions
                .push((digest(s.session().expose()), s.expires_at_ms()));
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
        c.unused_ids = plan
            .codes
            .iter()
            .map(|k| k.id().as_bytes().to_vec())
            .collect();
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
            active_recovery_sessions: c.sessions.len(),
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
    assert_eq!(r.executed(), 5, "0 件や欠けを合格と読まない（AUDB-6）");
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
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(&run(Mode::Correct)), Vec::<usize>::new());
}

#[test]
fn split_commit_is_detected() {
    let r = run(Mode::SplitCommit);
    assert_eq!(failed_at(&r), vec![1, 2, 3, 4]);
    assert!(reason(&r, 1).contains("not rolled back"));
}

#[test]
fn kept_used_mark_is_detected() {
    let r = run(Mode::KeepUsedMark);
    assert_eq!(failed_at(&r), vec![1, 2]);
    assert!(reason(&r, 1).contains("recovery_session_used"));
    assert!(reason(&r, 2).contains("state_changed"));
}

#[test]
fn kept_revocation_is_detected() {
    let r = run(Mode::KeepRevoked);
    assert_eq!(failed_at(&r), vec![1, 2, 4]);
    assert!(reason(&r, 4).contains("revocation_without_notice"));
    assert!(reason(&r, 1).contains("valid_credentials"));
}

#[test]
fn ignored_injection_is_detected() {
    let r = run(Mode::IgnoreInjection);
    assert_eq!(failed_at(&r), vec![1, 2, 3, 4]);
    assert!(reason(&r, 1).contains("injection not effective"));
    assert!(reason(&r, 2).contains("injection not effective"));
}

#[test]
fn reused_consumed_code_is_detected() {
    let r = run(Mode::ReuseConsumedCode);
    assert_eq!(failed_at(&r), vec![3]);
    assert!(reason(&r, 3).contains("consumed code reused"));
}

#[test]
fn burning_all_codes_on_start_is_detected() {
    let r = run(Mode::BurnAllCodesOnStart);
    assert_eq!(failed_at(&r), vec![3]);
    assert!(reason(&r, 3).contains("second start failed"));
}

#[test]
fn ignored_expiry_is_detected() {
    let r = run(Mode::IgnoreExpiry);
    assert_eq!(failed_at(&r), vec![3]);
    assert!(reason(&r, 3).contains("expired session completed"));
}

#[test]
fn dropped_notice_is_detected_only_by_the_notice_case() {
    let r = run(Mode::DropNotice);
    assert_eq!(failed_at(&r), vec![4]);
    assert!(reason(&r, 4).contains("notices_recorded"));
}

#[test]
fn notice_surviving_rollback_is_detected() {
    let r = run(Mode::NoticeSurvivesRollback);
    let failed = failed_at(&r);
    assert!(failed.contains(&4), "{failed:?}");
    assert!(reason(&r, 4).contains("notice_without_revocation"));
}
