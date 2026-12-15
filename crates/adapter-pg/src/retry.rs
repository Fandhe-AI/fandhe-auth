//! トランザクションを最初から上限つきで再試行するループ（試験専用の参照実装。値は持たない）。
//!
//! 再試行の実装と SQLSTATE の対応は組込み先の担当の予定で、ここは参照実装である（AUDB-29）。
//! 上限と間隔は呼び出し側が渡す設定値で、既定値は置かない。値は利用者が決める。
//! 参照実装の合格は組込み先の合格に数えず、AUDB-29・AUDB-82 の確定にもならない（ACPT-7）。

use std::future::Future;
use std::num::NonZeroU32;
use std::time::Duration;

use fandhe_auth_core::db_contract::StoreError;

use crate::retry_class::{RetryClass, retry_class};

/// 再試行の設定。`Default` は実装せず、値は呼び出し側が決める。
///
/// 上限は 0・無制限を表せない型にし、上限を外す指定は作らない（DPOL-30〜32）。
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    max_attempts: NonZeroU32,
    interval: Duration,
}

impl RetryPolicy {
    /// `max_attempts` は最初の試行を含む試行の総数（再試行の回数は `max_attempts - 1`）。
    /// `interval` は再試行の前に毎回空ける間隔。
    #[must_use]
    pub fn new(max_attempts: NonZeroU32, interval: Duration) -> Self {
        Self {
            max_attempts,
            interval,
        }
    }

    /// 試行の総数の上限。
    #[must_use]
    pub fn max_attempts(&self) -> NonZeroU32 {
        self.max_attempts
    }

    /// 再試行の前の間隔。
    #[must_use]
    pub fn interval(&self) -> Duration {
        self.interval
    }
}

/// 1 回の試行の失敗。再試行の扱いと、再試行しないときに返す誤りを持つ。
///
/// SQLSTATE の文字列・問い合わせ文・秘密値は持たない（SECR-23）。
pub struct AttemptError {
    class: RetryClass,
    error: StoreError,
}

impl std::fmt::Debug for AttemptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttemptError")
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

impl AttemptError {
    /// 分類と、再試行しないときに返す誤りから作る。
    #[must_use]
    pub fn new(class: RetryClass, error: StoreError) -> Self {
        Self { class, error }
    }

    /// DB の誤りの SQLSTATE から分類する。DB の誤りでない失敗（プールの枯渇・I/O）は `NotRetried`。
    #[must_use]
    pub fn from_sqlx(e: &sqlx::Error, error: StoreError) -> Self {
        let code = e.as_database_error().and_then(|d| d.code());
        Self::new(retry_class(code.as_deref()), error)
    }

    /// 契約の結果の拒否など、再試行しない失敗。
    #[must_use]
    pub fn not_retried(error: StoreError) -> Self {
        Self::new(RetryClass::NotRetried, error)
    }

    /// 再試行の扱い。
    #[must_use]
    pub fn class(&self) -> RetryClass {
        self.class
    }

    /// 再試行しないときに返す誤り。
    #[must_use]
    pub fn error(&self) -> &StoreError {
        &self.error
    }
}

/// ループの結果。成功した試行の値だけを持ち、失敗した試行の値は持たない。
#[derive(Debug)]
pub struct RetryRun<T> {
    result: Result<T, StoreError>,
    attempts: NonZeroU32,
}

impl<T> RetryRun<T> {
    /// 試行の回数（最初の試行を含む）。
    #[must_use]
    pub fn attempts(&self) -> NonZeroU32 {
        self.attempts
    }

    /// 結果を取り出す。
    pub fn into_result(self) -> Result<T, StoreError> {
        self.result
    }
}

/// 再試行の対象か。全列挙子を書き、追加でコンパイルが止まる形にする。
/// 5/8（`55P03`・`25P02`）・6/8（`53300`）はここを広げる。
fn should_restart(class: RetryClass) -> bool {
    match class {
        RetryClass::RestartTransaction => true,
        RetryClass::RestartAfterBackoff
        | RetryClass::RollbackAndReclassifyOrigin
        | RetryClass::ReconnectAfterBackoff
        | RetryClass::NotRetried => false,
    }
}

/// `attempt` を、再試行の対象の失敗のあいだ最初から繰り返す（AUDB-29）。
///
/// `attempt` の契約: 呼ばれるたびに新しいトランザクションを開始し、`commit` が成功したときだけ
/// `Ok` を返す。失敗のときは `rollback` の完了を待ってから `Err` を返す。
/// 入力は各試行で作り直せる形（参照か複製）で渡す。
///
/// 上限に達したら `StoreError::Retryable` を返す（AUDB-82 の (3)。検討中）。
/// `Unknown`（AUDB-28）・`Rejected`（AUDB-30）は 1 回で止め、誤りを変えない。
/// `sleep` は待ちの注入で、呼び出し側がランタイムの待ちを渡す。
pub async fn run_from_start<T, F, Fut, S, SFut>(
    policy: &RetryPolicy,
    mut attempt: F,
    mut sleep: S,
) -> RetryRun<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, AttemptError>>,
    S: FnMut(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    let mut attempts = NonZeroU32::MIN;
    loop {
        match attempt().await {
            Ok(v) => {
                return RetryRun {
                    result: Ok(v),
                    attempts,
                };
            }
            Err(e) if should_restart(e.class) => {
                if attempts >= policy.max_attempts {
                    return RetryRun {
                        result: Err(StoreError::Retryable),
                        attempts,
                    };
                }
                sleep(policy.interval).await;
                attempts = attempts.saturating_add(1);
            }
            Err(e) => {
                return RetryRun {
                    result: Err(e.error),
                    attempts,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_auth_core::db_contract::Rejection;
    use std::cell::{Cell, RefCell};

    fn nz(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).expect("non-zero")
    }

    fn policy(n: u32) -> RetryPolicy {
        RetryPolicy::new(nz(n), Duration::from_millis(7))
    }

    fn restart() -> AttemptError {
        AttemptError::new(RetryClass::RestartTransaction, StoreError::Unknown)
    }

    /// 間隔を待たずに記録する。
    async fn run<T>(
        p: &RetryPolicy,
        mut f: impl FnMut(u32) -> Result<T, AttemptError>,
    ) -> (RetryRun<T>, Vec<Duration>) {
        let n = Cell::new(0u32);
        let sleeps = RefCell::new(Vec::new());
        let r = run_from_start(
            p,
            || {
                n.set(n.get() + 1);
                let r = f(n.get());
                async move { r }
            },
            |d| {
                sleeps.borrow_mut().push(d);
                async {}
            },
        )
        .await;
        (r, sleeps.into_inner())
    }

    #[tokio::test]
    async fn audb29_first_attempt_success_no_restart() {
        let (r, s) = run(&policy(3), |_| Ok(1)).await;
        assert_eq!(r.attempts().get(), 1);
        assert_eq!(r.into_result().ok(), Some(1));
        assert!(s.is_empty());
    }

    #[tokio::test]
    async fn audb29_restart_until_success_within_limit() {
        let (r, s) = run(&policy(5), |n| if n <= 2 { Err(restart()) } else { Ok(n) }).await;
        assert_eq!(r.attempts().get(), 3);
        assert_eq!(r.into_result().ok(), Some(3));
        assert_eq!(s, vec![Duration::from_millis(7); 2]);
    }

    #[tokio::test]
    async fn audb29_exhausted_returns_retryable() {
        let (r, s) = run::<u32>(&policy(4), |_| Err(restart())).await;
        assert_eq!(r.attempts().get(), 4);
        assert!(matches!(r.into_result(), Err(StoreError::Retryable)));
        assert_eq!(s.len(), 3);
    }

    #[tokio::test]
    async fn audb29_single_attempt_policy_never_restarts() {
        let (r, s) = run::<u32>(&policy(1), |_| Err(restart())).await;
        assert_eq!(r.attempts().get(), 1);
        assert!(matches!(r.into_result(), Err(StoreError::Retryable)));
        assert!(s.is_empty());
    }

    #[tokio::test]
    async fn audb28_unknown_is_not_restarted() {
        let (r, s) = run::<u32>(&policy(5), |_| {
            Err(AttemptError::not_retried(StoreError::Unknown))
        })
        .await;
        assert_eq!(r.attempts().get(), 1);
        assert!(matches!(r.into_result(), Err(StoreError::Unknown)));
        assert!(s.is_empty());
    }

    #[tokio::test]
    async fn audb30_rejection_is_not_restarted() {
        let (r, _) = run::<u32>(&policy(5), |_| {
            Err(AttemptError::not_retried(StoreError::Rejected(
                Rejection::Expired,
            )))
        })
        .await;
        assert_eq!(r.attempts().get(), 1);
        assert!(matches!(
            r.into_result(),
            Err(StoreError::Rejected(Rejection::Expired))
        ));
    }

    #[tokio::test]
    async fn pool_timeout_is_not_restarted() {
        let e = AttemptError::from_sqlx(&sqlx::Error::PoolTimedOut, StoreError::Retryable);
        assert_eq!(e.class(), RetryClass::NotRetried);
        let mut e = Some(e);
        let (r, _) = run::<u32>(&policy(5), |_| Err(e.take().expect("once"))).await;
        assert_eq!(r.attempts().get(), 1);
        assert!(matches!(r.into_result(), Err(StoreError::Retryable)));
    }

    #[tokio::test]
    async fn other_classes_not_restarted_in_this_stage() {
        for class in [
            RetryClass::RestartAfterBackoff,
            RetryClass::RollbackAndReclassifyOrigin,
            RetryClass::ReconnectAfterBackoff,
        ] {
            let (r, s) = run::<u32>(&policy(5), |_| {
                Err(AttemptError::new(class, StoreError::Unknown))
            })
            .await;
            assert_eq!(r.attempts().get(), 1, "{class:?}");
            assert!(matches!(r.into_result(), Err(StoreError::Unknown)));
            assert!(s.is_empty());
        }
    }

    #[tokio::test]
    async fn audb29_failed_attempt_values_never_returned() {
        let (r, _) = run(&policy(5), |n| if n < 3 { Err(restart()) } else { Ok(n) }).await;
        assert_eq!(r.into_result().ok(), Some(3));
    }
}
