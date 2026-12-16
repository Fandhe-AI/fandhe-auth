//! トランザクションを最初から上限つきで再試行するループ（試験専用の参照実装。値は持たない）。
//!
//! 再試行の実装と SQLSTATE の対応は組込み先の担当の予定で、ここは参照実装である（AUDB-29）。
//! 上限と間隔は呼び出し側が渡す設定値で、既定値は置かない。値は利用者が決める。
//! 参照実装の合格は組込み先の合格に数えず、AUDB-29・AUDB-82 の確定にもならない（ACPT-7）。

use std::future::Future;
use std::num::NonZeroU32;
use std::time::Duration;

use fandhe_auth_core::db_contract::StoreError;

use crate::retry_class::{RetryClass, reclassify_aborted, retry_class};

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
    /// `25P02` の分類し直しの結果。元の誤りを渡さないときは `NotRetried`。
    origin: RetryClass,
    error: StoreError,
}

impl std::fmt::Debug for AttemptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttemptError")
            .field("class", &self.class)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl AttemptError {
    /// 分類と、再試行しないときに返す誤りから作る。
    #[must_use]
    pub fn new(class: RetryClass, error: StoreError) -> Self {
        Self {
            class,
            origin: RetryClass::NotRetried,
            error,
        }
    }

    /// `25P02`（中断したトランザクション）の元の誤りを渡し、分類し直す（AUDB-31。移管済み。実行は組込み先）。
    /// - 前提: 元の誤りは、`ROLLBACK` の後にループが判定する前に、本体が握っていたもの。
    /// - 元が無い・DB の誤りでない・元も `25P02` のときは再試行しない。
    /// - 自分の分類が `25P02` でないときは何もしない。
    #[must_use]
    pub fn with_origin(mut self, origin: Option<&sqlx::Error>) -> Self {
        if self.class == RetryClass::RollbackAndReclassifyOrigin {
            let code = origin
                .and_then(|e| e.as_database_error())
                .and_then(|d| d.code());
            self.origin = reclassify_aborted(code.as_deref());
        }
        self
    }

    /// ループが判定に使う分類。`25P02` は元の誤りの分類（無ければ `NotRetried`）に置き換わる。
    fn resolved_class(&self) -> RetryClass {
        if self.class == RetryClass::RollbackAndReclassifyOrigin {
            self.origin
        } else {
            self.class
        }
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
/// `ReconnectAfterBackoff`（`53300`）は 6/8 で扱い、ここでは再試行しない。
/// `RollbackAndReclassifyOrigin` は `resolved_class` で置き換わった後には現れず、安全側で `false`。
fn should_restart(class: RetryClass) -> bool {
    match class {
        RetryClass::RestartTransaction | RetryClass::RestartAfterBackoff => true,
        RetryClass::RollbackAndReclassifyOrigin
        | RetryClass::ReconnectAfterBackoff
        | RetryClass::NotRetried => false,
    }
}

/// 1 回の試行の結果から、ループを終えるか（`Some`）続けるか（`None`）を決める。
/// 再試行の判定と上限の扱いはここだけが持つ（AUDB-29・AUDB-82 の (3)）。
fn judge_attempt<T>(
    policy: &RetryPolicy,
    attempts: NonZeroU32,
    outcome: Result<T, AttemptError>,
) -> Option<RetryRun<T>> {
    match outcome {
        Ok(v) => Some(RetryRun {
            result: Ok(v),
            attempts,
        }),
        Err(e) if should_restart(e.resolved_class()) => (attempts >= policy.max_attempts)
            .then_some(RetryRun {
                result: Err(StoreError::Retryable),
                attempts,
            }),
        Err(e) => Some(RetryRun {
            result: Err(e.error),
            attempts,
        }),
    }
}

/// `attempt` を、再試行の対象の失敗のあいだ最初から繰り返す（AUDB-29）。
///
/// `attempt` の契約: 呼ばれるたびに新しいトランザクションを開始し、`commit` が成功したときだけ
/// `Ok` を返す。失敗のときは `rollback` の完了を待ってから `Err` を返す。
/// 入力は各試行で作り直せる形（参照か複製）で渡す。
/// トランザクションを持ち、この契約をループの側で強いる入口は [`run_tx_from_start`]。
///
/// 再試行の対象は `40001`・`40P01`・`55P03`、と元の誤りが対象の `25P02`（AUDB-29・AUDB-31）。
/// `25P02` の分類し直しは、`attempt` が `rollback` を終えて `Err` を返した後にループが行う。
/// 上限に達したら `StoreError::Retryable` を返す（AUDB-82 の (3)。検討中）。
/// `Unknown`（AUDB-28）・`Rejected`（AUDB-30）は 1 回で止め、誤りを変えない。
/// `sleep` は待ちの注入で、呼び出し側がランタイムの待ちを渡す。
pub async fn run_from_start<T, F, Fut, S, SFut>(
    policy: &RetryPolicy,
    mut attempt: F,
    sleep: S,
) -> RetryRun<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, AttemptError>>,
    S: FnMut(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    // `AsyncFnMut` を介さず、`attempt` の future をそのまま持つ。各部が `Send` なら返す future も `Send`。
    let mut sleep = sleep;
    let mut attempts = NonZeroU32::MIN;
    loop {
        if let Some(run) = judge_attempt(policy, attempts, attempt().await) {
            return run;
        }
        sleep(policy.interval).await;
        attempts = attempts.saturating_add(1);
    }
}

/// 試行のトランザクションの分離レベル。`Default` は実装せず、呼び出し側が選ぶ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxIsolation {
    /// DB の既定のまま。
    DbDefault,
    /// 各試行の `BEGIN` の直後に `SERIALIZABLE` へ上げる。
    Serializable,
}

/// 本体と `commit` の結果から、外へ出す結果を決める（AUDB-29）。
///
/// 本体の値は `commit` が成功したときだけ返す。`commit` の失敗では値を捨て、誤りは
/// SQLSTATE で分類する（`40001`・`40P01` は再試行、接続断などは `Unknown` で再試行しない。AUDB-28）。
/// 本体の失敗では `commit` を呼ばない。
async fn settle_attempt<T, C, CFut>(
    body: Result<T, AttemptError>,
    commit: C,
) -> Result<T, AttemptError>
where
    C: FnOnce() -> CFut,
    CFut: Future<Output = Result<(), sqlx::Error>>,
{
    let v = body?;
    match commit().await {
        Ok(()) => Ok(v),
        Err(e) => Err(AttemptError::from_sqlx(&e, StoreError::Unknown)),
    }
}

/// `BEGIN` の失敗。DB の誤りでない失敗（プールの枯渇など）は何も始まっていないので `Retryable`。
fn begin_error(e: &sqlx::Error) -> AttemptError {
    AttemptError::from_sqlx(e, StoreError::Retryable)
}

/// 分離レベルの設定の失敗。開始済みのトランザクションの状態が分からないので `Unknown`。
fn set_isolation_error(e: &sqlx::Error) -> AttemptError {
    AttemptError::from_sqlx(e, StoreError::Unknown)
}

/// 1 回の試行をトランザクションの中で流し、値は `commit` の成功の後にだけ返す（AUDB-29）。
async fn tx_attempt<T>(
    pool: &sqlx::PgPool,
    isolation: TxIsolation,
    body: &mut impl AsyncFnMut(&mut sqlx::PgConnection) -> Result<T, AttemptError>,
) -> Result<T, AttemptError> {
    let mut tx = pool.begin().await.map_err(|e| begin_error(&e))?;
    if isolation == TxIsolation::Serializable
        && let Err(e) = sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
            .execute(&mut *tx)
            .await
    {
        // 契約どおり rollback の完了を待ってから返す。失敗で元の誤りを上書きしない。
        let _ = tx.rollback().await;
        return Err(set_isolation_error(&e));
    }
    match body(&mut tx).await {
        Ok(v) => settle_attempt(Ok(v), || tx.commit()).await,
        Err(e) => {
            // 元の誤りを保つ。rollback の失敗で上書きしない。
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// トランザクションを持つ再試行の入口（AUDB-29）。
///
/// 各試行で開始・`commit`・`rollback` をこの関数が持ち、`body` はその接続だけを使う。
/// `body` の値は `commit` が成功した後にだけ返り、巻き戻った試行で読んだ値は成功として返らない。
/// 先に読んだ値を試行の外で持ち回らないこと。再試行の判定・上限・間隔は [`run_from_start`] と同じ。
/// 参照実装で、AUDB-29 を確定にしない（ACPT-7）。
pub async fn run_tx_from_start<T, S, SFut>(
    pool: &sqlx::PgPool,
    isolation: TxIsolation,
    policy: &RetryPolicy,
    body: impl AsyncFnMut(&mut sqlx::PgConnection) -> Result<T, AttemptError>,
    sleep: S,
) -> RetryRun<T>
where
    S: FnMut(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    // 骨組みは `run_from_start` の 1 か所。試行は順に流れるので、`body` の借用は重ならない。
    let slot = std::cell::Cell::new(Some(body));
    run_from_start(
        policy,
        || async {
            let mut body = slot.take().expect("attempts run one at a time");
            let out = tx_attempt(pool, isolation, &mut body).await;
            slot.set(Some(body));
            out
        },
        sleep,
    )
    .await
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
    async fn reconnect_and_originless_aborted_are_not_restarted() {
        for class in [
            RetryClass::ReconnectAfterBackoff,
            RetryClass::RollbackAndReclassifyOrigin,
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

    fn lock_timeout() -> AttemptError {
        AttemptError::new(RetryClass::RestartAfterBackoff, StoreError::Unknown)
    }

    #[tokio::test]
    async fn audb31_lock_timeout_restarts_with_interval_until_success() {
        let (r, s) = run(
            &policy(5),
            |n| if n <= 2 { Err(lock_timeout()) } else { Ok(n) },
        )
        .await;
        assert_eq!(r.attempts().get(), 3);
        assert_eq!(r.into_result().ok(), Some(3));
        assert_eq!(s, vec![Duration::from_millis(7); 2]);
    }

    #[tokio::test]
    async fn audb31_lock_timeout_exhausted_returns_retryable() {
        let (r, s) = run::<u32>(&policy(4), |_| Err(lock_timeout())).await;
        assert_eq!(r.attempts().get(), 4);
        assert!(matches!(r.into_result(), Err(StoreError::Retryable)));
        assert_eq!(s.len(), 3);
    }

    fn aborted(origin: Option<&sqlx::Error>) -> AttemptError {
        AttemptError::new(RetryClass::RollbackAndReclassifyOrigin, StoreError::Unknown)
            .with_origin(origin)
    }

    /// 25P02 は元の誤りで分類し直す。対象の元は再試行し、対象外・欠けは 1 回で止めて誤りを変えない。
    #[tokio::test]
    async fn audb31_aborted_reclassified_by_origin() {
        let pool_timeout = sqlx::Error::PoolTimedOut;
        let cases: Vec<(Option<sqlx::Error>, bool)> = vec![
            (Some(db_err("40001")), true),
            (Some(db_err("40P01")), true),
            (Some(db_err("55P03")), true),
            (Some(db_err("53300")), false),
            (Some(db_err("23505")), false),
            (Some(db_err("25P02")), false),
            (Some(pool_timeout), false),
            (None, false),
        ];
        for (i, (origin, restarts)) in cases.iter().enumerate() {
            let (r, s) = run::<u32>(&policy(5), |n| {
                if *restarts && n >= 2 {
                    return Ok(n);
                }
                Err(aborted(origin.as_ref()))
            })
            .await;
            if *restarts {
                assert_eq!(r.attempts().get(), 2, "case {i}");
                assert_eq!(r.into_result().ok(), Some(2), "case {i}");
                assert_eq!(s.len(), 1, "case {i}");
            } else {
                assert_eq!(r.attempts().get(), 1, "case {i}");
                assert!(
                    matches!(r.into_result(), Err(StoreError::Unknown)),
                    "case {i}"
                );
                assert!(s.is_empty(), "case {i}");
            }
        }
    }

    #[test]
    fn with_origin_ignored_unless_aborted() {
        let e = AttemptError::new(RetryClass::RestartTransaction, StoreError::Unknown)
            .with_origin(Some(&db_err("23505")));
        assert_eq!(e.resolved_class(), RetryClass::RestartTransaction);
        let e = AttemptError::new(RetryClass::NotRetried, StoreError::Unknown)
            .with_origin(Some(&db_err("40001")));
        assert_eq!(e.resolved_class(), RetryClass::NotRetried);
        assert_eq!(
            aborted(Some(&db_err("40001"))).class(),
            RetryClass::RollbackAndReclassifyOrigin
        );
    }

    #[test]
    fn audb31_aborted_exhausted_origin_keeps_debug_free_of_codes() {
        let s = format!("{:?}", aborted(Some(&db_err("55P03"))));
        assert!(!s.contains("55P03") && !s.contains("25P02"));
    }

    #[tokio::test]
    async fn audb29_failed_attempt_values_never_returned() {
        let (r, _) = run(&policy(5), |n| if n < 3 { Err(restart()) } else { Ok(n) }).await;
        assert_eq!(r.into_result().ok(), Some(3));
    }

    #[derive(Debug)]
    struct FakeDbError(&'static str);
    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("fake")
        }
    }
    impl std::error::Error for FakeDbError {}
    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            "fake"
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(self.0.into())
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn db_err(code: &'static str) -> sqlx::Error {
        sqlx::Error::Database(Box::new(FakeDbError(code)))
    }

    #[tokio::test]
    async fn audb29_commit_ok_returns_body_value() {
        let r = settle_attempt(Ok(7), || async { Ok(()) }).await;
        assert_eq!(r.ok(), Some(7));
    }

    #[tokio::test]
    async fn audb29_commit_serialization_failure_drops_value_and_restarts() {
        let e = settle_attempt(Ok(7), || async { Err(db_err("40001")) })
            .await
            .expect_err("value must not be returned");
        assert_eq!(e.class(), RetryClass::RestartTransaction);
        let e = settle_attempt(Ok(7), || async { Err(db_err("40P01")) })
            .await
            .expect_err("value must not be returned");
        assert_eq!(e.class(), RetryClass::RestartTransaction);
    }

    #[tokio::test]
    async fn audb28_commit_connection_loss_is_unknown_not_retried() {
        let io = sqlx::Error::Io(std::io::Error::other("x"));
        let e = settle_attempt(Ok(7), || async { Err(io) })
            .await
            .expect_err("value must not be returned");
        assert_eq!(e.class(), RetryClass::NotRetried);
        assert!(matches!(e.error(), StoreError::Unknown));
    }

    #[tokio::test]
    async fn audb29_body_failure_does_not_commit() {
        let called = Cell::new(false);
        let r: Result<u32, AttemptError> = settle_attempt(Err(restart()), || {
            called.set(true);
            async { Ok(()) }
        })
        .await;
        assert!(!called.get());
        assert_eq!(r.expect_err("err").class(), RetryClass::RestartTransaction);
    }

    /// `begin` の失敗は `Retryable`、分離レベル設定の失敗は `Unknown`（AUDB-28）。
    #[test]
    fn begin_and_set_failures_use_distinct_fallbacks() {
        let b = begin_error(&sqlx::Error::PoolTimedOut);
        let s = set_isolation_error(&sqlx::Error::PoolTimedOut);
        assert_eq!(b.class(), RetryClass::NotRetried);
        assert_eq!(s.class(), RetryClass::NotRetried);
        assert_eq!(b.error(), &StoreError::Retryable);
        assert_eq!(s.error(), &StoreError::Unknown);
    }

    /// M16-1 のモデル〔モック〕。PG での検知の根拠は tests/serialization_rollback_pg.rs。
    /// 2 つの消費が同じ時点を読み、片方の commit だけが通る。正しい形は再試行の後に拒否され、
    /// 変異（失敗のとき先に読んだ値を成功として返す）は成功が 2 件になる。
    #[tokio::test]
    async fn m16_1_model_correct_form_one_success_mutant_two() {
        // 共有の行: 未消費。2 つ目の commit は直列化の失敗。
        for mutant in [false, true] {
            let consumed = Cell::new(false);
            let successes = Cell::new(0u32);
            // 先頭の消費 A: 読む → commit が通る。
            let read_a = !consumed.get();
            consumed.set(true);
            if read_a {
                successes.set(successes.get() + 1);
            }
            // 後の消費 B: A と同じ時点（未消費）を読んだが commit が直列化の失敗。
            let stale = true;
            let n = Cell::new(0u32);
            let r = run_from_start(
                &policy(3),
                || {
                    n.set(n.get() + 1);
                    let first = n.get() == 1;
                    let seen = if first { stale } else { !consumed.get() };
                    let out = if first {
                        if mutant { Ok(seen) } else { Err(restart()) }
                    } else {
                        Ok(seen)
                    };
                    async move { out }
                },
                |_| async {},
            )
            .await;
            if r.into_result().ok() == Some(true) {
                successes.set(successes.get() + 1);
            }
            assert_eq!(
                successes.get(),
                if mutant { 2 } else { 1 },
                "mutant={mutant}"
            );
        }
    }
}
