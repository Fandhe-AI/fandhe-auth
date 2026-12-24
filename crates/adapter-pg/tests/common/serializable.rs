//! SERIALIZABLE の試験が共有する補助（試験専用。TASK-605 4/8・8/8）。
//!
//! 再試行の規則は `run_from_start` の 1 か所に置き、ここでは包みと件数の集計だけを持つ。
//! 上限・間隔は呼び出し側が渡す試験の値で、要件の値ではない（AUDB-23）。出力は件数と対象名だけ（SECR-23〜27）。

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

use fandhe_auth_adapter_pg::{AttemptError, RetryClass, RetryPolicy, run_from_start};
use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_it_harness::DatabaseEndpoint;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

// ---------------------------------------------------------------- 分布の集計

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TargetDist {
    /// 試行の回数ごとの呼び出しの件数。
    pub attempts: BTreeMap<u32, usize>,
    /// 上限に達して `Retryable` で終わった呼び出しの件数。
    pub exhausted: usize,
}

/// 対象ごとの再試行の回数の分布。件数だけを持つ（ID・値・SQLSTATE を持たない。SECR-23〜27）。
#[derive(Debug, Default)]
pub struct RetryDistribution(Mutex<BTreeMap<&'static str, TargetDist>>);

impl RetryDistribution {
    pub fn record(&self, target: &'static str, attempts: u32, exhausted: bool) {
        let mut m = self.0.lock().expect("dist");
        let d = m.entry(target).or_default();
        *d.attempts.entry(attempts).or_default() += 1;
        d.exhausted += usize::from(exhausted);
    }

    /// 試行が 2 回以上だった呼び出しの件数。
    pub fn restarted(&self) -> usize {
        let m = self.0.lock().expect("dist");
        m.values()
            .flat_map(|d| d.attempts.iter())
            .filter(|(n, _)| **n >= 2)
            .map(|(_, c)| *c)
            .sum()
    }

    /// 最初の試行を除く、やり直した回数の合計。
    pub fn restarts(&self) -> u64 {
        let m = self.0.lock().expect("dist");
        m.values()
            .flat_map(|d| d.attempts.iter())
            .map(|(n, c)| u64::from(n.saturating_sub(1)) * (*c as u64))
            .sum()
    }

    pub fn exhausted(&self) -> usize {
        self.0
            .lock()
            .expect("dist")
            .values()
            .map(|d| d.exhausted)
            .sum()
    }

    /// 記録の行。対象ごとに、試行の回数ごとの件数と上限超過の件数を出す。
    pub fn lines(&self) -> Vec<String> {
        let m = self.0.lock().expect("dist");
        let mut out = Vec::new();
        for (target, d) in m.iter() {
            for (n, c) in &d.attempts {
                let mut s = String::new();
                let _ = write!(s, "retry-dist target={target} attempts={n} count={c}");
                out.push(s);
            }
            out.push(format!(
                "retry-dist target={target} exhausted={}",
                d.exhausted
            ));
        }
        out
    }
}

// ---------------------------------------------------------------- 再試行の包み

/// 包みが見る失敗の分類。`Retryable` だけを最初から繰り返し、`Unknown`・`Rejected` は 1 回で止めて誤りを変えない（AUDB-28・AUDB-30）。
pub fn to_attempt(e: StoreError) -> AttemptError {
    match e {
        StoreError::Retryable => AttemptError::new(RetryClass::RestartTransaction, e),
        other => AttemptError::not_retried(other),
    }
}

// ---------------------------------------------------------------- SERIALIZABLE のプール

pub async fn serializable_pool(ep: &DatabaseEndpoint, max: u32) -> PgPool {
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
        .options([("default_transaction_isolation", "serializable")]);
    let pool = PgPoolOptions::new()
        .max_connections(max)
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts)
        .await
        .expect("connect");
    // 構成が効いていること: 単文の接続と、`begin` したトランザクションの両方が SERIALIZABLE（0 件の確認を合格と読まない。AUDB-6）。
    let plain: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&pool)
        .await
        .expect("show");
    let mut tx = pool.begin().await.expect("begin");
    let in_tx: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&mut *tx)
        .await
        .expect("show");
    tx.rollback().await.expect("rollback");
    assert_eq!(plain, "serializable", "pool isolation");
    assert_eq!(in_tx, "serializable", "tx isolation");
    pool
}

/// `Retryable` の間、操作を最初から繰り返す。`run_from_start` を通す（再試行の規則を試験側で持たない）。
pub async fn restart<T, Fut>(
    dist: &RetryDistribution,
    target: &'static str,
    policy: &RetryPolicy,
    mut op: impl FnMut() -> Fut,
) -> Result<T, StoreError>
where
    Fut: std::future::Future<Output = Result<T, StoreError>>,
{
    let run = run_from_start(
        policy,
        || {
            let f = op();
            async move { f.await.map_err(to_attempt) }
        },
        |d| tokio::time::sleep(d),
    )
    .await;
    let attempts = run.attempts().get();
    let result = run.into_result();
    dist.record(
        target,
        attempts,
        matches!(result, Err(StoreError::Retryable)),
    );
    result
}
