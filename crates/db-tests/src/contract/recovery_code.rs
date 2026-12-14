//! 領域「復旧コード」の契約テストの本体（TASK-590 3/4・4/4）。
//!
//! 同時消費と再提示のケース（ADB-4・AUDB-12）と、照合と消費の間に遅延（5 ms・50 ms）を入れたケースは戻り値だけで判定する。行数の確認は参照実装の試験が持つ。
//! 失敗の理由は試行の番号と件数だけで、識別部・本人・秘密部を出さない（SECR-23〜27）。

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, RecoveryCodeId, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 同じ復旧コードに同時に出す消費の本数。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;
/// 試行ごとに回す本人の数（LIFE-24 の 10 本人に合わせる）。
const PRINCIPALS: usize = 10;
/// ケースごとの識別部の先頭の印。同じ表を使うケースどうしで衝突させない。
const TAG_PLAIN: u8 = 0xA4;
const TAG_DELAY_5: u8 = 0xA5;
const TAG_DELAY_50: u8 = 0xA6;

/// 試験の準備専用の登録（仮称・人の確認待ち）。
///
/// 発行の契約の操作ではない（発行は TASK-505・TASK-257）。既定の実装は置かない（HOST-23）。
pub trait RecoveryCodeSeed: Send + Sync {
    /// 未消費の復旧コードを 1 件保存する。
    fn seed_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験の準備専用の消費（仮称・人の確認待ち。契約の操作ではない）。
///
/// 照合（本人・識別部・秘密部の一致と未消費）を済ませ、`delay` 以上待ってから、契約の操作と同じ条件付きの更新
/// （未消費のときだけ消費済みにする）で消費する。照合と更新を 1 つのトランザクションやロックで包まない。
/// 拒否は契約の操作と同じ `Rejected(AlreadyConsumed)`。待ち方は実装が決める。既定の実装は置かない（HOST-23）。
pub trait RecoveryCodeDelayedConsume: Send + Sync {
    /// 照合の後に `delay` 待ってから消費する。
    fn consume_recovery_code_after_delay(
        &self,
        code: &PresentedRecoveryCode,
        delay: Duration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 復旧コードの契約のケース表。[0] 同時消費と再提示、[1] 遅延 5 ms、[2] 遅延 50 ms（どれも ADB-4・AUDB-12）。
pub fn cases<S: RecoveryCodeStore + RecoveryCodeSeed + RecoveryCodeDelayedConsume>() -> Vec<Case<S>>
{
    vec![
        Case {
            id: "ADB-4",
            run: concurrent_consume_and_replay::<S>,
        },
        Case {
            id: "ADB-4",
            run: delayed_consume::<S, 5>,
        },
        Case {
            id: "ADB-4",
            run: delayed_consume::<S, 50>,
        },
    ]
}

/// 実行時に生成する秘密部（SECR-26・SECR-27）。ソースにコミットしない。
/// 試行番号とプロセス内の乱数鍵（`RandomState`）から決まる疑似の秘密部で、暗号用の乱数ではない（試験専用）。
fn runtime_secret(tag: u8, attempt: usize) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

fn code_for(tag: u8, attempt: usize) -> Option<PresentedRecoveryCode> {
    let mut raw = vec![tag; 32];
    raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
    let principal = PrincipalId::new(vec![(attempt % PRINCIPALS + 1) as u8; 16])?;
    let id = RecoveryCodeId::new(raw)?;
    let secret = SecretString::new(runtime_secret(tag, attempt));
    PresentedRecoveryCode::new(principal, id, secret)
}

async fn consume_parallel<S: RecoveryCodeStore>(
    store: &S,
    code: &PresentedRecoveryCode,
) -> Vec<Result<(), StoreError>> {
    let futs: Vec<StoreFuture<'_>> = (0..PARALLEL)
        .map(|_| -> StoreFuture<'_> { Box::pin(store.consume_recovery_code(code)) })
        .collect();
    join_all(futs).await
}

fn count(results: &[Result<(), StoreError>]) -> (usize, usize) {
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let used = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed))))
        .count();
    (ok, used)
}

/// ADB-4（AUDB-12）: 同じ復旧コードを 64 本で同時に消費する試行を 100 回行い、成功がちょうど 1 件、
/// 残りは全て「消費済み」であること。消費の後の再提示（1 本・64 本の同時）は成功 0 件で、全て「消費済み」であること。
/// `Retryable`・`Unknown`・ほかの拒否は「消費済み」に数えず不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn concurrent_consume_and_replay<
    S: RecoveryCodeStore + RecoveryCodeSeed + RecoveryCodeDelayedConsume,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let code = code_for(TAG_PLAIN, attempt).ok_or("code")?;
            if store.seed_recovery_code(&code).await.is_err() {
                return Err(format!("attempt {attempt}: seed failed"));
            }

            let results = consume_parallel(store, &code).await;
            let (ok, used) = count(&results);
            if ok != 1 || used != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }

            let one = store.consume_recovery_code(&code).await;
            let (ok, used) = count(std::slice::from_ref(&one));
            if ok != 0 || used != 1 {
                return Err(format!(
                    "attempt {attempt} replay: success={ok} already_consumed={used} of 1"
                ));
            }
            let replay = consume_parallel(store, &code).await;
            let (ok, used) = count(&replay);
            if ok != 0 || used != PARALLEL {
                return Err(format!(
                    "attempt {attempt} replay parallel: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }
        }
        Ok(())
    })
}

/// ADB-4（AUDB-12）: 照合と消費の間に `MS` ms の遅延を入れた 64 本の同時消費を 100 回行い、成功がちょうど 1 件、
/// 残りは全て「消費済み」であること。遅延を無視した実装（経過が `MS` ms 未満）は不合格にする。
/// 消費の後の契約の操作での再提示（1 本・64 本の同時）は全て「消費済み」であること。
/// 1 件に絞るのは照合でなく未消費を条件にした更新で、このケースはその条件を確かめる。
fn delayed_consume<
    S: RecoveryCodeStore + RecoveryCodeSeed + RecoveryCodeDelayedConsume,
    const MS: u64,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let delay = Duration::from_millis(MS);
        let tag = if MS == 5 { TAG_DELAY_5 } else { TAG_DELAY_50 };
        for attempt in 0..ATTEMPTS {
            let code = code_for(tag, attempt).ok_or("code")?;
            if store.seed_recovery_code(&code).await.is_err() {
                return Err(format!("attempt {attempt}: seed failed"));
            }

            // 各消費を個別に計時し、最短の経過を遅延と比べる（1 本だけ待つ実装も不合格にする）。
            let shortest = AtomicU64::new(u64::MAX);
            let shortest = &shortest;
            let code_ref = &code;
            let futs: Vec<StoreFuture<'_>> = (0..PARALLEL)
                .map(|_| -> StoreFuture<'_> {
                    Box::pin(async move {
                        let started = Instant::now();
                        let r = store
                            .consume_recovery_code_after_delay(code_ref, delay)
                            .await;
                        let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                        shortest.fetch_min(nanos, Ordering::Relaxed);
                        r
                    })
                })
                .collect();
            let results = join_all(futs).await;
            let elapsed = Duration::from_nanos(shortest.load(Ordering::Relaxed));
            let (ok, used) = count(&results);
            if ok != 1 || used != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt} delay {MS}ms: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }
            if elapsed < delay {
                return Err(format!("attempt {attempt} delay {MS}ms: delay not applied"));
            }

            let one = store.consume_recovery_code(&code).await;
            let (ok, used) = count(std::slice::from_ref(&one));
            if ok != 0 || used != 1 {
                return Err(format!(
                    "attempt {attempt} delay {MS}ms replay: success={ok} already_consumed={used} of 1"
                ));
            }
            let replay = consume_parallel(store, &code).await;
            let (ok, used) = count(&replay);
            if ok != 0 || used != PARALLEL {
                return Err(format!(
                    "attempt {attempt} delay {MS}ms replay parallel: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }
        }
        Ok(())
    })
}
