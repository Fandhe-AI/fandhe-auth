//! 領域「復旧コード」の契約テストの本体（TASK-590 3/4）。
//!
//! 同時消費と再提示のケース（ADB-4・AUDB-12）は戻り値だけで判定する。行数の確認は参照実装の試験が持つ。
//! 失敗の理由は試行の番号と件数だけで、識別部・本人・秘密部を出さない（SECR-23〜27）。

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, RecoveryCodeId, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

/// 同じ復旧コードに同時に出す消費の本数。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;
/// 試行ごとに回す本人の数（LIFE-24 の 10 本人に合わせる）。
const PRINCIPALS: usize = 10;
/// このケースの識別部の先頭に置く印。ほかのケースと衝突させない。
const ID_TAG: u8 = 0xA4;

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

/// 復旧コードの契約のケース表。[0] 同時消費と再提示（ADB-4・AUDB-12）。
pub fn cases<S: RecoveryCodeStore + RecoveryCodeSeed>() -> Vec<Case<S>> {
    vec![Case {
        id: "ADB-4",
        run: concurrent_consume_and_replay::<S>,
    }]
}

/// 実行時に生成する秘密部（SECR-26・SECR-27）。固定文字列・試行番号から導かず、ソースにもコミットしない。
/// プロセスごとにランダムに初期化される `RandomState` から 128 ビットを作る（試験専用。暗号用の乱数ではない）。
fn runtime_secret(attempt: usize) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(attempt);
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

fn code_for(attempt: usize) -> Option<PresentedRecoveryCode> {
    let mut raw = vec![ID_TAG; 32];
    raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
    let principal = PrincipalId::new(vec![(attempt % PRINCIPALS + 1) as u8; 16])?;
    let id = RecoveryCodeId::new(raw)?;
    let secret = SecretString::new(runtime_secret(attempt));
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
fn concurrent_consume_and_replay<S: RecoveryCodeStore + RecoveryCodeSeed>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let code = code_for(attempt).ok_or("code")?;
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

// TODO(TASK-590): 照合と消費の間の遅延（5 ms・50 ms）のケースと変異 M4-1 を足す（#735。ケースの件数の期待もそこで直す）。
