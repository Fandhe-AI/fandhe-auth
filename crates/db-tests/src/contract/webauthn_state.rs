//! 領域「WebAuthn の state」の契約テストの本体（TASK-588 3/4）。
//!
//! 同時消費と再提示のケース（ADB-2・AUDB-9）は戻り値だけで判定する。期限の境界と変異は #721。
//! 失敗の理由は件数だけで、ID・本体の値を出さない（SECR-23〜27）。

use super::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use std::future::Future;
use std::pin::Pin;

/// 同じ state に同時に出す消費の本数。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;
/// このケースの ID の先頭に置く印。ほかのケースと衝突させない。
const ID_TAG: u8 = 0xA2;
/// 固定の時刻（UTC ミリ秒）。DB・プロセスの時計を読まない（AUDB-16）。
const NOW_MS: i64 = 1_700_000_000_000;
const EXPIRES_AT_MS: i64 = NOW_MS + 300_000;

type ConsumeResult = Result<Option<WebauthnState>, StoreError>;
type ConsumeFuture<'a> = Pin<Box<dyn Future<Output = ConsumeResult> + Send + 'a>>;

// TODO(TASK-588): 期限の境界 3 点のケースを足す（#721）。
/// WebAuthn の stateの契約のケース表。同時消費と再提示の 1 件だけで、期限の境界は #721 で足すまで未実測（AUDB-6）。
pub fn cases<S: WebauthnStateStore>() -> Vec<Case<S>> {
    vec![Case {
        id: "ADB-2",
        run: concurrent_consume_and_replay::<S>,
    }]
}

async fn consume_parallel<S: WebauthnStateStore>(
    store: &S,
    id: &WebauthnStateId,
    now_ms: i64,
) -> Vec<ConsumeResult> {
    let futs: Vec<ConsumeFuture<'_>> = (0..PARALLEL)
        .map(|_| -> ConsumeFuture<'_> { Box::pin(store.consume_webauthn_state(id, now_ms)) })
        .collect();
    join_all(futs).await
}

fn count_consumed(results: &[ConsumeResult]) -> (usize, usize) {
    let ok = results.iter().filter(|r| matches!(r, Ok(Some(_)))).count();
    let used = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed))))
        .count();
    (ok, used)
}

/// ADB-2（AUDB-9）: 同じ state を 64 本で同時に消費する試行を 100 回行い、成功がちょうど 1 件、
/// 残りは全て「消費済み」であること。消費の後の再提示は成功 0 件で、全て「消費済み」であること。
/// `Ok(None)`・`Expired`・`Retryable`・`Unknown`・ほかの拒否は「消費済み」に数えず不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn concurrent_consume_and_replay<S: WebauthnStateStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let mut raw = vec![ID_TAG; 32];
            raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
            let id = WebauthnStateId::new(raw.clone()).ok_or("state id")?;
            let body = raw[24..].to_vec();
            let payload = WebauthnStatePayload::new(body.clone()).ok_or("payload")?;
            let state = WebauthnState::new(id.clone(), EXPIRES_AT_MS, payload);
            if store.issue_webauthn_state(&state).await.is_err() {
                return Err(format!("attempt {attempt}: issue failed"));
            }

            let results = consume_parallel(store, &id, NOW_MS).await;
            let (ok, used) = count_consumed(&results);
            if ok != 1 || used != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }
            // 勝者が返した state は、保存した値と一致する（比較だけで値は出さない）。
            let matches_saved = results.iter().any(|r| {
                matches!(r, Ok(Some(s))
                    if s.id().as_bytes() == id.as_bytes()
                        && s.expires_at_ms() == EXPIRES_AT_MS
                        && s.payload().expose() == body)
            });
            if !matches_saved {
                return Err(format!(
                    "attempt {attempt}: consumed state differs from saved"
                ));
            }

            // 再提示: 同じ時刻・期限前の別の時刻・同時の 64 本。いずれも成功 0 件。
            for (label, now_ms) in [("same_time", NOW_MS), ("later", NOW_MS + 1_000)] {
                let one = store.consume_webauthn_state(&id, now_ms).await;
                let (ok, used) = count_consumed(std::slice::from_ref(&one));
                if ok != 0 || used != 1 {
                    return Err(format!(
                        "attempt {attempt} replay {label}: success={ok} already_consumed={used} of 1"
                    ));
                }
            }
            let replay = consume_parallel(store, &id, NOW_MS).await;
            let (ok, used) = count_consumed(&replay);
            if ok != 0 || used != PARALLEL {
                return Err(format!(
                    "attempt {attempt} replay: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }
        }
        Ok(())
    })
}
