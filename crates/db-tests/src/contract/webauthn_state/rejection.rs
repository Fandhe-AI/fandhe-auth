//! 同じ ID の state の再保存・同時の保存を拒むことのケース（`AUDB-9`・`AUDB-30`。名前は仮称）。
//!
//! 戻り値だけで判定せず、後続の消費でも上書きと巻き戻しが無いことを確かめる。
//! 失敗の理由は段の名前と試行の番号だけで、ID・本体の値を出さない（SECR-23〜27）。

use super::{ATTEMPTS, EXPIRES_AT_MS, NOW_MS, PARALLEL};
use crate::contract::{StoreFuture, join_all, save_retrying};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};

const TAG_UNCONSUMED: u8 = 0xC4;
const TAG_CONSUMED: u8 = 0xC5;
const TAG_SAVE_RACE: u8 = 0x9E;
/// 再保存で使う長い期限（元の期限より後）。
const LONGER_EXPIRES_MS: i64 = EXPIRES_AT_MS + 86_400_000;

/// 再保存の拒否のケース表。[0] 未消費の行、[1] 消費済みの行、[2] 同時の保存（どれも `AUDB-9`）。
pub fn rejection_cases<S: WebauthnStateStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-9/duplicate-unconsumed",
            run: duplicate_unconsumed::<S>,
        },
        Case {
            id: "AUDB-9/duplicate-consumed",
            run: duplicate_consumed::<S>,
        },
        Case {
            id: "AUDB-9/duplicate-concurrent",
            run: duplicate_concurrent::<S>,
        },
    ]
}

/// 元の保存と、同じ ID の別の内容の保存。
struct Pair {
    id: WebauthnStateId,
    /// `original` の本体のバイト列。
    body: Vec<u8>,
    original: WebauthnState,
    same: WebauthnState,
    other: WebauthnState,
}

fn pair(tag: u8, attempt: usize) -> Option<Pair> {
    let mut raw = vec![tag; 32];
    raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
    let id = WebauthnStateId::new(raw.clone())?;
    let body = raw[24..].to_vec();
    let mut changed = body.clone();
    changed.push(tag);
    let state = |body: &[u8], expires: i64| {
        Some(WebauthnState::new(
            id.clone(),
            expires,
            WebauthnStatePayload::new(body.to_vec())?,
        ))
    };
    Some(Pair {
        original: state(&body, EXPIRES_AT_MS)?,
        same: state(&body, EXPIRES_AT_MS)?,
        other: state(&changed, LONGER_EXPIRES_MS)?,
        body,
        id,
    })
}

/// 消費で返った state が、保存した ID・期限・本体と一致すること（比較だけで値は出さない）。
fn matches_saved(
    state: &WebauthnState,
    id: &WebauthnStateId,
    expires_at_ms: i64,
    body: &[u8],
) -> bool {
    state.id().as_bytes() == id.as_bytes()
        && state.expires_at_ms() == expires_at_ms
        && state.payload().expose() == body
}

/// 同一の内容と別の内容の再保存が、どちらも「登録済み」の拒否であること（`Ok`・`Unknown` などは不合格）。
async fn expect_refused<S: WebauthnStateStore>(
    store: &S,
    pair: &Pair,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    // 長い期限を後にして、後から書いた値が残る実装を見逃さない。
    for (label, state) in [("same", &pair.same), ("other", &pair.other)] {
        let r = store.issue_webauthn_state(state).await;
        if r != Err(StoreError::Rejected(Rejection::AlreadyRegistered)) {
            return Err(format!(
                "attempt {attempt} {stage} {label}: not already_registered"
            ));
        }
    }
    Ok(())
}

/// AUDB-9・AUDB-30: 未消費の ID の再保存を拒み、期限も本体も元のままであること。
/// 期限内の消費が元の内容で 1 回だけ成功する（陽性対照。AUDB-6）。
fn duplicate_unconsumed<S: WebauthnStateStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let p = pair(TAG_UNCONSUMED, attempt).ok_or("state")?;
            if store.issue_webauthn_state(&p.original).await.is_err() {
                return Err(format!("attempt {attempt}: issue failed"));
            }
            expect_refused(store, &p, "unconsumed", attempt).await?;
            for stage in ["expired", "expired after reissue"] {
                let r = store.consume_webauthn_state(&p.id, EXPIRES_AT_MS).await;
                if !matches!(r, Err(StoreError::Rejected(Rejection::Expired))) {
                    return Err(format!("attempt {attempt} {stage}: not expired"));
                }
                expect_refused(store, &p, stage, attempt).await?;
            }
            match store.consume_webauthn_state(&p.id, NOW_MS).await {
                Ok(Some(s)) if matches_saved(&s, &p.id, EXPIRES_AT_MS, &p.body) => {}
                _ => return Err(format!("attempt {attempt}: original not consumable")),
            }
            let again = store.consume_webauthn_state(&p.id, NOW_MS).await;
            if !matches!(again, Err(StoreError::Rejected(Rejection::AlreadyConsumed))) {
                return Err(format!("attempt {attempt} replay: not already_consumed"));
            }
        }
        Ok(())
    })
}

/// AUDB-9・AUDB-30: 消費済みの ID の再保存を拒み、消費済みのままであること。
fn duplicate_consumed<S: WebauthnStateStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let p = pair(TAG_CONSUMED, attempt).ok_or("state")?;
            if store.issue_webauthn_state(&p.original).await.is_err() {
                return Err(format!("attempt {attempt}: issue failed"));
            }
            match store.consume_webauthn_state(&p.id, NOW_MS).await {
                Ok(Some(s)) if matches_saved(&s, &p.id, EXPIRES_AT_MS, &p.body) => {}
                _ => return Err(format!("attempt {attempt}: first consume not ok")),
            }
            expect_refused(store, &p, "consumed", attempt).await?;
            let r = store.consume_webauthn_state(&p.id, NOW_MS).await;
            if !matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed))) {
                return Err(format!(
                    "attempt {attempt} after reissue: not already_consumed"
                ));
            }
        }
        Ok(())
    })
}

/// AUDB-9・AUDB-30: 同じ ID の state を同時に保存し、成功がちょうど 1 件で残りは「登録済み」であること。
/// 競争者ごとに本体と期限を変え、消費で返る内容が成功した 1 本のものであることも見る。
fn duplicate_concurrent<S: WebauthnStateStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let mut raw = vec![TAG_SAVE_RACE; 32];
            raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
            let id = WebauthnStateId::new(raw).ok_or("state id")?;
            let inputs: Vec<(i64, Vec<u8>)> = (0..PARALLEL)
                .map(|k| {
                    let mut body = (attempt as u64).to_be_bytes().to_vec();
                    body.extend_from_slice(&(k as u64).to_be_bytes());
                    (EXPIRES_AT_MS + k as i64, body)
                })
                .collect();
            let states = inputs
                .iter()
                .map(|(expires, body)| {
                    Some(WebauthnState::new(
                        id.clone(),
                        *expires,
                        WebauthnStatePayload::new(body.clone())?,
                    ))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or("states")?;
            let futs: Vec<StoreFuture<'_>> = states
                .iter()
                .map(|s| -> StoreFuture<'_> {
                    Box::pin(save_retrying(move || store.issue_webauthn_state(s)))
                })
                .collect();
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let refused = results
                .iter()
                .filter(|r| **r == Err(StoreError::Rejected(Rejection::AlreadyRegistered)))
                .count();
            if ok != 1 || refused != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_registered={refused} of {PARALLEL}"
                ));
            }
            let (expires, body) = inputs
                .iter()
                .zip(&results)
                .find_map(|(input, r)| r.is_ok().then_some(input))
                .ok_or("winner")?;
            match store.consume_webauthn_state(&id, NOW_MS).await {
                Ok(Some(s)) if matches_saved(&s, &id, *expires, body) => {}
                _ => {
                    return Err(format!(
                        "attempt {attempt}: saved state is not the winner's"
                    ));
                }
            }
        }
        Ok(())
    })
}
