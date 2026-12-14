//! 領域「デバイスコード」の契約テストの本体（TASK-591）。
//!
//! 3/4 は同時の承認・拒否のケース（ADB-5・AUDB-13）。戻り値と読む口だけで判定し、行数の確認は参照実装の試験が持つ。
//! 敗者を `AlreadyConsumed` に限るのは今の trait の doc による。この種類の流用は未決（決める人は利用者）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState, DeviceRequestStore, NewDeviceRequest, Rejection,
    StoreError,
};
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

/// 同時に出す承認の本数。
const APPROVERS: usize = 32;
/// 同時に出す拒否の本数。
const DENIERS: usize = 32;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;
/// このケースの ID の先頭に置く印。ほかのケースと衝突させない。
const ID_TAG: u8 = 0xA5;
/// 渡す現在時刻（時計は読まない。AUDB-16）。
const NOW_MS: i64 = 1_700_000_000_000;
/// 期限（`NOW_MS` の 5 分後）。
const EXPIRES_AT_MS: i64 = NOW_MS + 300_000;

type StoreFuture<'a> = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;
type Slot<'a, T> = (Pin<Box<dyn Future<Output = T> + Send + 'a>>, Option<T>);

#[derive(Clone, Copy)]
enum Kind {
    Approve,
    Deny,
}

impl Kind {
    fn target(self) -> DeviceRequestState {
        match self {
            Self::Approve => DeviceRequestState::Approved,
            Self::Deny => DeviceRequestState::Denied,
        }
    }
}

/// ランタイムを持たない join。表の順に poll し、全部終わったら結果を順に返す。
fn join_all<'a, T: Send + 'a>(
    futs: Vec<Pin<Box<dyn Future<Output = T> + Send + 'a>>>,
) -> impl Future<Output = Vec<T>> + Send + 'a {
    let mut slots: Vec<Slot<'a, T>> = futs.into_iter().map(|f| (f, None)).collect();
    std::future::poll_fn(move |cx| {
        let mut pending = false;
        for (fut, out) in slots.iter_mut() {
            if out.is_none() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(v) => *out = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(slots.iter_mut().filter_map(|(_, o)| o.take()).collect())
        }
    })
}

// TODO(TASK-591): 交換・逆行のケースと変異 M5-1 を足す（#747。ケースの件数の期待もそこで直す）。
/// デバイスコードの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: DeviceRequestStore>() -> Vec<Case<S>> {
    vec![Case {
        id: "ADB-5",
        run: concurrent_approve_deny::<S>,
    }]
}

/// ADB-5（AUDB-13）: 同じ要求に承認 32 本と拒否 32 本を同時に出す試行を 100 回行い、
/// 各試行で成功がちょうど 1 件、残りは全て `AlreadyConsumed`、最後に読んだ状態が勝った操作と一致すること。
/// `Expired`・`Retryable`・`Unknown`・ほかの拒否は「残り」に数えず不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn concurrent_approve_deny<S: DeviceRequestStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let total = APPROVERS + DENIERS;
        for attempt in 0..ATTEMPTS {
            let mut raw = vec![ID_TAG; 32];
            raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
            let id = DeviceRequestId::new(raw).ok_or("request id")?;
            store
                .start_device_request(&NewDeviceRequest::new(id.clone(), EXPIRES_AT_MS))
                .await
                .map_err(|_| format!("attempt {attempt}: start failed"))?;
            match store.device_request_state(&id, NOW_MS).await {
                Ok(Some(DeviceRequestState::Pending)) => {}
                _ => return Err(format!("attempt {attempt}: not pending after start")),
            }
            // 並べ方が固定だと同じ側が勝ち続けるので、交互に並べ先頭を試行ごとに入れ替える。
            let kinds: Vec<Kind> = (0..total)
                .map(|i| {
                    if (i + attempt) % 2 == 0 {
                        Kind::Approve
                    } else {
                        Kind::Deny
                    }
                })
                .collect();
            let futs: Vec<StoreFuture<'_>> = kinds
                .iter()
                .map(|k| -> StoreFuture<'_> {
                    match k {
                        Kind::Approve => Box::pin(store.approve_device_request(&id, NOW_MS)),
                        Kind::Deny => Box::pin(store.deny_device_request(&id, NOW_MS)),
                    }
                })
                .collect();
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let used = results
                .iter()
                .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed))))
                .count();
            if ok != 1 || used != total - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_consumed={used} of {total}"
                ));
            }
            let winner = results
                .iter()
                .position(|r| r.is_ok())
                .map(|i| kinds[i])
                .ok_or("winner")?;
            match store.device_request_state(&id, NOW_MS).await {
                Ok(Some(actual)) if actual == winner.target() => {}
                Ok(actual) => {
                    return Err(format!(
                        "attempt {attempt}: final state {actual:?} does not match winner {:?}",
                        winner.target()
                    ));
                }
                Err(_) => return Err(format!("attempt {attempt}: state read failed")),
            }
        }
        Ok(())
    })
}
