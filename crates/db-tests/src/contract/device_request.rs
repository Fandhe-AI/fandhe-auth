//! 領域「デバイスコード」の契約テストの本体（TASK-591）。
//!
//! ケース表（ADB-5・AUDB-13）。戻り値と読む口だけで判定し、行数の確認は参照実装の試験が持つ。
//! 位置 0: 承認と拒否の同時 / 1: 承認の後の同時の交換 / 2: 拒否・期限切れの後の交換 / 3: 逆行の禁止。
//! 敗者を `AlreadyConsumed` に限るのは今の trait の doc による。この種類の流用は未決（決める人は利用者）。

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState, DeviceRequestStep, DeviceRequestStore, NewDeviceRequest,
    Rejection, StoreError,
};

/// 同時に出す承認の本数。
const APPROVERS: usize = 32;
/// 同時に出す拒否の本数。
const DENIERS: usize = 32;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;
/// 同時に出す交換の本数。
const EXCHANGERS: usize = 64;
/// ケースごとの ID の先頭の印。PostgreSQL では全ケースが 1 つの表を共有するので重ねない。
const ID_TAG: u8 = 0xA5;
const TAG_EXCHANGE: u8 = 0xA6;
const TAG_AFTER_END: u8 = 0xA7;
const TAG_REVERSE: u8 = 0xA8;
/// 渡す現在時刻（時計は読まない。AUDB-16）。
const NOW_MS: i64 = 1_700_000_000_000;
/// 期限（`NOW_MS` の 5 分後）。
const EXPIRES_AT_MS: i64 = NOW_MS + 300_000;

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

/// デバイスコードの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: DeviceRequestStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-5",
            run: concurrent_approve_deny::<S>,
        },
        Case {
            id: "ADB-5",
            run: exchange_after_approve_exactly_once::<S>,
        },
        Case {
            id: "ADB-5",
            run: no_exchange_after_deny_or_expiry::<S>,
        },
        Case {
            id: "ADB-5",
            run: no_reverse_transition::<S>,
        },
    ]
}

fn make_id(tag: u8, n: u64) -> Result<DeviceRequestId, String> {
    let mut raw = vec![tag; 32];
    raw[24..].copy_from_slice(&n.to_be_bytes());
    DeviceRequestId::new(raw).ok_or_else(|| "request id".to_string())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Approve,
    Deny,
    Exchange,
}

impl Op {
    const ALL: [Self; 3] = [Self::Approve, Self::Deny, Self::Exchange];

    fn step(self) -> DeviceRequestStep {
        match self {
            Self::Approve => DeviceRequestStep::Approve,
            Self::Deny => DeviceRequestStep::Deny,
            Self::Exchange => DeviceRequestStep::Exchange,
        }
    }

    fn call<'a, S: DeviceRequestStore>(
        self,
        store: &'a S,
        id: &'a DeviceRequestId,
        now: i64,
    ) -> StoreFuture<'a> {
        match self {
            Self::Approve => Box::pin(store.approve_device_request(id, now)),
            Self::Deny => Box::pin(store.deny_device_request(id, now)),
            Self::Exchange => Box::pin(store.exchange_device_request(id, now)),
        }
    }
}

async fn start<S: DeviceRequestStore>(store: &S, id: &DeviceRequestId) -> Result<(), String> {
    store
        .start_device_request(&NewDeviceRequest::new(id.clone(), EXPIRES_AT_MS))
        .await
        .map_err(|_| "start failed".to_string())
}

async fn expect_ok<S: DeviceRequestStore>(
    store: &S,
    id: &DeviceRequestId,
    op: Op,
    now: i64,
) -> Result<(), String> {
    op.call(store, id, now)
        .await
        .map_err(|_| format!("{op:?} did not succeed"))
}

async fn expect_state<S: DeviceRequestStore>(
    store: &S,
    id: &DeviceRequestId,
    now: i64,
    want: DeviceRequestState,
) -> Result<(), String> {
    match store.device_request_state(id, now).await {
        Ok(Some(got)) if got == want => Ok(()),
        Ok(got) => Err(format!("state {got:?}, expected {want:?}")),
        Err(_) => Err("state read failed".to_string()),
    }
}

/// 64 本の交換を同時に出し、`(成功の件数, 想定の拒否の件数)` を返す。
async fn race_exchange<S: DeviceRequestStore>(
    store: &S,
    id: &DeviceRequestId,
    now: i64,
    reject: Rejection,
) -> (usize, usize) {
    let futs: Vec<StoreFuture<'_>> = (0..EXCHANGERS)
        .map(|_| Op::Exchange.call(store, id, now))
        .collect();
    let results = join_all(futs).await;
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let rejected = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Rejected(x)) if *x == reject))
        .count();
    (ok, rejected)
}

/// ADB-5（AUDB-13）: 同じ要求に承認 32 本と拒否 32 本を同時に出す試行を 100 回行い、
/// 各試行で成功がちょうど 1 件、残りは全て `AlreadyConsumed`、最後に読んだ状態が勝った操作と一致すること。
/// `Expired`・`Retryable`・`Unknown`・ほかの拒否は「残り」に数えず不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn concurrent_approve_deny<S: DeviceRequestStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let total = APPROVERS + DENIERS;
        for attempt in 0..ATTEMPTS {
            let id = make_id(ID_TAG, attempt as u64)?;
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

/// ADB-5（AUDB-13）: 承認の後に交換 64 本を同時に出す試行を 100 回行い、各試行で成功がちょうど 1 件、
/// 残りは全て `AlreadyConsumed`、最後に読んだ状態が `Exchanged` であること。
/// `Expired`・`Retryable`・`Unknown`・ほかの拒否は「残り」に数えず不合格にする（AUDB-28・AUDB-30）。
fn exchange_after_approve_exactly_once<S: DeviceRequestStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let fail = |m: String| format!("attempt {attempt}: {m}");
            let id = make_id(TAG_EXCHANGE, attempt as u64)?;
            start(store, &id).await.map_err(fail)?;
            expect_state(store, &id, NOW_MS, DeviceRequestState::Pending)
                .await
                .map_err(fail)?;
            expect_ok(store, &id, Op::Approve, NOW_MS)
                .await
                .map_err(fail)?;
            let (ok, used) = race_exchange(store, &id, NOW_MS, Rejection::AlreadyConsumed).await;
            if ok != 1 || used != EXCHANGERS - 1 {
                return Err(fail(format!(
                    "exchange success={ok} already_consumed={used} of {EXCHANGERS}"
                )));
            }
            expect_state(store, &id, NOW_MS, DeviceRequestState::Exchanged)
                .await
                .map_err(fail)?;
        }
        Ok(())
    })
}

/// AUDB-13・DGRT-34: 拒否の後と期限に達した後の交換は成功 0 件。
/// 拒否は全て `AlreadyConsumed`（状態は `Denied` のまま）、期限に達した `Pending`・`Approved` は全て `Expired`。
fn no_exchange_after_deny_or_expiry<S: DeviceRequestStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        // 拒否の後: 同時の交換も、期限の後の交換も成功しない。終端は期限切れに見えない。
        let denied = make_id(TAG_AFTER_END, 0)?;
        start(store, &denied).await?;
        expect_ok(store, &denied, Op::Deny, NOW_MS).await?;
        let (ok, used) = race_exchange(store, &denied, NOW_MS, Rejection::AlreadyConsumed).await;
        if ok != 0 || used != EXCHANGERS {
            return Err(format!(
                "after deny: success={ok} already_consumed={used} of {EXCHANGERS}"
            ));
        }
        let (ok, used) =
            race_exchange(store, &denied, EXPIRES_AT_MS, Rejection::AlreadyConsumed).await;
        if ok != 0 || used != EXCHANGERS {
            return Err(format!(
                "after deny and expiry: success={ok} already_consumed={used}"
            ));
        }
        expect_state(store, &denied, EXPIRES_AT_MS, DeviceRequestState::Denied).await?;

        // 期限に達した `Pending`（期限ちょうどと 1 ms 後）。
        for (n, now) in [(1, EXPIRES_AT_MS), (2, EXPIRES_AT_MS + 1)] {
            let id = make_id(TAG_AFTER_END, n)?;
            start(store, &id).await?;
            let (ok, expired) = race_exchange(store, &id, now, Rejection::Expired).await;
            if ok != 0 || expired != EXCHANGERS {
                return Err(format!(
                    "expired pending {n}: success={ok} expired={expired} of {EXCHANGERS}"
                ));
            }
            expect_state(store, &id, now, DeviceRequestState::Expired).await?;
        }

        // 期限に達した `Approved`。
        let id = make_id(TAG_AFTER_END, 3)?;
        start(store, &id).await?;
        expect_ok(store, &id, Op::Approve, NOW_MS).await?;
        let (ok, expired) = race_exchange(store, &id, EXPIRES_AT_MS, Rejection::Expired).await;
        if ok != 0 || expired != EXCHANGERS {
            return Err(format!(
                "expired approved: success={ok} expired={expired} of {EXCHANGERS}"
            ));
        }
        expect_state(store, &id, EXPIRES_AT_MS, DeviceRequestState::Expired).await
    })
}

/// 逆行の組を作る元の状態。
#[derive(Clone, Copy, Debug)]
enum Origin {
    Pending,
    Approved,
    Denied,
    Exchanged,
    ExpiredPending,
    ExpiredApproved,
}

impl Origin {
    /// 呼ぶ時刻、読んだときの状態、期待する拒否。
    fn observed(self) -> (i64, DeviceRequestState, Rejection) {
        use DeviceRequestState as S;
        match self {
            Self::Pending => (NOW_MS, S::Pending, Rejection::AlreadyConsumed),
            Self::Approved => (NOW_MS, S::Approved, Rejection::AlreadyConsumed),
            Self::Denied => (NOW_MS, S::Denied, Rejection::AlreadyConsumed),
            Self::Exchanged => (NOW_MS, S::Exchanged, Rejection::AlreadyConsumed),
            Self::ExpiredPending | Self::ExpiredApproved => {
                (EXPIRES_AT_MS, S::Expired, Rejection::Expired)
            }
        }
    }

    /// 期限に達していない元の状態に当たる core の状態。
    fn core_state(self) -> Option<DeviceRequestState> {
        use DeviceRequestState as S;
        match self {
            Self::Pending => Some(S::Pending),
            Self::Approved => Some(S::Approved),
            Self::Denied => Some(S::Denied),
            Self::Exchanged => Some(S::Exchanged),
            Self::ExpiredPending | Self::ExpiredApproved => None,
        }
    }

    async fn build<S: DeviceRequestStore>(
        self,
        store: &S,
        id: &DeviceRequestId,
    ) -> Result<(), String> {
        start(store, id).await?;
        match self {
            Self::Pending | Self::ExpiredPending => Ok(()),
            Self::Approved | Self::ExpiredApproved => {
                expect_ok(store, id, Op::Approve, NOW_MS).await
            }
            Self::Denied => expect_ok(store, id, Op::Deny, NOW_MS).await,
            Self::Exchanged => {
                expect_ok(store, id, Op::Approve, NOW_MS).await?;
                expect_ok(store, id, Op::Exchange, NOW_MS).await
            }
        }
    }
}

/// 許さない組の表。期限に達していない元の状態は core の `DeviceRequestState::after` と一致させる。
const REVERSE: [(Origin, &[Op]); 6] = [
    (Origin::Pending, &[Op::Exchange]),
    (Origin::Approved, &[Op::Approve, Op::Deny]),
    (Origin::Denied, &[Op::Approve, Op::Deny, Op::Exchange]),
    (Origin::Exchanged, &[Op::Approve, Op::Deny, Op::Exchange]),
    (
        Origin::ExpiredPending,
        &[Op::Approve, Op::Deny, Op::Exchange],
    ),
    (
        Origin::ExpiredApproved,
        &[Op::Approve, Op::Deny, Op::Exchange],
    ),
];

/// AUDB-13: 許さない組を全部呼び、成功 0 件・想定の拒否で、状態が変わらないこと。
/// 表が core の遷移表と食い違うときも不合格にする。
fn no_reverse_transition<S: DeviceRequestStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut n = 0u64;
        for (origin, ops) in REVERSE {
            if let Some(state) = origin.core_state() {
                for op in Op::ALL {
                    if ops.contains(&op) != state.after(op.step()).is_none() {
                        return Err(format!("table mismatch: {origin:?} {op:?}"));
                    }
                }
            }
            let (now, state, reject) = origin.observed();
            for op in ops {
                let fail = |m: String| format!("{origin:?} {op:?}: {m}");
                let id = make_id(TAG_REVERSE, n)?;
                n += 1;
                origin.build(store, &id).await.map_err(fail)?;
                match op.call(store, &id, now).await {
                    Err(StoreError::Rejected(r)) if r == reject => {}
                    Ok(()) => return Err(fail("succeeded".to_string())),
                    Err(_) => return Err(fail("wrong rejection".to_string())),
                }
                expect_state(store, &id, now, state).await.map_err(fail)?;
            }
        }
        Ok(())
    })
}
