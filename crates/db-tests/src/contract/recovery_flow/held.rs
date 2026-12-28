//! 開始を途中で止める 2 つの口の呼び出しと、止めたことの確認（`AUDB-2`・`LIFE-28`）。
//!
//! 保存先の申告と口の結果が食い違うとき、挟んだ操作が始まる時点で開始の確定が見えているとき、
//! 衝突しない操作を挟んでも開始が成立しないときを不合格にする。表・口の名前は仮称で、人の確認待ち。

use super::start_race::{Prepared, reissued};
use super::{
    HeldOrder, HeldStartOutcome, RecoveryFlowInterleavedStart, RecoveryFlowReadBack,
    RecoveryFlowReissueControl, RecoveryFlowSeed,
};
use crate::contract::acting_change::InterleavedOperation;
use fandhe_auth_core::db_contract::{
    PrincipalId, Recorded, RecoveryCodeStore, RecoveryFlowStore, RecoveryStart, StoreError,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// 対照を `Retryable` で呼び直す上限（試験の値で要件の値ではない。`AUDB-30`）。
const CONTROL_ATTEMPTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Hold {
    BeforeConsume,
    BeforeCommit,
}

/// `operation` の前に、止めた開始の復旧セッションが増えていないかを読む。増えていれば `seen` を立てる。
fn probed<'a, S: RecoveryFlowReadBack>(
    store: &'a S,
    principal: PrincipalId,
    baseline: usize,
    seen: Arc<AtomicBool>,
    operation: InterleavedOperation<'a>,
) -> InterleavedOperation<'a> {
    Box::pin(async move {
        let now = store.observe_recovery(&principal).await?;
        if now.active_recovery_sessions > baseline {
            seen.store(true, Ordering::Relaxed);
        }
        operation.await
    })
}

async fn baseline<S: RecoveryFlowReadBack>(
    store: &S,
    principal: &PrincipalId,
) -> Result<usize, &'static str> {
    store
        .observe_recovery(principal)
        .await
        .map(|o| o.active_recovery_sessions)
        .map_err(|_| "read back failed")
}

/// 申告と順の食い違いと、順に流しただけの結果を不合格にする。
fn check(declared: bool, order: HeldOrder, visible: bool) -> Result<(), &'static str> {
    match (declared, order) {
        (true, HeldOrder::Sequential) => Err("the store declares a hold but ran sequentially"),
        (false, HeldOrder::OperationCommittedFirst | HeldOrder::OperationWaited) => {
            Err("the store declares no hold but reports one")
        }
        (true, _) if visible => Err("the operation began after the start committed"),
        _ => Ok(()),
    }
}

/// 消費の直前で止める口を呼び、止めたことを確かめる。
pub(super) async fn held_early<'a, S>(
    store: &'a S,
    principal: PrincipalId,
    start: Recorded<RecoveryStart>,
    operation: InterleavedOperation<'a>,
) -> Result<HeldStartOutcome, &'static str>
where
    S: RecoveryFlowInterleavedStart + RecoveryFlowReadBack,
{
    let base = baseline(store, &principal).await?;
    let seen = Arc::new(AtomicBool::new(false));
    let operation = probed(store, principal, base, Arc::clone(&seen), operation);
    let got = store
        .start_recovery_held_before_consume(start, operation)
        .await
        .map_err(|_| "held start failed")?;
    check(
        store.holds_before_consume(),
        got.order,
        seen.load(Ordering::Relaxed),
    )?;
    Ok(got)
}

/// 確定の直前で止める口を呼び、止めたことを確かめる。
pub(super) async fn held_late<'a, S>(
    store: &'a S,
    principal: PrincipalId,
    start: Recorded<RecoveryStart>,
    operation: InterleavedOperation<'a>,
) -> Result<HeldStartOutcome, &'static str>
where
    S: RecoveryFlowReissueControl + RecoveryFlowReadBack,
{
    let base = baseline(store, &principal).await?;
    let seen = Arc::new(AtomicBool::new(false));
    let operation = probed(store, principal, base, Arc::clone(&seen), operation);
    let got = store
        .start_recovery_held_before_commit(start, operation)
        .await
        .map_err(|_| "held start failed")?;
    check(
        store.holds_before_commit(),
        got.order,
        seen.load(Ordering::Relaxed),
    )?;
    Ok(got)
}

/// 開始の結果が、申告した順と止める位置に合うか。`reference` は存在しないコードの拒否（`THRT-25`）。
pub(super) fn check_start_result(
    hold: Hold,
    got: &HeldStartOutcome,
    reference: &Result<(), StoreError>,
) -> Result<(), &'static str> {
    // 順に流すときは、消費の直前なら操作が先、確定の直前なら開始が先。
    let sequential = got.order == HeldOrder::Sequential;
    let operation_first = got.order == HeldOrder::OperationCommittedFirst
        || (sequential && hold == Hold::BeforeConsume);
    let start_first =
        got.order == HeldOrder::OperationWaited || (sequential && hold == Hold::BeforeCommit);
    match &got.start {
        Ok(()) if sequential && operation_first => {
            Err("start accepted after a committed operation")
        }
        Ok(()) => Ok(()),
        Err(StoreError::Retryable) if !sequential => Ok(()),
        Err(StoreError::Rejected(_)) if !start_first => {
            if got.start == *reference {
                Ok(())
            } else {
                Err("rejection differs from unknown code")
            }
        }
        _ => Err("start result does not match the order"),
    }
}

/// 対照: 別の本人の再発行を挟むと、開始は成立して復旧セッションが 1 件できる。開始を流さない口を落とす。
/// 識別部は `case` と `sub`・`sub + 1` から作る。
macro_rules! control {
    ($name:ident, $hold:ident, $port:ident, $label:literal) => {
        pub(super) async fn $name<S>(store: &S, case: u8, sub: u8) -> Result<(), String>
        where
            S: RecoveryFlowStore
                + RecoveryFlowSeed
                + RecoveryFlowReadBack
                + RecoveryCodeStore
                + $port,
        {
            let label = $label;
            for attempt in 0..CONTROL_ATTEMPTS {
                let p = Prepared::seed(store, case, sub, attempt, label).await?;
                let other = Prepared::seed(store, case, sub + 1, attempt, label).await?;
                let principal = p.fx.principal().ok_or("principal")?;
                let before = p.observe(store, label).await?;
                let reissue = other.reissue().ok_or("reissue")?;
                let operation: InterleavedOperation<'_> =
                    Box::pin(async move { store.reissue_recovery_codes(reissue).await });
                let start = p.old_start(0, 0x6A).ok_or("start")?;
                let got = $hold(store, principal, start, operation)
                    .await
                    .map_err(|e| format!("{label}: {e}"))?;
                let mut operated = got.operation;
                if operated == Err(StoreError::Retryable) {
                    operated = reissued(store, &other).await;
                }
                operated.map_err(|_| format!("{label}: other reissue failed"))?;
                if got.start == Err(StoreError::Retryable) {
                    continue;
                }
                got.start
                    .map_err(|_| format!("{label}: the port did not run the start"))?;
                let after = p.observe(store, label).await?;
                if after.active_recovery_sessions != before.active_recovery_sessions + 1
                    || after.consumed_codes != before.consumed_codes + 1
                {
                    return Err(format!("{label}: the port did not run the start"));
                }
                return Ok(());
            }
            Err(format!("{label}: the port did not run the start"))
        }
    };
}

control!(
    control_early,
    held_early,
    RecoveryFlowInterleavedStart,
    "control before_consume"
);
control!(
    control_late,
    held_late,
    RecoveryFlowReissueControl,
    "control before_commit"
);
