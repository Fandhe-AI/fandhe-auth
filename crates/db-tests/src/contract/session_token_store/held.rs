//! 排他を持っている間に、別の口から記録を見るケース（TASK-325。OCL-56・AUDB-20）。
//! 開始・保存の書き込みを排他の解放まで確定しない実装は、貸出の期限切れや停止で印が消える。
//! 別の口が保持者を待つ実装は、確かめられないとして扱う。

use std::future::Future;

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::cases::NOT_MARKED;
use super::harness::{
    Cx, ENVIRONMENT, HELD_TIMES, NOT_ACQUIRED, Outcome, Port, Seen, Stop, ensure,
};
use super::{KeySlot, SessionTokenStoreEnvironment, UnconfirmedReason};

use KeySlot::{First, Second};

/// 別の口の操作を進める。終わらなければ「確かめられない」。
fn elsewhere<E: SessionTokenStoreEnvironment, T, F>(
    other: &Port<'_, E>,
    fut: impl Future<Output = Result<T, F>>,
    failed: &'static str,
) -> Result<T, Stop> {
    other
        .drive()
        .run(fut, HELD_TIMES)
        .ok_or(Stop::Unconfirmed(UnconfirmedReason::HolderWaited))?
        .map_err(|_| Stop::Failed(failed))
}

fn stays_marked<E: SessionTokenStoreEnvironment>(
    other: &Port<'_, E>,
    observed: u64,
    reason: &'static str,
) -> Outcome {
    let begin = other.store.begin_refresh(other.key(First), observed);
    let got = elsewhere(other, begin, "another instance failed")?;
    ensure(matches!(got, StoredRefresh::Unresolved), reason)
}

/// 新しい記録と 2 つの口を用意し、保持者がいないときに別の口が応答することを確かめてから流す。
fn with_ports<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
    case: impl FnOnce(&Port<'_, E>, &Port<'_, E>) -> Outcome,
) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    // 見る記録とは別の key で確かめる（2 つ目の口に `First` の写しを先に作らせない）。
    other.generation(Second)?;
    case(&store, &other)
}

pub(super) fn held_marks_are_visible<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    with_ports(cx, |store, other| {
        let (_guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
        store.mark(First, held, NOT_MARKED)?;
        stays_marked(other, held, "a mark placed by the holder was not visible")
    })
}

pub(super) fn a_held_store_is_visible<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    with_ports(cx, |store, other| {
        let (_guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
        store.mark(First, held, NOT_MARKED)?;
        store.stored(First, held, 10)?;
        let read = other.store.generation(other.key(First));
        let now = elsewhere(other, read, "another instance failed")?;
        ensure(
            now > held,
            "a generation stored by the holder was not visible",
        )?;
        let begin = other.store.begin_refresh(other.key(First), now);
        let got = elsewhere(other, begin, "another instance failed")?;
        ensure(
            matches!(&got, StoredRefresh::Current { refresh, .. }
                if other.values().number(refresh) == Some(10)),
            "a refresh stored by the holder was not visible",
        )?;
        let read = cx.env.read_back(&other.store, other.key(First));
        let record = elsewhere(other, read, ENVIRONMENT)?;
        ensure(
            other.seen(record)? == Seen::valid(held.saturating_add(1), 10),
            "the record stored by the holder was not visible",
        )
    })
}

pub(super) fn a_revocation_reaches_the_holder<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    with_ports(cx, |store, other| {
        let (_guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
        store.mark(First, held, NOT_MARKED)?;
        let begin = other.store.begin_refresh(other.key(First), held);
        elsewhere(other, begin, "another instance failed")?;
        let revoke = cx.env.revoke(&other.store, other.key(First));
        elsewhere(other, revoke, ENVIRONMENT)?;
        let revoked = store.snapshot(First)?;
        let now = store.generation(First)?;
        ensure(
            now > held && now == revoked.generation,
            "a revocation made while held was not visible before unlock",
        )?;
        ensure(
            store.save(First, held, 10)? == StoreRenewed::Superseded,
            "a store was accepted after another instance revoked the record",
        )?;
        ensure(
            store.snapshot(First)? == revoked,
            "a store refused while held changed the revoked record",
        )
    })
}

pub(super) fn held_marks_outlive_time<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    with_ports(cx, |store, other| {
        let (_guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
        store.mark(First, held, NOT_MARKED)?;
        store.pass_time()?;
        stays_marked(other, held, "a held mark was lost as time passed")
    })
}
