//! 契約ケースの本体と一覧（TASK-325。OCL-56・AUDB-20）。
//! 不合格の理由は検査の行ごとに変え、どの行で落ちたかを対照表が見分ける。世代は、始めに読んだ値との
//! 関係で見る（始まりの値を決めない）。

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::Pin;

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::harness::{Case, Cx, OTHER, Outcome, Pending, Port, SLOW, ensure, join_all};
use super::{KeySlot, SessionTokenStoreEnvironment, held, interleave};

use KeySlot::{Absent, First, Second};

/// 前の手順が成り立たないときの理由。それ自体を見る行は別の文言にする。
pub(super) const NOT_MARKED: &str = "setup: a mark was not placed";
pub(super) const NOT_STORED: &str = "setup: a store was not accepted";
const NOT_ACQUIRED: &str = "setup: acquire did not complete";
/// 2 つ目の取得が待ち続けることを見る時間の、応答の上限に対する倍率。
const HELD_TIMES: u32 = 4;

/// 実際の保存先に流すケース。
pub(crate) fn store_cases<E: SessionTokenStoreEnvironment>() -> [(&'static str, Case<E>); 26] {
    [
        ("exclusion", exclusion_is_held_until_the_drop),
        ("begin is unique", only_one_begin_wins),
        ("begin order", begin_judges_in_order),
        ("begin value", begin_returns_the_stored_refresh),
        ("release", release_needs_generation_and_number),
        ("mark numbers", mark_numbers_are_not_reused),
        ("store is unique", only_one_store_wins),
        ("refused store", a_refused_store_writes_nothing),
        ("generation", generations_are_visible_before_unlock),
        ("marks persist", marks_outlive_the_exclusion),
        ("begin per key", begin_is_per_key),
        ("release per key", release_is_per_key),
        ("store per key", store_is_per_key),
        ("generation per key", generation_is_per_key),
        ("marks over time", marks_outlive_time),
        (
            "shared exclusion",
            the_exclusion_is_shared_between_instances,
        ),
        ("shared mark", marks_are_shared_between_instances),
        (
            "shared generation",
            generations_are_shared_between_instances,
        ),
        ("absent key", a_key_never_written_has_no_record),
        ("unwinding", unwinding_releases_the_exclusion),
        ("held mark", held::held_marks_are_visible),
        ("held store", held::a_held_store_is_visible),
        ("held revoke", held::a_revocation_reaches_the_holder),
        ("held mark over time", held::held_marks_outlive_time),
        (
            "sequential calls",
            interleave::sequential_calls_match_the_model,
        ),
        (
            "calls across instances",
            interleave::calls_across_instances_match_the_model,
        ),
    ]
}

/// 割り込みの総当たり。poll の回数で進み方が決まる模擬にだけ流せる。
pub(crate) fn interleaved_cases<E: SessionTokenStoreEnvironment>() -> [(&'static str, Case<E>); 3] {
    [
        ("interleaved begin", interleave::a_paused_begin_is_one_step),
        ("interleaved store", interleave::a_paused_store_is_one_step),
        (
            "interleaved release",
            interleave::a_paused_release_is_one_step,
        ),
    ]
}

/// `waiting` の口の 2 つ目の取得が、`holder` の保持中は待ち、解放の後に新しい世代で完了する。
/// 応答が遅いだけの実装を通さないように、同じ口が上限の内で応答することを先に確かめる。
fn excluded<E: SessionTokenStoreEnvironment>(
    holder: &Port<'_, E>,
    waiting: &Port<'_, E>,
    [overlapped, stuck, stale]: [&'static str; 3],
) -> Outcome {
    let (probe, _) = waiting.lock_once(Second, NOT_ACQUIRED)?;
    drop(probe);
    let (guard, held) = holder.lock_once(First, NOT_ACQUIRED)?;
    let mut second = Pending::new(waiting.store.acquire(waiting.key(First)));
    ensure(!second.advance(holder.drive(), HELD_TIMES), overlapped)?;
    holder.mark(First, held, NOT_MARKED)?;
    holder.stored(First, held, 10)?;
    drop(guard);
    ensure(second.advance(holder.drive(), 1), stuck)?;
    let (_guard, seen) = second.take().ok_or(stuck)?.map_err(|_| "acquire failed")?;
    ensure(seen == holder.snapshot(First)?.0, stale)
}

fn exclusion_is_held_until_the_drop<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    excluded(
        &store,
        &store,
        [
            "a second acquire completed while the exclusion was held",
            "the waiting acquire did not complete after the drop",
            "the waiting acquire returned the generation from before the wait",
        ],
    )
}

fn the_exclusion_is_shared_between_instances<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    excluded(
        &store,
        &other,
        [
            "two instances held the exclusion at once",
            "another instance could not take the released exclusion",
            "another instance took the exclusion with an old generation",
        ],
    )
}

type Call<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

fn only_one_begin_wins<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let observed = store.generation(First)?;
    let calls = (0..8)
        .map(|_| -> Call<'_, _> { Box::pin(store.store.begin_refresh(store.key(First), observed)) })
        .collect();
    let got = cx.drive.run(join_all(calls), 8).ok_or(SLOW)?;
    let current = got
        .iter()
        .filter(|r| matches!(r, Ok(StoredRefresh::Current { .. })))
        .count();
    let waiting = got
        .iter()
        .filter(|r| matches!(r, Ok(StoredRefresh::Unresolved)))
        .count();
    ensure(
        (current, waiting) == (1, got.len() - 1),
        "concurrent begins did not yield exactly one mark",
    )
}

fn begin_judges_in_order<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    store.mark(First, base, NOT_MARKED)?;
    ensure(
        matches!(
            store.begin(First, base.saturating_add(1))?,
            StoredRefresh::Superseded
        ),
        "another generation was not superseded",
    )?;
    store.unresolved(First, base, "a superseded begin cleared the mark")?;
    store.revoke(First)?;
    let revoked = store.generation(First)?;
    ensure(
        matches!(store.begin(First, base)?, StoredRefresh::Missing),
        "a revoked record was not missing for the old generation",
    )?;
    ensure(
        matches!(store.begin(First, revoked)?, StoredRefresh::Missing),
        "a revoked record was not missing for its own generation",
    )
}

/// 古い（消費済みの）refresh を返すと、再提示で系列が失効する（AUDB-19）。
fn begin_returns_the_stored_refresh<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let (first, _) = store.current(First, base, NOT_MARKED)?;
    ensure(
        first.is_some() && first == store.snapshot(First)?.1,
        "begin returned another refresh",
    )?;
    store.stored(First, base, 10)?;
    ensure(
        store.snapshot(First)?.1 == Some(10),
        "the store did not write the new refresh",
    )?;
    let now = store.generation(First)?;
    let (after_store, _) = store.current(First, now, "no mark could be placed after a store")?;
    ensure(
        after_store == Some(10),
        "begin after a store returned another refresh",
    )?;
    store.revoke(First)?;
    store.login_again(First)?;
    ensure(
        store.snapshot(First)?.1 == Some(OTHER),
        "the new login did not write its refresh",
    )?;
    let now = store.generation(First)?;
    let (after_login, _) = store.current(First, now, "no mark could be placed after a login")?;
    ensure(
        after_login == Some(OTHER),
        "begin after a new login returned another refresh",
    )
}

fn release_needs_generation_and_number<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let placed = store.mark(First, base, NOT_MARKED)?;
    let before = store.snapshot(First)?;
    store.release(First, base.saturating_add(1), placed)?;
    store.unresolved(
        First,
        base,
        "a release for another generation cleared the mark",
    )?;
    store.release(First, base, SendMark::new(placed.number().wrapping_add(1)))?;
    store.unresolved(
        First,
        base,
        "a release with another number cleared the mark",
    )?;
    store.release(First, base, placed)?;
    ensure(
        store.snapshot(First)? == before,
        "a release changed the record",
    )?;
    store.mark(
        First,
        base,
        "a matching release did not clear the mark for the next begin",
    )?;
    Ok(())
}

fn mark_numbers_are_not_reused<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let first = store.mark(First, base, NOT_MARKED)?;
    let mut seen = vec![first];
    store.release(First, base, first)?;
    seen.push(store.mark(First, base, "no mark could be placed after a release")?);
    // 二重の解放は後の印を消さない。
    store.release(First, base, first)?;
    store.unresolved(First, base, "a repeated release cleared a later mark")?;
    store.stored(First, base, 10)?;
    let now = store.generation(First)?;
    seen.push(store.mark(First, now, "a store left the mark in place")?);
    store.revoke(First)?;
    store.login_again(First)?;
    let now = store.generation(First)?;
    seen.push(store.mark(First, now, "a new login left the mark in place")?);
    for (i, earlier) in seen.iter().enumerate() {
        ensure(!seen[i + 1..].contains(earlier), "a mark number was reused")?;
    }
    store.release(First, now, first)?;
    store.unresolved(
        First,
        now,
        "an old number cleared the mark of a later generation",
    )
}

fn only_one_store_wins<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let next = base.saturating_add(1);
    let last = base.saturating_add(2);
    let refused = |reason| -> Outcome {
        ensure(
            store.save(First, base, 10)? == StoreRenewed::Superseded,
            reason,
        )
    };
    store.mark(First, base, NOT_MARKED)?;
    store.stored(First, base, 10)?;
    refused("a repeated store was accepted")?;
    ensure(
        store.snapshot(First)? == (next, Some(10), true),
        "repeated stores did not advance the record once",
    )?;
    store.mark(First, next, "the store did not clear the mark")?;
    // 古い世代の遅れた保存は、進行中の送信の印を消さない。
    refused("a late store was accepted")?;
    store.unresolved(First, next, "a late store cleared the mark")?;
    let tokens = records.values.renewed(11);
    let calls = (0..2)
        .map(|_| -> Call<'_, _> {
            Box::pin(store.store.store_renewed(store.key(First), next, &tokens))
        })
        .collect();
    let got = cx.drive.run(join_all(calls), 2).ok_or(SLOW)?;
    let accepted = got
        .iter()
        .filter(|r| matches!(r, Ok(StoreRenewed::Stored)))
        .count();
    ensure(accepted == 1, "concurrent stores were not accepted once")?;
    ensure(
        store.snapshot(First)? == (last, Some(11), true),
        "concurrent stores did not advance the record once",
    )?;
    store.mark(First, last, "concurrent stores left a mark in place")?;
    Ok(())
}

fn a_refused_store_writes_nothing<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let refused = |observed, reason| -> Outcome {
        ensure(
            store.save(First, observed, 10)? == StoreRenewed::Superseded,
            reason,
        )
    };
    store.mark(First, base, NOT_MARKED)?;
    let before = store.snapshot(First)?;
    refused(base.saturating_add(1), "another generation was accepted")?;
    ensure(store.snapshot(First)? == before, "a refused store wrote")?;
    store.unresolved(First, base, "a refused store cleared the mark")?;
    store.revoke(First)?;
    let revoked = store.snapshot(First)?;
    ensure(!revoked.2, "the revocation was not recorded")?;
    refused(
        base,
        "a store for the old generation of a revoked record was accepted",
    )?;
    refused(
        revoked.0,
        "a store for the generation of a revoked record was accepted",
    )?;
    ensure(
        store.snapshot(First)? == revoked,
        "a refused store changed a revoked record",
    )
}

fn generations_are_visible_before_unlock<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let (guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
    store.mark(First, held, NOT_MARKED)?;
    store.stored(First, held, 10)?;
    let after_store = store.generation(First)?;
    ensure(after_store > held, "the new generation was not visible")?;
    drop(guard);
    let (_guard, seen) = store.lock_once(First, "acquire did not complete after the drop")?;
    ensure(seen == after_store, "acquire saw another generation")?;
    store.revoke(First)?;
    let after_revoke = store.generation(First)?;
    ensure(after_revoke > after_store, "revocation did not advance")?;
    store.login_again(First)?;
    ensure(
        store.generation(First)? > after_revoke,
        "a new login did not advance",
    )
}

fn marks_outlive_the_exclusion<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let (guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
    store.mark(First, held, NOT_MARKED)?;
    drop(guard);
    for _ in 0..3 {
        let (guard, held) = store.lock_once(First, "the exclusion could not be taken again")?;
        store.unresolved(First, held, "taking the exclusion again cleared the mark")?;
        drop(guard);
    }
    store.unresolved(First, held, "the mark did not outlive the exclusion")
}

/// 両方の key を 1 回ずつ保存し、別の refresh を持たせてから見る。
fn begin_is_per_key<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let other = store.generation(Second)?;
    // 印を置かずに保存する（印を置くと、key を無視する開始がここで落ち、下の行を見ない）。
    store.stored(First, base, 10)?;
    store.stored(Second, other, 20)?;
    let (refresh, _) = store.current(Second, other.saturating_add(1), NOT_MARKED)?;
    ensure(
        refresh == Some(20),
        "begin returned the refresh of another key",
    )?;
    store.mark(
        First,
        base.saturating_add(1),
        "begin placed a mark on another key",
    )?;
    Ok(())
}

/// 印の番号は key ごとなので、両方の key で世代と番号が同じになりうる。
fn release_is_per_key<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let other = store.generation(Second)?;
    store.mark(First, base, NOT_MARKED)?;
    let second = store.mark(Second, other, NOT_MARKED)?;
    store.release(Second, other, second)?;
    store.unresolved(First, base, "a release cleared the mark of another key")?;
    store.mark(
        Second,
        other,
        "a release did not clear the mark of its own key",
    )?;
    Ok(())
}

fn store_is_per_key<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let other = store.generation(Second)?;
    store.mark(First, base, NOT_MARKED)?;
    store.mark(Second, other, NOT_MARKED)?;
    let before = store.snapshot(First)?;
    store.stored(Second, other, 20)?;
    ensure(
        store.snapshot(First)? == before,
        "a store changed the record of another key",
    )?;
    store.unresolved(First, base, "a store cleared the mark of another key")?;
    ensure(
        store.snapshot(Second)? == (other.saturating_add(1), Some(20), true),
        "a store did not write the record of its own key",
    )
}

fn generation_is_per_key<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let other = store.generation(Second)?;
    store.mark(Second, other, NOT_MARKED)?;
    store.stored(Second, other, 20)?;
    // 始まりの世代が違う保存先で、保存の後にたまたま並んだら、もう 1 回進める。
    if base != other && store.snapshot(Second)?.0 == store.snapshot(First)?.0 {
        store.stored(Second, other.saturating_add(1), 21)?;
    }
    let expected = store.snapshot(Second)?.0;
    ensure(
        expected != store.snapshot(First)?.0,
        "setup: the generations of the two keys are equal",
    )?;
    ensure(
        store.generation(Second)? == expected,
        "the generation of another key was read",
    )?;
    let (_guard, seen) = store.lock_once(Second, NOT_ACQUIRED)?;
    ensure(
        seen == expected,
        "acquire returned the generation of another key",
    )
}

/// 印は時間の経過で解けない（共有キャッシュの期限つきの印を落とす）。
fn marks_outlive_time<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    store.mark(First, base, NOT_MARKED)?;
    store.pass_time()?;
    store.unresolved(First, base, "the passage of time cleared the mark")
}

fn marks_are_shared_between_instances<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let base = store.generation(First)?;
    store.mark(First, base, NOT_MARKED)?;
    other.unresolved(First, base, "another instance did not see the mark")
}

fn generations_are_shared_between_instances<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let base = store.generation(First)?;
    store.stored(First, base, 10)?;
    ensure(
        other.generation(First)? == store.snapshot(First)?.0,
        "another instance did not see the new generation",
    )
}

fn a_key_never_written_has_no_record<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    ensure(
        matches!(store.begin(Absent, 0)?, StoredRefresh::Missing),
        "a key that never existed was not missing",
    )?;
    ensure(
        store.save(Absent, 0, 10)? == StoreRenewed::Superseded,
        "a store for a key that never existed was accepted",
    )?;
    ensure(
        matches!(store.begin(Absent, 0)?, StoredRefresh::Missing),
        "a refused store created a record",
    )
}

fn unwinding_releases_the_exclusion<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let (guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
    store.mark(First, held, NOT_MARKED)?;
    // `resume_unwind` は panic の hook を呼ばずに巻き戻す。
    let unwound = catch_unwind(AssertUnwindSafe(move || {
        let _held = guard;
        resume_unwind(Box::new(()));
    }));
    ensure(unwound.is_err(), "setup: nothing was unwound")?;
    let (_guard, after) = store.lock_once(First, "unwinding did not release the exclusion")?;
    ensure(after == held, "unwinding changed the generation")?;
    store.unresolved(First, held, "unwinding removed the mark placed before it")
}
