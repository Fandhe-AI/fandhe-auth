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

use super::harness::{
    Case, Cx, FIRST, HELD_TIMES, NOT_ACQUIRED, OTHER, Outcome, Pending, Port, SLOW, Seen, Stop,
    ensure, join_all,
};
use super::{KeySlot, SessionTokenStoreEnvironment, held, interleave};

use KeySlot::{Absent, First, Second};

/// 前の手順が成り立たないときの理由。それ自体を見る行は別の文言にする。
pub(super) const NOT_MARKED: &str = "setup: a mark was not placed";
pub(super) const NOT_STORED: &str = "setup: a store was not accepted";
/// 保持中の保存の一部が、排他の解放の後に残っていないときの理由。
const NOT_KEPT: &str = "a store made while held was not complete after the drop";
/// 同時の開始の後に、印が残っていないときの理由。
const NO_MARK: &str = "no mark remained after concurrent begins";
/// 同時の保存が 2 回以上成立したか、誤りが無いのに成立していないときの理由。
const NOT_ONCE: &str = "concurrent stores were not accepted once";
/// 何も書かれていないのに、同時の保存のどれかが不成立を返したときの理由。
const REFUSED_UNWRITTEN: &str = "a concurrent store was refused although nothing was written";
/// `Err` の保存が何も書かずに印を解いたときの理由。
const FAILED_CLEARED: &str = "failed concurrent stores cleared the mark";
/// 同時の保存の後の記録が、書き込みうる側の組でないときの理由。
const NOT_WINNING: &str = "concurrent stores did not keep only the winning tokens";
/// 2 つ目の取得が、保持中に誤りで終わったときの理由。
const WAIT_FAILED: &str = "a waiting acquire failed while the exclusion was held";

/// 実際の保存先に流すケース。
pub(crate) fn store_cases<E: SessionTokenStoreEnvironment>() -> [(&'static str, Case<E>); 29] {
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
        ("overlap begin", interleave::overlapping_begin),
        ("overlap store", interleave::overlapping_store),
        ("overlap release", interleave::overlapping_release),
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
    if second.advance(holder.drive(), HELD_TIMES) {
        let failed = matches!(second.take(), Some(Err(_)));
        return Err(Stop::Failed(if failed { WAIT_FAILED } else { overlapped }));
    }
    holder.mark(First, held, NOT_MARKED)?;
    holder.stored(First, held, 10)?;
    drop(guard);
    ensure(second.advance(holder.drive(), 1), stuck)?;
    let (second_guard, seen) = second.take().ok_or(stuck)?.map_err(|_| "acquire failed")?;
    // 読み戻しも保持者を待つ実装があるので、2 つ目の排他を解いてから読む。
    drop(second_guard);
    let record = holder.snapshot(First)?;
    ensure(seen == record.generation, stale)?;
    ensure(record == Seen::valid(held.saturating_add(1), 10), NOT_KEPT)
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

/// 2 つの口に分けて同時に呼ぶ（口ごとの lock では直列にならない形を落とす）。重なるかは保存先と
/// 進める関数によるので、実際の保存先では重ならない回がありうる。
/// `Err` の開始は印を残すことも残さないこともあるので、印の有無は順の開始で確かめる。
fn only_one_begin_wins<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let observed = store.generation(First)?;
    let before = store.snapshot(First)?;
    let calls = [&store, &other]
        .into_iter()
        .cycle()
        .take(8)
        .map(|port| -> Call<'_, _> {
            Box::pin(port.store.begin_refresh(port.key(First), observed))
        })
        .collect();
    let got = cx.drive.run(join_all(calls), 8).ok_or(SLOW)?;
    let current = got
        .iter()
        .filter(|r| matches!(r, Ok(StoredRefresh::Current { .. })))
        .count();
    // ほかは、印がある（`Unresolved`）か、失敗（`Err`）。
    let unresolved = got
        .iter()
        .filter(|r| matches!(r, Ok(StoredRefresh::Unresolved)))
        .count();
    let failed = got.iter().filter(|r| r.is_err()).count();
    ensure(
        current <= 1 && current + unresolved + failed == got.len() && (current == 1 || failed > 0),
        "concurrent begins did not yield exactly one mark",
    )?;
    if current == 0 {
        let next = store.begin(First, observed)?;
        let marked = matches!(
            next,
            StoredRefresh::Unresolved | StoredRefresh::Current { .. }
        );
        ensure(marked, NO_MARK)?;
    }
    store.unresolved(First, observed, NO_MARK)?;
    ensure(
        store.snapshot(First)? == before,
        "concurrent begins changed the record",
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
    let before = store.snapshot(First)?;
    ensure(
        before == Seen::valid(base, FIRST),
        "the new record does not hold its tokens",
    )?;
    let (first, _) = store.current(First, base, NOT_MARKED)?;
    ensure(first == Some(FIRST), "begin returned another refresh")?;
    ensure(
        store.snapshot(First)? == before,
        "a begin changed the record",
    )?;
    store.stored(First, base, 10)?;
    let written = store.snapshot(First)?;
    ensure(
        written.refresh == Some(10),
        "the store did not write the new refresh",
    )?;
    ensure(
        written.access == Some(10),
        "the store did not write the new access token",
    )?;
    let now = store.generation(First)?;
    let (after_store, _) = store.current(First, now, "no mark could be placed after a store")?;
    ensure(
        after_store == Some(10),
        "begin after a store returned another refresh",
    )?;
    store.revoke(First)?;
    store.login_again(First)?;
    let written = store.snapshot(First)?;
    ensure(
        written.refresh == Some(OTHER) && written.access == Some(OTHER),
        "the new login did not write its tokens",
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
    store.stale_release(First, base.saturating_add(1), placed)?;
    store.unresolved(
        First,
        base,
        "a release for another generation cleared the mark",
    )?;
    store.stale_release(First, base, SendMark::new(placed.number().wrapping_add(1)))?;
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
    store.stale_release(First, base, first)?;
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
    store.stale_release(First, now, first)?;
    store.unresolved(
        First,
        now,
        "an old number cleared the mark of a later generation",
    )
}

fn only_one_store_wins<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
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
        store.snapshot(First)? == Seen::valid(next, 10),
        "repeated stores did not advance the record once",
    )?;
    store.mark(First, next, "the store did not clear the mark")?;
    // 古い世代の遅れた保存は、進行中の送信の印を消さない。
    refused("a late store was accepted")?;
    store.unresolved(First, next, "a late store cleared the mark")?;
    // 違う組を 2 つの口から 2 件ずつ同時に渡し、書き込んだ側の組が残ることを見る（口の中で割れる形と、
    // 口をまたいで割れる形の両方を落とす）。`Err` の保存は、確定していることも何も書いていないこともある。
    let numbers = [11, 21, 22, 23];
    let tokens = numbers.map(|number| records.values.renewed(number));
    let calls = tokens
        .iter()
        .zip([&store, &other].into_iter().cycle())
        .map(|(tokens, port)| -> Call<'_, _> {
            Box::pin(port.store.store_renewed(port.key(First), next, tokens))
        })
        .collect();
    let got = cx.drive.run(join_all(calls), 4).ok_or(SLOW)?;
    let accepted: Vec<_> = numbers
        .into_iter()
        .zip(&got)
        .filter(|(_, r)| matches!(r, Ok(StoreRenewed::Stored)))
        .collect();
    ensure(accepted.len() <= 1, NOT_ONCE)?;
    let mut record = store.snapshot(First)?;
    if accepted.is_empty() {
        ensure(got.iter().any(|r| r.is_err()), NOT_ONCE)?;
        if record == Seen::valid(next, 10) {
            // どれも書いていないなら、条件は成り立っていたので、不成立を返せない。
            ensure(got.iter().all(|r| r.is_err()), REFUSED_UNWRITTEN)?;
            // `Err` の保存は遅れて確定しうる。開始が不成立なら読み直して照らす。
            match store.begin(First, next)? {
                StoredRefresh::Unresolved => return Ok(()),
                StoredRefresh::Superseded => record = store.snapshot(First)?,
                _ => return Err(FAILED_CLEARED.into()),
            }
        }
    }
    let mut written = numbers.into_iter().zip(&got);
    let kept = written.any(|(number, r)| {
        // 成立した側があればその側、無ければ `Err` の側の組だけが残れる。
        let may_write = match accepted.first() {
            Some(&(winner, _)) => number == winner,
            None => r.is_err(),
        };
        may_write && record == Seen::valid(last, number)
    });
    ensure(kept, NOT_WINNING)?;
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
    ensure(!revoked.present, "the revocation was not recorded")?;
    refused(
        base,
        "a store for the old generation of a revoked record was accepted",
    )?;
    refused(
        revoked.generation,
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
    let (guard, seen) = store.lock_once(First, "acquire did not complete after the drop")?;
    ensure(seen == after_store, "acquire saw another generation")?;
    // 環境の失効と再ログインは保持者を待つことがあるので、排他を解いてから呼ぶ。
    drop(guard);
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
        store.snapshot(Second)? == Seen::valid(other.saturating_add(1), 20),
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
    if base != other && store.snapshot(Second)?.generation == store.snapshot(First)?.generation {
        store.stored(Second, other.saturating_add(1), 21)?;
    }
    let expected = store.snapshot(Second)?.generation;
    ensure(
        expected != store.snapshot(First)?.generation,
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
        other.generation(First)? == store.snapshot(First)?.generation,
        "another instance did not see the new generation",
    )
}

fn a_key_never_written_has_no_record<E: SessionTokenStoreEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let store = records.open()?;
    let before = store.snapshot(Absent)?;
    ensure(
        !before.present && before.refresh.is_none() && before.access.is_none(),
        "setup: a key that never existed was read back with a record",
    )?;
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
    )?;
    let after = store.snapshot(Absent)?;
    ensure(
        !after.present && after.refresh.is_none() && after.access.is_none(),
        "a refused store wrote to a key that never existed",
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
