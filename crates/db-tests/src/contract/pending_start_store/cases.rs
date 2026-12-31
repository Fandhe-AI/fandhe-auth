//! 保存の口の 13 件（`OCL-49`・`D-2026-12-30-11` の (3)(c)）。名前は仮称。
//! 期限は、環境の今の時刻の 1 時間後（`later`）の近くに置く。期限切れの 2 件だけは今より前に置く。

use fandhe_auth_client::pending_port::PendingPut;

use super::harness::{
    PendingCase, PendingCx, PendingOutcome, PendingSeen, PendingStop, SyntheticRow, ensure,
};
use super::{ExpiredRowDeletion, PendingStartStoreEnvironment};
use crate::contract::session_token_store::UnconfirmedReason;

/// 保存先が自分の時計でも判定していないかを見るケース。
pub(crate) const PASSED_TIME_ONLY: &str = "passed time only";

const HOUR: i64 = 3_600;
/// 同時の呼び出しを繰り返す回数。
const ROUNDS: usize = 100;
/// 1 回の片付けで消す行の数。
const PURGED_AT_ONCE: usize = 200;
/// 保存して読み戻す、大きい値の長さ。
const LARGE_VALUE: usize = 4_096;

fn later<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> i64 {
    cx.env.now_unix_secs().saturating_add(HOUR)
}

/// 今より 1 秒以上前の期限。見込む分が 2 秒以上なら、自動で消す時刻にはまだ届かない（1 秒なら、ちょうど今になる）。
fn recently<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> i64 {
    let back = match cx.expired_rows {
        ExpiredRowDeletion::PurgeOnly => HOUR,
        ExpiredRowDeletion::Automatic { skew_margin_secs } => {
            (i64::from(skew_margin_secs.get()) / 2).clamp(1, HOUR)
        }
    };
    cx.env.now_unix_secs().saturating_sub(back)
}

fn put_and_consume<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let (t, unknown) = (later(cx), SyntheticRow::new());
    ensure(
        port.peek(&unknown)? == PendingSeen::NotFound
            && port.consume(&unknown, t - 1)? == PendingSeen::NotFound,
        "a key that was never stored was not NotFound",
    )?;
    let [upper, lower] = SyntheticRow::case_twins();
    port.stored(&upper, t)?;
    ensure(
        port.put(&lower, t)? == PendingPut::Stored,
        "keys that differ only in letter case were treated as one",
    )?;
    let rows = [
        (upper, true),
        (lower, true),
        (SyntheticRow::new(), false),
        (SyntheticRow::sized(LARGE_VALUE), false),
    ];
    for (entry, saved) in rows {
        if !saved {
            port.stored(&entry, t)?;
        }
        ensure(
            port.peek(&entry)? == PendingSeen::Pending,
            "peek did not return the stored value",
        )?;
        ensure(
            port.consume(&entry, t - 1)? == PendingSeen::Consumed,
            "consume_once did not return the stored value",
        )?;
        ensure(
            port.consume(&entry, t - 1)? == PendingSeen::Used,
            "the second consume_once was not AlreadyConsumed",
        )?;
        ensure(
            port.peek(&entry)? == PendingSeen::Used,
            "peek after consume_once was not Consumed",
        )?;
    }
    Ok(())
}

fn no_overwrite<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let t = later(cx);
    let [open, used, short] = [
        SyntheticRow::new(),
        SyntheticRow::new(),
        SyntheticRow::new(),
    ];
    for entry in [&open, &used, &short] {
        port.stored(entry, t)?;
    }
    ensure(
        port.consume(&used, t - 1)? == PendingSeen::Consumed,
        "setup: consume_once",
    )?;
    for entry in [&open, &used, &short] {
        let other = SyntheticRow {
            key: entry.key.clone(),
            value: SyntheticRow::new().value,
        };
        ensure(
            port.put(&other, t + HOUR)? == PendingPut::AlreadyExists,
            "put on an existing key was not AlreadyExists",
        )?;
    }
    ensure(
        port.peek(&open)? == PendingSeen::Pending
            && port.consume(&open, t - 1)? == PendingSeen::Consumed,
        "a second put changed the stored value",
    )?;
    ensure(
        port.peek(&used)? == PendingSeen::Used && port.consume(&used, t - 1)? == PendingSeen::Used,
        "a second put removed the consumed mark",
    )?;
    ensure(
        port.consume(&short, t + 5)? == PendingSeen::Expired,
        "a second put changed the expiry",
    )
}

fn concurrent_put<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let [one, two] = cx.open_two()?;
    let t = later(cx);
    for round in 0..ROUNDS {
        // 別の口どうしと、同じ口の中の両方で重ねる。
        let other = if round % 2 == 0 { &two } else { &one };
        let first = SyntheticRow::new();
        let second = SyntheticRow {
            key: first.key.clone(),
            value: SyntheticRow::new().value,
        };
        let winner = match one.put_both(other, [&first, &second], t)? {
            [PendingPut::Stored, PendingPut::AlreadyExists] => &first,
            [PendingPut::AlreadyExists, PendingPut::Stored] => &second,
            _ => {
                return Err(PendingStop::Failed(
                    "concurrent put did not store exactly once",
                ));
            }
        };
        ensure(
            one.consume(winner, t - 1)? == PendingSeen::Consumed,
            "the stored value was not the one that reported Stored",
        )?;
    }
    Ok(())
}

fn concurrent_consume<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let [one, two] = cx.open_two()?;
    let t = later(cx);
    for round in 0..ROUNDS {
        // 別の口どうしと、同じ口の中の両方で重ねる。
        let other = if round % 2 == 0 { &two } else { &one };
        let entry = SyntheticRow::new();
        one.stored(&entry, t)?;
        ensure(
            matches!(
                one.consume_both(other, &entry, t - 1)?,
                [PendingSeen::Consumed, PendingSeen::Used]
                    | [PendingSeen::Used, PendingSeen::Consumed]
            ),
            "concurrent consume_once did not succeed exactly once",
        )?;
    }
    Ok(())
}

fn other_rows<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let t = later(cx);
    let old: Vec<SyntheticRow> = (0..10).map(|_| SyntheticRow::new()).collect();
    let kept: Vec<SyntheticRow> = (0..20).map(|_| SyntheticRow::new()).collect();
    for entry in &old {
        port.stored(entry, t - 1)?;
    }
    for entry in &kept {
        port.stored(entry, t + 1)?;
    }
    for entry in kept.iter().step_by(2) {
        ensure(
            port.consume(entry, t - 1)? == PendingSeen::Consumed,
            "an operation on other rows changed a row",
        )?;
    }
    port.purge(t)?;
    for entry in kept.iter().skip(1).step_by(2) {
        ensure(
            port.consume(entry, t - 1)? == PendingSeen::Consumed,
            "an operation on other rows changed a row",
        )?;
    }
    Ok(())
}

fn peek_is_read_only<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let [one, two] = cx.open_two()?;
    let (t, entry) = (later(cx), SyntheticRow::new());
    one.stored(&entry, t)?;
    for port in [&one, &one, &two] {
        ensure(
            port.peek(&entry)? == PendingSeen::Pending,
            "peek changed the state of the row",
        )?;
    }
    ensure(
        one.consume(&entry, t - 1)? == PendingSeen::Consumed,
        "peek changed the state of the row",
    )
}

fn expiry_boundary<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let t = later(cx);
    let points = [
        (
            t - 1,
            PendingSeen::Consumed,
            "a value one second before the expiry was refused",
        ),
        (
            t,
            PendingSeen::Expired,
            "consume_once at the expiry was not Expired",
        ),
        (
            t + 1,
            PendingSeen::Expired,
            "consume_once after the expiry was not Expired",
        ),
    ];
    for (now, expected, reason) in points {
        let entry = SyntheticRow::new();
        port.stored(&entry, t)?;
        ensure(port.consume(&entry, now)? == expected, reason)?;
    }
    Ok(())
}

fn passed_time_only<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    if cx.expired_rows.margin_too_short() {
        return Err(PendingStop::Unconfirmed(
            UnconfirmedReason::SkewMarginTooShort,
        ));
    }
    let port = cx.open()?;
    let (expires_at, entry) = (recently(cx), SyntheticRow::new());
    port.stored(&entry, expires_at)?;
    ensure(
        port.consume(&entry, expires_at - 1)? == PendingSeen::Consumed,
        "a value valid at the passed time was refused (the store used its own clock)",
    )
}

/// 宣言した保存先だけは、期限の過ぎた行の `NotFound` を認める。期限が実際の時刻より前でなければ認めない。
pub(super) fn gone<E: PendingStartStoreEnvironment>(
    cx: &PendingCx<'_, E>,
    expires_at: i64,
    seen: PendingSeen,
) -> bool {
    let accepted = seen == PendingSeen::NotFound
        && matches!(cx.expired_rows, ExpiredRowDeletion::Automatic { .. })
        && expires_at < cx.env.now_unix_secs();
    if accepted {
        cx.accepted_not_found.set(true);
    }
    accepted
}

fn expired_peek<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let (expires_at, entry) = (recently(cx), SyntheticRow::new());
    port.stored(&entry, expires_at)?;
    let seen = port.peek(&entry)?;
    ensure(
        seen == PendingSeen::Pending || gone(cx, expires_at, seen),
        "peek did not return the value of an expired row that was not purged",
    )?;
    // 自動で消す保存先は行が無いことがあるので、片付けだけの宣言でだけ見る。
    if cx.expired_rows == ExpiredRowDeletion::PurgeOnly {
        let other = SyntheticRow {
            key: entry.key.clone(),
            value: SyntheticRow::new().value,
        };
        ensure(
            port.put(&other, later(cx))? == PendingPut::AlreadyExists,
            "put replaced an expired row that was not purged",
        )?;
    }
    let seen = port.consume(&entry, cx.env.now_unix_secs())?;
    ensure(
        seen == PendingSeen::Expired || gone(cx, expires_at, seen),
        "consume_once on an expired row was not Expired",
    )?;
    Ok(())
}

fn expired_is_used<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let (t, entry) = (later(cx), SyntheticRow::new());
    port.stored(&entry, t)?;
    ensure(
        port.consume(&entry, t + 5)? == PendingSeen::Expired,
        "setup: consume_once after the expiry",
    )?;
    ensure(
        port.consume(&entry, t - 1)? == PendingSeen::Used
            && port.peek(&entry)? == PendingSeen::Used,
        "an expired consume_once did not mark the row as used",
    )
}

fn unknown_time<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let (t, entry, other) = (later(cx), SyntheticRow::new(), SyntheticRow::new());
    port.stored(&entry, t)?;
    port.stored(&other, t)?;
    ensure(
        port.consume(&entry, i64::MAX)? == PendingSeen::Expired,
        "consume_once with i64::MAX was not Expired",
    )?;
    ensure(
        port.consume(&entry, t - 1)? == PendingSeen::Used,
        "consume_once with i64::MAX did not mark the row as used",
    )?;
    ensure(
        port.consume(&other, t - 1)? == PendingSeen::Consumed,
        "consume_once with i64::MAX changed another row",
    )
}

fn purge_range<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let t = later(cx);
    // 期限が T-1・T・T+1 の、未消費と消費済み。
    let rows = |()| {
        [
            (SyntheticRow::new(), t - 1),
            (SyntheticRow::new(), t),
            (SyntheticRow::new(), t + 1),
        ]
    };
    let (unused, used) = (rows(()), rows(()));
    for (entry, expires_at) in unused.iter().chain(&used) {
        port.stored(entry, *expires_at)?;
    }
    for (entry, _) in &used {
        ensure(
            port.consume(entry, t - 2)? == PendingSeen::Consumed,
            "setup: consume_once",
        )?;
    }
    ensure(
        port.purge(t)? == 4,
        "purge_expired did not report the number of rows at or before the time",
    )?;
    for (entry, _) in unused.iter().take(2).chain(used.iter().take(2)) {
        ensure(
            port.peek(entry)? == PendingSeen::NotFound,
            "purge_expired left a row at or before the time",
        )?;
    }
    let [_, _, (live, _)] = &unused;
    ensure(
        port.consume(live, t)? == PendingSeen::Consumed,
        "purge_expired removed a value that had not expired",
    )?;
    let [_, _, (mark, _)] = &used;
    ensure(
        port.peek(mark)? == PendingSeen::Used
            && port.put(mark, t + HOUR)? == PendingPut::AlreadyExists,
        "purge_expired removed a consumed mark that had not expired",
    )
}

fn purge_all<E: PendingStartStoreEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let port = cx.open()?;
    let t = later(cx);
    let entries: Vec<SyntheticRow> = (0..PURGED_AT_ONCE).map(|_| SyntheticRow::new()).collect();
    for entry in &entries {
        port.stored(entry, t - 1)?;
    }
    ensure(
        port.purge(t)? == PURGED_AT_ONCE as u64,
        "one purge_expired did not report every expired row",
    )?;
    for entry in &entries {
        ensure(
            port.peek(entry)? == PendingSeen::NotFound,
            "one purge_expired left expired rows",
        )?;
    }
    Ok(())
}

/// 13 件。
pub(crate) fn store_cases<E: PendingStartStoreEnvironment>() -> [(&'static str, PendingCase<E>); 13]
{
    [
        ("put and consume", put_and_consume::<E>),
        ("no overwrite", no_overwrite::<E>),
        ("concurrent put", concurrent_put::<E>),
        ("concurrent consume", concurrent_consume::<E>),
        ("other rows", other_rows::<E>),
        ("peek is read only", peek_is_read_only::<E>),
        ("expiry boundary", expiry_boundary::<E>),
        (PASSED_TIME_ONLY, passed_time_only::<E>),
        ("expired peek", expired_peek::<E>),
        ("expired is used", expired_is_used::<E>),
        ("unknown time", unknown_time::<E>),
        ("purge range", purge_range::<E>),
        ("purge all", purge_all::<E>),
    ]
}
