//! 違う操作を別の口と同じ口で重ねるケース（TASK-325。OCL-56・AUDB-20。名前は仮称）。
//! 元の口の操作 X を [`Drive`] の進める関数で決まった回数だけ poll して止め、列 Y を別の口と元の口の
//! それぞれで流してから X を終える。合否は総当たりと同じく、「X を Y のどこか 1 点で止めずに実行する」順の結果との一致で
//! 決める。どちらが先に効いたかを決め打ちしないので、重ならなかった回も正しい実装は落ちない。
//!
//! Y の手が上限の 1/10 で終わらなければ X を待っているとみなし、X と一緒に進める。どちらに分類しても
//! X を置ける位置が広がるだけで、正しい実装の合否は変わらない。

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::super::harness::{
    Cx, Drive, ENVIRONMENT, FIRST, OTHER, Outcome, Port, SLOW, Seen, Unpaused,
};
use super::super::{EnvironmentFailed, KeySlot, SessionTokenStoreEnvironment};
use super::{
    Call, Op, Res, RunObservations, Start, X_SLOT, matches_one_step, observe, report_first, send,
    sequences,
};

/// X を止めるまでの poll の回数の最大。X がこれより前に終われば、そこで打ち切る。
const PAUSE_POLLS: usize = 8;
/// 列 Y の長さの最大（口の操作）。
const STEPS: usize = 2;
/// 2 手までつなぐ口の操作。
const OVERLAPPED: [Op; 3] = [Op::Begin, Op::Store, Op::Release];
/// 環境の操作。1 手だけで重ねる。
const SINGLE: [Op; 2] = [Op::Revoke, Op::Login];

/// `fut` が `polls` 回 `Pending` を返すまで進める。完了したら結果を返す。
pub(in super::super) fn pause<F: Future + ?Sized>(
    drive: Drive<'_>,
    mut fut: Pin<&mut F>,
    polls: usize,
) -> Option<F::Output> {
    let mut out = None;
    let mut pending = 0;
    {
        let task = std::pin::pin!(std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Ready(value) => {
                out = Some(value);
                Poll::Ready(())
            }
            Poll::Pending => {
                pending += 1;
                if pending < polls {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            }
        }));
        (drive.advance)(task, drive.limit);
    }
    out
}

/// 止めた X を置いたまま `y` を進める。X を待つようなら両方を進め、X の結果を `x_out` に入れる。
pub(in super::super) fn beside<X: Future + ?Sized, Y: Future>(
    drive: Drive<'_>,
    mut x: Pin<&mut X>,
    x_out: &mut Option<X::Output>,
    y: Y,
) -> Result<Y::Output, &'static str> {
    let mut y = std::pin::pin!(y);
    let mut y_out = None;
    {
        let task = std::pin::pin!(async { y_out = Some(y.as_mut().await) });
        (drive.advance)(task, drive.limit / 10);
    }
    if y_out.is_none() {
        let task = std::pin::pin!(std::future::poll_fn(|cx| {
            if x_out.is_none()
                && let Poll::Ready(value) = x.as_mut().poll(cx)
            {
                *x_out = Some(value);
            }
            if y_out.is_none()
                && let Poll::Ready(value) = y.as_mut().poll(cx)
            {
                y_out = Some(value);
            }
            if x_out.is_some() && y_out.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }));
        (drive.advance)(task, drive.limit.saturating_mul(2));
    }
    y_out.ok_or(SLOW)
}

/// 列の `calls` の時点で、記録の refresh でありうる番号。再ログインの列は再ログインの組、列の保存が
/// 成立していれば最後に成立した組か後に `Err` を返した列の保存の組、ほかは元の組か `Err` を返した
/// 保存の組か X の保存の組。世代は増えるだけなので、X（始まりの世代で保存する）は成立した列の保存の
/// 後には書けない。
fn possible_numbers(x: (Call, &Res), calls: &[Call], results: &[Res]) -> Vec<u64> {
    if calls.iter().any(|call| matches!(call, Call::Login)) {
        return vec![OTHER];
    }
    let stores: Vec<(u64, &Res)> = calls
        .iter()
        .zip(results)
        .filter_map(|(call, result)| match *call {
            Call::Store { number, .. } => Some((number, result)),
            _ => None,
        })
        .collect();
    let last = stores.iter().rposition(|&(_, r)| *r == Res::Stored);
    // X の保存だけが成立していれば、列の時点より前か後かは決まらない。
    let mut allowed = vec![last.map_or(FIRST, |last| stores[last].0)];
    if last.is_none()
        && let (Call::Store { number, .. }, Res::Stored | Res::Failed) = x
    {
        allowed.push(number);
    }
    allowed.extend(
        stores[last.map_or(0, |last| last + 1)..]
            .iter()
            .filter(|&&(_, r)| *r == Res::Failed)
            .map(|&(number, _)| number),
    );
    allowed
}

/// 列の開始が返した refresh が、どれもその時点でありうる番号か。
fn begins_return_possible_numbers(x: (Call, &Res), calls: &[Call], results: &[Res]) -> bool {
    results
        .iter()
        .enumerate()
        .all(|(step, result)| match *result {
            Res::Current(number) => number.is_some_and(|number| {
                possible_numbers(x, &calls[..step], &results[..step]).contains(&number)
            }),
            _ => true,
        })
}

/// X と列の開始が返した refresh が、渡した世代と食い違わないか。始まりの世代なら元の組だけ。進んだ
/// 世代は、最後に読み戻した記録がその世代のままで refresh を持つときに、記録と同じことを求める。
fn begins_match_the_generation_passed(
    x: (Call, &Res),
    calls: &[Call],
    results: &[Res],
    base: u64,
    record: Seen,
) -> bool {
    std::iter::once(x)
        .chain(calls.iter().copied().zip(results))
        .all(|(call, result)| match (call, result) {
            (Call::Begin { observed: 0 }, Res::Current(number)) => *number == Some(FIRST),
            (Call::Begin { observed }, Res::Current(number))
                if record.generation == base + observed && record.refresh.is_some() =>
            {
                *number == record.refresh
            }
            _ => true,
        })
}

/// `Err` を含む組の後の記録が、効きうる書き込みの組を持つか。失効した記録は、値の欄が「なし」でもよい。
fn keeps_a_possible_pair(x: (Call, &Res), calls: &[Call], results: &[Res], record: Seen) -> bool {
    let mut allowed = possible_numbers(x, calls, results);
    // X の保存が成立して列の保存が成立していなければ、終わった後の記録は元の組ではない。
    let y_stored = calls
        .iter()
        .zip(results)
        .any(|(call, result)| matches!(call, Call::Store { .. }) && *result == Res::Stored);
    if let (Call::Store { .. }, Res::Stored) = x
        && !y_stored
        && !calls.iter().any(|call| matches!(call, Call::Login))
    {
        allowed.retain(|&number| number != FIRST);
    }
    let possible = |field: Option<u64>| field.is_some_and(|number| allowed.contains(&number));
    if calls.iter().any(|call| matches!(call, Call::Revoke)) {
        let fields = [record.refresh, record.access];
        let same =
            record.refresh.is_none() || record.access.is_none() || record.refresh == record.access;
        same && fields.iter().all(|&f| f.is_none() || possible(f))
    } else {
        record.present && possible(record.refresh) && record.access == record.refresh
    }
}

/// 同じ始まりから、何も重ねずに失効した記録。
fn revoked_alone<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    start: Start,
) -> Result<Seen, &'static str> {
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let mut seen = RunObservations::prepare(ports, 0, start, false)?;
    seen.apply(ports, 0, Call::Revoke, 0)?;
    store.snapshot(KeySlot::First)
}

/// 失効が消した値の欄が、戻っている。
fn restores_an_erased_value(record: &Seen, revoked: &Seen) -> bool {
    revoked.refresh.is_none() && record.refresh.is_some()
        || revoked.access.is_none() && record.access.is_some()
}

/// 始まりの世代から、成立した保存・失効・再ログインの数だけは進んでいる。
fn floor_of(base: u64, calls: &[Call], results: &[&Res]) -> u64 {
    let stored = results.iter().filter(|&&r| *r == Res::Stored).count();
    let changed = calls
        .iter()
        .filter(|call| matches!(call, Call::Revoke | Call::Login))
        .count();
    base + (stored + changed) as u64
}

/// 足した開始と読み戻しを口 `port` で行い、`Err` を含む組の後の記録を確かめる。
fn probe<E: SessionTokenStoreEnvironment>(
    ports: [&Port<'_, E>; 2],
    port: usize,
    seen: &mut RunObservations,
    calls: &[Call],
    floor: u64,
) -> Result<Seen, &'static str> {
    let at = ports[port];
    let read = at.generation(KeySlot::First)?;
    let observed = at.since(read, seen.base)?;
    let next = seen.apply(ports, port, Call::Begin { observed }, X_SLOT)?;
    // 環境の失効は成功している（失敗はここより前で不合格）。失効の後に有効へ戻すのは再ログイン
    // だけで、再ログインは同じ列に入れないので、どの順に効いた実装でも `Missing` になる。
    if calls.iter().any(|call| matches!(call, Call::Revoke))
        && !matches!(next, Res::Missing | Res::Failed)
    {
        return Err("a revoked record came back after a failed call");
    }
    if seen.handed_out_twice() {
        return Err("the same refresh was handed out twice around a failed call");
    }
    let record = at.snapshot(KeySlot::First)?;
    if read < floor || record.generation < read {
        return Err("a generation went backwards around a failed call");
    }
    if let Res::Current(number) = next {
        // 開始の後に保存が確定すると世代が進むので、番号は世代が同じときだけ比べる。
        if number.is_none() || record.generation == read && number != record.refresh {
            return Err("an added begin returned a refresh the record does not hold");
        }
        // 次の口の開始が確かめられるように、置いた印を解く。
        seen.apply(ports, port, Call::Release { slot: Some(X_SLOT) }, X_SLOT)?;
    }
    Ok(record)
}

/// 1 組を流す。X が `polls` 回より前に終われば偽（これより後の回数は流さない）。`port` は列 Y の口。
fn one_overlap<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    start: Start,
    x_op: Op,
    polls: usize,
    ops: &[Op],
    port: usize,
) -> Result<bool, &'static str> {
    let drive = root.drive;
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let at = ports[port];
    let mut seen = RunObservations::prepare(ports, 0, start, false)?;
    let x = seen.x_call(&store, start, x_op)?;
    let argument = seen.argument(x);
    let mut paused = Box::pin(send(&store, seen.base, x, argument));
    if pause(drive, paused.as_mut(), polls).is_some() {
        return Ok(false);
    }
    let mut x_raw = None;
    let mut waited = None;
    let mut calls = Vec::with_capacity(ops.len());
    let mut results = Vec::with_capacity(ops.len());
    // 失効の直後の記録。値の欄は、この後は変わらないか「なし」になるだけ。
    let mut at_revoke = None;
    // この組で見えた最大の世代。世代は減らないので、後の読みはこれより小さくならない。
    let mut floor = seen.base;
    for (step, &op) in ops.iter().enumerate() {
        let finished = x_raw.is_some();
        // 世代の読み取りも X を待つ実装がある。開始と保存だけが世代を使う。
        let observed = match op {
            Op::Begin | Op::Store => {
                let read = at.store.generation(at.key(KeySlot::First));
                let read = beside(drive, paused.as_mut(), &mut x_raw, read)?;
                let read = read.map_err(|_| "generation failed")?;
                floor = floor.max(read);
                at.since(read, seen.base)?
            }
            Op::Release | Op::Revoke | Op::Login => 0,
        };
        let call = seen.call_at(op, step, observed);
        let argument = seen.argument(call);
        let sent = send(at, seen.base, call, argument);
        let raw = beside(drive, paused.as_mut(), &mut x_raw, sent)??;
        // 保存と環境の操作が進めた分も、止めた X を終える前に読んでおく。
        if matches!(op, Op::Store | Op::Revoke | Op::Login) {
            let read = at.store.generation(at.key(KeySlot::First));
            let read = beside(drive, paused.as_mut(), &mut x_raw, read)?;
            floor = floor.max(read.map_err(|_| "generation failed")?);
        }
        if !finished && x_raw.is_some() {
            waited = Some(step);
        }
        calls.push(call);
        results.push(seen.absorb(at, call, argument, 2 + step, raw));
        if matches!(call, Call::Revoke) {
            let env = root.env;
            let read = env.read_back(&at.store, at.key(KeySlot::First));
            let read = beside(drive, paused.as_mut(), &mut x_raw, read)?;
            at_revoke = Some(at.seen(read.map_err(|EnvironmentFailed| ENVIRONMENT)?)?);
        }
    }
    let raw = match x_raw {
        Some(raw) => raw,
        None => drive.run(paused, 1).ok_or(SLOW)?,
    };
    let x_result = seen.absorb(&store, x, argument, X_SLOT, raw?);
    // `Err` の呼び出しは後で確定することもあるので、順の結果とは照らさない。両方の口で 1 回ずつ開始して
    // から読み戻し、失効した記録が戻らないこと、同じ refresh が 2 度渡らないこと、開始が記録と違う値を
    // 返さないこと、世代が下がらないこと、記録の組を見る。
    let erred = x_result == Res::Failed || results.contains(&Res::Failed);
    if erred {
        if !begins_return_possible_numbers((x, &x_result), &calls, &results) {
            return Err("a begin in the sequence returned a refresh the record could not hold");
        }
        let all: Vec<&Res> = std::iter::once(&x_result).chain(&results).collect();
        floor = floor.max(floor_of(seen.base, &calls, &all));
        let revoked = match calls.iter().any(|call| matches!(call, Call::Revoke)) {
            true => Some(revoked_alone(root, start)?),
            false => None,
        };
        let mut last = None;
        for port in [0, 1] {
            let record = probe(ports, port, &mut seen, &calls, floor)?;
            if at_revoke.is_some_and(|before| !record.kept_or_erased(&before))
                || revoked.is_some_and(|quiet| restores_an_erased_value(&record, &quiet))
            {
                return Err("a failed call changed the values of a revoked record");
            }
            if !keeps_a_possible_pair((x, &x_result), &calls, &results, record) {
                return Err("the record lost the last write around a failed call");
            }
            // 世代は減らないので、この口が読んだ世代は次の口の下限になる。
            floor = floor.max(record.generation);
            last = Some(record);
        }
        let x = (x, &x_result);
        if last.is_some_and(|record| {
            !begins_match_the_generation_passed(x, &calls, &results, seen.base, record)
        }) {
            return Err("a begin returned a refresh that does not fit the generation it was given");
        }
    }
    let observed = if erred {
        None
    } else {
        Some(observe(ports, &mut seen, Some(x_result), results)?)
    };
    if seen.reused {
        return Err("a mark number was reused across overlapping calls");
    }
    let Some((mut history, kept)) = observed else {
        return Ok(true);
    };
    if !kept {
        return Err("a repeated release cleared the current mark after overlapping calls");
    }
    if ops.iter().any(|op| SINGLE.contains(op)) {
        history.coarsen();
    }
    for point in 0..=waited.map_or(calls.len(), |step| step + 1) {
        if matches_one_step(root, start, x, &calls, point, port, &history)? {
            return Ok(true);
        }
    }
    Err("overlapping calls did not behave as atomic steps")
}

fn overlapped<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
    case: &'static str,
    x: Op,
    starts: &[Start],
) -> Outcome {
    let short = sequences(STEPS);
    let all = short
        .iter()
        .filter(|ops| ops.iter().all(|op| OVERLAPPED.contains(op)))
        .cloned()
        .chain(SINGLE.map(|op| vec![op]));
    let mut unpaused = Unpaused {
        case,
        never: 0,
        total: 0,
    };
    for ops in all {
        for &start in starts {
            // 別の口（インスタンスをまたぐ割れ）と、元の口（同じインスタンスの中の割れ）。
            for port in [1, 0] {
                unpaused.total += 1;
                for polls in 1..=PAUSE_POLLS {
                    let paused =
                        one_overlap(cx, start, x, polls, &ops, port).inspect_err(|_| {
                            report_first(format_args!(
                                "{x:?} from {start:?}, {polls} polls, {ops:?} on {port}"
                            ));
                        })?;
                    if !paused {
                        unpaused.never += usize::from(polls == 1);
                        break;
                    }
                }
            }
        }
    }
    cx.unpaused.borrow_mut().push(unpaused);
    Ok(())
}

pub(in super::super) fn overlapping_begin<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    overlapped(
        cx,
        "overlap begin",
        Op::Begin,
        &[Start::Unmarked, Start::Marked],
    )
}

pub(in super::super) fn overlapping_store<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    overlapped(
        cx,
        "overlap store",
        Op::Store,
        &[Start::Unmarked, Start::Marked],
    )
}

pub(in super::super) fn overlapping_release<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    overlapped(cx, "overlap release", Op::Release, &[Start::Marked])
}
