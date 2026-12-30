//! ログアウトの保存の口（`SessionLogoutStore`）を、開始・保存・解放・失効・再ログインと重ねて見るケース
//! （TASK-325。OCL-56・AUDB-20。#8248。名前は仮称）。流す入口は [`crate::suite::session_logout_store`]。
//!
//! 期待は `session_logout` の型の doc と、そこが継ぐ `SessionTokenStore`・`SessionLock` の doc の条件だけ。
//! 重ねるケースは、操作 X を 1〜8 回の poll で止めて列 Y を流し、「X を Y のどこか 1 点で止めずに実行する」
//! 順の結果との一致で決める。`Err` を返した呼び出しを含む組は順の結果と照らさず、後の記録だけを見る
//! （`Err` の後の遅れた書き込みは、ここでは見ない）。

use std::future::Future;
use std::pin::Pin;

use fandhe_auth_client::refresh_coalesce::session_logout::SessionLogoutStore;
use fandhe_auth_client::refresh_coalesce::session_refresh::{
    SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::cases::NOT_MARKED;
use super::harness::{
    Case, Cx, ENVIRONMENT, FIRST, HELD_TIMES, NOT_ACQUIRED, OTHER, Outcome, Port, SLOW, Seen,
    Unpaused, ensure,
};
use super::interleave::{beside, pause, report_first};
use super::{EnvironmentFailed, KeySlot, SessionTokenStoreEnvironment};

use KeySlot::{Absent, First, Second};

/// ログアウトの契約ケースを流すための環境。[`SessionTokenStoreEnvironment`] の条件に加えて、口が
/// [`SessionLogoutStore`] を実装する。試験の依存でだけ実装し、本番の型に実装しない。
pub trait SessionLogoutStoreEnvironment: SessionTokenStoreEnvironment {
    /// `key` の記録に、今の記録に効く送信前の印が残っているかを読む。排他を取らずに読む。
    ///
    /// 失効した記録の印は口の戻り値からは見えないので、保存先を直接読む。印に世代などを持たせて
    /// 効かなくする作りは、効かない印を「無い」と返す。記録が無ければ偽。
    fn mark_remains(
        &self,
        store: &Self::Store,
        key: &Self::Key,
    ) -> impl Future<Output = Result<bool, EnvironmentFailed>>;
}

const LOGOUT_FAILED: &str = "a logout failed";
const UNKNOWN_LOGOUT: &str = "a logout returned a refresh that the case never wrote";
const NOT_STORED_VALUE: &str = "a logout did not return the stored refresh";
const NOT_REVOKED: &str = "a logout did not revoke the record";
const NOT_ADVANCED: &str = "a logout did not advance the generation";
const MARK_LEFT: &str = "a logout left the send mark";
const HELD: &str = "a logout did not complete while the exclusion was held";
const NOT_ATOMIC: &str = "overlapping calls with a logout did not behave as atomic steps";
const REUSED: &str = "a mark number was reused across overlapping calls";
const BACKWARDS: &str = "a generation went backwards around a failed call";
const CAME_BACK: &str = "a logged out record came back after a failed call";
const HALF: &str = "a record was revoked without advancing the generation around a failed call";
const HALF_MARK: &str = "a revoked record kept the send mark after a failed call";
const IMPOSSIBLE: &str = "a logout or the record held a refresh it could not hold";
const RETRY: &str = "a logout after a failed call did not return the stored refresh";

/// ログアウトの口の契約ケース。
pub(crate) fn logout_cases<E>() -> [(&'static str, Case<E>); 12]
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    [
        ("logout returns refresh", returns_the_stored_refresh),
        ("logout with mark", clears_the_mark),
        ("logout sees the newest refresh", sees_the_newest_refresh),
        ("repeated logout", repeated_logout),
        ("logout after revocation", after_a_revocation),
        ("logout absent key", an_absent_key),
        ("logout per key", is_per_key),
        ("logout while held", ignores_the_exclusion),
        ("overlap logout", overlapping_logout),
        ("overlap begin with logout", overlapping_begin),
        ("overlap store with logout", overlapping_store),
        ("overlap release with logout", overlapping_release),
    ]
}

/// ログアウトを 1 回呼び、返った refresh を番号にする。
fn logout<E>(port: &Port<'_, E>, slot: KeySlot) -> Result<Option<u64>, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let returned = port
        .drive()
        .run(port.store.revoke_session(port.key(slot)), 1)
        .ok_or(SLOW)?
        .map_err(|_| LOGOUT_FAILED)?;
    returned
        .map(|value| port.values().number(&value).ok_or(UNKNOWN_LOGOUT))
        .transpose()
}

fn mark_remains<E: SessionLogoutStoreEnvironment>(
    port: &Port<'_, E>,
    slot: KeySlot,
) -> Result<bool, &'static str> {
    let cx = port.records.cx;
    cx.call(cx.env.mark_remains(&port.store, port.key(slot)))
}

/// 失効した記録は、どの世代でも開始も保存も受けず、呼んでも変わらない。
fn stays_revoked<E: SessionTokenStoreEnvironment>(port: &Port<'_, E>, old: u64) -> Outcome {
    let revoked = port.snapshot(First)?;
    for observed in [old, revoked.generation] {
        ensure(
            matches!(port.begin(First, observed)?, StoredRefresh::Missing),
            "a begin after a logout was not missing",
        )?;
        ensure(
            port.save(First, observed, 10)? == StoreRenewed::Superseded,
            "a store after a logout was accepted",
        )?;
    }
    ensure(
        port.snapshot(First)? == revoked,
        "a call after a logout changed the record",
    )
}

fn returns_the_stored_refresh<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let base = store.generation(First)?;
    ensure(logout(&store, First)? == Some(FIRST), NOT_STORED_VALUE)?;
    let record = store.snapshot(First)?;
    ensure(!record.present, NOT_REVOKED)?;
    ensure(record.generation > base, NOT_ADVANCED)?;
    ensure(
        other.generation(First)? == record.generation,
        "another instance did not see the generation of a logout",
    )?;
    stays_revoked(&other, base)
}

fn clears_the_mark<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let base = store.generation(First)?;
    store.mark(First, base, NOT_MARKED)?;
    ensure(
        mark_remains(&other, First)?,
        "setup: the environment did not report a placed mark",
    )?;
    ensure(
        logout(&other, First)? == Some(FIRST),
        "a logout of a marked record did not return the stored refresh",
    )?;
    ensure(!mark_remains(&store, First)?, MARK_LEFT)?;
    let record = store.snapshot(First)?;
    ensure(!record.present, NOT_REVOKED)?;
    ensure(record.generation > base, NOT_ADVANCED)?;
    stays_revoked(&store, base)
}

/// 別の口が保存・解放・再ログインした後のログアウトは、その時点の refresh を返す。
fn sees_the_newest_refresh<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let base = store.generation(First)?;
    store.snapshot(First)?;
    other.mark(First, base, NOT_MARKED)?;
    other.stored(First, base, 10)?;
    let now = other.generation(First)?;
    let placed = other.mark(First, now, NOT_MARKED)?;
    other.release(First, now, placed)?;
    // 次の送信の途中（印がある）。
    other.mark(First, now, NOT_MARKED)?;
    ensure(
        logout(&store, First)? == Some(10),
        "a logout did not return the refresh stored by another instance",
    )?;
    let revoked = store.snapshot(First)?;
    ensure(!revoked.present, NOT_REVOKED)?;
    ensure(revoked.generation > now, NOT_ADVANCED)?;
    other.login_again(First)?;
    let again = other.generation(First)?;
    ensure(
        logout(&store, First)? == Some(OTHER),
        "a logout after a new login did not return the new refresh",
    )?;
    let record = store.snapshot(First)?;
    ensure(!record.present, NOT_REVOKED)?;
    ensure(record.generation > again, NOT_ADVANCED)
}

/// 失効済みの記録へのログアウト。返すのは残っていた値か無しで、記録は戻らない。
fn logs_out_the_revoked<E>(store: &Port<'_, E>, other: &Port<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let before = store.snapshot(First)?;
    let returned = logout(other, First)?;
    ensure(
        returned.is_none() || returned == before.refresh,
        "a logout of a revoked record returned a refresh it did not hold",
    )?;
    let after = store.snapshot(First)?;
    ensure(!after.present, "a logout made a revoked record valid")?;
    ensure(
        after.generation >= before.generation,
        "a logout of a revoked record took the generation back",
    )?;
    ensure(
        after.kept_or_erased(&before)
            && (after.refresh == before.refresh || after.generation > before.generation),
        "a logout of a revoked record rewrote its values",
    )?;
    stays_revoked(store, before.generation)
}

fn repeated_logout<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    ensure(logout(&store, First)? == Some(FIRST), NOT_STORED_VALUE)?;
    logs_out_the_revoked(&store, &other)?;
    logs_out_the_revoked(&store, &store)
}

fn after_a_revocation<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    store.revoke(First)?;
    logs_out_the_revoked(&store, &other)
}

fn an_absent_key<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    ensure(
        logout(&store, Absent)?.is_none(),
        "a logout of a key never written returned a refresh",
    )?;
    ensure(
        matches!(store.begin(Absent, 0)?, StoredRefresh::Missing),
        "a logout created a record",
    )?;
    ensure(
        store.save(Absent, 0, 10)? == StoreRenewed::Superseded,
        "a store was accepted after a logout of a key never written",
    )?;
    let after = store.snapshot(Absent)?;
    ensure(
        !after.present && after.refresh.is_none() && after.access.is_none(),
        "a logout wrote to a key never written",
    )
}

fn is_per_key<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let other = store.generation(Second)?;
    store.stored(Second, other, 20)?;
    store.mark(First, base, NOT_MARKED)?;
    let before = store.snapshot(First)?;
    ensure(
        logout(&store, Second)? == Some(20),
        "a logout did not return the refresh of its own key",
    )?;
    ensure(
        store.snapshot(First)? == before && mark_remains(&store, First)?,
        "a logout changed the record of another key",
    )?;
    ensure(!store.snapshot(Second)?.present, NOT_REVOKED)?;
    ensure(
        logout(&store, First)? == Some(FIRST),
        "a logout of one key took the refresh of another",
    )
}

/// 排他の保持者（別の口と同じ口）を待たずにログアウトでき、保持者の後の保存は成立しない。
fn ignores_the_exclusion<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    for own in [false, true] {
        let records = cx.fresh()?;
        let store = records.open()?;
        let other = records.open()?;
        // 応答が遅いだけの口を、待つ口と取り違えないように先に確かめる。
        other.generation(Second)?;
        let (guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
        store.mark(First, held, NOT_MARKED)?;
        let port = if own { &store } else { &other };
        let returned = port
            .drive()
            .run(port.store.revoke_session(port.key(First)), HELD_TIMES)
            .ok_or(HELD)?
            .map_err(|_| "a logout failed while the exclusion was held")?;
        ensure(
            returned.is_some_and(|value| port.values().number(&value) == Some(FIRST)),
            "a logout while held did not return the stored refresh",
        )?;
        ensure(
            store.save(First, held, 10)? == StoreRenewed::Superseded,
            "the holder stored after a logout",
        )?;
        drop(guard);
        ensure(!store.snapshot(First)?.present, NOT_REVOKED)?;
    }
    Ok(())
}

// ここから重ねるケース。

/// X を止めるまでの poll の回数の最大。
const PAUSE_POLLS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Begin,
    Store,
    Release,
    Logout,
    Login,
    Revoke,
}

/// 2 手までつなぐ操作。失効（環境の操作）は 1 手だけで重ねる。
const CHAINED: [Op; 5] = [Op::Begin, Op::Store, Op::Release, Op::Logout, Op::Login];

/// 呼び出し。`observed` は始まりの世代との差、`number` は保存する番号。
#[derive(Clone, Copy, Debug)]
struct Call {
    op: Op,
    observed: u64,
    number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Res {
    Current(Option<u64>),
    Missing,
    Superseded,
    Unresolved,
    Stored,
    Refused,
    Done,
    NoMark,
    LoggedOut(Option<u64>),
    Failed,
}

/// 呼び出しの結果と、開始が置いた印。
type Sent = Result<(Res, Option<SendMark>), &'static str>;

/// 解放に渡す世代と印。
type Placed = Option<(u64, SendMark)>;

async fn perform<E>(port: &Port<'_, E>, base: u64, call: Call, placed: Placed) -> Sent
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let (store, key) = (&port.store, port.key(First));
    let env = port.records.cx.env;
    let observed = base.saturating_add(call.observed);
    let mut mark_placed = None;
    let result = match call.op {
        Op::Begin => match store.begin_refresh(key, observed).await {
            Ok(StoredRefresh::Current { refresh, mark }) => {
                mark_placed = Some(mark);
                Res::Current(port.values().number(&refresh))
            }
            Ok(StoredRefresh::Missing) => Res::Missing,
            Ok(StoredRefresh::Superseded) => Res::Superseded,
            Ok(StoredRefresh::Unresolved) => Res::Unresolved,
            _ => Res::Failed,
        },
        Op::Store => {
            let tokens = port.values().renewed(call.number);
            match store.store_renewed(key, observed, &tokens).await {
                Ok(StoreRenewed::Stored) => Res::Stored,
                Ok(StoreRenewed::Superseded) => Res::Refused,
                _ => Res::Failed,
            }
        }
        Op::Release => match placed {
            Some((at, mark)) => {
                let at = base.saturating_add(at);
                match store.release_mark(key, at, mark).await {
                    Ok(()) => Res::Done,
                    Err(_) => Res::Failed,
                }
            }
            None => Res::NoMark,
        },
        Op::Logout => match store.revoke_session(key).await {
            Ok(Some(value)) => {
                Res::LoggedOut(Some(port.values().number(&value).ok_or(UNKNOWN_LOGOUT)?))
            }
            Ok(None) => Res::LoggedOut(None),
            Err(_) => Res::Failed,
        },
        Op::Revoke => {
            let revoked = env.revoke(store, key).await;
            revoked.map_err(|EnvironmentFailed| ENVIRONMENT)?;
            Res::Done
        }
        Op::Login => {
            let tokens = port.values().renewed(OTHER);
            let logged_in = env.login_again(store, key, &tokens).await;
            logged_in.map_err(|EnvironmentFailed| ENVIRONMENT)?;
            Res::Done
        }
    };
    Ok((result, mark_placed))
}

/// 1 回の実行で持ち回る値。
struct Run {
    base: u64,
    /// 準備と列の開始が返した印と、そのとき渡した世代。列の解放は直近のものを渡す。
    marks: Vec<(u64, SendMark)>,
    /// 止める操作が返した印。列の解放には渡さない（止めている間は受け取っていない）。
    x_mark: Option<SendMark>,
}

impl Run {
    /// 始まりの記録。`marked` なら、元の口で印を置く（更新の途中）。
    fn prepare<E: SessionTokenStoreEnvironment>(
        port: &Port<'_, E>,
        marked: bool,
    ) -> Result<Run, &'static str> {
        let base = port.generation(First)?;
        let mut marks = Vec::new();
        if marked {
            marks.push((0, port.mark(First, base, NOT_MARKED)?));
        }
        Ok(Run {
            base,
            marks,
            x_mark: None,
        })
    }

    fn take(&mut self, call: Call, sent: (Res, Option<SendMark>)) -> Res {
        let (result, mark) = sent;
        self.marks.extend(mark.map(|mark| (call.observed, mark)));
        result
    }

    fn apply<E>(&mut self, port: &Port<'_, E>, call: Call) -> Result<Res, &'static str>
    where
        E: SessionLogoutStoreEnvironment,
        E::Store: SessionLogoutStore<E::Key>,
    {
        let placed = self.marks.last().copied();
        let sent = port
            .drive()
            .run(perform(port, self.base, call, placed), 1)
            .ok_or(SLOW)??;
        Ok(self.take(call, sent))
    }

    /// 止める操作を呼び、結果を取り込む。
    fn take_x(&mut self, sent: (Res, Option<SendMark>)) -> Res {
        let (result, mark) = sent;
        self.x_mark = mark;
        result
    }

    fn apply_x<E>(&mut self, port: &Port<'_, E>, call: Call) -> Result<Res, &'static str>
    where
        E: SessionLogoutStoreEnvironment,
        E::Store: SessionLogoutStore<E::Key>,
    {
        let placed = self.marks.last().copied();
        let sent = port
            .drive()
            .run(perform(port, self.base, call, placed), 1)
            .ok_or(SLOW)??;
        Ok(self.take_x(sent))
    }

    fn reused(&self) -> bool {
        let all: Vec<SendMark> = self
            .marks
            .iter()
            .map(|&(_, mark)| mark)
            .chain(self.x_mark)
            .collect();
        all.iter()
            .enumerate()
            .any(|(at, mark)| all[at + 1..].contains(mark))
    }
}

/// 呼び出しの結果と、終わった後の記録。
#[derive(Debug, PartialEq, Eq)]
struct History {
    x: Res,
    y: Vec<Res>,
    /// 世代は進んだかだけを持つ（ログアウト・失効・再ログインが何進めるかは決まっていない）。
    record: Seen,
    marked: bool,
    next: Res,
    /// 最後に呼び直したログアウトが返した番号。
    recall: Option<u64>,
}

fn history<E>(
    ports: [&Port<'_, E>; 2],
    run: &mut Run,
    x: Res,
    y: Vec<Res>,
) -> Result<History, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let [store, other] = ports;
    let mut record = store.snapshot(First)?;
    record.generation = store.since(record.generation, run.base)?;
    let observed = record.generation;
    record.generation = observed.min(1);
    let marked = mark_remains(store, First)?;
    let call = Call {
        op: Op::Begin,
        observed,
        number: 0,
    };
    let next = run.apply(store, call)?;
    let recall = logout(other, First)?;
    Ok(History {
        x,
        y,
        record,
        marked,
        next,
        recall,
    })
}

/// X を元の口で `point` 番目の手順の直前（`point` が列の長さなら後）に、止めずに実行する。
fn in_order<E>(
    root: &Cx<'_, E>,
    marked: bool,
    x: Call,
    y: &[Call],
    point: usize,
    port: usize,
) -> Result<History, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let mut run = Run::prepare(&store, marked)?;
    let mut x_result = Res::Failed;
    let mut results = Vec::with_capacity(y.len());
    for step in 0..=y.len() {
        if step == point {
            x_result = run.apply_x(&store, x)?;
        }
        if let Some(&call) = y.get(step) {
            results.push(run.apply(ports[port], call)?);
        }
    }
    history(ports, &mut run, x_result, results)
}

/// `Err` を返した呼び出しを含む組の後の記録。効いたかどうかは問わず、半端な効きと値の食い違いを見る。
/// `floor` は実行の間に読んだ最大の世代。
fn after_a_failure<E>(
    ports: [&Port<'_, E>; 2],
    base: u64,
    calls: &[(Call, Res)],
    floor: u64,
) -> Result<(), &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let [store, other] = ports;
    let mut floor = floor;
    for port in ports {
        let read = port.generation(First)?;
        let record = port.snapshot(First)?;
        if read < floor || record.generation < read {
            return Err(BACKWARDS);
        }
        floor = record.generation;
    }
    let record = store.snapshot(First)?;
    let logged_in = calls.iter().any(|(call, _)| call.op == Op::Login);
    let revoked = calls.iter().any(|(call, result)| {
        matches!(result, Res::LoggedOut(_)) || call.op == Op::Revoke && *result == Res::Done
    });
    if revoked && !logged_in && record.present {
        return Err(CAME_BACK);
    }
    if !record.present && record.generation == base {
        return Err(HALF);
    }
    if !record.present && mark_remains(store, First)? {
        return Err(HALF_MARK);
    }
    let mut possible = vec![FIRST];
    for (call, result) in calls {
        match call.op {
            Op::Store if matches!(result, Res::Stored | Res::Failed) => possible.push(call.number),
            Op::Login => possible.push(OTHER),
            _ => {}
        }
    }
    let could = |number: Option<u64>| number.is_none_or(|n| possible.contains(&n));
    if !could(record.refresh) {
        return Err(IMPOSSIBLE);
    }
    for (_, result) in calls {
        let Res::LoggedOut(Some(number)) = *result else {
            continue;
        };
        // 再ログインが無ければ、失効した記録に残る値は失効の直前の値のまま。
        let differs = !logged_in && record.refresh.is_some_and(|kept| kept != number);
        if !could(Some(number)) || differs {
            return Err(IMPOSSIBLE);
        }
    }
    let retried = logout(other, First)?;
    let fits = if record.present {
        retried == record.refresh
    } else {
        retried.is_none() || retried == record.refresh
    };
    if !fits {
        return Err(RETRY);
    }
    if store.snapshot(First)?.present {
        return Err(NOT_REVOKED);
    }
    Ok(())
}

/// 1 組を流す。X が `polls` 回より前に終われば偽。`port` は列 Y の口。
fn one_overlap<E>(
    root: &Cx<'_, E>,
    marked: bool,
    x: Op,
    polls: usize,
    ops: &[Op],
    port: usize,
) -> Result<bool, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let drive = root.drive;
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let at = ports[port];
    let mut run = Run::prepare(&store, marked)?;
    let x = Call {
        op: x,
        observed: 0,
        number: 10,
    };
    let base = run.base;
    let held = run.marks.last().copied();
    let mut paused: Pin<Box<dyn Future<Output = Sent> + '_>> =
        Box::pin(perform(&store, base, x, held));
    if pause(drive, paused.as_mut(), polls).is_some() {
        return Ok(false);
    }
    let mut x_sent = None;
    let mut waited = None;
    let mut calls = Vec::with_capacity(ops.len());
    let mut results = Vec::with_capacity(ops.len());
    let mut floor = base;
    for (step, &op) in ops.iter().enumerate() {
        let finished = x_sent.is_some();
        let observed = if matches!(op, Op::Begin | Op::Store) {
            let read = at.store.generation(at.key(First));
            let read = beside(drive, paused.as_mut(), &mut x_sent, read)?;
            let read = read.map_err(|_| "generation failed")?;
            floor = floor.max(read);
            at.since(read, base)?
        } else {
            0
        };
        let call = Call {
            op,
            observed,
            number: 20 + step as u64,
        };
        let placed = run.marks.last().copied();
        let sent = perform(at, base, call, placed);
        let sent = beside(drive, paused.as_mut(), &mut x_sent, sent)??;
        results.push(run.take(call, sent));
        calls.push(call);
        // 書き込みうる操作が進めた分は、止めた X を終える前に読んでおく。
        if !matches!(op, Op::Begin | Op::Release) {
            let read = at.store.generation(at.key(First));
            let read = beside(drive, paused.as_mut(), &mut x_sent, read)?;
            floor = floor.max(read.map_err(|_| "generation failed")?);
        }
        if !finished && x_sent.is_some() {
            waited = Some(step);
        }
    }
    let sent = match x_sent {
        Some(sent) => sent,
        None => drive.run(paused, 1).ok_or(SLOW)?,
    };
    let x_result = run.take_x(sent?);
    if run.reused() {
        return Err(REUSED);
    }
    if x_result == Res::Failed || results.contains(&Res::Failed) {
        let all: Vec<_> = std::iter::once((x, x_result))
            .chain(calls.into_iter().zip(results))
            .collect();
        after_a_failure(ports, base, &all, floor)?;
        return Ok(true);
    }
    let seen = history(ports, &mut run, x_result, results)?;
    if run.reused() {
        return Err(REUSED);
    }
    for point in 0..=waited.map_or(calls.len(), |step| step + 1) {
        if in_order(root, marked, x, &calls, point, port)? == seen {
            return Ok(true);
        }
    }
    Err(NOT_ATOMIC)
}

/// 止める操作 `x` に重ねる列。X がログアウトでなければ、ログアウトを含む列だけ。
fn sequences(x: Op) -> Vec<Vec<Op>> {
    let mut all: Vec<Vec<Op>> = CHAINED.iter().map(|&op| vec![op]).collect();
    for first in CHAINED {
        all.extend(CHAINED.iter().map(|&second| vec![first, second]));
    }
    if x == Op::Logout {
        all.push(vec![Op::Revoke]);
    } else {
        all.retain(|ops| ops.contains(&Op::Logout));
    }
    all
}

fn overlapped<E>(cx: &Cx<'_, E>, case: &'static str, x: Op, starts: &[bool]) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let mut unpaused = Unpaused {
        case,
        never: 0,
        total: 0,
    };
    for ops in sequences(x) {
        for &marked in starts {
            // 別の口と元の口。
            for port in [1, 0] {
                unpaused.total += 1;
                for polls in 1..=PAUSE_POLLS {
                    let paused =
                        one_overlap(cx, marked, x, polls, &ops, port).inspect_err(|_| {
                            report_first(format_args!(
                                "{x:?} marked={marked}, {polls} polls, {ops:?} on {port}"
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

fn overlapping_logout<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    overlapped(cx, "overlap logout", Op::Logout, &[false, true])
}

fn overlapping_begin<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    overlapped(cx, "overlap begin with logout", Op::Begin, &[false, true])
}

fn overlapping_store<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    overlapped(cx, "overlap store with logout", Op::Store, &[false, true])
}

fn overlapping_release<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    overlapped(cx, "overlap release with logout", Op::Release, &[true])
}
