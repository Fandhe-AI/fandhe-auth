//! 割り込みの総当たり（TASK-325。OCL-56・AUDB-20）。
//! 操作 X を決まった回数 poll して止め、列 Y を最後まで実行してから X を終える。X が 1 つの原子的な
//! 操作なら、同じ呼び出しを「X を Y のどこか 1 点で止めずに実行する」順で呼んだ結果のどれかと一致する。
//! `Err` で返った呼び出しは、比べる側で「実行して返り値を捨てる」か「実行しない」のどちらでもよい。
//! 比べる相手も同じ口なので、実装の内部は見ない。
//!
//! 列は 5 つの操作を 1〜3 個つないだ全部で、絞らない。解放は、直近に返った印を渡す（返った印が
//! 無ければ何も呼ばない）。開始と保存の世代は、その場で読んだ値を渡し、比べる側にも同じ値を渡す。
//!
//! 同じ口どうしの比較では、止めなくても同じように誤る形が見えない。止めずに順に呼ぶ実行は、比べる側を
//! 含めて全部、型の doc から書いた模型（`model.rs`）にも通す。
//!
//! 一部の欄や lock をプロセス内に持つ作りは、1 つの口だけでは見えない。毎回 2 つ目の口を
//! 開き、順の実行は口の割り当てを変え、割り込みは列を元の口と別の口の両方で流し、最後は両方の口から
//! 記録を読む。

mod overlap;

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};

use super::cases::{NOT_MARKED, NOT_STORED};
use super::harness::{Cx, ENVIRONMENT, OTHER, Outcome, Port, Records, SLOW, Seen, poll_up_to};
use super::model::Model;
use super::{EnvironmentFailed, KeySlot, SessionTokenStoreEnvironment};

pub(super) use overlap::{
    beside, overlapping_begin, overlapping_release, overlapping_store, pause,
};

use KeySlot::First;

/// X を割り込みの前に poll する回数の最大。これより前に X が終われば、そこで止める。
const INTERLEAVE_POLLS: usize = 8;
const MAX_STEPS: usize = 3;
/// 割り込む側がこの回数の poll で終わらなければ、止まっている側を待っているとみなし、X を先に終える。
const BLOCKED_AFTER: usize = 100;
/// 印の番号を覚える欄。0・1 は準備、2〜4 は Y の各手順、5 は X。
const SLOTS: usize = 6;
/// 止めた呼び出しを終えるまでの poll の上限。
const POLL_LIMIT: usize = 1_000;
const X_SLOT: usize = 5;
const BROKE_THE_MODEL: &str = "a sequential call did not match the contract model";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Begin,
    Store,
    Release,
    Revoke,
    Login,
}

const OPS: [Op; 5] = [Op::Begin, Op::Store, Op::Release, Op::Revoke, Op::Login];

/// X を呼ぶ前の記録の状態。
#[derive(Clone, Copy, Debug)]
enum Start {
    Unmarked,
    Marked,
    /// 解放して置き直した。X の解放は古い番号を渡す。
    OldNumber,
    /// 保存して置き直した。X は古い世代を渡す。
    OldGeneration,
    Revoked,
}

/// 同じ記録を指す 2 つの口。0 が元の口、1 が 2 つ目の口。
type Ports<'a, E> = [&'a Port<'a, E>; 2];

/// 割り込みの 1 組の結果。
enum Ran {
    /// X が止まる前に終わった。
    Finished,
    /// 割り込む側が X を待ったので、X を終えてから待っていた手を終えて比べた。
    Waited,
    /// 止めた X を割り込む側が追い越して、比べた。
    Checked,
}

/// 呼び出しと引数。世代は始まりの記録との差で持つ。
#[derive(Clone, Copy, Debug)]
pub(super) enum Call {
    Begin { observed: u64 },
    Store { observed: u64, number: u64 },
    Release { slot: Option<usize> },
    Revoke,
    Login,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Res {
    Current(Option<u64>),
    Missing,
    Superseded,
    Unresolved,
    Stored,
    Refused,
    Done,
    NoMark,
    Failed,
}

enum Raw {
    Begin(Option<StoredRefresh>),
    Store(Option<StoreRenewed>),
    Done(bool),
    NoMark,
}

/// 環境の操作の失敗は、結果に変えず不合格の理由にする（模型が戻り値を見ない手でも通さない）。
type Sent = Result<Raw, &'static str>;

type Placed = Option<(u64, SendMark)>;

/// 止まっている側を待って終わらない呼び出し。
struct Waiting<'a> {
    argument: Placed,
    fut: Pin<Box<dyn Future<Output = Sent> + 'a>>,
}

async fn send<E: SessionTokenStoreEnvironment>(
    port: &Port<'_, E>,
    base: u64,
    call: Call,
    released: Placed,
) -> Sent {
    let (store, key) = (&port.store, port.key(First));
    let env = port.records.cx.env;
    let at = |observed: u64| base.saturating_add(observed);
    Ok(match call {
        Call::Begin { observed } => Raw::Begin(store.begin_refresh(key, at(observed)).await.ok()),
        Call::Store { observed, number } => {
            let tokens = port.values().renewed(number);
            Raw::Store(store.store_renewed(key, at(observed), &tokens).await.ok())
        }
        Call::Release { .. } => match released {
            Some((observed, mark)) => {
                Raw::Done(store.release_mark(key, at(observed), mark).await.is_ok())
            }
            None => Raw::NoMark,
        },
        Call::Revoke => {
            let revoked = env.revoke(store, key).await;
            revoked.map_err(|EnvironmentFailed| ENVIRONMENT)?;
            Raw::Done(true)
        }
        Call::Login => {
            let tokens = port.values().renewed(OTHER);
            let logged_in = env.login_again(store, key, &tokens).await;
            logged_in.map_err(|EnvironmentFailed| ENVIRONMENT)?;
            Raw::Done(true)
        }
    })
}

/// 1 回の実行で見たもの。
#[derive(Default)]
struct RunObservations {
    base: u64,
    slots: [Placed; SLOTS],
    numbers: Vec<SendMark>,
    reused: bool,
    released: Vec<(u64, SendMark)>,
    /// 開始が返した refresh の番号と印。
    currents: Vec<(Option<u64>, SendMark)>,
    /// 解放に渡した世代と印（`Err` を含む）。
    release_calls: Vec<(u64, SendMark)>,
    /// 順の実行でだけ持つ。
    model: Option<Model>,
    broke: bool,
}

impl RunObservations {
    fn generation<E: SessionTokenStoreEnvironment>(
        &self,
        port: &Port<'_, E>,
    ) -> Result<u64, &'static str> {
        port.since(port.generation(First)?, self.base)
    }

    fn argument(&self, call: Call) -> Placed {
        match call {
            Call::Release { slot } => slot.and_then(|slot| self.slots[slot]),
            _ => None,
        }
    }

    fn absorb<E: SessionTokenStoreEnvironment>(
        &mut self,
        port: &Port<'_, E>,
        call: Call,
        argument: Placed,
        slot: usize,
        raw: Raw,
    ) -> Res {
        self.release_calls.extend(argument);
        match raw {
            Raw::Begin(Some(StoredRefresh::Current { refresh, mark })) => {
                self.reused |= self.numbers.contains(&mark);
                self.numbers.push(mark);
                let number = port.values().number(&refresh);
                self.currents.push((number, mark));
                if let Call::Begin { observed } = call {
                    self.slots[slot] = Some((observed, mark));
                }
                Res::Current(number)
            }
            Raw::Begin(Some(StoredRefresh::Missing)) => Res::Missing,
            Raw::Begin(Some(StoredRefresh::Superseded)) => Res::Superseded,
            Raw::Begin(Some(StoredRefresh::Unresolved)) => Res::Unresolved,
            Raw::Store(Some(StoreRenewed::Stored)) => Res::Stored,
            Raw::Store(Some(StoreRenewed::Superseded)) => Res::Refused,
            Raw::Done(true) => {
                self.released.extend(argument);
                Res::Done
            }
            Raw::NoMark => Res::NoMark,
            _ => Res::Failed,
        }
    }

    fn apply<E: SessionTokenStoreEnvironment>(
        &mut self,
        ports: Ports<'_, E>,
        port: usize,
        call: Call,
        slot: usize,
    ) -> Result<Res, &'static str> {
        let argument = self.argument(call);
        let at = ports[port];
        // 上限を超えた呼び出しは不合格にする。模型は解放などの戻り値を見ないので、結果に変えない。
        let raw = at
            .drive()
            .run(send(at, self.base, call, argument), 1)
            .ok_or(SLOW)??;
        Ok(self.record(ports, port, call, argument, slot, raw))
    }

    /// 割り込む側の呼び出し。止まっている側を待って終わらなければ、待っている呼び出しを返す。
    fn apply_overtaking<'a, E: SessionTokenStoreEnvironment>(
        &mut self,
        ports: Ports<'a, E>,
        port: usize,
        call: Call,
        slot: usize,
    ) -> Result<Result<Res, Waiting<'a>>, &'static str> {
        let argument = self.argument(call);
        let mut fut: Pin<Box<dyn Future<Output = Sent> + 'a>> =
            Box::pin(send(ports[port], self.base, call, argument));
        let mut cx = Context::from_waker(Waker::noop());
        let raw = (0..BLOCKED_AFTER).find_map(|_| match fut.as_mut().poll(&mut cx) {
            Poll::Ready(raw) => Some(raw),
            Poll::Pending => None,
        });
        match raw {
            Some(raw) => Ok(Ok(self.record(ports, port, call, argument, slot, raw?))),
            None => Ok(Err(Waiting { argument, fut })),
        }
    }

    /// 同じ refresh を返した数が、その refresh と一緒に返した印のうち解放に渡した別々の印の数 + 1 を
    /// 超えた。同じ refresh がもう 1 回返るのは、印が解放されるか書き換えられた後だけで、書き換えは
    /// refresh を替えるか記録を無効にするので、契約どおりの実装は超えない。
    fn handed_out_twice(&self) -> bool {
        self.currents.iter().any(|&(number, _)| {
            let same = self.currents.iter().filter(|&&(n, _)| n == number);
            let released = same
                .clone()
                .filter(|&&(_, mark)| self.release_calls.iter().any(|&(_, m)| m == mark))
                .count();
            same.count() > released + 1
        })
    }

    /// 結果を取り込み、模型があれば照らす。記録は元の口から読み、呼んだ口の世代の読み取りも比べる。
    fn record<E: SessionTokenStoreEnvironment>(
        &mut self,
        ports: Ports<'_, E>,
        port: usize,
        call: Call,
        argument: Placed,
        slot: usize,
        raw: Raw,
    ) -> Res {
        let numbers = self.numbers.len();
        let result = self.absorb(ports[port], call, argument, slot, raw);
        let base = self.base;
        let read = self.generation(ports[port]);
        if let Some(model) = &mut self.model {
            let placed = self.numbers.get(numbers).copied();
            let after = since_base(ports[0], base);
            self.broke |= match after {
                Ok(after) => {
                    read != Ok(after.generation)
                        || !model.accepts(call, argument, &result, placed, after)
                }
                Err(_) => true,
            };
        }
        result
    }

    /// 始まりの状態を `port` の呼び出しで作る。
    fn prepare<E: SessionTokenStoreEnvironment>(
        ports: Ports<'_, E>,
        port: usize,
        start: Start,
        checked: bool,
    ) -> Result<RunObservations, &'static str> {
        let mut seen = RunObservations {
            base: ports[0].generation(First)?,
            ..RunObservations::default()
        };
        if checked {
            seen.model = Some(Model::new(since_base(ports[0], seen.base)?));
        }
        if matches!(start, Start::Unmarked) {
            return Ok(seen);
        }
        seen.apply(ports, port, Call::Begin { observed: 0 }, 0)?;
        if seen.slots[0].is_none() {
            return Err(NOT_MARKED);
        }
        let mut again = None;
        match start {
            Start::OldNumber => {
                seen.apply(ports, port, Call::Release { slot: Some(0) }, 0)?;
                again = Some(0);
            }
            Start::OldGeneration => {
                let call = Call::Store {
                    observed: 0,
                    number: 50,
                };
                if seen.apply(ports, port, call, 0)? != Res::Stored {
                    return Err(NOT_STORED);
                }
                again = Some(seen.generation(ports[port])?);
            }
            Start::Revoked => {
                seen.apply(ports, port, Call::Revoke, 0)?;
            }
            Start::Unmarked | Start::Marked => {}
        }
        if let Some(observed) = again {
            seen.apply(ports, port, Call::Begin { observed }, 1)?;
            if seen.slots[1].is_none() {
                return Err(NOT_MARKED);
            }
        }
        Ok(seen)
    }
}

/// 呼び出しの結果と、終わった後の記録。
#[derive(Debug, PartialEq, Eq)]
struct History {
    x: Option<Res>,
    y: Vec<Res>,
    /// 世代は始まりとの差。
    record: Seen,
    marked: bool,
    /// 世代は進んだかだけを比べる。
    coarse: bool,
}

impl History {
    /// 世代は進んだかだけを残す。失効と再ログインが世代を何進めるかは決まっていない。
    fn coarsen(&mut self) {
        self.coarse = true;
        self.record.generation = self.record.generation.min(1);
    }
}

/// `First` の記録を読み、世代を始まりとの差にする。
fn since_base<E: SessionTokenStoreEnvironment>(
    port: &Port<'_, E>,
    base: u64,
) -> Result<Seen, &'static str> {
    let seen = port.snapshot(First)?;
    Ok(Seen {
        generation: port.since(seen.generation, base)?,
        ..seen
    })
}

/// 両方の口から記録を読み、済んだ解放をもう一度呼んでも今の印が残ることを見る。
fn observe<E: SessionTokenStoreEnvironment>(
    ports: Ports<'_, E>,
    seen: &mut RunObservations,
    x: Option<Res>,
    y: Vec<Res>,
) -> Result<(History, bool), &'static str> {
    let record = since_base(ports[0], seen.base)?;
    let begin = |seen: &mut RunObservations, port: usize| {
        let observed = seen.generation(ports[port])?;
        seen.apply(ports, port, Call::Begin { observed }, X_SLOT)
    };
    // 印が無ければ、最初の開始が置く。どちらでも、この後は今の印がある。
    let marked = begin(seen, 0)? == Res::Unresolved;
    begin(seen, 1)?;
    for (observed, mark) in seen.released.clone() {
        for port in ports {
            port.stale_release(First, seen.base.saturating_add(observed), mark)?;
        }
    }
    let after = begin(seen, 0)?;
    begin(seen, 1)?;
    let history = History {
        x,
        y,
        record,
        marked,
        coarse: false,
    };
    Ok((history, !record.present || after == Res::Unresolved))
}

/// `Err` で返った呼び出しを、1 点の実行でどう置くか。`Err` は効きが残ることも残らないこともある。
#[derive(Clone, Copy)]
enum Erred {
    /// 実行するが、返った印を呼び出し側は持たない。
    Applied,
    /// 実行しない。
    Skipped,
}

impl RunObservations {
    /// `erred` があれば、その置き方で呼んで、結果を `Err` にする。
    fn apply_as<E: SessionTokenStoreEnvironment>(
        &mut self,
        ports: Ports<'_, E>,
        port: usize,
        call: Call,
        slot: usize,
        erred: Option<Erred>,
    ) -> Result<Res, &'static str> {
        let Some(erred) = erred else {
            return self.apply(ports, port, call, slot);
        };
        if matches!(erred, Erred::Applied) {
            let (held, released) = (self.slots[slot], self.released.len());
            self.apply(ports, port, call, slot)?;
            self.slots[slot] = held;
            self.released.truncate(released);
        }
        Ok(Res::Failed)
    }
}

/// `history` が `Err` を含むときは、各 `Err` の置き方の全部を試し、どれかと一致するかを返す。
fn matches_one_step<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    start: Start,
    x: Call,
    y: &[Call],
    point: usize,
    port: usize,
    history: &History,
) -> Result<bool, &'static str> {
    let results = history.x.iter().chain(&history.y);
    let erred: Vec<usize> = results
        .enumerate()
        .filter_map(|(at, result)| (*result == Res::Failed).then_some(at))
        .collect();
    for choice in 0..1_u32 << erred.len() {
        // 0 が X、1 からが Y の手順。
        let placed: Vec<_> = (0..=y.len())
            .map(|at| {
                let bit = erred.iter().position(|&e| e == at)?;
                Some(if choice & (1 << bit) == 0 {
                    Erred::Applied
                } else {
                    Erred::Skipped
                })
            })
            .collect();
        let mut got = in_one_step(&root.fresh()?, start, x, y, point, port, &placed)?;
        if history.coarse {
            got.coarsen();
        }
        if got == *history {
            return Ok(true);
        }
    }
    Ok(false)
}

/// X を元の口で `point` 番目の手順の直前（`point` が列の長さなら後）に、止めずに実行する。
/// 列は `port` の口で呼ぶ。
fn in_one_step<E: SessionTokenStoreEnvironment>(
    records: &Records<'_, E>,
    start: Start,
    x: Call,
    y: &[Call],
    point: usize,
    port: usize,
    erred: &[Option<Erred>],
) -> Result<History, &'static str> {
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let mut seen = RunObservations::prepare(ports, 0, start, true)?;
    let mut x_result = None;
    let mut results = Vec::with_capacity(y.len());
    for step in 0..=y.len() {
        if step == point {
            x_result = Some(seen.apply_as(ports, 0, x, X_SLOT, erred[0])?);
        }
        if let Some(&call) = y.get(step) {
            results.push(seen.apply_as(ports, port, call, 2 + step, erred[1 + step])?);
        }
    }
    let (history, _) = observe(ports, &mut seen, x_result, results)?;
    if seen.broke {
        return Err(BROKE_THE_MODEL);
    }
    Ok(history)
}

/// X を元の口で `polls` 回 poll して止め、`ops` を `port` の口で挟む。
fn one_interleaving<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    start: Start,
    x: Op,
    polls: usize,
    ops: &[Op],
    port: usize,
) -> Result<Ran, &'static str> {
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let mut seen = RunObservations::prepare(ports, 0, start, false)?;
    let x = seen.x_call(&store, start, x)?;
    let argument = seen.argument(x);
    let mut paused = std::pin::pin!(send(&store, seen.base, x, argument));
    let mut cx = Context::from_waker(Waker::noop());
    if (0..polls).any(|_| paused.as_mut().poll(&mut cx).is_ready()) {
        return Ok(Ran::Finished);
    }
    let mut calls = Vec::with_capacity(ops.len());
    let mut results = Vec::with_capacity(ops.len());
    let mut x_result = None;
    // X を先に終えた手の位置。それより後の手は X の後なので、X を置けるのはここまで。
    let mut waited = None;
    for (step, op) in ops.iter().enumerate() {
        let call = seen.y_call(ports[port], *op, step)?;
        calls.push(call);
        if x_result.is_some() {
            results.push(seen.apply(ports, port, call, 2 + step)?);
            continue;
        }
        match seen.apply_overtaking(ports, port, call, 2 + step)? {
            Ok(result) => results.push(result),
            Err(waiting) => {
                let raw = poll_up_to(paused.as_mut(), POLL_LIMIT).ok_or(SLOW)??;
                x_result = Some(seen.absorb(&store, x, argument, X_SLOT, raw));
                waited = Some(step);
                let raw = poll_up_to(std::pin::pin!(waiting.fut), POLL_LIMIT).ok_or(SLOW)??;
                results.push(seen.record(ports, port, call, waiting.argument, 2 + step, raw));
            }
        }
    }
    let x_result = match x_result {
        Some(result) => result,
        None => {
            let raw = poll_up_to(paused, POLL_LIMIT).ok_or(SLOW)??;
            seen.absorb(&store, x, argument, X_SLOT, raw)
        }
    };
    let (history, kept) = observe(ports, &mut seen, Some(x_result), results)?;
    if seen.reused {
        return Err("a mark number was reused");
    }
    if !kept {
        return Err("a repeated release cleared the current mark");
    }
    for point in 0..=waited.map_or(calls.len(), |step| step + 1) {
        if matches_one_step(root, start, x, &calls, point, port, &history)? {
            return Ok(waited.map_or(Ran::Checked, |_| Ran::Waited));
        }
    }
    Err("the calls match no single point for the paused call")
}

/// 順の実行の 1 手。
#[derive(Clone, Copy, Debug)]
enum Step {
    /// 始まりの記録で決めた引数の操作（止める操作と同じ呼び出し）。
    Fixed(Op),
    /// 呼ぶ直前に引数を決める操作。
    Now(Op),
}

/// 順に呼んだ結果を模型に通す。`setup` は始まりの状態を作る口、各手はそれぞれの口で呼ぶ。
fn one_sequence<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    start: Start,
    setup: usize,
    steps: &[(Step, usize)],
) -> Result<(), &'static str> {
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let mut seen = RunObservations::prepare(ports, setup, start, true)?;
    let fixed = steps.iter().find_map(|&(step, port)| match step {
        Step::Fixed(op) => Some(seen.x_call(ports[port], start, op)),
        Step::Now(_) => None,
    });
    let fixed = fixed.transpose()?;
    let mut now = 0;
    for &(step, port) in steps {
        let (call, slot) = match step {
            Step::Fixed(_) => (fixed.ok_or("setup: no fixed call")?, X_SLOT),
            Step::Now(op) => {
                now += 1;
                (seen.y_call(ports[port], op, now)?, 1 + now)
            }
        };
        seen.apply(ports, port, call, slot)?;
    }
    observe(ports, &mut seen, None, Vec::new())?;
    if seen.broke {
        return Err(BROKE_THE_MODEL);
    }
    Ok(())
}

/// `ops` の `point` 番目の直前に `x` を置き、口を割り当てた列。
fn placed_at(
    x: Op,
    ops: &[Op],
    point: usize,
    port_of: impl Fn(usize) -> usize,
) -> Vec<(Step, usize)> {
    let mut steps: Vec<Step> = ops.iter().map(|&op| Step::Now(op)).collect();
    steps.insert(point, Step::Fixed(x));
    steps
        .into_iter()
        .enumerate()
        .map(|(index, step)| (step, port_of(index)))
        .collect()
}

impl RunObservations {
    /// 始まりの記録で決まる X の引数。
    fn x_call<E: SessionTokenStoreEnvironment>(
        &self,
        store: &Port<'_, E>,
        start: Start,
        x: Op,
    ) -> Result<Call, &'static str> {
        let observed = match start {
            Start::OldGeneration => 0,
            _ => self.generation(store)?,
        };
        Ok(match x {
            Op::Begin => Call::Begin { observed },
            Op::Store => Call::Store {
                observed,
                number: 10,
            },
            _ => Call::Release { slot: Some(0) },
        })
    }

    /// Y の手順の引数は、呼ぶ直前に決める。
    fn y_call<E: SessionTokenStoreEnvironment>(
        &self,
        store: &Port<'_, E>,
        op: Op,
        step: usize,
    ) -> Result<Call, &'static str> {
        let observed = match op {
            Op::Begin | Op::Store => self.generation(store)?,
            Op::Release | Op::Revoke | Op::Login => 0,
        };
        Ok(self.call_at(op, step, observed))
    }

    /// `observed` を読み済みの世代として、Y の手順の呼び出しを作る。
    fn call_at(&self, op: Op, step: usize, observed: u64) -> Call {
        match op {
            Op::Begin => Call::Begin { observed },
            Op::Store => Call::Store {
                observed,
                number: 20 + step as u64,
            },
            Op::Release => Call::Release {
                slot: (0..X_SLOT).rev().find(|&slot| self.slots[slot].is_some()),
            },
            Op::Revoke => Call::Revoke,
            Op::Login => Call::Login,
        }
    }
}

/// 長さ 1〜`steps` の全部の列。短い列から並べる。
fn sequences(steps: usize) -> Vec<Vec<Op>> {
    let mut all: Vec<Vec<Op>> = vec![Vec::new()];
    let mut from = 0;
    for _ in 0..steps {
        let until = all.len();
        for index in from..until {
            for op in OPS {
                let mut next = all[index].clone();
                next.push(op);
                all.push(next);
            }
        }
        from = until;
    }
    all.split_off(1)
}

/// 止める操作と、その始まりの状態。
fn paused_operations() -> [(Op, &'static [Start]); 3] {
    use Start::{Marked, OldGeneration, OldNumber, Revoked, Unmarked};
    [
        (Op::Begin, &[Unmarked, Marked, Revoked]),
        (Op::Store, &[Unmarked, Marked, OldGeneration, Revoked]),
        (Op::Release, &[Marked, OldNumber, OldGeneration, Revoked]),
    ]
}

/// 挟めて照らした実行の数を返す。割り込む側の口は、元の口と別の口の両方。
/// 総当たりで比べた組の数。
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Runs {
    pub(super) overtaken: usize,
    /// 割り込む側が X を待ち、X を先に終えてから比べた組。
    pub(super) waited: usize,
}

fn every_interleaving<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    x: Op,
    starts: &[Start],
    steps: usize,
) -> Result<Runs, &'static str> {
    let all = sequences(steps);
    let mut runs = Runs::default();
    for port in [0, 1] {
        for &start in starts {
            for ops in &all {
                for polls in 1..=INTERLEAVE_POLLS {
                    match one_interleaving(root, start, x, polls, ops, port) {
                        Ok(Ran::Checked) => runs.overtaken += 1,
                        Ok(Ran::Waited) => runs.waited += 1,
                        Ok(Ran::Finished) => break,
                        Err(reason) => {
                            report_first(format_args!(
                                "{x:?} from {start:?}, {polls} polls, {ops:?} on {port}"
                            ));
                            return Err(reason);
                        }
                    }
                }
            }
        }
    }
    Ok(runs)
}

/// 落ちた組の手順を標準エラーに出す（操作の名前と順だけで、値を含まない）。
pub(super) fn report_first(at: std::fmt::Arguments<'_>) {
    eprintln!("first failure: {at}");
}

fn checked<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    runs: &mut usize,
    start: Start,
    setup: usize,
    steps: &[(Step, usize)],
) -> Result<(), &'static str> {
    one_sequence(root, start, setup, steps).inspect_err(|_| {
        report_first(format_args!("from {start:?}, setup on {setup}, {steps:?}"));
    })?;
    *runs += 1;
    Ok(())
}

/// 元の口だけで順に呼ぶ実行の全部（止める操作 × 始まりの状態 × 列 × X を置く位置）。流した数を返す。
pub(super) fn every_sequence<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
) -> Result<usize, &'static str> {
    let all = sequences(MAX_STEPS);
    let mut runs = 0;
    for (x, starts) in paused_operations() {
        for &start in starts {
            for ops in &all {
                for point in 0..=ops.len() {
                    let steps = placed_at(x, ops, point, |_| 0);
                    checked(root, &mut runs, start, 0, &steps)?;
                }
            }
        }
    }
    Ok(runs)
}

/// 2 つの口にまたがる順の実行。流した数を返す。
///
/// - 列の各手（5 操作 × 2 口）を 1〜3 個つないだ全部を、5 つの始まりの状態から流す。始まりを作る口は
///   2 手以下で両方、3 手は元の口（実行時間のため）。
/// - 始まりで引数を決めた操作（古い世代・古い番号）は、列が 1 手なら口の割り当ての全部、2 手なら
///   「その操作だけ別の口」「交互」「始まりだけ別の口」で流す。
pub(super) fn every_sequence_across_instances<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
) -> Result<usize, &'static str> {
    use Start::{Marked, OldGeneration, OldNumber, Revoked, Unmarked};
    let mut runs = 0;
    let symbols: Vec<(Op, usize)> = OPS.iter().flat_map(|&op| [(op, 0), (op, 1)]).collect();
    let mut lists: Vec<Vec<(Step, usize)>> = vec![Vec::new()];
    let mut from = 0;
    for _ in 0..MAX_STEPS {
        let until = lists.len();
        for index in from..until {
            for &(op, port) in &symbols {
                let mut next = lists[index].clone();
                next.push((Step::Now(op), port));
                lists.push(next);
            }
        }
        from = until;
    }
    for start in [Unmarked, Marked, OldNumber, OldGeneration, Revoked] {
        for steps in &lists[1..] {
            checked(root, &mut runs, start, 0, steps)?;
            if steps.len() < MAX_STEPS {
                checked(root, &mut runs, start, 1, steps)?;
            }
        }
    }
    let short = sequences(2);
    for (x, starts) in paused_operations() {
        for &start in starts {
            for ops in &short {
                for point in 0..=ops.len() {
                    if ops.len() == 1 {
                        for bits in 0..8 {
                            let steps = placed_at(x, ops, point, |index| bits >> index & 1);
                            checked(root, &mut runs, start, bits >> 2, &steps)?;
                        }
                        continue;
                    }
                    let only = placed_at(x, ops, point, |index| usize::from(index == point));
                    checked(root, &mut runs, start, 0, &only)?;
                    let alternate = placed_at(x, ops, point, |index| (index + 1) % 2);
                    checked(root, &mut runs, start, 0, &alternate)?;
                    let setup = placed_at(x, ops, point, |_| 0);
                    checked(root, &mut runs, start, 1, &setup)?;
                }
            }
        }
    }
    Ok(runs)
}

fn paused<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    index: usize,
    steps: usize,
) -> Result<Runs, &'static str> {
    let (x, starts) = paused_operations()[index];
    every_interleaving(root, x, starts, steps)
}

/// 3 つの操作の総当たりで比べた組の数。
#[cfg(test)]
pub(super) fn every_paused_run<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
) -> Result<Runs, &'static str> {
    (0..3).try_fold(Runs::default(), |sum, index| {
        let runs = paused(root, index, MAX_STEPS)?;
        Ok(Runs {
            overtaken: sum.overtaken + runs.overtaken,
            waited: sum.waited + runs.waited,
        })
    })
}

/// 止めた解放の総当たりを、列の長さを `steps` までにして流す。
pub(super) fn paused_release_up_to<E: SessionTokenStoreEnvironment>(
    root: &Cx<'_, E>,
    steps: usize,
) -> Outcome {
    Ok(paused(root, 2, steps).map(drop)?)
}

pub(super) fn calls_across_instances_match_the_model<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    Ok(every_sequence_across_instances(cx).map(drop)?)
}

pub(super) fn sequential_calls_match_the_model<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    Ok(every_sequence(cx).map(drop)?)
}

pub(super) fn a_paused_begin_is_one_step<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    Ok(paused(cx, 0, MAX_STEPS).map(drop)?)
}

pub(super) fn a_paused_store_is_one_step<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    Ok(paused(cx, 1, MAX_STEPS).map(drop)?)
}

pub(super) fn a_paused_release_is_one_step<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
) -> Outcome {
    paused_release_up_to(cx, MAX_STEPS)
}
