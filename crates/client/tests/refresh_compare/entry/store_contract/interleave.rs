//! 割り込みの総当たり（TASK-325 3/8。OCL-56・AUDB-20）。
//! 操作 X を決まった回数 poll して止め、列 Y を最後まで実行してから X を終える。X が 1 つの原子的な
//! 操作なら、同じ呼び出しを「X を Y のどこか 1 点で止めずに実行する」順で呼んだ結果のどれかと一致する。
//! 比べる相手も同じ口なので、実装の内部は見ない。
//!
//! 列は 5 つの操作を 1〜3 個つないだ全部で、絞らない。解放は、直近に返った印を渡す（返った印が
//! 無ければ何も呼ばない）。開始と保存の世代は、その場で読んだ値を渡し、比べる側にも同じ値を渡す。
//!
//! 同じ口どうしの比較では、止めなくても同じように誤る形が見えない。止めずに順に呼ぶ実行は、比べる側を
//! 含めて全部、型の doc から書いた模型（`model.rs`）にも通す。
//!
//! 一部の欄や lock をプロセス内に持つ作りは、1 つの口だけでは見えない。毎回 `second_instance` の口を
//! 用意し、順の実行は口の割り当てを変え、割り込みは列を元の口と別の口の両方で流し、最後は両方の口から
//! 記録を読む。

use super::super::*;
use super::cases::{NOT_MARKED, NOT_STORED, Outcome, RecordProbe};
use super::model::{Model, Record};

/// X を割り込みの前に poll する回数の最大。これより前に X が終われば、そこで止める。
const INTERLEAVE_POLLS: usize = 8;
const MAX_STEPS: usize = 3;
/// 割り込む側がこの回数の poll で終わらなければ、止まっている側を待っているとみなし、X を先に終える。
const BLOCKED_AFTER: usize = 100;
/// 印の番号を覚える欄。0・1 は準備、2〜4 は Y の各手順、5 は X。
const SLOTS: usize = 6;
const X_SLOT: usize = 5;
const BROKE_THE_MODEL: &str = "a sequential call did not match the contract model";

#[derive(Clone, Copy, Debug)]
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

/// 同じ記録を指す 2 つの口。0 が元の口、1 が `second_instance` の口。
type Ports<'a, S> = [&'a S; 2];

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
    Current(u64),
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

type Placed = Option<(u64, SendMark)>;

/// 止まっている側を待って終わらない呼び出し。
struct Waiting<'a> {
    argument: Placed,
    fut: Pin<Box<dyn Future<Output = Raw> + 'a>>,
}

async fn send<S>(store: &S, base: u64, call: Call, released: Placed) -> Raw
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    match call {
        Call::Begin { observed } => {
            Raw::Begin(store.begin_refresh(&KEY, base + observed).await.ok())
        }
        Call::Store { observed, number } => {
            let tokens = RenewedTokens::new(secret(number + ACCESS_OFFSET), secret(number));
            Raw::Store(
                store
                    .store_renewed(&KEY, base + observed, &tokens)
                    .await
                    .ok(),
            )
        }
        Call::Release { .. } => match released {
            Some((observed, mark)) => Raw::Done(
                store
                    .release_mark(&KEY, base + observed, mark)
                    .await
                    .is_ok(),
            ),
            None => Raw::NoMark,
        },
        Call::Revoke => {
            store.revoke(KEY);
            Raw::Done(true)
        }
        Call::Login => {
            store.login_again(KEY);
            Raw::Done(true)
        }
    }
}

/// 1 回の実行で見たもの。
#[derive(Default)]
struct Seen {
    base: u64,
    slots: [Placed; SLOTS],
    numbers: Vec<SendMark>,
    reused: bool,
    released: Vec<(u64, SendMark)>,
    /// 順の実行でだけ持つ。
    model: Option<Model>,
    broke: bool,
}

impl Seen {
    fn generation<S: SessionLock<u32>>(&self, store: &S) -> Result<u64, &'static str> {
        block_on(store.generation(&KEY))
            .map(|now| now - self.base)
            .map_err(|_| "generation failed")
    }

    fn argument(&self, call: Call) -> Placed {
        match call {
            Call::Release { slot } => slot.and_then(|slot| self.slots[slot]),
            _ => None,
        }
    }

    fn absorb(&mut self, call: Call, argument: Placed, slot: usize, raw: Raw) -> Res {
        match raw {
            Raw::Begin(Some(StoredRefresh::Current { refresh, mark })) => {
                self.reused |= self.numbers.contains(&mark);
                self.numbers.push(mark);
                if let Call::Begin { observed } = call {
                    self.slots[slot] = Some((observed, mark));
                }
                Res::Current(RefreshId::from_secret(&refresh).number())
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

    fn apply<S>(&mut self, ports: Ports<S>, port: usize, call: Call, slot: usize) -> Res
    where
        S: SessionTokenStore<u32> + RecordProbe,
    {
        let argument = self.argument(call);
        let raw = block_on(send(ports[port], self.base, call, argument));
        self.record(ports, port, call, argument, slot, raw)
    }

    /// 割り込む側の呼び出し。止まっている側を待って終わらなければ、待っている呼び出しを返す。
    fn apply_overtaking<'a, S>(
        &mut self,
        ports: Ports<'a, S>,
        port: usize,
        call: Call,
        slot: usize,
    ) -> Result<Res, Waiting<'a>>
    where
        S: SessionTokenStore<u32> + RecordProbe,
    {
        let argument = self.argument(call);
        let mut fut: Pin<Box<dyn Future<Output = Raw> + 'a>> =
            Box::pin(send(ports[port], self.base, call, argument));
        let mut cx = Context::from_waker(Waker::noop());
        let raw = (0..BLOCKED_AFTER).find_map(|_| match fut.as_mut().poll(&mut cx) {
            Poll::Ready(raw) => Some(raw),
            Poll::Pending => None,
        });
        match raw {
            Some(raw) => Ok(self.record(ports, port, call, argument, slot, raw)),
            None => Err(Waiting { argument, fut }),
        }
    }

    /// 結果を取り込み、模型があれば照らす。記録は元の口から読み、呼んだ口の世代の読み取りも比べる。
    fn record<S>(
        &mut self,
        ports: Ports<S>,
        port: usize,
        call: Call,
        argument: Placed,
        slot: usize,
        raw: Raw,
    ) -> Res
    where
        S: SessionTokenStore<u32> + RecordProbe,
    {
        let numbers = self.numbers.len();
        let result = self.absorb(call, argument, slot, raw);
        let base = self.base;
        let read = self.generation(ports[port]);
        if let Some(model) = &mut self.model {
            let (generation, refresh, present) = ports[0].snapshot(KEY);
            let placed = self.numbers.get(numbers).copied();
            let after = Record {
                generation: generation - base,
                refresh,
                present,
            };
            self.broke |= read != Ok(after.generation)
                || !model.accepts(call, argument, &result, placed, after);
        }
        result
    }

    /// 始まりの状態を `port` の呼び出しで作る。
    fn prepare<S>(
        ports: Ports<S>,
        port: usize,
        start: Start,
        checked: bool,
    ) -> Result<Seen, &'static str>
    where
        S: SessionTokenStore<u32> + RecordProbe,
    {
        let mut seen = Seen {
            base: block_on(ports[0].generation(&KEY)).map_err(|_| "generation failed")?,
            ..Seen::default()
        };
        if checked {
            let (_, refresh, present) = ports[0].snapshot(KEY);
            seen.model = Some(Model::new(Record {
                generation: 0,
                refresh,
                present,
            }));
        }
        if matches!(start, Start::Unmarked) {
            return Ok(seen);
        }
        seen.apply(ports, port, Call::Begin { observed: 0 }, 0);
        if seen.slots[0].is_none() {
            return Err(NOT_MARKED);
        }
        let mut again = None;
        match start {
            Start::OldNumber => {
                seen.apply(ports, port, Call::Release { slot: Some(0) }, 0);
                again = Some(0);
            }
            Start::OldGeneration => {
                let call = Call::Store {
                    observed: 0,
                    number: 50,
                };
                if seen.apply(ports, port, call, 0) != Res::Stored {
                    return Err(NOT_STORED);
                }
                again = Some(seen.generation(ports[port])?);
            }
            Start::Revoked => {
                seen.apply(ports, port, Call::Revoke, 0);
            }
            Start::Unmarked | Start::Marked => {}
        }
        if let Some(observed) = again {
            seen.apply(ports, port, Call::Begin { observed }, 1);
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
    /// 世代（始まりとの差）・refresh の番号・記録の有無。
    record: (u64, u64, bool),
    marked: bool,
}

/// 両方の口から記録を読み、済んだ解放をもう一度呼んでも今の印が残ることを見る。
fn observe<S>(
    ports: Ports<S>,
    seen: &mut Seen,
    x: Option<Res>,
    y: Vec<Res>,
) -> Result<(History, bool), &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (generation, refresh, present) = ports[0].snapshot(KEY);
    let begin = |seen: &mut Seen, port: usize| {
        let observed = seen.generation(ports[port])?;
        Ok::<_, &str>(seen.apply(ports, port, Call::Begin { observed }, X_SLOT))
    };
    // 印が無ければ、最初の開始が置く。どちらでも、この後は今の印がある。
    let marked = begin(seen, 0)? == Res::Unresolved;
    begin(seen, 1)?;
    for (observed, mark) in seen.released.clone() {
        for port in ports {
            block_on(port.release_mark(&KEY, seen.base + observed, mark))
                .map_err(|_| "release failed")?;
        }
    }
    let after = begin(seen, 0)?;
    begin(seen, 1)?;
    let history = History {
        x,
        y,
        record: (generation - seen.base, refresh, present),
        marked,
    };
    Ok((history, !present || after == Res::Unresolved))
}

/// X を元の口で `point` 番目の手順の直前（`point` が列の長さなら後）に、止めずに実行する。
/// 列は `port` の口で呼ぶ。
fn in_one_step<S>(
    store: &S,
    start: Start,
    x: Call,
    y: &[Call],
    point: usize,
    port: usize,
) -> Result<History, &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let other = store.second_instance();
    let ports = [store, &other];
    let mut seen = Seen::prepare(ports, 0, start, true)?;
    let mut x_result = None;
    let mut results = Vec::with_capacity(y.len());
    for step in 0..=y.len() {
        if step == point {
            x_result = Some(seen.apply(ports, 0, x, X_SLOT));
        }
        if let Some(&call) = y.get(step) {
            results.push(seen.apply(ports, port, call, 2 + step));
        }
    }
    let (history, _) = observe(ports, &mut seen, x_result, results)?;
    if seen.broke {
        return Err(BROKE_THE_MODEL);
    }
    Ok(history)
}

/// X を元の口で `polls` 回 poll して止め、`ops` を `port` の口で挟む。
fn one_interleaving<S>(
    root: &S,
    start: Start,
    x: Op,
    polls: usize,
    ops: &[Op],
    port: usize,
) -> Result<Ran, &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let store = root.fresh();
    let other = store.second_instance();
    let ports = [&store, &other];
    let mut seen = Seen::prepare(ports, 0, start, false)?;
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
            results.push(seen.apply(ports, port, call, 2 + step));
            continue;
        }
        match seen.apply_overtaking(ports, port, call, 2 + step) {
            Ok(result) => results.push(result),
            Err(waiting) => {
                let raw = block_on(paused.as_mut());
                x_result = Some(seen.absorb(x, argument, X_SLOT, raw));
                waited = Some(step);
                let raw = block_on(waiting.fut);
                results.push(seen.record(ports, port, call, waiting.argument, 2 + step, raw));
            }
        }
    }
    let x_result = match x_result {
        Some(result) => result,
        None => {
            let raw = block_on(paused);
            seen.absorb(x, argument, X_SLOT, raw)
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
        if in_one_step(&root.fresh(), start, x, &calls, point, port)? == history {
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
fn one_sequence<S>(
    root: &S,
    start: Start,
    setup: usize,
    steps: &[(Step, usize)],
) -> Result<(), &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let store = root.fresh();
    let other = store.second_instance();
    let ports = [&store, &other];
    let mut seen = Seen::prepare(ports, setup, start, true)?;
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
        seen.apply(ports, port, call, slot);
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

impl Seen {
    /// 始まりの記録で決まる X の引数。
    fn x_call<S: SessionLock<u32>>(
        &self,
        store: &S,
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
    fn y_call<S: SessionLock<u32>>(
        &self,
        store: &S,
        op: Op,
        step: usize,
    ) -> Result<Call, &'static str> {
        Ok(match op {
            Op::Begin => Call::Begin {
                observed: self.generation(store)?,
            },
            Op::Store => Call::Store {
                observed: self.generation(store)?,
                number: 20 + step as u64,
            },
            Op::Release => Call::Release {
                slot: (0..X_SLOT).rev().find(|&slot| self.slots[slot].is_some()),
            },
            Op::Revoke => Call::Revoke,
            Op::Login => Call::Login,
        })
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

fn every_interleaving<S>(
    root: &S,
    x: Op,
    starts: &[Start],
    steps: usize,
) -> Result<Runs, &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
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
                            eprintln!(
                                "first failure: {x:?} from {start:?}, {polls} polls, {ops:?} on {port}"
                            );
                            return Err(reason);
                        }
                    }
                }
            }
        }
    }
    Ok(runs)
}

fn checked<S>(
    root: &S,
    runs: &mut usize,
    start: Start,
    setup: usize,
    steps: &[(Step, usize)],
) -> Result<(), &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    one_sequence(root, start, setup, steps).inspect_err(|_| {
        eprintln!("first failure: from {start:?}, setup on {setup}, {steps:?}");
    })?;
    *runs += 1;
    Ok(())
}

/// 元の口だけで順に呼ぶ実行の全部（止める操作 × 始まりの状態 × 列 × X を置く位置）。流した数を返す。
pub(super) fn every_sequence<S>(root: &S) -> Result<usize, &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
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
pub(super) fn every_sequence_across_instances<S>(root: &S) -> Result<usize, &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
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

fn paused<S>(root: &S, index: usize, steps: usize) -> Result<Runs, &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (x, starts) = paused_operations()[index];
    every_interleaving(root, x, starts, steps)
}

/// 3 つの操作の総当たりで比べた組の数。
pub(super) fn every_paused_run<S>(root: &S) -> Result<Runs, &'static str>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    (0..3).try_fold(Runs::default(), |sum, index| {
        let runs = paused(root, index, MAX_STEPS)?;
        Ok(Runs {
            overtaken: sum.overtaken + runs.overtaken,
            waited: sum.waited + runs.waited,
        })
    })
}

/// 止めた解放の総当たりを、列の長さを `steps` までにして流す。
pub(super) fn paused_release_up_to<S>(root: &S, steps: usize) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    paused(root, 2, steps).map(drop)
}

pub(super) fn calls_across_instances_match_the_model<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    every_sequence_across_instances(store).map(drop)
}

pub(super) fn sequential_calls_match_the_model<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    every_sequence(store).map(drop)
}

pub(super) fn a_paused_begin_is_one_step<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    paused(store, 0, MAX_STEPS).map(drop)
}

pub(super) fn a_paused_store_is_one_step<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    paused(store, 1, MAX_STEPS).map(drop)
}

pub(super) fn a_paused_release_is_one_step<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    paused_release_up_to(store, MAX_STEPS)
}
