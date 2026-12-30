//! 2 つのプロセスから同じ記録に契約ケースを流す例（TASK-325。OCL-56・AUDB-20・LIB-12。#8265）。
//!
//! - 保存先の役は 1 つ。2 つのプロセスの形では補助プロセス（この試験の実行ファイルを起動し直したもの）に
//!   置き、1 つのプロセスの形（対照）では親の中に置く。公開 API と std だけ。
//! - 「同じプロセスの口」は親で動き、保存先へ依頼を送る。「補助プロセスの口」は呼び出しごと補助へ送る。
//! - プロセスの中の状態（lock の表・世代の写し）はプロセスごとに 1 つで、同じプロセスの口は共有する。
//!   そこだけで守る壊れた形は、1 つのプロセスの形では合格し、2 つのプロセスの形では落ちる。
//! - 遅れた確定の 5 件では、保存に失敗した口のプロセスが、欠陥の分岐を通した後の書き込みを止めて持ち、
//!   そのまま保存先へ送る。この 5 件では、写しの形は 1 つのプロセスの形でも落ちる。
//! - 親は依頼を 1 件ずつ送って応答を待つので、保存先で操作は重ならない。合格は確定の根拠にしない（ACPT-7）。
//!   設計の理由と限界は `docs/records/t325-store-processes.md`。

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use fandhe_auth_client::refresh_coalesce::session_logout::SessionLogoutStore;
use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;
use fandhe_auth_db_tests::contract::session_token_store::{
    EnvironmentFailed, KeySlot, LateCommit, LateOperation, SessionLateCommitEnvironment,
    SessionLogoutStoreEnvironment, SessionTokenStoreEnvironment, StoredRecord, Task, TimePassage,
};
use fandhe_auth_db_tests::suite::{
    SessionTokenStoreReport, Verdict, session_late_commit_store_report,
    session_logout_store_report, session_token_store_report,
};
use fandhe_auth_secret::SecretString;

/// 契約ケースの応答 1 回の上限。
const LIMIT: Duration = Duration::from_millis(500);
/// 補助プロセスの応答・起動・終了を待つ上限。超えたら止めて、以後の依頼は全て失敗にする。
const HELPER_LIMIT: Duration = Duration::from_secs(10);
/// 補助プロセスとして動く印（値は運ばない）。
const ROLE: &str = "FANDHE_T325_HELPER_PROCESS";
/// 補助の標準出力で、試験の実行器が先に書く行と依頼の応答を分ける印。
const MAGIC: &[u8] = b"\0t325-helper\0";
/// 1 件の依頼・応答の上限（合成値は短い）。
const FRAME_LIMIT: usize = 4096;

/// わざと入れる欠陥。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flaw {
    None,
    /// 排他をプロセスの中の lock の表だけで守る。
    ExclusionInProcess,
    /// 世代と失効（有効かどうか）を、プロセスの中の写しで判定する。
    CopyInProcess,
    /// 保存を「読んで確かめる」と「条件なしで書く」の 2 回の依頼に分け、プロセスの中の lock で囲む。
    StoreSplitUnderLocalLock,
    /// ログアウトを「refresh を読む」と「失効させる」の 2 回の依頼に分け、同じ lock で囲む。
    LogoutSplitUnderLocalLock,
    /// 更新の開始を「確かめる」と「条件なしで印を置く」の 2 回の依頼に分け、同じ lock で囲む。
    BeginSplitUnderLocalLock,
    /// 印の解放を「確かめる」と「条件なしで消す」の 2 回の依頼に分け、同じ lock で囲む。
    ReleaseSplitUnderLocalLock,
    /// 止めた保存を、世代を確かめない文に変えて通す。
    LateSaveUnconditional,
    /// 補助プロセスが、起動の直後に終わる。
    HelperExits,
}

const FLAWS: [Flaw; 9] = [
    Flaw::None,
    Flaw::ExclusionInProcess,
    Flaw::CopyInProcess,
    Flaw::StoreSplitUnderLocalLock,
    Flaw::LogoutSplitUnderLocalLock,
    Flaw::BeginSplitUnderLocalLock,
    Flaw::ReleaseSplitUnderLocalLock,
    Flaw::LateSaveUnconditional,
    Flaw::HelperExits,
];

impl Flaw {
    /// 原子的な操作を、プロセスの中の lock で囲んだ 2 回の依頼に分ける形。
    fn splits_under_local_lock(self) -> bool {
        matches!(
            self,
            Flaw::StoreSplitUnderLocalLock
                | Flaw::LogoutSplitUnderLocalLock
                | Flaw::BeginSplitUnderLocalLock
                | Flaw::ReleaseSplitUnderLocalLock
        )
    }
}

/// 依頼の種類。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Init,
    Generation,
    TryLock,
    Unlock,
    Begin,
    Release,
    Save,
    Logout,
    Login,
    Revoke,
    PassTime,
    Read,
    MarkRemains,
    /// 確かめずに印を置く（割れた開始の 2 回目だけが使う）。
    PlaceMark,
    /// 番号も世代も見ずに印を消す（割れた解放の 2 回目だけが使う）。
    ClearMark,
    /// この key の次の保存を、送らずに止めて失敗にする。
    FailNext,
    /// この key の止めた書き込みを通す。
    CommitHeld,
}

const OPS: [Op; 17] = [
    Op::Init,
    Op::Generation,
    Op::TryLock,
    Op::Unlock,
    Op::Begin,
    Op::Release,
    Op::Save,
    Op::Logout,
    Op::Login,
    Op::Revoke,
    Op::PassTime,
    Op::Read,
    Op::MarkRemains,
    Op::PlaceMark,
    Op::ClearMark,
    Op::FailNext,
    Op::CommitHeld,
];

/// 応答の種類。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Done,
    Busy,
    Missing,
    Superseded,
    Unresolved,
    /// 保存に失敗した（口は `Err` を返す。補助プロセスは続く）。
    Failed,
}

const STATUSES: [Status; 6] = [
    Status::Done,
    Status::Busy,
    Status::Missing,
    Status::Superseded,
    Status::Unresolved,
    Status::Failed,
];

/// 依頼と応答の形。値は秘密値の型で持ち、`Debug` を実装しない（通信の中身を出さない）。
#[derive(Default)]
struct Message {
    /// 依頼は [`Op`]、応答は [`Status`] の番号。
    code: u8,
    /// 依頼を補助プロセスの口の処理に通す。偽は保存先への原子的な操作。
    through_process: bool,
    key: u64,
    /// 依頼では `observed`（保存先に確かめさせないときは `None`）、応答では今の世代。
    generation: Option<u64>,
    /// 送信の印の番号。番号は 1 から振るので、`Read` の応答の 0 は印なし。
    mark: u64,
    present: bool,
    access: Option<SecretString>,
    refresh: Option<SecretString>,
}

/// 保存先に届かない。内容を持たない。
struct StoreFailure;

impl Message {
    fn request(op: Op, key: u64) -> Message {
        Message {
            code: op as u8,
            key,
            ..Message::default()
        }
    }

    fn reply(status: Status) -> Message {
        Message {
            code: status as u8,
            ..Message::default()
        }
    }

    fn op(&self) -> Result<Op, StoreFailure> {
        OPS.get(usize::from(self.code)).copied().ok_or(StoreFailure)
    }

    fn status(&self) -> Result<Status, StoreFailure> {
        STATUSES
            .get(usize::from(self.code))
            .copied()
            .ok_or(StoreFailure)
    }

    /// 長さを前に付けて書く。値の取り出しは、相手のプロセスへ送る直前のここだけ。
    fn send(&self, out: &mut impl Write) -> std::io::Result<()> {
        let mut body = vec![
            self.code,
            u8::from(self.through_process),
            u8::from(self.present),
            u8::from(self.generation.is_some()),
        ];
        for number in [self.key, self.generation.unwrap_or(0), self.mark] {
            body.extend(number.to_le_bytes());
        }
        for value in [&self.access, &self.refresh] {
            let Some(value) = value else {
                body.push(0);
                continue;
            };
            let bytes = value.expose().as_bytes();
            body.push(1);
            body.extend(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
            body.extend(bytes);
        }
        let length = u32::try_from(body.len()).unwrap_or(u32::MAX);
        // 1 回の書き込みで送る（分けると相手が 2 回起きる）。
        let mut frame = length.to_le_bytes().to_vec();
        frame.extend(body);
        out.write_all(&frame)?;
        out.flush()
    }

    /// 1 件読む。入力の終わりと壊れた形は `None`。
    fn receive(input: &mut impl Read) -> Option<Message> {
        let mut length = [0; 4];
        input.read_exact(&mut length).ok()?;
        let length = usize::try_from(u32::from_le_bytes(length)).ok()?;
        if length > FRAME_LIMIT {
            return None;
        }
        let mut body = vec![0; length];
        input.read_exact(&mut body).ok()?;
        let mut rest = body.as_slice();
        let [code, through, present, has_generation] = take(&mut rest)?;
        let key = u64::from_le_bytes(take(&mut rest)?);
        let generation = u64::from_le_bytes(take(&mut rest)?);
        let mark = u64::from_le_bytes(take(&mut rest)?);
        let mut values = [None, None];
        for value in &mut values {
            if take::<1>(&mut rest)? == [1] {
                let length = usize::try_from(u32::from_le_bytes(take(&mut rest)?)).ok()?;
                let (bytes, after) = rest.split_at_checked(length)?;
                rest = after;
                *value = Some(SecretString::new(std::str::from_utf8(bytes).ok()?));
            }
        }
        let [access, refresh] = values;
        Some(Message {
            code,
            through_process: through == 1,
            key,
            generation: (has_generation == 1).then_some(generation),
            mark,
            present: present == 1,
            access,
            refresh,
        })
    }
}

fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*head)
}

#[derive(Default)]
struct Row {
    generation: u64,
    /// `refresh` は、ログアウトが失効させた行だけが期限まで持つ（`D-2026-12-30-3` の (3)(a)）。
    refresh: Option<SecretString>,
    access: Option<SecretString>,
    present: bool,
    mark: Option<u64>,
    /// 振った印の番号の数。解けた番号も使い直さない。
    marks: u64,
    expired: bool,
}

/// 正しい保存先の役。依頼 1 件が 1 つの原子的な操作に当たる。
#[derive(Default)]
struct Store {
    rows: HashMap<u64, Row>,
    held: HashSet<u64>,
}

impl Store {
    fn apply(&mut self, request: Message) -> Result<Message, StoreFailure> {
        let op = request.op()?;
        let mut reply = Message::reply(Status::Done);
        match op {
            Op::Init | Op::FailNext | Op::CommitHeld => return Err(StoreFailure),
            Op::TryLock if !self.held.insert(request.key) => {
                return Ok(Message::reply(Status::Busy));
            }
            Op::Unlock => {
                self.held.remove(&request.key);
                return Ok(reply);
            }
            Op::PassTime => {
                for row in self.rows.values_mut().filter(|row| !row.present) {
                    row.expired = true;
                }
                return Ok(reply);
            }
            _ => {}
        }
        let observed = request.generation;
        let row = self.rows.entry(request.key).or_default();
        match op {
            Op::Begin => {
                if row.refresh.is_none() || (observed.is_some() && !row.present) {
                    reply = Message::reply(Status::Missing);
                } else if observed.is_some_and(|observed| row.generation != observed) {
                    reply = Message::reply(Status::Superseded);
                } else if row.mark.is_some() {
                    reply = Message::reply(Status::Unresolved);
                } else {
                    row.marks += 1;
                    row.mark = Some(row.marks);
                    reply.mark = row.marks;
                    reply.refresh = row.refresh.clone();
                }
            }
            Op::Release => {
                if observed.is_none_or(|observed| row.generation == observed)
                    && row.mark == Some(request.mark)
                {
                    row.mark = None;
                }
            }
            Op::Save => {
                if observed.is_some_and(|observed| !row.present || row.generation != observed) {
                    reply = Message::reply(Status::Superseded);
                } else {
                    row.access = request.access;
                    row.refresh = request.refresh;
                    row.generation += 1;
                    row.mark = None;
                }
            }
            Op::Login => {
                row.access = request.access;
                row.refresh = request.refresh;
                row.generation += 1;
                row.mark = None;
                row.present = true;
                row.expired = false;
            }
            Op::Revoke => {
                row.refresh = None;
                row.access = None;
                row.present = false;
                row.generation += 1;
                row.mark = None;
            }
            Op::Logout => {
                if row.expired {
                    row.refresh = None;
                }
                row.present = false;
                row.generation += 1;
                row.mark = None;
                row.access = None;
                reply.refresh = row.refresh.clone();
            }
            Op::Read => {
                reply.access = row.access.clone();
                reply.refresh = row.refresh.clone();
                reply.present = row.present;
                reply.mark = row.mark.unwrap_or(0);
            }
            Op::MarkRemains => reply.present = row.mark.is_some(),
            Op::PlaceMark => {
                row.marks += 1;
                row.mark = Some(row.marks);
                reply.mark = row.marks;
            }
            Op::ClearMark => row.mark = None,
            Op::Generation | Op::TryLock => {}
            Op::Init | Op::Unlock | Op::PassTime | Op::FailNext | Op::CommitHeld => {
                return Err(StoreFailure);
            }
        }
        reply.generation = Some(row.generation);
        Ok(reply)
    }
}

/// 保存先の手前の原子的な操作の送り先。
type Send<'a> = dyn FnMut(Message) -> Result<Message, StoreFailure> + 'a;

/// 1 つのプロセスの中の、口の処理と状態。親と補助が同じコードを別々の状態で動かす。
struct Process {
    flaw: Flaw,
    held: HashSet<u64>,
    /// （世代, 有効か）の写し。自分のプロセスの書き込みでだけ直る。
    copies: HashMap<u64, (u64, bool)>,
    /// このプロセスで書き込み中の key（割れた形だけが使う）。
    writing: HashSet<u64>,
    /// 次の保存を失敗させる key。
    failing: HashSet<u64>,
    /// 失敗を返して止めた保存の依頼。
    stopped: HashMap<u64, Message>,
}

impl Process {
    fn new(flaw: Flaw) -> Self {
        Process {
            flaw,
            held: HashSet::new(),
            copies: HashMap::new(),
            writing: HashSet::new(),
            failing: HashSet::new(),
            stopped: HashMap::new(),
        }
    }

    fn run(&mut self, request: Message, store: &mut Send<'_>) -> Result<Message, StoreFailure> {
        let (op, key) = (request.op()?, request.key);
        match op {
            Op::FailNext => {
                self.failing.insert(key);
                Ok(Message::reply(Status::Done))
            }
            // 止めた書き込みは、欠陥の分岐を通し直さず、保存先へそのまま送る（確かめの後に届く）。
            Op::CommitHeld => match self.stopped.remove(&key) {
                Some(mut held) => {
                    if self.flaw == Flaw::LateSaveUnconditional {
                        held.generation = None;
                    }
                    store(held)?;
                    Ok(Message::reply(Status::Done))
                }
                None => Ok(Message::reply(Status::Missing)),
            },
            _ => self.forward_or_hold(key, request, store),
        }
    }

    /// 失敗させる key の保存は、欠陥の分岐を通した後、保存先へ渡す直前で止める。
    fn forward_or_hold(
        &mut self,
        key: u64,
        request: Message,
        store: &mut Send<'_>,
    ) -> Result<Message, StoreFailure> {
        let mut failing = std::mem::take(&mut self.failing);
        let mut stopped = std::mem::take(&mut self.stopped);
        let reply = self.forward(request, &mut |request| {
            if request.op()? == Op::Save && failing.remove(&key) {
                stopped.insert(key, request);
                return Ok(Message::reply(Status::Failed));
            }
            store(request)
        });
        (self.failing, self.stopped) = (failing, stopped);
        reply
    }

    fn forward(&mut self, request: Message, store: &mut Send<'_>) -> Result<Message, StoreFailure> {
        match self.flaw {
            // 割れた操作は親の口だけで分ける（補助は 1 件ずつ処理し、間に何も入らない）。
            Flaw::None
            | Flaw::StoreSplitUnderLocalLock
            | Flaw::LogoutSplitUnderLocalLock
            | Flaw::BeginSplitUnderLocalLock
            | Flaw::ReleaseSplitUnderLocalLock
            | Flaw::LateSaveUnconditional
            | Flaw::HelperExits => store(request),
            Flaw::ExclusionInProcess => self.with_local_lock(request, store),
            Flaw::CopyInProcess => self.with_copy(request, store),
        }
    }

    fn with_local_lock(
        &mut self,
        request: Message,
        store: &mut Send<'_>,
    ) -> Result<Message, StoreFailure> {
        match request.op()? {
            Op::TryLock => {
                if self.held.contains(&request.key) {
                    return Ok(Message::reply(Status::Busy));
                }
                let reply = store(Message::request(Op::Generation, request.key))?;
                self.held.insert(request.key);
                Ok(reply)
            }
            Op::Unlock => {
                self.held.remove(&request.key);
                Ok(Message::reply(Status::Done))
            }
            _ => store(request),
        }
    }

    fn with_copy(
        &mut self,
        mut request: Message,
        store: &mut Send<'_>,
    ) -> Result<Message, StoreFailure> {
        let (op, key) = (request.op()?, request.key);
        match op {
            Op::Generation | Op::TryLock => {
                let generation = self.copy(key, store)?.0;
                let mut reply = store(request)?;
                reply.generation = Some(generation);
                Ok(reply)
            }
            Op::Begin | Op::Release | Op::Save => {
                let (generation, present) = self.copy(key, store)?;
                let stale = request.generation != Some(generation);
                if op == Op::Release && (stale || !present) {
                    return Ok(Message::reply(Status::Done));
                }
                if !present {
                    return Ok(Message::reply(if op == Op::Begin {
                        Status::Missing
                    } else {
                        Status::Superseded
                    }));
                }
                if stale {
                    return Ok(Message::reply(Status::Superseded));
                }
                // 保存先には世代と有効を確かめさせない（欠陥）。
                request.generation = None;
                let reply = store(request)?;
                // 失敗した保存の後は写しを直さない（書き込みが後で届くことを、口は知らない）。
                if op == Op::Save && reply.status()? != Status::Failed {
                    self.reload(key, store)?;
                }
                Ok(reply)
            }
            Op::Login | Op::Revoke | Op::Logout => {
                let reply = store(request)?;
                self.reload(key, store)?;
                Ok(reply)
            }
            Op::Init
            | Op::Unlock
            | Op::PassTime
            | Op::Read
            | Op::MarkRemains
            | Op::PlaceMark
            | Op::ClearMark
            | Op::FailNext
            | Op::CommitHeld => store(request),
        }
    }

    fn copy(&mut self, key: u64, store: &mut Send<'_>) -> Result<(u64, bool), StoreFailure> {
        match self.copies.get(&key) {
            Some(copy) => Ok(*copy),
            None => self.reload(key, store),
        }
    }

    fn reload(&mut self, key: u64, store: &mut Send<'_>) -> Result<(u64, bool), StoreFailure> {
        let reply = store(Message::request(Op::Read, key))?;
        let copy = (reply.generation.ok_or(StoreFailure)?, reply.present);
        self.copies.insert(key, copy);
        Ok(copy)
    }
}

/// 補助プロセスの本体。試験ではなく起動し直すときの入口で、[`ROLE`] が無ければ何もしない。
///
/// 依頼を 1 件ずつ処理し、標準入力が閉じたら終わる（親が落ちても残らない）。
#[test]
#[ignore = "entry point of the helper process, not a test"]
fn helper_process() {
    if std::env::var_os(ROLE).is_none() {
        return;
    }
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    if output.write_all(MAGIC).is_err() {
        return;
    }
    let Some(flaw) = Message::receive(&mut input)
        .and_then(|init| FLAWS.get(usize::try_from(init.key).ok()?).copied())
    else {
        return;
    };
    if flaw == Flaw::HelperExits || Message::reply(Status::Done).send(&mut output).is_err() {
        return;
    }
    let mut store = Store::default();
    let mut process = Process::new(flaw);
    while let Some(request) = Message::receive(&mut input) {
        let reply = if request.through_process {
            process.run(request, &mut |request| store.apply(request))
        } else {
            store.apply(request)
        };
        let Ok(reply) = reply else { return };
        if reply.send(&mut output).is_err() {
            return;
        }
    }
}

/// 親から見た補助プロセス。依頼と応答は常に 1 件ずつ。
struct Helper {
    child: Child,
    /// `None` は、切れた後。
    input: Option<ChildStdin>,
    replies: Receiver<Message>,
    /// 補助プロセスの口の処理に通した依頼の数。
    through_process: usize,
}

impl Helper {
    fn spawn(flaw: Flaw) -> Helper {
        let program = std::env::current_exe().expect("the test executable path");
        let mut child = Command::new(program)
            .args(["--exact", "helper_process", "--ignored", "--nocapture"])
            .env(ROLE, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the helper process");
        let input = child.stdin.take();
        let mut output = child.stdout.take().expect("the helper output");
        let (sender, replies) = channel();
        std::thread::spawn(move || {
            let mut matched = 0;
            let mut byte = [0];
            while matched < MAGIC.len() {
                if output.read_exact(&mut byte).is_err() {
                    return;
                }
                matched = if byte[0] == MAGIC[matched] {
                    matched + 1
                } else {
                    usize::from(byte[0] == MAGIC[0])
                };
            }
            let mut output = std::io::BufReader::new(output);
            while let Some(reply) = Message::receive(&mut output) {
                if sender.send(reply).is_err() {
                    return;
                }
            }
            // 残りを読み捨てて、実行器の後の行で補助が書き込みに失敗しないようにする。
            let _ = std::io::copy(&mut output, &mut std::io::sink());
        });
        let mut helper = Helper {
            child,
            input,
            replies,
            through_process: 0,
        };
        let mut init = Message::request(Op::Init, 0);
        init.key = FLAWS.iter().position(|f| *f == flaw).expect("listed") as u64;
        let started = helper.exchange(init).is_ok();
        assert!(
            started || flaw == Flaw::HelperExits,
            "the helper process did not start"
        );
        helper
    }

    fn exchange(&mut self, request: Message) -> Result<Message, StoreFailure> {
        let input = self.input.as_mut().ok_or(StoreFailure)?;
        self.through_process += usize::from(request.through_process);
        if request.send(input).is_ok()
            && let Ok(reply) = self.replies.recv_timeout(HELPER_LIMIT)
        {
            return Ok(reply);
        }
        // 切れた後は待たずに失敗にする（ケースの数だけ上限を待たない）。
        self.input = None;
        let _ = self.child.kill();
        Err(StoreFailure)
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        // 標準入力を閉じると補助は終わる。上限で終わらなければ止める。
        self.input = None;
        let deadline = Instant::now() + HELPER_LIMIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.replies.recv_timeout(left) {
                Ok(_) => {}
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    break;
                }
            }
        }
        let _ = self.child.wait();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 親から見た保存先。
enum Link {
    /// 親の中の保存先（1 つのプロセスの形）。
    InProcess(Store),
    /// 補助プロセスの中の保存先。
    Helper(Helper),
}

impl Link {
    fn exchange(&mut self, request: Message) -> Result<Message, StoreFailure> {
        match self {
            Link::InProcess(store) => store.apply(request),
            Link::Helper(helper) => helper.exchange(request),
        }
    }
}

/// 親のプロセスが持つもの。
struct Shared {
    link: Mutex<Link>,
    process: Mutex<Process>,
}

/// 保存の口。`remote` は補助プロセスの口。
#[derive(Clone)]
struct Port {
    shared: Arc<Shared>,
    remote: bool,
}

impl Port {
    fn call(&self, mut request: Message) -> Result<Message, StoreFailure> {
        if self.remote {
            request.through_process = true;
            return lock(&self.shared.link).exchange(request);
        }
        lock(&self.shared.process).run(request, &mut |request| {
            lock(&self.shared.link).exchange(request)
        })
    }

    /// 最初の poll は待ちを返す（重ねるケースが、依頼と依頼の間で止められるようにする）。
    async fn send(&self, request: Message) -> Result<Message, StoreFailure> {
        yield_once().await;
        self.call(request)
    }

    /// 割れた形だけが使う、親のプロセスの中の書き込みの lock。親の口の書き込みと環境の
    /// 書き換えが取るので、同じプロセスの中では 2 回の依頼の間に割り込めない。
    async fn writing(&self, key: u64) -> Option<Writing> {
        if self.remote {
            return None;
        }
        loop {
            {
                let mut process = lock(&self.shared.process);
                if !process.flaw.splits_under_local_lock() {
                    return None;
                }
                if process.writing.insert(key) {
                    break;
                }
            }
            yield_once().await;
        }
        Some(Writing {
            shared: self.shared.clone(),
            key,
        })
    }

    fn flaw(&self) -> Flaw {
        lock(&self.shared.process).flaw
    }

    /// 欠陥の形の保存。読んで確かめてから、条件なしで書く。
    async fn split_save(
        &self,
        key: u64,
        observed: u64,
        mut request: Message,
    ) -> Result<Message, StoreFailure> {
        let row = self.send(Message::request(Op::Read, key)).await?;
        if !row.present || row.generation != Some(observed) {
            return Ok(Message::reply(Status::Superseded));
        }
        request.generation = None;
        self.send(request).await
    }

    /// 欠陥の形の開始。保存先の `Begin` と同じ順で確かめてから、条件なしで印を置く。
    async fn split_begin(&self, key: u64, observed: u64) -> Result<Message, StoreFailure> {
        let row = self.send(Message::request(Op::Read, key)).await?;
        if row.refresh.is_none() || !row.present {
            return Ok(Message::reply(Status::Missing));
        }
        if row.generation != Some(observed) {
            return Ok(Message::reply(Status::Superseded));
        }
        if row.mark != 0 {
            return Ok(Message::reply(Status::Unresolved));
        }
        let mut reply = self.send(Message::request(Op::PlaceMark, key)).await?;
        // 欠陥は、印を置く前に読んだ refresh を返す。
        reply.refresh = row.refresh;
        Ok(reply)
    }

    /// 欠陥の形の解放。世代と番号を確かめてから、条件なしで消す。
    async fn split_release(
        &self,
        key: u64,
        observed: u64,
        mark: u64,
    ) -> Result<Message, StoreFailure> {
        let row = self.send(Message::request(Op::Read, key)).await?;
        if row.generation == Some(observed) && row.mark == mark {
            return self.send(Message::request(Op::ClearMark, key)).await;
        }
        Ok(Message::reply(Status::Done))
    }
}

async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            return Poll::Ready(());
        }
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// 親のプロセスの中の書き込みの lock。
struct Writing {
    shared: Arc<Shared>,
    key: u64,
}

impl Drop for Writing {
    fn drop(&mut self) {
        lock(&self.shared.process).writing.remove(&self.key);
    }
}

struct Guard {
    port: Port,
    key: u64,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.port.call(Message::request(Op::Unlock, self.key));
    }
}

impl SessionLock<u64> for Port {
    type Guard = Guard;
    type Error = StoreFailure;

    async fn generation(&self, key: &u64) -> Result<u64, StoreFailure> {
        let reply = self.send(Message::request(Op::Generation, *key)).await?;
        reply.generation.ok_or(StoreFailure)
    }

    /// 取れるまで取り直す（保存先は待たせないので、後の依頼を止めない）。
    async fn acquire(&self, key: &u64) -> Result<(Guard, u64), StoreFailure> {
        loop {
            let reply = self.send(Message::request(Op::TryLock, *key)).await?;
            if reply.status()? == Status::Done {
                let guard = Guard {
                    port: self.clone(),
                    key: *key,
                };
                return Ok((guard, reply.generation.ok_or(StoreFailure)?));
            }
        }
    }
}

impl SessionTokenStore<u64> for Port {
    async fn begin_refresh(&self, key: &u64, observed: u64) -> Result<StoredRefresh, StoreFailure> {
        let writing = self.writing(*key).await;
        let reply = if writing.is_some() && self.flaw() == Flaw::BeginSplitUnderLocalLock {
            self.split_begin(*key, observed).await?
        } else {
            let mut request = Message::request(Op::Begin, *key);
            request.generation = Some(observed);
            self.send(request).await?
        };
        Ok(match reply.status()? {
            Status::Done => StoredRefresh::Current {
                mark: SendMark::new(reply.mark),
                refresh: reply.refresh.ok_or(StoreFailure)?,
            },
            Status::Missing => StoredRefresh::Missing,
            Status::Superseded => StoredRefresh::Superseded,
            Status::Unresolved => StoredRefresh::Unresolved,
            Status::Busy | Status::Failed => return Err(StoreFailure),
        })
    }

    async fn release_mark(
        &self,
        key: &u64,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), StoreFailure> {
        let writing = self.writing(*key).await;
        if writing.is_some() && self.flaw() == Flaw::ReleaseSplitUnderLocalLock {
            return self
                .split_release(*key, observed, mark.number())
                .await
                .map(drop);
        }
        let mut request = Message::request(Op::Release, *key);
        request.generation = Some(observed);
        request.mark = mark.number();
        self.send(request).await.map(drop)
    }

    async fn store_renewed(
        &self,
        key: &u64,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, StoreFailure> {
        let mut request = Message::request(Op::Save, *key);
        request.generation = Some(observed);
        request.access = Some(tokens.access_token().clone());
        request.refresh = Some(tokens.refresh_token().clone());
        let writing = self.writing(*key).await;
        let reply = if writing.is_some() && self.flaw() == Flaw::StoreSplitUnderLocalLock {
            self.split_save(*key, observed, request).await?
        } else {
            self.send(request).await?
        };
        Ok(match reply.status()? {
            Status::Done => StoreRenewed::Stored,
            Status::Superseded => StoreRenewed::Superseded,
            Status::Busy | Status::Missing | Status::Unresolved | Status::Failed => {
                return Err(StoreFailure);
            }
        })
    }
}

impl SessionLogoutStore<u64> for Port {
    async fn revoke_session(&self, key: &u64) -> Result<Option<SecretString>, StoreFailure> {
        let writing = self.writing(*key).await;
        if writing.is_some() && self.flaw() == Flaw::LogoutSplitUnderLocalLock {
            // 欠陥の形。先に読んだ値を返す。期限の後は失効の側が返さないので、そのときは返さない。
            let read = self.send(Message::request(Op::Read, *key)).await?.refresh;
            let taken = self.send(Message::request(Op::Logout, *key)).await?.refresh;
            return Ok(taken.and(read));
        }
        let reply = self.send(Message::request(Op::Logout, *key)).await?;
        Ok(reply.refresh)
    }
}

/// 口と保存先の置き方。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Processes {
    /// 口も保存先も親の中（同じプロセスの 2 つの口）。補助プロセスを起動しない。
    One,
    /// 呼ぶたびに、親の口と補助プロセスの口を交互に返す。
    Two,
    /// `Two` と同じで、補助プロセスの口から数え始める（1 つ目の口の側を入れ替える）。
    TwoReversed,
}

struct Environment {
    shared: Arc<Shared>,
    processes: Processes,
    opened: AtomicUsize,
    next_key: AtomicU64,
    /// 止めた書き込みを通した回数（親の口, 補助プロセスの口）。
    committed: [AtomicUsize; 2],
}

fn environment(flaw: Flaw, processes: Processes) -> Environment {
    Environment {
        shared: Arc::new(Shared {
            link: Mutex::new(match processes {
                Processes::One => Link::InProcess(Store::default()),
                Processes::Two | Processes::TwoReversed => Link::Helper(Helper::spawn(flaw)),
            }),
            process: Mutex::new(Process::new(flaw)),
        }),
        processes,
        opened: AtomicUsize::new(usize::from(processes == Processes::TwoReversed)),
        next_key: AtomicU64::new(0),
        committed: [AtomicUsize::new(0), AtomicUsize::new(0)],
    }
}

impl Environment {
    /// 補助プロセスの口の処理を通った依頼の数。
    fn through_helper(&self) -> usize {
        match &*lock(&self.shared.link) {
            Link::InProcess(_) => 0,
            Link::Helper(helper) => helper.through_process,
        }
    }
}

fn failed(_: StoreFailure) -> EnvironmentFailed {
    EnvironmentFailed
}

impl SessionTokenStoreEnvironment for Environment {
    type Key = u64;
    /// この組の最初の key。続く 2 つが 2 件目と、書かない key。
    type Records = u64;
    type Store = Port;

    async fn new_records(
        &self,
        first: &RenewedTokens,
        second: &RenewedTokens,
    ) -> Result<u64, EnvironmentFailed> {
        let base = self.next_key.fetch_add(3, Ordering::Relaxed);
        // 口の交互の数えには入れない。
        let port = Port {
            shared: self.shared.clone(),
            remote: false,
        };
        for (key, tokens) in [(base, first), (base + 1, second)] {
            self.login_again(&port, &key, tokens).await?;
        }
        Ok(base)
    }

    fn key(&self, base: &u64, slot: KeySlot) -> u64 {
        match slot {
            KeySlot::First => *base,
            KeySlot::Second => base + 1,
            KeySlot::Absent => base + 2,
        }
    }

    async fn open(&self, _: &u64) -> Result<Port, EnvironmentFailed> {
        let opened = self.opened.fetch_add(1, Ordering::Relaxed);
        Ok(Port {
            shared: self.shared.clone(),
            remote: self.processes != Processes::One && !opened.is_multiple_of(2),
        })
    }

    async fn revoke(&self, store: &Port, key: &u64) -> Result<(), EnvironmentFailed> {
        let _writing = store.writing(*key).await;
        let request = Message::request(Op::Revoke, *key);
        store.call(request).map(drop).map_err(failed)
    }

    async fn login_again(
        &self,
        store: &Port,
        key: &u64,
        tokens: &RenewedTokens,
    ) -> Result<(), EnvironmentFailed> {
        let _writing = store.writing(*key).await;
        let mut request = Message::request(Op::Login, *key);
        request.access = Some(tokens.access_token().clone());
        request.refresh = Some(tokens.refresh_token().clone());
        store.call(request).map(drop).map_err(failed)
    }

    async fn read_back(&self, store: &Port, key: &u64) -> Result<StoredRecord, EnvironmentFailed> {
        let reply = store
            .call(Message::request(Op::Read, *key))
            .map_err(failed)?;
        Ok(StoredRecord::new(
            reply.generation.ok_or(EnvironmentFailed)?,
            reply.refresh,
            reply.access,
            reply.present,
        ))
    }

    async fn pass_time(&self, store: &Port) -> Result<TimePassage, EnvironmentFailed> {
        // 期限は保存先（補助プロセス）が持つ、失効した記録の元の期限だけに見立てる。
        store
            .call(Message::request(Op::PassTime, 0))
            .map_err(failed)?;
        Ok(TimePassage::Passed)
    }
}

impl SessionLogoutStoreEnvironment for Environment {
    async fn mark_remains(&self, store: &Port, key: &u64) -> Result<bool, EnvironmentFailed> {
        let reply = store.call(Message::request(Op::MarkRemains, *key));
        Ok(reply.map_err(failed)?.present)
    }
}

impl SessionLateCommitEnvironment for Environment {
    async fn fail_next(
        &self,
        store: &Port,
        key: &u64,
        operation: LateOperation,
    ) -> Result<(), EnvironmentFailed> {
        // 知らない操作は何も仕掛けない。
        if operation == LateOperation::StoreRenewed {
            store
                .call(Message::request(Op::FailNext, *key))
                .map_err(failed)?;
        }
        Ok(())
    }

    async fn commit_held(&self, store: &Port, key: &u64) -> Result<LateCommit, EnvironmentFailed> {
        let reply = store
            .call(Message::request(Op::CommitHeld, *key))
            .map_err(failed)?;
        match reply.status().map_err(failed)? {
            Status::Done => {
                self.committed[usize::from(store.remote)].fetch_add(1, Ordering::Relaxed);
                Ok(LateCommit::Sent)
            }
            Status::Missing => Ok(LateCommit::NothingHeld),
            _ => Err(EnvironmentFailed),
        }
    }
}

struct Park {
    thread: std::thread::Thread,
    woken: AtomicBool,
}

impl Wake for Park {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::SeqCst);
        self.thread.unpark();
    }
}

/// future を、完了するか `limit` が過ぎるまで今のスレッドで進める。
///
/// 起こされたかはフラグで見る。poll の中の補助との往復（`recv_timeout`）がスレッドの park の印を
/// 消費するので、印だけに頼ると、同じ周の別の呼び出しの合図を失って期限まで眠る。
fn advance(mut task: Task<'_>, limit: Duration) {
    let park = Arc::new(Park {
        thread: std::thread::current(),
        woken: AtomicBool::new(false),
    });
    let waker = Waker::from(park.clone());
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + limit;
    while task.as_mut().poll(&mut cx).is_pending() {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            if park.woken.swap(false, Ordering::SeqCst) {
                break;
            }
            std::thread::park_timeout(deadline - now);
        }
    }
}

fn report(environment: &Environment) -> SessionTokenStoreReport {
    session_token_store_report("processes", environment, advance, LIMIT, &[])
}

fn logout_report(environment: &Environment) -> SessionTokenStoreReport {
    session_logout_store_report("processes", environment, advance, LIMIT, &[])
}

fn late_report(environment: &Environment) -> SessionTokenStoreReport {
    session_late_commit_store_report("processes", environment, advance, LIMIT)
}

/// 落ちた件の（名前, 理由）。理由も固定し、上限超えや通信の失敗で落ちた件を合格の根拠にしない。
fn failures(report: &SessionTokenStoreReport) -> Vec<(&'static str, &'static str)> {
    report
        .outcomes()
        .iter()
        .filter_map(|&(name, verdict)| match verdict {
            Verdict::Failed(reason) => Some((name, reason)),
            _ => None,
        })
        .collect()
}

/// 欠陥の無い保存先は、29 件と 15 件の全部に合格し、補助プロセスの口も使われる。
fn a_correct_store_passes(processes: Processes) {
    let environment = environment(Flaw::None, processes);
    let store = report(&environment);
    store.assert_clean();
    assert_eq!((store.executed(), store.unconfirmed()), (29, 0));
    let after_store = environment.through_helper();
    assert!(after_store > 0);
    let logout = logout_report(&environment);
    logout.assert_clean();
    assert_eq!((logout.executed(), logout.unconfirmed()), (15, 0));
    assert!(environment.through_helper() > after_store);
}

#[test]
fn a_correct_store_passes_from_two_processes() {
    a_correct_store_passes(Processes::Two);
}

#[test]
fn a_correct_store_passes_with_the_processes_swapped() {
    a_correct_store_passes(Processes::TwoReversed);
}

#[test]
fn an_exclusion_in_process_memory_is_rejected_only_from_two_processes() {
    let one = environment(Flaw::ExclusionInProcess, Processes::One);
    report(&one).assert_clean();

    let two = environment(Flaw::ExclusionInProcess, Processes::Two);
    assert_eq!(
        failures(&report(&two)),
        [(
            "shared exclusion",
            "two instances held the exclusion at once"
        )]
    );
}

#[test]
fn copies_in_process_memory_are_rejected_only_from_two_processes() {
    let one = environment(Flaw::CopyInProcess, Processes::One);
    report(&one).assert_clean();
    logout_report(&one).assert_clean();

    let two = environment(Flaw::CopyInProcess, Processes::Two);
    assert_eq!(
        failures(&report(&two)),
        [
            (
                "shared exclusion",
                "another instance took the exclusion with an old generation",
            ),
            (
                "shared generation",
                "another instance did not see the new generation",
            ),
            (
                "held store",
                "a generation stored by the holder was not visible",
            ),
            (
                "held revoke",
                "a revocation made while held was not visible before unlock",
            ),
            (
                "sequential calls",
                "a sequential call did not match the contract model",
            ),
            (
                "calls across instances",
                "a sequential call did not match the contract model",
            ),
            (
                "overlap begin",
                "a sequential call did not match the contract model",
            ),
            (
                "overlap store",
                "a sequential call did not match the contract model",
            ),
            (
                "overlap release",
                "a sequential call did not match the contract model",
            ),
        ]
    );
    assert_eq!(
        failures(&logout_report(&two)),
        [
            (
                "logout returns refresh",
                "another instance did not see the generation of a logout",
            ),
            (
                "logout holds over time",
                "another instance did not see the generation of a logout",
            ),
            (
                "logout after expiry",
                "another instance did not see the generation of a logout",
            ),
            ("logout with mark", "a begin after a logout was not missing",),
            (
                "logout sees the newest refresh",
                "a release from before a logout cleared a later mark",
            ),
            ("logout while held", "the holder stored after a logout",),
            (
                "overlap logout",
                "a generation went backwards around overlapping calls",
            ),
            (
                "overlap begin with logout",
                "a generation went backwards around overlapping calls",
            ),
            (
                "overlap store with logout",
                "a generation went backwards around overlapping calls",
            ),
            (
                "overlap release with logout",
                "a generation went backwards around overlapping calls",
            ),
            (
                "overlap logout across keys",
                "a generation went backwards around overlapping calls",
            ),
        ]
    );
}

#[test]
fn a_split_store_passes_from_one_process() {
    let one = environment(Flaw::StoreSplitUnderLocalLock, Processes::One);
    report(&one).assert_clean();
}

/// 止める側（1 つ目の口）が親になる向きで、別のプロセスの操作が 2 回の依頼の間に入る。
#[test]
fn a_split_store_is_rejected_when_another_process_interrupts_it() {
    let two = environment(Flaw::StoreSplitUnderLocalLock, Processes::TwoReversed);
    assert_eq!(
        failures(&report(&two)),
        [
            (
                "store is unique",
                "concurrent stores were not accepted once",
            ),
            (
                "overlap store",
                "overlapping calls did not behave as atomic steps",
            ),
        ]
    );
}

#[test]
fn a_split_logout_passes_from_one_process() {
    let one = environment(Flaw::LogoutSplitUnderLocalLock, Processes::One);
    logout_report(&one).assert_clean();
}

#[test]
fn a_split_logout_is_rejected_when_another_process_interrupts_it() {
    let two = environment(Flaw::LogoutSplitUnderLocalLock, Processes::TwoReversed);
    assert_eq!(
        failures(&logout_report(&two)),
        [(
            "overlap logout",
            "a logout returned a refresh older than the record held before it"
        )]
    );
}

#[test]
fn a_split_begin_passes_from_one_process() {
    let one = environment(Flaw::BeginSplitUnderLocalLock, Processes::One);
    report(&one).assert_clean();
}

#[test]
fn a_split_begin_is_rejected_when_another_process_interrupts_it() {
    let two = environment(Flaw::BeginSplitUnderLocalLock, Processes::TwoReversed);
    assert_eq!(
        failures(&report(&two)),
        [
            (
                "begin is unique",
                "concurrent begins did not yield exactly one mark",
            ),
            (
                "overlap begin",
                "overlapping calls did not behave as atomic steps",
            ),
        ]
    );
}

#[test]
fn a_split_release_passes_from_one_process() {
    let one = environment(Flaw::ReleaseSplitUnderLocalLock, Processes::One);
    report(&one).assert_clean();
}

#[test]
fn a_split_release_is_rejected_when_another_process_interrupts_it() {
    let two = environment(Flaw::ReleaseSplitUnderLocalLock, Processes::TwoReversed);
    assert_eq!(
        failures(&report(&two)),
        [(
            "overlap release",
            "overlapping calls did not behave as atomic steps",
        )]
    );
}

/// 欠陥の無い保存先は遅れた確定の 5 件に合格し、両方のプロセスの口が書き込みを止めて通す。
fn a_correct_store_passes_late_commits(processes: Processes) {
    let environment = environment(Flaw::None, processes);
    let report = late_report(&environment);
    report.assert_clean();
    assert_eq!((report.executed(), report.unconfirmed()), (5, 0));
    // 止めた書き込みが値を変えた（送らずに `Sent` を返すと `0 of 1` で、5 件は合格してしまう）。
    let observed =
        "late write observed in late store alone (information only, not a verdict): 1 of 1";
    assert!(report.to_string().contains(observed));
    for committed in &environment.committed {
        assert!(committed.load(Ordering::Relaxed) > 0);
    }
}

#[test]
fn a_correct_store_passes_late_commits_from_two_processes() {
    a_correct_store_passes_late_commits(Processes::Two);
}

#[test]
fn a_correct_store_passes_late_commits_with_the_processes_swapped() {
    a_correct_store_passes_late_commits(Processes::TwoReversed);
}

/// 止めた書き込みが届き、条件の欠けた形なら落ちることの対照（両方の口が書き込みを止める）。
#[test]
fn an_unconditional_late_save_is_rejected_from_two_processes() {
    let two = environment(Flaw::LateSaveUnconditional, Processes::Two);
    assert_eq!(
        failures(&late_report(&two)),
        [
            (
                "late store after retry",
                "a late commit changed the record or the mark after the retried save",
            ),
            (
                "late store after newer store",
                "a late commit changed the record or the mark after a later save",
            ),
            (
                "late store after revoke",
                "a late commit changed a revoked record",
            ),
            (
                "late store after login",
                "a late commit changed the record or the mark after a new login",
            ),
        ]
    );
}

/// 写しで確かめた後の書き込みが遅れて届くと、1 つのプロセスでも落ちる（プロセス間の対照ではない）。
#[test]
fn copies_in_process_memory_fail_every_late_case_even_from_one_process() {
    for processes in [Processes::One, Processes::Two] {
        assert_eq!(
            failures(&late_report(&environment(Flaw::CopyInProcess, processes))),
            [
                (
                    "late store alone",
                    "the same save was not refused after the late commit wrote",
                ),
                (
                    "late store after retry",
                    "a late commit changed the record or the mark after the retried save",
                ),
                (
                    "late store after newer store",
                    "a late commit changed the record or the mark after a later save",
                ),
                (
                    "late store after revoke",
                    "a late commit changed a revoked record",
                ),
                (
                    "late store after login",
                    "a late commit changed the record or the mark after a new login",
                ),
            ]
        );
    }
}

/// 相手が落ちても、止まり続けずに不合格になる。
#[test]
fn a_helper_process_that_exits_fails_the_cases_without_hanging() {
    let environment = environment(Flaw::HelperExits, Processes::Two);
    let started = Instant::now();
    let report = report(&environment);
    assert_eq!((report.executed(), report.failed()), (29, 29));
    assert!(started.elapsed() < HELPER_LIMIT);
}
