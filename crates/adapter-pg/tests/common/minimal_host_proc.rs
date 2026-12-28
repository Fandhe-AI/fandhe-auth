//! 子プロセスで動かす最小の組込み先と、親の側の操作口（試験専用。TASK-716。`D-2026-12-25-3` の (3)(h)）。
//!
//! 役割: stdin・stdout の行（形は `minimal_host_wire`）で操作を受け、番号つきで並行に処理する。
//! - 子の入口は呼び出す試験のバイナリが `#[test] #[ignore]` で持ち、argv に自分の名前があるときだけ動く。
//!   シェルを通さず、環境は空にする。
//! - 受付は行の順に行い、流れは応答を書いてから手放す。停止の `ok` の前に、受け付けた全操作の応答が出る。
//! - 秘密値（接続情報・セッション値・保留の鍵・seed）はパイプだけで渡し、argv・環境変数・応答に載せない（`SECR-6`・`SECR-23`）。
//! - 親は応答の時間切れ・子の終了・対応づかない応答を比較不能（`None`）にし、成功にも拒否にも数えない（`AUDB-28`）。
//! - 環境変数・feature で形を切り替えない（`DPOL-30`〜`DPOL-32`）。signal の handler は持たない。
//!
//! 結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。名前は仮称。

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, ChangeKind, HeldPendingAuthz,
    NewPendingAuthz, PendingAuthzCapacity, PendingAuthzKey, PendingAuthzRequest, PendingAuthzStore,
    PkceS256Challenge, PresentedSession, PrincipalId, Recorded, SessionLineageId, SessionRecord,
    SessionRevocation, SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_it_harness::DatabaseEndpoint;
use fandhe_auth_it_harness::fault::{InstanceExit, InstanceFaultHandle};
use fandhe_auth_minimal_host::{HostError, HostState, MemoryStore, MinimalHost};
use fandhe_auth_secret::SecretString;
use tokio::runtime::Runtime;

use super::issuance_stop::{OpOutcome, Route, run_op_on};
use super::minimal_host::{ChildStores, connect_as, drain_then_close, host_on, pg_host, runtime};
use super::minimal_host_wire::{Op, RES, Reply, parse_reply, parse_request};
use super::outbox_proc::{hex, unhex};
use super::sha256;

/// DB 版の子の接続の `application_name`。親が子の接続を数える。
pub const CHILD_APP: &str = "fandhe-mh-child";
/// 応答・終了を待つ上限（試験の値）。
pub const WAIT: Duration = Duration::from_secs(60);
/// stdin が閉じたときの停止の上限（試験の値。親の [`WAIT`] より短い）。
const EOF_STOP_LIMIT: Duration = Duration::from_secs(10);
/// 保存する行の寿命と保留の全体の上限（試験の値）。
const LIFETIME_MS: i64 = 100_000;
const CAPACITY: u32 = 1_000;

// ---------------------------------------------------------------- 子プロセス側

/// DB 版の子。stdin の 1 行目の接続情報（`host port user dbname password`。文字列は hex）で組み立てる。
/// 読めない・接続できないときは `ready` を出さずに終わる。
pub fn run_db_child(child_name: &str) {
    if !std::env::args().any(|a| a == child_name) {
        return;
    }
    let Some(ep) = read_endpoint() else { return };
    let rt = Arc::new(runtime());
    let Some(stores) = rt.block_on(connect_as(&ep, CHILD_APP)) else {
        return;
    };
    drop(ep);
    let Some(host) = pg_host(stores) else {
        return;
    };
    serve(&rt, host);
}

/// メモリ版の子（Docker なしで行の受け渡し・並行処理・停止を確かめる）。
pub fn run_memory_child(child_name: &str) {
    if !std::env::args().any(|a| a == child_name) {
        return;
    }
    let Some(host) = host_on(MemoryStore::new()) else {
        return;
    };
    serve(&Arc::new(runtime()), host);
}

/// stdin の 1 行を受け取り直後に包んで返す。閉じていれば `None`。
fn read_line() -> Option<SecretString> {
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(n) if n > 0 => Some(SecretString::new(line)),
        _ => None,
    }
}

fn read_endpoint() -> Option<DatabaseEndpoint> {
    let line = read_line()?;
    let f: Vec<&str> = line.expose().split_whitespace().collect();
    let [host, port, user, dbname, password] = f[..] else {
        return None;
    };
    let text = |s: &str| String::from_utf8(unhex(s)?).ok();
    Some(DatabaseEndpoint {
        host: text(host)?,
        port: port.parse().ok()?,
        user: text(user)?,
        dbname: text(dbname)?,
        sslmode: "require".to_owned(),
        password: SecretString::new(text(password)?),
    })
}

/// `flow.park` を止める門。解放の回数で数えるので、待ち始める前の解放も取りこぼさない。
#[derive(Default)]
struct Latch {
    released: Mutex<u64>,
    changed: Condvar,
}

impl Latch {
    fn generation(&self) -> u64 {
        *self.released.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn release(&self) {
        *self.released.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.changed.notify_all();
    }

    fn wait_after(&self, seen: u64) {
        let guard = self.released.lock().unwrap_or_else(PoisonError::into_inner);
        drop(self.changed.wait_while(guard, |n| *n == seen));
    }
}

/// `host` を起動し、行を順に受け付けて流れを別のスレッドで処理する。
/// 停止を待ち切れなかった子は、プールを閉じずに非 0 で終わる（panic）。
fn serve<S: ChildStores>(rt: &Arc<Runtime>, mut host: MinimalHost<S>) {
    if host.start().is_err() {
        return;
    }
    let host = Arc::new(host);
    let latch = Arc::new(Latch::default());
    let mut stops = Vec::new();
    let mut last = 0;
    emit(None, Reply::Ready);
    while let Some(line) = read_line() {
        let Some((number, op)) = parse_request(line.expose()).filter(|(n, _)| *n > last) else {
            emit(None, Reply::Bad);
            continue;
        };
        last = number;
        match op {
            None => emit(Some(number), Reply::Bad),
            Some(Op::FlowRelease) => {
                latch.release();
                emit(Some(number), Reply::Ok);
            }
            Some(Op::HostStop { limit_ms }) => {
                // 次の行を読む前に受付を閉じる。
                if host.begin_stop().is_err() {
                    emit(Some(number), Reply::Failed);
                    continue;
                }
                let (host, rt) = (Arc::clone(&host), Arc::clone(rt));
                let limit = Duration::from_millis(limit_ms.into());
                stops.push(std::thread::spawn(move || {
                    let reply = match drain_then_close(&host, &rt, limit) {
                        Ok(()) => Reply::Ok,
                        Err(HostError::DrainTimedOut) => Reply::TimedOut,
                        Err(_) => Reply::Failed,
                    };
                    emit(Some(number), reply);
                }));
            }
            Some(op) => match host.accept_shared() {
                Err(_) => emit(Some(number), Reply::Refused),
                Ok(flow) => {
                    let (rt, latch) = (Arc::clone(rt), Arc::clone(&latch));
                    let seen = latch.generation();
                    // join しない: 待ち切れない流れがあっても子は終わる。
                    std::thread::spawn(move || {
                        if matches!(op, Op::FlowPark { .. }) {
                            latch.wait_after(seen);
                        }
                        let reply = rt.block_on(apply(flow.store(), op));
                        emit(Some(number), reply);
                        drop(flow);
                    });
                }
            },
        }
    }
    for stop in stops {
        assert!(stop.join().is_ok(), "stop thread failed");
    }
    match host.state() {
        HostState::Stopped => {}
        HostState::Accepting => assert!(
            drain_then_close(&host, rt, EOF_STOP_LIMIT).is_ok(),
            "drain timed out"
        ),
        _ => panic!("drain timed out"),
    }
}

/// 1 行を 1 回の書き込みで出して flush する。
fn emit(number: Option<u32>, reply: Reply) {
    let number = number.map_or_else(|| "-".to_owned(), |n| n.to_string());
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("{RES}{number} {}\n", reply.word()).as_bytes());
    let _ = out.flush();
}

async fn apply<S: ChildStores>(stores: &S, op: Op) -> Reply {
    let (sessions, pending) = (stores.sessions(), stores.pending());
    match op {
        Op::SessionInsert { value, now_ms } | Op::FlowPark { value, now_ms } => {
            insert_session(sessions, value, now_ms).await
        }
        Op::SessionAuthenticate { value, now_ms } => {
            let Some(presented) = PresentedSession::new(value) else {
                return Reply::Bad;
            };
            match sessions.authenticate_session(&presented, now_ms).await {
                Ok(Some(_)) => Reply::Found,
                Ok(None) => Reply::None,
                Err(e) => Reply::of_error(e),
            }
        }
        Op::SessionRevoke { value, now_ms } => {
            let Some(presented) = PresentedSession::new(value) else {
                return Reply::Bad;
            };
            let found = match sessions.authenticate_session(&presented, now_ms).await {
                Ok(Some(found)) => found,
                Ok(None) => return Reply::None,
                Err(e) => return Reply::of_error(e),
            };
            let revocation = SessionRevocation::new(found.session().clone(), now_ms);
            let revocation = Recorded::new(revocation, ChangeKind::Revocation);
            match sessions.revoke_session(revocation).await {
                Ok(()) => Reply::Ok,
                Err(e) => Reply::of_error(e),
            }
        }
        Op::PendingHold { key, now_ms } => {
            let held = PendingAuthzKey::new(key)
                .zip(fixed_request())
                .and_then(|(k, r)| {
                    NewPendingAuthz::new(k, r, now_ms, now_ms.checked_add(LIFETIME_MS)?)
                });
            let (Some(held), Some(capacity)) = (held, CAPACITY.try_into().ok()) else {
                return Reply::Bad;
            };
            match pending
                .hold_pending_authz(&held, PendingAuthzCapacity::new(capacity))
                .await
            {
                Ok(()) => Reply::Ok,
                Err(e) => Reply::of_error(e),
            }
        }
        Op::PendingFind { key, now_ms } => {
            let Some(key) = PendingAuthzKey::new(key) else {
                return Reply::Bad;
            };
            held_reply(pending.find_pending_authz(&key, now_ms).await)
        }
        Op::PendingResume { key, now_ms } => {
            let Some(key) = PendingAuthzKey::new(key) else {
                return Reply::Bad;
            };
            held_reply(pending.resume_pending_authz(&key, now_ms).await)
        }
        Op::IssueExchange { seed } => issue(stores, Route::Exchange, &seed).await,
        Op::IssueRotate { seed } => issue(stores, Route::Rotate, &seed).await,
        // 停止と解放は `serve` が扱う。
        Op::HostStop { .. } | Op::FlowRelease => Reply::Bad,
    }
}

async fn issue<S: ChildStores>(stores: &S, route: Route, seed: &SecretString) -> Reply {
    match run_op_on(stores.codes(), stores.tokens(), route, seed.expose()).await {
        Ok(OpOutcome::Issued) => Reply::Ok,
        Ok(OpOutcome::NotIssued) => Reply::Rejected,
        Ok(OpOutcome::Mismatch) => Reply::Mismatch,
        Err(e) => Reply::of_error(e),
    }
}

async fn insert_session(sessions: &impl SessionStore, value: SecretString, now_ms: i64) -> Reply {
    let digest: Option<[u8; 32]> = sha256(value.expose()).try_into().ok();
    let record = digest.and_then(|digest| {
        SessionRecord::at_login(
            SessionLineageId::new(digest[..16].to_vec())?,
            PrincipalId::new(vec![7; 8])?,
            SessionValueHash::new(digest),
            now_ms,
            now_ms.checked_add(LIFETIME_MS)?,
            fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
            now_ms,
        )
        .ok()
    });
    let Some(record) = record else {
        return Reply::Bad;
    };
    let record = Recorded::new(record, ChangeKind::Issuance);
    match sessions.insert_session(record).await {
        Ok(()) => Reply::Ok,
        Err(e) => Reply::of_error(e),
    }
}

/// 保留する固定の試験用の要求。
fn fixed_request() -> Option<PendingAuthzRequest> {
    Some(PendingAuthzRequest::new(
        AuthCodeClientId::new(vec![1])?,
        AuthCodeRedirectUri::new("https://rp.example/cb".to_owned())?,
        PkceS256Challenge::new(&[5; 32])?,
        AuthCodeScope::new(["openid".to_owned()])?,
        None,
        None,
        None,
        None,
    ))
}

/// 取り出した保留が固定の要求と同じかまで子で比べる（中身は返さない）。
fn held_reply(result: Result<Option<HeldPendingAuthz>, StoreError>) -> Reply {
    let held = match result {
        Ok(Some(held)) => held,
        Ok(None) => return Reply::None,
        Err(e) => return Reply::of_error(e),
    };
    let got = held.request();
    let same = fixed_request().is_some_and(|want| {
        got.client().as_bytes() == want.client().as_bytes()
            && got.redirect_uri().as_str() == want.redirect_uri().as_str()
            && got.pkce().as_bytes() == want.pkce().as_bytes()
            && got.scope().iter().eq(want.scope().iter())
            // 固定の要求はこの 4 欄を持たない。
            && got.nonce().is_none()
            && got.state().is_none()
            && got.max_age_s().is_none()
            && got.prompt().is_none()
    });
    if same { Reply::Found } else { Reply::Mismatch }
}

// ---------------------------------------------------------------- 親プロセス側

/// 子の組込み先 1 つ。`Drop` で [`InstanceFaultHandle`] が回収する。
pub struct HostProc {
    pub handle: InstanceFaultHandle,
    stdin: Option<ChildStdin>,
    replies: Receiver<String>,
    reader: Option<JoinHandle<()>>,
    /// 一度でも比較不能になったら、後の応答を対応づけない。
    broken: bool,
    last: u32,
    /// 送ってまだ応答の無い番号。
    open: HashSet<u32>,
    stash: HashMap<u32, Reply>,
    unnumbered: VecDeque<Reply>,
    /// 番号つきの応答が届いた順。
    order: Vec<u32>,
}

impl HostProc {
    /// 子の入口 `child_name` を起動する。引数は固定で、環境は空にする。
    pub fn spawn(child_name: &str) -> Self {
        let exe = std::env::current_exe().expect("current exe");
        let mut child = Command::new(exe)
            .args([
                child_name,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("child stdout");
        let (tx, replies) = channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                // libtest の出力が同じ行の前に付くので、印の位置で切る。
                if let Some((_, word)) = line.split_once(RES)
                    && tx.send(word.to_owned()).is_err()
                {
                    return;
                }
            }
        });
        Self {
            handle: InstanceFaultHandle::adopt(child),
            stdin,
            replies,
            reader: Some(reader),
            broken: false,
            last: 0,
            open: HashSet::new(),
            stash: HashMap::new(),
            unnumbered: VecDeque::new(),
            order: Vec::new(),
        }
    }

    /// DB 版の子を起動して接続情報を渡し、`ready` まで待つ。
    pub fn start_db(child_name: &str, ep: &DatabaseEndpoint) -> Option<Self> {
        let mut child = Self::spawn(child_name);
        let password = SecretString::new(hex(ep.password.expose().as_bytes()));
        let config = SecretString::new(format!(
            "{} {} {} {} {}\n",
            hex(ep.host.as_bytes()),
            ep.port,
            hex(ep.user.as_bytes()),
            hex(ep.dbname.as_bytes()),
            password.expose(),
        ));
        let sent = child.send_line(config.expose());
        (sent && child.recv_unnumbered() == Some(Reply::Ready)).then_some(child)
    }

    /// メモリ版の子を起動し、`ready` まで待つ。
    pub fn start_memory(child_name: &str) -> Option<Self> {
        let mut child = Self::spawn(child_name);
        (child.recv_unnumbered() == Some(Reply::Ready)).then_some(child)
    }

    /// 1 行を送る（改行は呼び出し側が付ける）。送れなければ `false`。
    pub fn send_line(&mut self, line: &str) -> bool {
        let sent = self.stdin.as_mut().is_some_and(|w| {
            w.write_all(line.as_bytes())
                .and_then(|()| w.flush())
                .is_ok()
        });
        self.broken |= !sent;
        sent
    }

    /// 次の番号を振って送る。送れなければ `None`。
    pub fn send(&mut self, op: &Op) -> Option<u32> {
        let number = self.last + 1;
        self.last = number;
        self.open.insert(number);
        self.send_line(op.line(number).expose()).then_some(number)
    }

    /// 次の 1 行をそのまま読む。番号を対応づけないので、生の行を送る試験が使う。
    pub fn recv_raw(&mut self) -> Option<(Option<u32>, Reply)> {
        if self.broken {
            return None;
        }
        let reply = self
            .replies
            .recv_timeout(WAIT)
            .ok()
            .and_then(|body| parse_reply(&body));
        self.broken = reply.is_none();
        reply
    }

    /// 届いた応答を控える。送っていない番号と 2 つ目の応答は比較不能。
    fn keep(&mut self, number: Option<u32>, reply: Reply) {
        match number {
            None => self.unnumbered.push_back(reply),
            Some(n) if self.open.remove(&n) => {
                self.order.push(n);
                self.stash.insert(n, reply);
            }
            Some(_) => self.broken = true,
        }
    }

    /// `number` の応答。時間切れ・子の終了・読めない応答は比較不能（`None`）。
    pub fn recv_for(&mut self, number: u32) -> Option<Reply> {
        loop {
            if self.broken {
                return None;
            }
            if let Some(reply) = self.stash.remove(&number) {
                return Some(reply);
            }
            if !self.open.contains(&number) {
                self.broken = true;
                return None;
            }
            let (n, reply) = self.recv_raw()?;
            self.keep(n, reply);
        }
    }

    /// 次の番号の無い応答。
    pub fn recv_unnumbered(&mut self) -> Option<Reply> {
        loop {
            if self.broken {
                return None;
            }
            if let Some(reply) = self.unnumbered.pop_front() {
                return Some(reply);
            }
            let (n, reply) = self.recv_raw()?;
            self.keep(n, reply);
        }
    }

    /// `number` の応答がまだ届いていないか（子が生きている間の確認）。
    pub fn no_reply_yet(&mut self, number: u32) -> bool {
        loop {
            match self.replies.try_recv() {
                Ok(body) => match parse_reply(&body) {
                    Some((n, reply)) => self.keep(n, reply),
                    None => self.broken = true,
                },
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.broken = true;
                    break;
                }
            }
        }
        !self.broken && self.open.contains(&number)
    }

    /// 番号つきの応答が届いた順。
    pub fn arrival_order(&self) -> &[u32] {
        &self.order
    }

    /// 要求を送って応答を待つ。
    pub fn call(&mut self, op: &Op) -> Option<Reply> {
        let number = self.send(op)?;
        self.recv_for(number)
    }

    /// stdin を閉じて終了を待つ。上限までに終わらなければ `None`。
    pub fn finish(&mut self) -> Option<InstanceExit> {
        drop(self.stdin.take());
        let exit = self.handle.wait_exit(WAIT).ok()?;
        if let Some(reader) = self.reader.take() {
            reader.join().ok()?;
        }
        Some(exit)
    }
}
