//! 子プロセスで動かす最小の組込み先と、親の側の操作口（試験専用。TASK-716・#7890。`D-2026-12-25-3` の (3)(h)）。
//!
//! 役割: stdin・stdout の行で、決まった操作（[`Op`]）と固定の応答の語（[`Reply`]）だけをやり取りする。
//! - 子の入口は呼び出す試験のバイナリが `#[test] #[ignore]` で持ち、argv に自分の名前があるときだけ動く。
//!   シェルを通さず、環境は空にする。読めない行は `bad` で拒否する。
//! - 秘密値（接続情報・セッション値・保留の鍵）はパイプだけで渡し、argv・環境変数・応答に載せない（`SECR-6`・`SECR-23`）。
//! - 親は応答の時間切れ・子の終了・読めない応答を比較不能（`None`）にし、成功にも拒否にも数えない（`AUDB-28`）。
//! - 環境変数・feature で形を切り替えない（`DPOL-30`〜`DPOL-32`）。signal の handler は持たない。
//!
//! 結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。名前・操作名は仮称。

use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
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
use fandhe_auth_minimal_host::{MemoryStore, MinimalHost};
use fandhe_auth_secret::SecretString;
use tokio::runtime::Runtime;

use super::minimal_host::{PgHostStores, connect_as, host_on, pg_host, runtime};
use super::outbox_proc::{hex, unhex};
use super::sha256;

/// DB 版の子の接続の `application_name`。親が子の接続を数える。
pub const CHILD_APP: &str = "fandhe-mh-child";
/// 応答・終了を待つ上限（試験の値）。
pub const WAIT: Duration = Duration::from_secs(60);
/// 要求の行の印。
pub const REQ: &str = "mh-req ";
/// 応答の行の印。
const RES: &str = "mh-res ";
/// 保存する行の寿命と保留の全体の上限（試験の値）。
const LIFETIME_MS: i64 = 100_000;
const CAPACITY: u32 = 1_000;

/// 子が受ける操作。秘密値を持つので `Debug` は実装しない。
pub enum Op {
    SessionInsert { value: SecretString, now_ms: i64 },
    SessionAuthenticate { value: SecretString, now_ms: i64 },
    SessionRevoke { value: SecretString, now_ms: i64 },
    PendingHold { key: SecretString, now_ms: i64 },
    PendingFind { key: SecretString, now_ms: i64 },
    PendingResume { key: SecretString, now_ms: i64 },
    HostStop,
}

impl Op {
    /// 要求の行を読む。印の無い行・未知の操作名・欄の過不足・hex でない値・数でない時刻は `None`。
    pub fn parse(line: &str) -> Option<Self> {
        let body = line.strip_suffix('\n').unwrap_or(line).strip_prefix(REQ)?;
        let fields: Vec<&str> = body.split(' ').collect();
        match fields[..] {
            ["host.stop"] => Some(Self::HostStop),
            [name, value, now] => {
                if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let value = SecretString::new(String::from_utf8(unhex(value)?).ok()?);
                let now_ms: i64 = now.parse().ok()?;
                match name {
                    "session.insert" => Some(Self::SessionInsert { value, now_ms }),
                    "session.authenticate" => Some(Self::SessionAuthenticate { value, now_ms }),
                    "session.revoke" => Some(Self::SessionRevoke { value, now_ms }),
                    "pending.hold" => Some(Self::PendingHold { key: value, now_ms }),
                    "pending.find" => Some(Self::PendingFind { key: value, now_ms }),
                    "pending.resume" => Some(Self::PendingResume { key: value, now_ms }),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// 要求の行（改行つき）。秘密値の hex を含むので包んで返す。
    fn line(&self) -> SecretString {
        let (name, value, now_ms) = match self {
            Self::SessionInsert { value, now_ms } => ("session.insert", value, now_ms),
            Self::SessionAuthenticate { value, now_ms } => ("session.authenticate", value, now_ms),
            Self::SessionRevoke { value, now_ms } => ("session.revoke", value, now_ms),
            Self::PendingHold { key, now_ms } => ("pending.hold", key, now_ms),
            Self::PendingFind { key, now_ms } => ("pending.find", key, now_ms),
            Self::PendingResume { key, now_ms } => ("pending.resume", key, now_ms),
            Self::HostStop => return SecretString::new(format!("{REQ}host.stop\n")),
        };
        let value = SecretString::new(hex(value.expose().as_bytes()));
        SecretString::new(format!("{REQ}{name} {} {now_ms}\n", value.expose()))
    }
}

/// 応答の語。値・ID・ハッシュ・誤りの文言は返さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Ready,
    Ok,
    Found,
    None,
    /// 取り出した保留が固定の要求と一致しない。
    Mismatch,
    /// 保存先が拒否した。
    Rejected,
    /// 保存先の失敗（成否不明を含む）。
    Failed,
    /// 受け付け中でない。
    Refused,
    /// 読めない行。
    Bad,
}

impl Reply {
    const ALL: [(Self, &'static str); 9] = [
        (Self::Ready, "ready"),
        (Self::Ok, "ok"),
        (Self::Found, "found"),
        (Self::None, "none"),
        (Self::Mismatch, "mismatch"),
        (Self::Rejected, "rejected"),
        (Self::Failed, "failed"),
        (Self::Refused, "refused"),
        (Self::Bad, "bad"),
    ];

    fn word(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(r, _)| *r == self)
            .map_or("bad", |(_, w)| w)
    }

    fn parse(word: &str) -> Option<Self> {
        Self::ALL.iter().find(|(_, w)| *w == word).map(|(r, _)| *r)
    }

    fn of_error(e: StoreError) -> Self {
        match e {
            StoreError::Rejected(_) => Self::Rejected,
            _ => Self::Failed,
        }
    }
}

// ---------------------------------------------------------------- 子プロセス側

/// DB 版の子。stdin の 1 行目の接続情報（`host port user dbname password`。文字列は hex）で組み立てる。
/// 読めない・接続できないときは `ready` を出さずに終わる。stdin が閉じたらプールを閉じて終わる。
pub fn run_db_child(child_name: &str) {
    if !std::env::args().any(|a| a == child_name) {
        return;
    }
    let Some(ep) = read_endpoint() else { return };
    let rt = runtime();
    let Some(stores) = rt.block_on(connect_as(&ep, CHILD_APP)) else {
        return;
    };
    drop(ep);
    let Some(mut host) = pg_host(stores) else {
        return;
    };
    serve(&rt, &mut host, |s: &PgHostStores| {
        (&s.session, &s.pending_authz)
    });
    rt.block_on(host.store().close());
}

/// メモリ版の子（Docker なしで行の受け渡しと停止を確かめる）。
pub fn run_memory_child(child_name: &str) {
    if !std::env::args().any(|a| a == child_name) {
        return;
    }
    let Some(mut host) = host_on(MemoryStore::new()) else {
        return;
    };
    serve(&runtime(), &mut host, |s: &MemoryStore| (s, s));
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

/// `host` を起動し、1 行ずつ順に処理する。操作は毎回 `accept` を通す。
fn serve<S, A: SessionStore, B: PendingAuthzStore>(
    rt: &Runtime,
    host: &mut MinimalHost<S>,
    stores: fn(&S) -> (&A, &B),
) {
    if host.start().is_err() {
        return;
    }
    emit(Reply::Ready);
    while let Some(line) = read_line() {
        let reply = match Op::parse(line.expose()) {
            None => Reply::Bad,
            Some(Op::HostStop) => match host.stop() {
                Ok(()) => Reply::Ok,
                Err(_) => Reply::Failed,
            },
            Some(op) => match host.accept() {
                Err(_) => Reply::Refused,
                Ok(h) => {
                    let (sessions, pending) = stores(h.store());
                    rt.block_on(apply(sessions, pending, op))
                }
            },
        };
        emit(reply);
    }
}

fn emit(reply: Reply) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("{RES}{}\n", reply.word()).as_bytes());
    let _ = out.flush();
}

async fn apply(sessions: &impl SessionStore, pending: &impl PendingAuthzStore, op: Op) -> Reply {
    match op {
        Op::SessionInsert { value, now_ms } => insert_session(sessions, value, now_ms).await,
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
        // 停止は `serve` が扱う。
        Op::HostStop => Reply::Bad,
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
        (sent && child.recv() == Some(Reply::Ready)).then_some(child)
    }

    /// メモリ版の子を起動し、`ready` まで待つ。
    pub fn start_memory(child_name: &str) -> Option<Self> {
        let mut child = Self::spawn(child_name);
        (child.recv() == Some(Reply::Ready)).then_some(child)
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

    pub fn send(&mut self, op: &Op) -> bool {
        self.send_line(op.line().expose())
    }

    /// 次の応答。時間切れ・子の終了・読めない応答は比較不能（`None`）。
    pub fn recv(&mut self) -> Option<Reply> {
        if self.broken {
            return None;
        }
        let reply = self
            .replies
            .recv_timeout(WAIT)
            .ok()
            .and_then(|word| Reply::parse(&word));
        self.broken = reply.is_none();
        reply
    }

    /// まだ応答が届いていないか（子が生きている間の確認）。応答か切断を受け取ったら、以後は比較不能にする。
    pub fn no_reply_yet(&mut self) -> bool {
        let empty = matches!(self.replies.try_recv(), Err(TryRecvError::Empty));
        self.broken |= !empty;
        empty
    }

    /// 要求を送って応答を待つ。
    pub fn call(&mut self, op: &Op) -> Option<Reply> {
        if self.send(op) { self.recv() } else { None }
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
