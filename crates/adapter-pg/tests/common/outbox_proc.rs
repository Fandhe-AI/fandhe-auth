//! outbox の送信者の子プロセスと親の読み取りの共有部品（試験専用。TASK-599・TASK-555 8/10。ADB-14・AUDB-22）。
//!
//! 子の入口は呼び出す試験のバイナリが `#[test] #[ignore]` で持ち、argv に自分の名前があるときだけ動く。
//! 接続先は stdin の 1 行で渡し、argv・環境変数に置かない（SECR-6）。役割を環境変数・feature で切り替えない（DPOL-30〜32）。
//! 出力は件数と印だけで、`jti`・接続先を出さない（SECR-23〜27）。

use std::fmt::Write as _;
use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::num::NonZeroU32;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fandhe_auth_adapter_pg::PgRevocationStore;
use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore, StoreError,
};
use fandhe_auth_db_tests::contract::revocation::{
    OutboxNoticeSeed, OutboxSendStep, OutboxSenderOutcome, run_outbox_sender,
};
use fandhe_auth_it_harness::DatabaseEndpoint;
use fandhe_auth_it_harness::fault::InstanceFaultHandle;
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 1 プロセスあたりの送信者の数・送出の上限（PoC-1 の形。試験の値）。
pub const SENDERS: usize = 8;
pub const NOTICES: usize = 10_000;
/// 子の行の印。
const EV: &str = "outbox-event ";
/// 子の送信者 ID の印（`outbox_lease_contract_pg` の 0xB1・0xB2 と分ける）。
pub const SENDER_TAG: u8 = 0xB3;
/// 子の接続の `application_name`。子の接続が消えたことを数えるのに使う。
pub const OUTBOX_CHILD_APP: &str = "fandhe-outbox-child";
/// 待ちの上限。
pub const WAIT_LIMIT: Duration = Duration::from_secs(120);

/// 孤児規則のための包み。準備は参照実装の固有の投入へ、貸出と完了は契約の操作へ委譲する。
pub struct Store(pub PgRevocationStore);

impl RevocationStore for Store {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.0.lease_outbox_notice(sender, now_ms, lease_ms)
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.0.complete_outbox_notice(entry_id, now_ms)
    }
    fn revoke_session_with_notice(
        &self,
        r: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.0.revoke_session_with_notice(r)
    }
    fn revoke_principal_with_notice(
        &self,
        r: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.0.revoke_principal_with_notice(r)
    }
    fn revoke_credential_with_notice(
        &self,
        r: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::CredentialRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.0.revoke_credential_with_notice(r)
    }
    fn revoke_agent_registration_with_notice(
        &self,
        r: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::AgentRegistrationRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.0.revoke_agent_registration_with_notice(r)
    }
}

impl OutboxNoticeSeed for Store {
    fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.seed_outbox_notice(entry_id, jti)
    }
}

pub fn wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

pub fn connect_options(
    host: &str,
    port: u16,
    user: &str,
    dbname: &str,
    password: &SecretString,
) -> PgConnectOptions {
    PgConnectOptions::new()
        .host(host)
        .port(port)
        .username(user)
        .database(dbname)
        .password(password.expose())
        .ssl_mode(PgSslMode::Require)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// 待ちの 1 刻み。tokio の時間の機能に頼らず、ブロッキングの待ちを別スレッドへ出す。
pub async fn pause(ms: u64) {
    let _ =
        tokio::task::spawn_blocking(move || std::thread::sleep(Duration::from_millis(ms))).await;
}

// ---------------------------------------------------------------- 子プロセス側

/// 子の入口の本体。argv に `child_name` があるときだけ動く。stdin の 1 行目の設定で、送信者 8 本を動かす。
///
/// 設定は `host port user dbname password proc_no park_after lease_ms gated`（欄は hex、数は 10 進）。stdin が閉じたら停止する。
/// `gated` が 1 なら、接続を済ませて `ready` を出し、次の 1 行（合図）が来るまで貸出を取らない（`WAIT_LIMIT` 超過は panic）。
/// `park_after` が 0 でなければ、各送信者はその件数を完了まで送った後の次の貸出で、完了せずに止まり続ける。
pub fn run_outbox_sender_child(child_name: &str) {
    if !std::env::args().any(|a| a == child_name) {
        return;
    }
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let f: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(f.len(), 9, "child config");
    let text = |i: usize| String::from_utf8(unhex(f[i]).expect("hex")).expect("utf8");
    let (host, user, dbname) = (text(0), text(2), text(3));
    let password = SecretString::new(text(4));
    let port: u16 = f[1].parse().expect("port");
    let proc_no: u8 = f[5].parse().expect("proc");
    let park_after: usize = f[6].parse().expect("park");
    let lease_ms: u32 = f[7].parse().expect("lease");
    let lease = NonZeroU32::new(lease_ms).expect("lease nonzero");
    let gated = f[8] == "1";
    // SECR-10・SECR-22: 設定の行（パスワードの hex を含む）は使い終えたら包んで破棄し、消去する。
    drop(f);
    drop(SecretString::new(line));

    let stop = Arc::new(AtomicBool::new(false));
    let stop_w = Arc::clone(&stop);
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        if gated {
            let mut go = String::new();
            if std::io::stdin().read_line(&mut go).unwrap_or(0) > 0 {
                let _ = go_tx.send(());
            }
        }
        let mut sink = Vec::new();
        let _ = std::io::stdin().lock().read_to_end(&mut sink);
        stop_w.store(true, Ordering::SeqCst);
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let total = rt.block_on(async move {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect_with(
                connect_options(&host, port, &user, &dbname, &password)
                    .application_name(OUTBOX_CHILD_APP),
            )
            .await
            .expect("connect");
        if gated {
            // 合図の後の接続の確立で、貸出から停止までが延びないようにする。
            let mut warm = Vec::new();
            for _ in 0..SENDERS {
                warm.push(pool.acquire().await.expect("warm up"));
            }
            drop(warm);
        }
        emit("ready");
        if gated {
            go_rx.recv_timeout(WAIT_LIMIT).expect("go signal");
        }
        let store = Arc::new(Store(PgRevocationStore::new(pool.clone())));
        let mut tasks = Vec::new();
        for s in 0..SENDERS {
            let (store, stop) = (Arc::clone(&store), Arc::clone(&stop));
            tasks.push(tokio::spawn(child_sender(
                store, proc_no, s, park_after, lease, stop,
            )));
        }
        let mut total = OutboxSenderOutcome::default();
        for t in tasks {
            total.merge(&t.await.expect("sender task"));
        }
        pool.close().await;
        total
    });
    emit(&format!(
        "summary errors={} complete_false={} over_limit={}",
        total.errors(),
        total.complete_false(),
        total.over_limit()
    ));
}

/// 1 行を 1 回の書き込みで出して flush する（kill の直前までの行を親が読める）。
pub fn emit(body: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("{EV}{body}\n").as_bytes());
    let _ = out.flush();
}

pub async fn child_sender(
    store: Arc<Store>,
    proc_no: u8,
    s: usize,
    park_after: usize,
    lease: NonZeroU32,
    stop: Arc<AtomicBool>,
) -> OutboxSenderOutcome {
    let id = OutboxSenderId::new(vec![SENDER_TAG, proc_no, u8::try_from(s).expect("small")])
        .expect("id");
    let mut total = OutboxSenderOutcome::default();
    let mut sent_here = 0usize;
    loop {
        // 送出の記録を先に出してから完了する（kill の後も、完了した行は必ず記録が残る）。
        let out = run_outbox_sender(
            &*store,
            &id,
            &wall_ms,
            lease,
            NOTICES,
            &mut |j: &OutboxJti| {
                emit(&format!("sent {}", hex(j.as_bytes())));
                sent_here += 1;
                if park_after > 0 && sent_here > park_after {
                    OutboxSendStep::Abandon
                } else {
                    OutboxSendStep::Complete
                }
            },
        )
        .await;
        total.merge(&out);
        if out.abandoned() > 0 {
            // 送出の途中で止まった状態。親が SIGKILL するまで動かない。
            emit("parked");
            std::future::pending::<()>().await;
        }
        if out.errors() > 0 || out.over_limit() > 0 || stop.load(Ordering::SeqCst) {
            return total;
        }
        pause(20).await;
    }
}

// ---------------------------------------------------------------- 親プロセス側

#[derive(Default)]
pub struct ChildState {
    pub sent: Vec<OutboxJti>,
    /// `sent` と同じ順に、行を受け取った時刻。
    pub sent_at: Vec<Instant>,
    pub ready: bool,
    pub parked: usize,
    pub summary: Option<(usize, usize, usize)>,
    pub truncated: usize,
}

pub struct SenderProcess {
    pub handle: InstanceFaultHandle,
    pub stdin: Option<ChildStdin>,
    pub state: Arc<Mutex<ChildState>>,
    pub reader: Option<JoinHandle<()>>,
}

pub fn read_events(out: impl Read, state: &Mutex<ChildState>) {
    let mut r = BufReader::new(out);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match r.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let got_at = Instant::now();
        let mut st = state.lock().expect("state");
        if buf.last() != Some(&b'\n') {
            // kill で切れた末尾の行は数えない（完了の前に書くので、その件は取り直しで再送される）。
            st.truncated += 1;
            continue;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            continue;
        };
        // libtest が「test 名 ... 」を改行なしで出すので、最初の行は印が行の途中に来る。
        let line = line.trim_end();
        let Some(at) = line.find(EV) else {
            continue;
        };
        let body = &line[at + EV.len()..];
        if let Some(h) = body.strip_prefix("sent ") {
            if let Some(j) = unhex(h).and_then(OutboxJti::new) {
                st.sent.push(j);
                st.sent_at.push(got_at);
            }
        } else if body == "ready" {
            st.ready = true;
        } else if body == "parked" {
            st.parked += 1;
        } else if let Some(rest) = body.strip_prefix("summary ") {
            let n: Vec<usize> = rest
                .split_whitespace()
                .filter_map(|kv| kv.split_once('=').and_then(|(_, v)| v.parse().ok()))
                .collect();
            if let [e, c, o] = n[..] {
                st.summary = Some((e, c, o));
            }
        }
    }
}

pub fn spawn_sender_process(
    ep: &DatabaseEndpoint,
    child_name: &str,
    proc_no: u8,
    park_after: usize,
    lease_ms: u32,
) -> SenderProcess {
    spawn_child(ep, child_name, proc_no, park_after, lease_ms, false)
}

/// `SenderProcess::go` を呼ぶまで貸出を取らない子を起こす。
pub fn spawn_gated_sender_process(
    ep: &DatabaseEndpoint,
    child_name: &str,
    proc_no: u8,
    park_after: usize,
    lease_ms: u32,
) -> SenderProcess {
    spawn_child(ep, child_name, proc_no, park_after, lease_ms, true)
}

fn spawn_child(
    ep: &DatabaseEndpoint,
    child_name: &str,
    proc_no: u8,
    park_after: usize,
    lease_ms: u32,
    gated: bool,
) -> SenderProcess {
    let gated = u8::from(gated);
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
    let mut stdin = child.stdin.take().expect("child stdin");
    let stdout = child.stdout.take().expect("child stdout");
    // SECR-10・SECR-30・SECR-33: パスワードの hex も設定の行も生成直後に包み、送信の引数だけで借りて直後に破棄する。
    let pw_hex = SecretString::new(hex(ep.password.expose().as_bytes()));
    let cfg = SecretString::new(format!(
        "{} {} {} {} {} {proc_no} {park_after} {lease_ms} {gated}\n",
        hex(ep.host.as_bytes()),
        ep.port,
        hex(ep.user.as_bytes()),
        hex(ep.dbname.as_bytes()),
        pw_hex.expose(),
    ));
    drop(pw_hex);
    stdin
        .write_all(cfg.expose().as_bytes())
        .expect("write config");
    drop(cfg);
    stdin.flush().expect("flush config");
    let state = Arc::new(Mutex::new(ChildState::default()));
    let st = Arc::clone(&state);
    let reader = std::thread::spawn(move || read_events(stdout, &st));
    SenderProcess {
        handle: InstanceFaultHandle::adopt(child),
        stdin: Some(stdin),
        state,
        reader: Some(reader),
    }
}

impl SenderProcess {
    /// 合図待ちの子に貸出の取得を始めさせる。
    pub fn go(&mut self) {
        let stdin = self.stdin.as_mut().expect("child stdin");
        stdin.write_all(b"go\n").expect("write go");
        stdin.flush().expect("flush go");
    }

    pub fn sent_len(&self) -> usize {
        self.state.lock().expect("state").sent.len()
    }

    /// stdin を閉じて停止させ、正常終了と summary の行を確かめる。
    pub fn stop_and_finish(&mut self) -> (Vec<OutboxJti>, OutboxSenderOutcome, usize) {
        drop(self.stdin.take());
        let exit = self
            .handle
            .wait_exit(Duration::from_secs(60))
            .expect("child exits");
        assert_eq!((exit.code, exit.signal), (Some(0), None), "child exit");
        self.join_reader();
        let st = self.state.lock().expect("state");
        let (e, c, o) = st.summary.expect("summary line");
        let out = OutboxSenderOutcome::from_counts(st.sent.len(), c, e, o, 0);
        (st.sent.clone(), out, st.truncated)
    }

    pub fn join_reader(&mut self) {
        if let Some(r) = self.reader.take() {
            r.join().expect("reader");
        }
    }
}

pub fn sender_ids(proc_no: u8) -> Vec<Vec<u8>> {
    (0..SENDERS)
        .map(|s| vec![SENDER_TAG, proc_no, u8::try_from(s).expect("small")])
        .collect()
}

/// 指定した送信者が貸出を持つ未完了の行の `jti`。
pub async fn held_by(pool: &PgPool, proc_no: u8) -> Vec<OutboxJti> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT jti FROM outbox_notices WHERE leased_by = ANY($1) AND completed_at_ms IS NULL",
    )
    .bind(sender_ids(proc_no))
    .fetch_all(pool)
    .await
    .expect("held");
    rows.into_iter().filter_map(OutboxJti::new).collect()
}

pub async fn open_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM outbox_notices WHERE completed_at_ms IS NULL")
        .fetch_one(pool)
        .await
        .expect("count")
}

pub async fn wait_for<F, Fut>(what: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let start = Instant::now();
    while !cond().await {
        assert!(start.elapsed() < WAIT_LIMIT, "timeout: {what}");
        pause(20).await;
    }
}

/// 期限切れの取り直しでまだ貸せる件数（0 か 1）。
pub async fn probe_leftover(store: &Store, lease_ms: u32) -> usize {
    let id = OutboxSenderId::new(vec![0xB6]).expect("id");
    let lease = NonZeroU32::new(lease_ms).expect("nonzero");
    let at = wall_ms() + i64::from(lease_ms) + 1;
    usize::from(
        store
            .lease_outbox_notice(&id, at, lease)
            .await
            .expect("probe lease")
            .is_some(),
    )
}
