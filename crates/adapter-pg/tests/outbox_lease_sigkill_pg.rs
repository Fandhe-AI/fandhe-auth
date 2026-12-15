//! SIGKILL からの回復を PostgreSQL 参照実装と子プロセスで確かめる（TASK-599 5/8。ADB-14・AUDB-22）。Docker が要るので `#[ignore]`。
//!
//! 子プロセスは、この試験のバイナリを引数付きで起動し直したもの（`outbox_sender_child`）。接続先は stdin の 1 行で渡し、
//! argv・環境変数に置かない（SECR-6）。役割を環境変数・feature で切り替えない（DPOL-30〜32）。
//! 子の入口は argv に自分の名前があるときだけ動き、`make it-db` の `--ignored` の全件の流しでは何もしない。
//! 規模・期限・止まるまでの件数は試験の値で要件の値ではない（AUDB-23）。(3) で回復時間の最大値を測る（#790）。
//! 期限以下かは記録だけで合否に入れない（判定は人。ACPT-7）。
//! 参照実装での合格は `AUDB-22` の確定にも組込み先の合格にも数えない（ACPT-7）。出力・失敗の文言は件数だけ（SECR-23〜27）。
#![cfg(unix)]

use std::fmt::Write as _;
use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::num::NonZeroU32;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fandhe_auth_adapter_pg::{PgRevocationStore, install_revocation_schema};
use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore, StoreError,
};
use fandhe_auth_db_tests::contract::revocation::{
    OutboxKillTally, OutboxNoticeSeed, OutboxSendStep, OutboxSenderOutcome, run_outbox_sender,
    seed_outbox_notices, tally_outbox_sends_after_kill,
};
use fandhe_auth_it_harness::fault::{FaultTimeline, InstanceFaultHandle};
use fandhe_auth_it_harness::record::UtcTimestamp;
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 子の試験名。argv にこの名前があるときだけ子として動く。
const CHILD_NAME: &str = "outbox_sender_child";
/// 1 プロセスあたりの送信者の数・投入の件数（PoC-1 の形。試験の値）。
const SENDERS: usize = 8;
const NOTICES: usize = 10_000;
/// 貸出の期限（試験の値。AUDB-23）。止める前の待ちが遅い CI で延びても、生き残り側が
/// 止める側の貸出を SIGKILL の前に取り直さない長さにする。
const LEASE_MS: u32 = 20_000;
/// 止められる側の送信者が、完了まで送ってから止まるまでの件数（試験の値）。
const PARK_AFTER: usize = 100;
/// 止める条件の、送出の合計の下限（規模の途中で止める。試験の値）。
const KILL_AFTER_SENT: usize = 2_000;
/// 子の行の印。
const EV: &str = "outbox-event ";
/// 子の送信者 ID の印（`outbox_lease_contract_pg` の 0xB1・0xB2 と分ける）。
const SENDER_TAG: u8 = 0xB3;
/// 回復時間の測定（(3)）の値。どれも試験の値で要件の値ではない（AUDB-23）。
const RECOVERY_LEASES_MS: [u32; 3] = [2_000, 5_000, 10_000];
const RECOVERY_ROUNDS: usize = 2;
const RECOVERY_NOTICES: usize = 4_000;
/// 待ちの上限。
const WAIT_LIMIT: Duration = Duration::from_secs(120);

/// 孤児規則のための包み。準備は参照実装の固有の投入へ、貸出と完了は契約の操作へ委譲する。
struct Store(PgRevocationStore);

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

fn wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn connect_options(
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// 待ちの 1 刻み。tokio の時間の機能に頼らず、ブロッキングの待ちを別スレッドへ出す。
async fn pause(ms: u64) {
    let _ =
        tokio::task::spawn_blocking(move || std::thread::sleep(Duration::from_millis(ms))).await;
}

// ---------------------------------------------------------------- 子プロセス側

/// 子の入口。親が引数付きで起動し直したときだけ動く。stdin の 1 行目の設定で、送信者 8 本を動かす。
///
/// 設定は `host port user dbname password proc_no park_after lease_ms`（欄は hex、数は 10 進）。stdin が閉じたら停止する。
/// `park_after` が 0 でなければ、各送信者はその件数を完了まで送った後の次の貸出で、完了せずに止まり続ける。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn outbox_sender_child() {
    if !std::env::args().any(|a| a == CHILD_NAME) {
        return;
    }
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let f: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(f.len(), 8, "child config");
    let text = |i: usize| String::from_utf8(unhex(f[i]).expect("hex")).expect("utf8");
    let (host, user, dbname) = (text(0), text(2), text(3));
    let password = SecretString::new(text(4));
    let port: u16 = f[1].parse().expect("port");
    let proc_no: u8 = f[5].parse().expect("proc");
    let park_after: usize = f[6].parse().expect("park");
    let lease_ms: u32 = f[7].parse().expect("lease");
    let lease = NonZeroU32::new(lease_ms).expect("lease nonzero");
    // SECR-10・SECR-22: 設定の行（パスワードの hex を含む）は使い終えたら包んで破棄し、消去する。
    drop(f);
    drop(SecretString::new(line));

    let stop = Arc::new(AtomicBool::new(false));
    let stop_w = Arc::clone(&stop);
    std::thread::spawn(move || {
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
            .connect_with(connect_options(&host, port, &user, &dbname, &password))
            .await
            .expect("connect");
        emit("ready");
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
fn emit(body: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("{EV}{body}\n").as_bytes());
    let _ = out.flush();
}

async fn child_sender(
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
struct ChildState {
    sent: Vec<OutboxJti>,
    /// `sent` と同じ順に、行を受け取った時刻。
    sent_at: Vec<Instant>,
    ready: bool,
    parked: usize,
    summary: Option<(usize, usize, usize)>,
    truncated: usize,
}

struct SenderProcess {
    handle: InstanceFaultHandle,
    stdin: Option<ChildStdin>,
    state: Arc<Mutex<ChildState>>,
    reader: Option<JoinHandle<()>>,
}

fn read_events(out: impl Read, state: &Mutex<ChildState>) {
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

fn spawn_sender_process(
    ep: &DatabaseEndpoint,
    proc_no: u8,
    park_after: usize,
    lease_ms: u32,
) -> SenderProcess {
    let exe = std::env::current_exe().expect("current exe");
    let mut child = Command::new(exe)
        .args([
            CHILD_NAME,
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
        "{} {} {} {} {} {proc_no} {park_after} {lease_ms}\n",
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
    fn sent_len(&self) -> usize {
        self.state.lock().expect("state").sent.len()
    }

    /// stdin を閉じて停止させ、正常終了と summary の行を確かめる。
    fn stop_and_finish(&mut self) -> (Vec<OutboxJti>, OutboxSenderOutcome, usize) {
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

    fn join_reader(&mut self) {
        if let Some(r) = self.reader.take() {
            r.join().expect("reader");
        }
    }
}

fn sender_ids(proc_no: u8) -> Vec<Vec<u8>> {
    (0..SENDERS)
        .map(|s| vec![SENDER_TAG, proc_no, u8::try_from(s).expect("small")])
        .collect()
}

/// 指定した送信者が貸出を持つ未完了の行の `jti`。
async fn held_by(pool: &PgPool, proc_no: u8) -> Vec<OutboxJti> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT jti FROM outbox_notices WHERE leased_by = ANY($1) AND completed_at_ms IS NULL",
    )
    .bind(sender_ids(proc_no))
    .fetch_all(pool)
    .await
    .expect("held");
    rows.into_iter().filter_map(OutboxJti::new).collect()
}

async fn open_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM outbox_notices WHERE completed_at_ms IS NULL")
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn wait_for<F, Fut>(what: &str, mut cond: F)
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

/// 強制終了なし: 2 つの子プロセス × 8 送信者で流し、重複 0・取りこぼし 0 を確かめる。
async fn run_without_kill(pool: &PgPool, store: &Store, ep: &DatabaseEndpoint) -> OutboxKillTally {
    let seeded = seed_outbox_notices(store, 0xB4, NOTICES)
        .await
        .expect("seed");
    let mut a = spawn_sender_process(ep, 0, 0, LEASE_MS);
    let mut b = spawn_sender_process(ep, 1, 0, LEASE_MS);
    wait_for("drain", || async { open_count(pool).await == 0 }).await;
    let (sa, oa, ta) = a.stop_and_finish();
    let (sb, mut ob, tb) = b.stop_and_finish();
    ob.merge(&oa);
    let leftover = probe_leftover(store, LEASE_MS).await;
    tally_outbox_sends_after_kill(&seeded, &sa, &sb, &[], &ob, leftover, ta + tb)
}

/// 期限切れの取り直しでまだ貸せる件数（0 か 1）。
async fn probe_leftover(store: &Store, lease_ms: u32) -> usize {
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

/// SIGKILL あり: 止める側を貸出を持つ未完了の行を作ってから SIGKILL し、生き残り側の回復を確かめる。
async fn run_with_sigkill(pool: &PgPool, store: &Store, ep: &DatabaseEndpoint) -> OutboxKillTally {
    let seeded = seed_outbox_notices(store, 0xB5, NOTICES)
        .await
        .expect("seed");
    let mut survivor = spawn_sender_process(ep, 0, 0, LEASE_MS);
    let mut victim = spawn_sender_process(ep, 1, PARK_AFTER, LEASE_MS);

    // 止める前の状態: 8 本が止まり、貸出を持つ未完了の行があり、送出が規模の途中まで進んでいる。
    let start = Instant::now();
    let held = loop {
        let parked = victim.state.lock().expect("state").parked;
        let total_sent = victim.sent_len() + survivor.sent_len();
        if parked == SENDERS {
            let held = held_by(pool, 1).await;
            assert!(!held.is_empty(), "no leased open notice before kill");
            if total_sent >= KILL_AFTER_SENT {
                break held;
            }
        }
        assert!(start.elapsed() < WAIT_LIMIT, "timeout: pre-kill state");
        pause(20).await;
    };

    let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
    victim.handle.sigkill(&mut tl).expect("sigkill");
    let exit = victim
        .handle
        .wait_exit(Duration::from_secs(30))
        .expect("victim exits");
    assert_eq!(
        (exit.signal, exit.code),
        (Some(9), None),
        "victim killed by SIGKILL"
    );
    // 期限が切れる前に、貸出を持つ未完了の行が残っていることを読み直す。
    assert_eq!(held_by(pool, 1).await.len(), held.len(), "held after kill");
    victim.join_reader();

    wait_for("recovery", || async { open_count(pool).await == 0 }).await;
    let (survivor_sent, outcome, truncated_s) = survivor.stop_and_finish();
    let (victim_sent, truncated_v) = {
        let st = victim.state.lock().expect("state");
        (st.sent.clone(), st.truncated)
    };
    let leftover = probe_leftover(store, LEASE_MS).await;

    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let record = tl
        .finish(UtcTimestamp::from_unix_seconds(secs))
        .map_err(|_| "finish")
        .expect("timeline finish");
    assert_eq!(record.events().len(), 1, "one injection");

    tally_outbox_sends_after_kill(
        &seeded,
        &victim_sent,
        &survivor_sent,
        &held,
        &outcome,
        leftover,
        truncated_s + truncated_v,
    )
}

/// 回復時間の 1 回分の測定結果（件数と ms だけ。`jti` は持たない。SECR-23〜27）。
struct RecoverySample {
    held: usize,
    max_after_kill_ms: u64,
    max_after_expiry_ms: i64,
    min_held_age_ms: i64,
    within_lease: bool,
}

fn to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// 指定した送信者が貸出を持つ未完了の行の `jti` と、貸出の期限（壁時計の ms）。
async fn held_with_expiry(pool: &PgPool, proc_no: u8) -> Vec<(OutboxJti, i64)> {
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT jti, lease_expires_at_ms FROM outbox_notices WHERE leased_by = ANY($1) AND completed_at_ms IS NULL",
    )
    .bind(sender_ids(proc_no))
    .fetch_all(pool)
    .await
    .expect("held with expiry");
    rows.into_iter()
        .filter_map(|(j, e)| OutboxJti::new(j).map(|j| (j, e)))
        .collect()
}

/// SIGKILL から、止めた側の貸出の行が生き残り側の送出に現れるまでの時間を測る（AUDB-23）。
/// 始点は `FaultTimeline` の事象の時刻、終点は親が `sent` の行を受け取った時刻。
/// 長めに出る測り方で、kill の時機は調整しない。期限以下かは記録だけで合否に入れない（ACPT-7）。
/// 測定が無効（標本 0・kill 前の取り直し・SIGKILL でない終了など）のときだけ panic する。
async fn run_recovery_measurement(
    pool: &PgPool,
    store: &Store,
    ep: &DatabaseEndpoint,
    lease_ms: u32,
) -> RecoverySample {
    sqlx::query("DELETE FROM outbox_notices")
        .execute(pool)
        .await
        .expect("reset");
    let mut survivor = spawn_sender_process(ep, 2, 0, lease_ms);
    let mut victim = spawn_sender_process(ep, 3, 1, lease_ms);
    // 両方が起きてから投入する（先に投入すると、先に起きた側が全件を取りうる）。
    let start = Instant::now();
    while !(survivor.state.lock().expect("state").ready
        && victim.state.lock().expect("state").ready)
    {
        assert!(start.elapsed() < WAIT_LIMIT, "timeout: children ready");
        pause(20).await;
    }
    let seeded = seed_outbox_notices(store, 0xB7, RECOVERY_NOTICES)
        .await
        .expect("seed");
    loop {
        if victim.state.lock().expect("state").parked == SENDERS {
            break;
        }
        assert!(start.elapsed() < WAIT_LIMIT, "timeout: pre-kill state");
        pause(20).await;
    }
    let held = held_with_expiry(pool, 3).await;
    assert!(!held.is_empty(), "no leased open notice before kill");

    let origin = Instant::now();
    let wall_at_origin = wall_ms();
    let mut tl = FaultTimeline::start(origin, SystemTime::now()).expect("timeline");
    assert!(
        held.iter().all(|(_, e)| *e > wall_at_origin),
        "lease expired before kill"
    );
    victim.handle.sigkill(&mut tl).expect("sigkill");
    let exit = victim
        .handle
        .wait_exit(Duration::from_secs(30))
        .expect("victim exits");
    assert_eq!(
        (exit.signal, exit.code),
        (Some(9), None),
        "victim killed by SIGKILL"
    );
    assert_eq!(
        held_with_expiry(pool, 3).await.len(),
        held.len(),
        "held after kill"
    );
    victim.join_reader();

    wait_for("recovery", || async { open_count(pool).await == 0 }).await;
    let (survivor_sent, outcome, truncated_s) = survivor.stop_and_finish();
    let first_sent: Vec<(OutboxJti, Instant)> = {
        let st = survivor.state.lock().expect("state");
        st.sent
            .iter()
            .cloned()
            .zip(st.sent_at.iter().copied())
            .collect()
    };
    let (victim_sent, truncated_v) = {
        let st = victim.state.lock().expect("state");
        (st.sent.clone(), st.truncated)
    };
    let leftover = probe_leftover(store, lease_ms).await;

    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let record = tl
        .finish(UtcTimestamp::from_unix_seconds(secs))
        .map_err(|_| "finish")
        .expect("timeline finish");
    assert_eq!(record.events().len(), 1, "one injection");
    let kill_off = Duration::from_millis(record.events()[0].offset_ms);
    let kill_at = origin + kill_off;
    let kill_wall = wall_at_origin.saturating_add(i64::try_from(kill_off.as_millis()).unwrap_or(0));

    let mut max_after_kill = 0u64;
    let mut max_after_expiry = i64::MIN;
    let mut min_age = i64::MAX;
    for (jti, expires) in &held {
        let at = first_sent
            .iter()
            .find(|(j, _)| j == jti)
            .map(|(_, t)| *t)
            .expect("held notice not re-sent by survivor");
        let after_kill = to_ms(at.saturating_duration_since(kill_at));
        max_after_kill = max_after_kill.max(after_kill);
        let since_kill = i64::try_from(after_kill).unwrap_or(i64::MAX);
        max_after_expiry = max_after_expiry.max(kill_wall.saturating_add(since_kill) - expires);
        min_age = min_age.min(kill_wall - (expires - i64::from(lease_ms)));
    }
    let tally = tally_outbox_sends_after_kill(
        &seeded,
        &victim_sent,
        &survivor_sent,
        &held.iter().map(|(j, _)| j.clone()).collect::<Vec<_>>(),
        &outcome,
        leftover,
        truncated_s + truncated_v,
    );
    assert!(tally.is_clean_after_kill(), "{tally:?}");
    RecoverySample {
        held: held.len(),
        max_after_kill_ms: max_after_kill,
        max_after_expiry_ms: max_after_expiry,
        min_held_age_ms: min_age,
        within_lease: max_after_kill <= u64::from(lease_ms),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn outbox_recovers_from_sigkill_without_loss() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect_with(connect_options(
            &ep.host,
            ep.port,
            &ep.user,
            &ep.dbname,
            &ep.password,
        ))
        .await
        .expect("connect");
    install_revocation_schema(&pool).await.expect("schema");
    let store = Store(PgRevocationStore::new(pool.clone()));

    // (1) 強制終了なし。2 つの OS プロセス × 8 送信者（#787 が接続プールで代えた分）。
    let t0 = run_without_kill(&pool, &store, &ep).await;
    eprintln!("outbox os-process no-kill tally: {t0:?}");
    assert!(t0.is_clean_without_kill(), "{t0:?}");

    sqlx::query("DELETE FROM outbox_notices")
        .execute(&pool)
        .await
        .expect("reset");

    // (2) SIGKILL あり。重複の送出は at-least-once として記録だけにする。
    let t1 = run_with_sigkill(&pool, &store, &ep).await;
    eprintln!("outbox sigkill tally: {t1:?}");
    assert!(t1.is_clean_after_kill(), "{t1:?}");

    // (3) 回復時間の最大値（#790）。同じバイナリの別の試験にすると並列に走って計時が乱れるので、
    // (1)(2) の後に直列で流す。期限以下かは記録だけで、合否に入れない。
    for lease_ms in RECOVERY_LEASES_MS {
        let mut worst = 0u64;
        for round in 0..RECOVERY_ROUNDS {
            let r = run_recovery_measurement(&pool, &store, &ep, lease_ms).await;
            worst = worst.max(r.max_after_kill_ms);
            eprintln!(
                "outbox recovery lease_ms={lease_ms} round={round} held={} max_after_kill_ms={} max_after_expiry_ms={} min_held_age_ms={} within_lease={}",
                r.held,
                r.max_after_kill_ms,
                r.max_after_expiry_ms,
                r.min_held_age_ms,
                r.within_lease
            );
        }
        eprintln!(
            "outbox recovery summary lease_ms={lease_ms} max_after_kill_ms={worst} within_lease={}",
            worst <= u64::from(lease_ms)
        );
    }

    // 参照実装だけが持つ確認: 未完了の行が残らない。
    assert_eq!(open_count(&pool).await, 0);

    pool.close().await;
    running.stop().expect("stops");
}
