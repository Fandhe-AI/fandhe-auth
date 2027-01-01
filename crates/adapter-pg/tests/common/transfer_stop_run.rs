//! 転送の完了を待つ発行を、繰り返しながら signal で止める試験の駆動部（試験専用。TASK-483 4/6・AAUD-11・AAUD-9）。
//!
//! 業務の DB と保存先は別のインスタンス。止める位置は試験の DDL だけで決める（DPOL-30〜32）。
//! 子の設定は stdin の 1 行で渡し、argv・環境変数に置かない（SECR-6・SECR-10）。出力は点の名前と件数だけ（SECR-23）。

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use super::idle;
use super::issuance_stop::{
    AFTER_RETURN, CHILD_APP, EV, OpOutcome, POINTS, Route, derive, emit, hex, hold,
    install_stop_function, prepare, release, run_op, run_op_on, set_point, unhex,
    wait_backends_gone, wait_parked,
};
use super::issuance_stop_run::{self, StopSignal, TRIALS, WAIT, assert_no_unrecorded};
use super::transfer_store::{
    Copied, PgSink, committed_issuances, compare, config, connect_options, install_sink_schema,
    stored_copies, writer_pool,
};
use super::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{PgRevocationStore, PgTransferredIssuance};
use fandhe_auth_core::db_contract::{IssuanceRecordTransfer, PrincipalId, SessionId, StoreError};
use fandhe_auth_it_harness::fault::{FaultTimeline, InstanceFaultHandle};
use fandhe_auth_it_harness::{
    BackupHandle, Database, DatabaseConfig, DatabaseEndpoint, EndpointHandle, Harness,
    HarnessConfig, RunningHarness,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 保存先の側の停止点（追記の前・追記の commit の処理の中）。
pub const SINK_BEFORE_WRITE: &str = "sink_before_write";
pub const SINK_AT_COMMIT: &str = "sink_at_commit";

const SINK_TRIGGERS: [&str; 3] = [
    "CREATE TRIGGER s_before_write BEFORE INSERT ON issuance_record_copies FOR EACH ROW EXECUTE FUNCTION issuance_stop('sink_before_write')",
    "CREATE CONSTRAINT TRIGGER s_at_commit AFTER INSERT ON issuance_record_copies DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION issuance_stop('sink_at_commit')",
    "GRANT SELECT ON issuance_stop_points TO issuance_sink_writer",
];

/// 子が待つ上限。上限切れが signal より先に起きないよう、範囲の上端にする。
const CHILD_WAIT_SECS: u64 = 30;

pub type Sleep = fn(Duration) -> tokio::time::Sleep;
pub type Store = PgTransferredIssuance<PgSink, Sleep>;

pub fn store(business: &PgPool, sink_pool: &PgPool, wait: Option<Duration>) -> Store {
    PgTransferredIssuance::new(
        business.clone(),
        PgSink::new(sink_pool.clone()),
        &config(wait),
        tokio::time::sleep as Sleep,
    )
}

/// 業務の DB と、保存先の DB の 2 インスタンス。
pub struct Env {
    business_running: RunningHarness,
    sink_running: RunningHarness,
    /// 業務の DB の親の接続。
    pub pool: PgPool,
    ep: DatabaseEndpoint,
    /// 保存先の管理用の接続（準備・lock・バックエンドの終了・読み返し）。
    pub sink_admin: PgPool,
    /// 保存先の追記の主体の接続（止める trigger に掛からない名前）。
    pub sink_writer: PgPool,
    pub sink_ep: DatabaseEndpoint,
    pub sink_handle: EndpointHandle,
    /// 業務の DB のバックアップと復元の口。
    backup: BackupHandle,
}

impl Env {
    pub async fn start() -> Self {
        let (business_running, pool, ep, backup) = issuance_stop_run::start_with_backup().await;
        let db = Database::new(DatabaseConfig::new());
        let sink_handle = db.endpoint_handle();
        let sink_running =
            Harness::start(HarnessConfig::new().with(Box::new(db))).expect("sink harness starts");
        let sink_ep = sink_handle.get().expect("sink endpoint");
        let sink_admin = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(connect_options(&sink_ep))
            .await
            .expect("sink admin");
        let id = "SELECT system_identifier FROM pg_control_system()";
        let business_id: i64 = sqlx::query_scalar(id)
            .fetch_one(&pool)
            .await
            .expect("business id");
        let sink_id: i64 = sqlx::query_scalar(id)
            .fetch_one(&sink_admin)
            .await
            .expect("sink id");
        assert!(business_id != sink_id, "sink must be a separate instance");
        install_sink_schema(&sink_admin).await;
        install_stop_function(&sink_admin).await;
        for ddl in SINK_TRIGGERS {
            sqlx::query(ddl)
                .execute(&sink_admin)
                .await
                .expect("sink trigger");
        }
        let sink_writer = writer_pool(&sink_ep, "it-issuance-sink").await;
        Self {
            business_running,
            sink_running,
            pool,
            ep,
            sink_admin,
            sink_writer,
            sink_ep,
            sink_handle,
            backup,
        }
    }

    /// 業務の DB の論理バックアップ。停止点と lock が無い時点で呼ぶ（メモリだけで持つ）。
    pub fn backup(&self) -> Vec<u8> {
        self.backup.backup().expect("backup")
    }

    /// 業務の DB だけを戻し、接続を張り直す。呼ぶ前に子と lock の接続を残さない。保存先は戻さない。
    pub async fn restore(&mut self, archive: &[u8]) {
        self.pool.close().await;
        idle::wait_sessions_gone(&self.ep).await;
        self.backup.restore(archive).expect("restore");
        self.pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(connect_options(&self.ep))
            .await
            .expect("reconnect");
    }

    /// 後送りを 1 回呼ぶ。
    pub async fn backfill(&self) -> Result<(), StoreError> {
        store(&self.pool, &self.sink_writer, None)
            .transfer_pending_issuance_records()
            .await
    }

    pub async fn stop(self) {
        self.pool.close().await;
        self.sink_admin.close().await;
        self.sink_writer.close().await;
        self.business_running.stop().expect("stops");
        self.sink_running.stop().expect("sink stops");
    }
}

/// `seed` の発行の記録（commit されていれば 1 件）。
pub async fn record_of(pool: &PgPool, route: Route, seed: &str) -> Option<Copied> {
    let (sql, label) = match route {
        Route::Exchange => (
            "SELECT record_id::text FROM auth_code_change_records WHERE code_sha256 = $1 AND kind = 'issuance'",
            "code",
        ),
        Route::Rotate => (
            concat!(
                "SELECT r.record_id::text FROM refresh_change_records r JOIN refresh_tokens t ",
                "ON t.lineage_id = r.lineage_id WHERE t.refresh_sha256 = $1 AND r.kind = 'issuance'",
            ),
            "cur",
        ),
    };
    let ids: Vec<String> = sqlx::query_scalar(sql)
        .bind(sha256(&derive(seed, label)))
        .fetch_all(pool)
        .await
        .expect("record of issuance");
    assert!(ids.len() <= 1, "one issuance record per input");
    let id = ids.into_iter().next()?;
    let found = committed_issuances(pool)
        .await
        .into_iter()
        .find(|c| c.id == id);
    Some(found.expect("committed record"))
}

/// `seed` の入力に結び付ける本人。件ごとに違う値にする。
pub fn principal_of(seed: &str) -> PrincipalId {
    PrincipalId::new(sha256(&derive(seed, "principal"))).expect("principal")
}

/// [`prepare`] に加えて、系列の持ち主になるセッションに本人を結び付ける（写しは本人を要る）。
pub async fn prepare_linked(pool: &PgPool, route: Route, seed: &str) {
    prepare(pool, route, seed).await;
    let principal = principal_of(seed);
    match route {
        Route::Exchange => {
            let session = SessionId::new(derive(seed, "session")).expect("session");
            PgRevocationStore::new(pool.clone())
                .seed_session_principal(&session, &principal)
                .await
                .expect("seed principal");
        }
        Route::Rotate => {
            let linked = sqlx::query(concat!(
                "INSERT INTO session_principals (session_row_id, principal_id) ",
                "SELECT o.session_row_id, $2 FROM refresh_tokens t ",
                "JOIN refresh_lineage_owners o ON o.lineage_id = t.lineage_id WHERE t.refresh_sha256 = $1",
            ))
            .bind(sha256(&derive(seed, "cur")))
            .bind(principal.as_bytes())
            .execute(pool)
            .await
            .expect("seed principal")
            .rows_affected();
            assert_eq!(linked, 1, "one session to link");
        }
    }
}

/// 子の接続（止まったバックエンドを含む）を終わらせる。
pub async fn terminate_child_backends(admin: &PgPool) {
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1 AND datname = current_database()",
    )
    .bind(CHILD_APP)
    .execute(admin)
    .await
    .expect("terminate");
}

// ---------------------------------------------------------------- 子プロセス側

/// 子の入口の本体。argv に `child_name` があるときだけ動く。
///
/// stdin の 1 行目は業務の DB と保存先の接続情報（各 `host port user dbname password`）・経路・seed・待つ上限。
/// 以降の `go <番号>` の行ごとに 1 件を発行し、`returned`・`unknown`・`failed` と番号だけを出す。
pub fn run_transfer_child(child_name: &str) {
    if !std::env::args().any(|a| a == child_name) {
        return;
    }
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let f: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(f.len(), 13, "child config");
    let text = |i: usize| String::from_utf8(unhex(f[i]).expect("hex")).expect("utf8");
    let endpoint = |at: usize| {
        let password = SecretString::new(text(at + 4));
        PgConnectOptions::new()
            .host(&text(at))
            .port(f[at + 1].parse().expect("port"))
            .username(&text(at + 2))
            .database(&text(at + 3))
            .password(password.expose())
            .application_name(CHILD_APP)
            .ssl_mode(PgSslMode::Require)
    };
    let business = endpoint(0);
    let sink = endpoint(5).options([("role", "issuance_sink_writer")]);
    let route = Route::parse(f[10]).expect("route");
    let seed = SecretString::new(f[11].to_owned());
    let wait = Duration::from_secs(f[12].parse().expect("wait"));
    // SECR-10・SECR-22: 設定の行は使い終えたら包んで破棄する。
    drop(f);
    drop(SecretString::new(line));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let connect = |opts| PgPoolOptions::new().max_connections(2).connect_with(opts);
        let pool = connect(business).await.expect("connect");
        let sink_pool = connect(sink).await.expect("sink connect");
        let store = store(&pool, &sink_pool, Some(wait));
        emit("ready");
        let mut command = String::new();
        loop {
            command.clear();
            if std::io::stdin().read_line(&mut command).unwrap_or(0) == 0 {
                break;
            }
            let Some(n) = command.trim().strip_prefix("go ") else {
                break;
            };
            let seed_n = SecretString::new(derive(seed.expose(), n));
            let word = match run_op_on(&store, &store, route, seed_n.expose()).await {
                Ok(OpOutcome::Issued) => "returned",
                Err(StoreError::Unknown) => "unknown",
                _ => "failed",
            };
            emit(&format!("{word} {n}"));
        }
    });
}

// ---------------------------------------------------------------- 親プロセス側

struct TransferChild {
    handle: InstanceFaultHandle,
    stdin: Option<ChildStdin>,
    lines: Arc<Mutex<Vec<String>>>,
    reader: Option<JoinHandle<()>>,
}

fn read_lines(out: impl Read, lines: &Mutex<Vec<String>>) {
    for line in BufReader::new(out).lines() {
        let Ok(line) = line else { return };
        // libtest の出力が同じ行の前に付くことがある。
        if let Some(at) = line.find(EV) {
            lines
                .lock()
                .expect("lines")
                .push(line[at + EV.len()..].trim_end().to_owned());
        }
    }
}

fn spawn(env: &Env, child_name: &str, route: Route, seed: &SecretString) -> TransferChild {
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
    // SECR-10・SECR-30: 接続情報と seed の行は生成直後に包み、送った直後に破棄する。
    let part = |ep: &DatabaseEndpoint| {
        let password = SecretString::new(hex(ep.password.expose().as_bytes()));
        SecretString::new(format!(
            "{} {} {} {} {}",
            hex(ep.host.as_bytes()),
            ep.port,
            hex(ep.user.as_bytes()),
            hex(ep.dbname.as_bytes()),
            password.expose(),
        ))
    };
    let (business, sink) = (part(&env.ep), part(&env.sink_ep));
    let cfg = SecretString::new(format!(
        "{} {} {} {} {CHILD_WAIT_SECS}\n",
        business.expose(),
        sink.expose(),
        route.as_str(),
        seed.expose(),
    ));
    stdin
        .write_all(cfg.expose().as_bytes())
        .expect("write config");
    stdin.flush().expect("flush config");
    drop((business, sink, cfg));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&lines);
    let reader = std::thread::spawn(move || read_lines(stdout, &shared));
    TransferChild {
        handle: InstanceFaultHandle::adopt(child),
        stdin: Some(stdin),
        lines,
        reader: Some(reader),
    }
}

impl TransferChild {
    fn go(&mut self, n: u32) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "go {n}").expect("go");
        stdin.flush().expect("flush go");
    }

    fn has(&self, line: &str) -> bool {
        self.lines.lock().expect("lines").iter().any(|l| l == line)
    }

    /// `line` が来るまで待つ。
    async fn wait_line(&self, line: &str) -> bool {
        let start = Instant::now();
        while !self.has(line) {
            if start.elapsed() >= WAIT {
                return false;
            }
            super::issuance_stop::pause(5).await;
        }
        true
    }

    /// signal で終わらせ、出力を読み切る。
    fn kill(&mut self, signal: StopSignal, ctx: &str) {
        let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
        signal.send(&mut self.handle, &mut tl);
        let exit = self.handle.wait_exit(WAIT).expect("child exits");
        assert_eq!(
            (exit.signal, exit.code),
            (Some(signal.expected_signal()), None),
            "{ctx}: exit"
        );
        drop(self.stdin.take());
        if let Some(reader) = self.reader.take() {
            reader.join().expect("reader");
        }
    }
}

/// 1 試行の結果。
pub struct Trial {
    /// 3 件目が commit されたか。
    pub committed: bool,
    pub returned: bool,
    /// commit 済みで、後送りの前に保存先へ届いていない記録の ID。
    pub missing: Option<String>,
}

/// 同じ子で 2 件を発行した後、3 件目を `point` で止める。
pub async fn trial(
    env: &Env,
    signal: StopSignal,
    child_name: &str,
    route: Route,
    point: &str,
    prepared: &mut i64,
) -> Trial {
    let ctx = format!("{signal:?} {route:?} {point} #{prepared}");
    let seed = SecretString::new(rand_secret());
    let seeds = [1, 2, 3].map(|n: u32| SecretString::new(derive(seed.expose(), &n.to_string())));
    for s in &seeds {
        prepare_linked(&env.pool, route, s.expose()).await;
        *prepared += 1;
    }
    let mut child = spawn(env, child_name, route, &seed);
    assert!(child.wait_line("ready").await, "{ctx}: not ready");
    for n in [1, 2] {
        child.go(n);
        assert!(
            child.wait_line(&format!("returned {n}")).await,
            "{ctx}: normal issuance {n}"
        );
    }

    let in_sink = point == SINK_BEFORE_WRITE || point == SINK_AT_COMMIT;
    let stop_db = if in_sink { &env.sink_admin } else { &env.pool };
    let trigger = point != AFTER_RETURN;
    let mut lock = stop_db.acquire().await.expect("acquire");
    if trigger {
        set_point(stop_db, point, true).await;
        hold(&mut lock).await;
    }
    child.go(3);
    // 止まったことを確かめられない試行は失敗で、数に入れない。
    if trigger {
        assert!(wait_parked(stop_db, WAIT).await, "{ctx}: did not park");
    } else {
        assert!(child.wait_line("returned 3").await, "{ctx}: no return");
    }
    child.kill(signal, &ctx);
    // 追記の前で止まった点は、届かない形にするため、終わらせてから lock を解く。
    if point == SINK_BEFORE_WRITE {
        terminate_child_backends(&env.sink_admin).await;
        assert!(
            wait_backends_gone(&env.sink_admin, WAIT).await,
            "{ctx}: sink backend remains"
        );
    }
    if trigger {
        release(&mut lock).await;
    }
    drop(lock);
    for db in [&env.pool, &env.sink_admin] {
        assert!(wait_backends_gone(db, WAIT).await, "{ctx}: backend remains");
    }
    if trigger {
        set_point(stop_db, point, false).await;
    }

    let returned = child.has("returned 3");
    assert_eq!(returned, !trigger, "{ctx}: returned");
    assert!(
        !child.has("unknown 3") && !child.has("failed 3"),
        "{ctx}: the stopped issuance finished"
    );
    let record = record_of(&env.pool, route, seeds[2].expose()).await;
    let committed = record.is_some();
    match point {
        "at_commit" => {}
        SINK_BEFORE_WRITE | SINK_AT_COMMIT | AFTER_RETURN => {
            assert!(committed, "{ctx}: not committed")
        }
        _ => assert!(!committed, "{ctx}: something committed"),
    }

    // 常に成り立つもの（後送りの前）。
    let stored = stored_copies(&env.sink_admin).await;
    for (i, s) in seeds.iter().enumerate() {
        if i < 2 || returned {
            let own = record_of(&env.pool, route, s.expose())
                .await
                .expect("returned issuance has a record");
            assert!(stored.contains(&own), "{ctx}: returned but not stored");
        }
    }
    let diff = compare(&env.pool, &env.sink_admin).await;
    assert_eq!(
        (diff.extra.len(), diff.mismatched.len()),
        (0, 0),
        "{ctx}: extra or mismatched"
    );
    assert_no_unrecorded(&env.pool, route, *prepared, &ctx).await;

    let missing = record
        .as_ref()
        .filter(|r| !stored.contains(r))
        .map(|r| r.id.clone());
    if committed {
        let expect_missing = matches!(point, "at_commit" | SINK_BEFORE_WRITE);
        assert_eq!(
            missing.is_some(),
            expect_missing,
            "{ctx}: sink before back-fill"
        );
    } else {
        // 陽性の証拠: commit されなかった入力は、出し直すと成功して保存先に届く。
        let parent = store(&env.pool, &env.sink_writer, None);
        assert_eq!(
            run_op_on(&parent, &parent, route, seeds[2].expose()).await,
            Ok(OpOutcome::Issued),
            "{ctx}: retry"
        );
        let own = record_of(&env.pool, route, seeds[2].expose())
            .await
            .expect("retried record");
        assert!(
            stored_copies(&env.sink_admin).await.contains(&own),
            "{ctx}: retry not stored"
        );
    }
    Trial {
        committed,
        returned,
        missing,
    }
}

/// 陰性対照: 転送の待ちを通らない発行は、突き合わせに欠け 1 件で出て、後送りで消える。
async fn control(env: &Env, route: Route) {
    let seed = SecretString::new(rand_secret());
    prepare_linked(&env.pool, route, seed.expose()).await;
    assert!(run_op(&env.pool, route, seed.expose()).await, "control");
    assert_eq!(
        compare(&env.pool, &env.sink_admin).await.counts(),
        (1, 0, 0)
    );
    assert_eq!(env.backfill().await, Ok(()));
    assert_eq!(
        compare(&env.pool, &env.sink_admin).await.counts(),
        (0, 0, 0)
    );
}

/// 全ての点で `TRIALS` 回ずつ止める。点ごとに、後送りの前の欠けと後送りの後の一致を照合する。
pub async fn run_transfer_route(signal: StopSignal, child_name: &str, route: Route) {
    let env = Env::start().await;
    control(&env, route).await;
    let mut prepared: i64 = 1;
    let points = POINTS
        .into_iter()
        .chain([SINK_BEFORE_WRITE, SINK_AT_COMMIT, AFTER_RETURN]);
    for point in points {
        let (mut committed, mut returned) = (0u32, 0u32);
        let mut missing = BTreeSet::new();
        for _ in 0..TRIALS {
            let t = trial(&env, signal, child_name, route, point, &mut prepared).await;
            committed += u32::from(t.committed);
            returned += u32::from(t.returned);
            missing.extend(t.missing);
        }
        let diff = compare(&env.pool, &env.sink_admin).await;
        // assert_eq! は ID を出すので、件数だけで失敗させる。
        assert!(
            diff.missing == missing,
            "{point}: missing before back-fill differs: {} vs {}",
            diff.missing.len(),
            missing.len()
        );
        if point == SINK_BEFORE_WRITE {
            assert_eq!(missing.len(), TRIALS as usize, "{point}: empty comparison");
        }
        assert_eq!(env.backfill().await, Ok(()), "{point}: back-fill");
        assert_eq!(
            compare(&env.pool, &env.sink_admin).await.counts(),
            (0, 0, 0),
            "{point}: after back-fill"
        );
        println!(
            "{signal:?} {route:?} point={point} verified={TRIALS} committed={committed} returned={returned} missing_before_backfill={}",
            missing.len()
        );
    }
    env.stop().await;
}
