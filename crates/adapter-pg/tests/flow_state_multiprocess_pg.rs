//! 進行中の状態の同時消費を 2 つの OS プロセス × 32 接続から流し、成功がちょうど 1 件になることを確かめる
//! （TASK-793 5/6。AUDB-73 の操作 (1)・AUDB-15）。Docker が要る試験は `#[ignore]`。
//! 子はこの試験のバイナリを引数付きで起動し直したもの（`flow_state_child`）。接続先と seed は stdin だけで渡し、
//! argv・環境変数に置かない（SECR-6）。子の入口は argv に自分の名前があるときだけ動き、`--ignored` の全件の流しでは何もしない。
//! 鍵と本体は親が試行ごとに実行時に作る seed から導く（リテラルを書かない。SECR-23）。出力は件数と番号だけ（SECR-23〜27）。
//! この試験に変異は入れない（プロセスをまたぐと重なり方が決まらない）。2 操作の変異の検知は `flow_state_contract_pg.rs`。
//! 試行数・待ちの上限は試験の値で要件の値ではない（AUDB-23）。参照実装での合格は `AUDB-73` の確定にも組込み先の合格にも数えない（ACPT-7）。
#![cfg(unix)]

mod common;

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_adapter_pg::{
    PgConsumeOutcome, PgFlowKey, PgFlowPayload, PgFlowStateStore, PgPutOutcome,
    install_flow_state_schema,
};
use fandhe_auth_db_tests::contract::consume_once::{
    AttemptOp, CONNECTIONS_PER_PROCESS, ConsumeAttempt, ConsumeOnceTally, PROCESSES,
    race_consume_attempts,
};
use fandhe_auth_it_harness::fault::InstanceFaultHandle;
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const CHILD_NAME: &str = "flow_state_child";
/// 子の出力の行の印。libtest の出力が混ざっても読めるようにする。
const EV: &str = "flow-state-event ";
const WAIT_LIMIT: Duration = Duration::from_secs(120);
const TRIALS: u32 = 10;
const EXPIRES: i64 = 10_000;
const NOW: i64 = 1;

/// seed から鍵と本体を導く（親と子で同じ）。
fn key_of(seed: &str) -> Option<PgFlowKey> {
    PgFlowKey::new(common::sha256(&format!("{seed}|key")))
}

fn body_of(seed: &str) -> Option<PgFlowPayload> {
    PgFlowPayload::new(common::sha256(&format!("{seed}|body")))
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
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

fn emit(body: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("{EV}{body}\n").as_bytes());
    let _ = out.flush();
}

fn classify(r: &Result<PgConsumeOutcome, impl Sized>) -> ConsumeAttempt {
    match r {
        Ok(PgConsumeOutcome::Consumed { .. }) => ConsumeAttempt::Succeeded,
        Ok(PgConsumeOutcome::AlreadyConsumed) => ConsumeAttempt::AlreadyConsumed,
        Ok(_) => ConsumeAttempt::Rejected,
        Err(_) => ConsumeAttempt::Failed,
    }
}

// ---------------------------------------------------------------- 子プロセス側

/// 子の入口。stdin の 1 行目の設定（`host port user dbname password proc_no connections`。文字列は hex）で
/// 接続し、`ready` を出す。`prepare <試行> <seed>` で `armed`、`go` で 32 本を同時に消費して `tally` を出す。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn flow_state_child() {
    if !std::env::args().any(|a| a == CHILD_NAME) {
        return;
    }
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut raw = String::with_capacity(4096);
    if input.read_line(&mut raw).unwrap_or(0) == 0 {
        return;
    }
    // SECR-10: パスワードの hex を含む行は検証の前に包む。
    let line = SecretString::new(raw);
    let f: Vec<&str> = line.expose().split_whitespace().collect();
    assert_eq!(f.len(), 7, "child config");
    let text = |i: usize| {
        let bytes = unhex(f[i]).unwrap_or_else(|| panic!("child config: hex"));
        String::from_utf8(bytes).unwrap_or_else(|_| panic!("child config: utf8"))
    };
    let (host, user, dbname) = (text(0), text(2), text(3));
    let password = SecretString::new(text(4));
    let port: u16 = f[1].parse().expect("port");
    let proc_no: usize = f[5].parse().expect("proc");
    let conns: u32 = f[6].parse().expect("connections");
    drop(f);
    drop(line);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let opts = PgConnectOptions::new()
            .host(&host)
            .port(port)
            .username(&user)
            .database(&dbname)
            .password(password.expose())
            .ssl_mode(PgSslMode::Require);
        let pool = PgPoolOptions::new()
            .max_connections(conns)
            .connect_with(opts)
            .await
            .expect("connect");
        let store = PgFlowStateStore::new(pool.clone());
        emit("ready");
        let mut cmd = String::with_capacity(4096);
        let mut armed: Option<(u32, Arc<PgFlowKey>)> = None;
        loop {
            cmd.clear();
            if input.read_line(&mut cmd).unwrap_or(0) == 0 {
                break;
            }
            let line = SecretString::new(std::mem::take(&mut cmd));
            let mut parts = line.expose().split_whitespace();
            match parts.next() {
                Some("prepare") => {
                    let (Some(trial), Some(seed)) = (
                        parts.next().and_then(|t| t.parse::<u32>().ok()),
                        parts.next(),
                    ) else {
                        emit("error bad-prepare");
                        std::process::exit(2);
                    };
                    let Some(key) = key_of(seed) else {
                        emit("error bad-key");
                        std::process::exit(2);
                    };
                    armed = Some((trial, Arc::new(key)));
                    emit(&format!("armed proc={proc_no} trial={trial}"));
                }
                Some("go") => {
                    let Some((trial, key)) = armed.take() else {
                        emit("error go-before-prepare");
                        std::process::exit(2);
                    };
                    let t = race_consume_attempts(
                        &[&store],
                        CONNECTIONS_PER_PROCESS,
                        |s: &PgFlowStateStore, _, _| -> AttemptOp<'_> {
                            let key = Arc::clone(&key);
                            Box::pin(async move { classify(&s.consume_once(&key, NOW).await) })
                        },
                    )
                    .await;
                    emit(&format!(
                        "tally proc={proc_no} trial={trial} os={} calls={} succeeded={} already={} rejected={} failed={}",
                        std::process::id(),
                        t.calls(),
                        t.succeeded(),
                        t.already_consumed(),
                        t.rejected(),
                        t.failed()
                    ));
                }
                _ => {
                    emit("error unknown-command");
                    std::process::exit(2);
                }
            }
        }
        pool.close().await;
    });
}

// ---------------------------------------------------------------- 親プロセス側

struct Reading {
    proc_no: usize,
    trial: u32,
    os: u32,
    tally: ConsumeOnceTally,
}

#[derive(Default)]
struct ChildState {
    ready: bool,
    armed: Option<u32>,
    tally: Option<Reading>,
    errors: usize,
}

struct Child {
    handle: InstanceFaultHandle,
    stdin: Option<ChildStdin>,
    state: Arc<Mutex<ChildState>>,
    reader: Option<JoinHandle<()>>,
}

fn parse_tally(body: &str) -> Option<Reading> {
    let rest = body.strip_prefix("tally ")?;
    let mut f = std::collections::HashMap::new();
    for kv in rest.split_whitespace() {
        let (k, v) = kv.split_once('=')?;
        f.insert(k, v.parse::<u64>().ok()?);
    }
    let n = |k: &str| usize::try_from(*f.get(k)?).ok();
    let proc_no = n("proc")?;
    if proc_no >= PROCESSES {
        return None;
    }
    Some(Reading {
        proc_no,
        trial: u32::try_from(*f.get("trial")?).ok()?,
        os: u32::try_from(*f.get("os")?).ok()?,
        tally: ConsumeOnceTally::for_process(
            proc_no,
            n("calls")?,
            n("succeeded")?,
            n("already")?,
            n("rejected")?,
            n("failed")?,
        ),
    })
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
        let Ok(line) = std::str::from_utf8(&buf) else {
            continue;
        };
        let line = line.trim_end();
        let Some(at) = line.find(EV) else {
            continue;
        };
        let body = &line[at + EV.len()..];
        let mut st = state.lock().expect("state");
        if body == "ready" {
            st.ready = true;
        } else if let Some(rest) = body.strip_prefix("armed ") {
            st.armed = rest
                .split_whitespace()
                .find_map(|kv| kv.strip_prefix("trial="))
                .and_then(|v| v.parse().ok());
        } else if body.starts_with("tally ") {
            if let Some(r) = parse_tally(body) {
                st.tally = Some(r);
            }
        } else if body.starts_with("error ") {
            st.errors += 1;
        }
    }
}

fn spawn_child(ep: &DatabaseEndpoint, proc_no: usize) -> Child {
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
    // SECR-10: パスワードの hex を含む行は包んで、送信の直後に破棄する。
    let cfg = {
        let mut line = String::with_capacity(
            (ep.host.len() + ep.user.len() + ep.dbname.len() + ep.password.expose().len()) * 2 + 64,
        );
        push_hex(&mut line, ep.host.as_bytes());
        let _ = write!(line, " {} ", ep.port);
        push_hex(&mut line, ep.user.as_bytes());
        line.push(' ');
        push_hex(&mut line, ep.dbname.as_bytes());
        line.push(' ');
        push_hex(&mut line, ep.password.expose().as_bytes());
        let _ = writeln!(line, " {proc_no} {CONNECTIONS_PER_PROCESS}");
        SecretString::new(line)
    };
    stdin
        .write_all(cfg.expose().as_bytes())
        .expect("write config");
    drop(cfg);
    stdin.flush().expect("flush config");
    let state = Arc::new(Mutex::new(ChildState::default()));
    let st = Arc::clone(&state);
    let reader = std::thread::spawn(move || read_events(stdout, &st));
    Child {
        // 試験が panic しても、drop で子を kill して回収する。
        handle: InstanceFaultHandle::adopt(child),
        stdin: Some(stdin),
        state,
        reader: Some(reader),
    }
}

impl Child {
    fn wait_until(&mut self, what: &str, cond: impl Fn(&ChildState) -> bool) {
        let start = Instant::now();
        loop {
            {
                let st = self.state.lock().expect("state");
                assert_eq!(st.errors, 0, "child reported an error: {what}");
                if cond(&st) {
                    return;
                }
            }
            if let Ok(exit) = self.handle.wait_exit(Duration::ZERO) {
                if let Some(r) = self.reader.take() {
                    r.join().expect("reader");
                }
                let st = self.state.lock().expect("state");
                if cond(&st) && st.errors == 0 {
                    return;
                }
                panic!(
                    "child exited before: {what} (code={:?}, signal={:?})",
                    exit.code, exit.signal
                );
            }
            assert!(start.elapsed() < WAIT_LIMIT, "timeout: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn send(&mut self, cmd: &str) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(cmd.as_bytes()).expect("send");
        stdin.write_all(b"\n").expect("send");
        stdin.flush().expect("flush");
    }

    fn finish(&mut self) {
        drop(self.stdin.take());
        let exit = self.handle.wait_exit(WAIT_LIMIT).expect("child exits");
        assert_eq!((exit.code, exit.signal), (Some(0), None), "child exit");
        if let Some(r) = self.reader.take() {
            r.join().expect("reader");
        }
    }
}

async fn connect_pool(ep: &DatabaseEndpoint) -> PgPool {
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn two_os_processes_consume_a_flow_state_exactly_once() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let pool = connect_pool(&ep).await;
    install_flow_state_schema(&pool).await.expect("schema");
    let store = PgFlowStateStore::new(pool.clone());

    let mut procs: Vec<Child> = (0..PROCESSES).map(|p| spawn_child(&ep, p)).collect();
    for p in &mut procs {
        p.wait_until("ready", |s| s.ready);
    }

    let mut oses = Vec::new();
    for trial in 0..TRIALS {
        let seed = SecretString::new(common::rand_secret());
        let key = key_of(seed.expose()).expect("key");
        let body = body_of(seed.expose()).expect("body");
        assert_eq!(
            store.put(&key, EXPIRES, &body).await,
            Ok(PgPutOutcome::Stored)
        );
        for p in &mut procs {
            {
                let mut st = p.state.lock().expect("state");
                st.armed = None;
                st.tally = None;
            }
            let line = SecretString::new(format!("prepare {trial} {}", seed.expose()));
            p.send(line.expose());
        }
        for p in &mut procs {
            p.wait_until("armed", |s| s.armed == Some(trial));
        }
        for p in &mut procs {
            p.send("go");
        }
        let mut merged = ConsumeOnceTally::default();
        for (i, p) in procs.iter_mut().enumerate() {
            p.wait_until("tally", |s| s.tally.is_some());
            let r = p.state.lock().expect("state").tally.take().expect("tally");
            assert_eq!((r.proc_no, r.trial), (i, trial), "tally of another trial");
            oses.push(r.os);
            merged.merge(&r.tally);
        }
        // 全プロセスが 32 本ずつ呼び、成功がちょうど 1 件、負けは全て消費済み（失敗・拒否 0。AUDB-28）。
        assert!(
            merged.every_process_called(PROCESSES, CONNECTIONS_PER_PROCESS),
            "trial {trial}: participation"
        );
        assert_eq!(
            (
                merged.succeeded(),
                merged.failed(),
                merged.rejected(),
                merged.already_consumed()
            ),
            (1, 0, 0, merged.calls() - 1),
            "trial {trial}: exactly one"
        );
    }
    // 別々の OS プロセスで流したこと（この試験のプロセスとも別）。
    oses.sort_unstable();
    oses.dedup();
    assert_eq!(oses.len(), PROCESSES, "distinct os processes");
    assert!(!oses.contains(&std::process::id()), "child is not parent");

    // 全ての行が消費済みで、本体は残らない。
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM flow_states WHERE NOT consumed OR payload IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(left, 0);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM flow_states")
        .fetch_one(&pool)
        .await
        .expect("rows");
    assert_eq!(rows, i64::from(TRIALS));

    for p in &mut procs {
        p.finish();
    }
    pool.close().await;
    running.stop().expect("stops");
}
