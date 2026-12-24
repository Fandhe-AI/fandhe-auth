//! 同じ組の初回の `sub`・`sid` の保存を 2 つの OS プロセス × 32 接続から流し、保存がちょうど 1 件で全員に同じ値が返ることを確かめる
//! （TASK-707 5/8。AUDB-72 の (b)）。Docker が要る試験は `#[ignore]`。
//! 子はこの試験のバイナリを引数付きで起動し直したもの（`pairwise_id_child`）。接続先は stdin だけで渡し、
//! argv・環境変数に置かない（SECR-6）。子の入口は argv に自分の名前があるときだけ動き、`--ignored` の全件の流しでは何もしない。
//! 出力は件数と番号だけで、`sub`・`sid` の値を出さない（SECR-23〜27）。
//! 試行数・待ちの上限は試験の値で要件の値ではない（AUDB-23）。参照実装での合格は `AUDB-72` の確定にも組込み先の合格にも数えない（ACPT-7）。
//! 壊した実装（`common::pairwise_mutant`）の検知も同じ流れで確かめる（TASK-707 7/8）。
#![cfg(unix)]

mod common;

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::pairwise_mutant::{MutantStore, PairwiseMutation, drop_unique_constraints, truncate};
use fandhe_auth_adapter_pg::{PgPairwiseIdStore, install_pairwise_id_schema};
use fandhe_auth_core::db_contract::PairwiseIdStore;
use fandhe_auth_db_tests::contract::consume_once::{CONNECTIONS_PER_PROCESS, PROCESSES};
use fandhe_auth_db_tests::contract::pairwise_id::race::{
    ObtainTally, candidate_of, judge_processes, race_obtain,
};
use fandhe_auth_db_tests::contract::pairwise_id::{PairwiseKey, PairwiseTarget};
use fandhe_auth_it_harness::fault::InstanceFaultHandle;
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const CHILD_NAME: &str = "pairwise_id_child";
/// 子の出力の行の印。libtest の出力が混ざっても読めるようにする。
const EV: &str = "pairwise-id-event ";
const WAIT_LIMIT: Duration = Duration::from_secs(120);
/// 対象の種類ごとの試行の回数。
const TRIALS: u32 = 10;
/// 対象の種類ごとの試行の回数（壊した実装）。
const MUTANT_TRIALS: u32 = 3;
/// 子に渡す、参照実装の名前。ほかは [`PairwiseMutation::label`]。
const FIXED: &str = "fixed";
const NOW: i64 = 1_000;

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

// ---------------------------------------------------------------- 子プロセス側

/// 子の入口。stdin の 1 行目の設定（`host port user dbname password proc_no connections`。文字列は hex）で
/// 接続を開き切って `ready` を出す。`prepare <試行> <対象> <番号> <実装>` で `armed`、`go` で 32 本を同時に保存して `tally` を出す。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn pairwise_id_child() {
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
        let mut held = Vec::new();
        for _ in 0..conns {
            held.push(pool.acquire().await.expect("acquire"));
        }
        drop(held);
        emit("ready");
        let mut cmd = String::with_capacity(4096);
        let mut armed: Option<(u32, u64, PairwiseKey, MutantStore)> = None;
        loop {
            cmd.clear();
            if input.read_line(&mut cmd).unwrap_or(0) == 0 {
                break;
            }
            let mut parts = cmd.split_whitespace();
            match parts.next() {
                Some("prepare") => {
                    let (Some(trial), Some(target), Some(n), Some(mutation)) = (
                        parts.next().and_then(|t| t.parse::<u32>().ok()),
                        parts.next().and_then(PairwiseTarget::from_label),
                        parts.next().and_then(|t| t.parse::<u64>().ok()),
                        parts.next().and_then(|t| match t {
                            FIXED => Some(None),
                            other => PairwiseMutation::from_label(other).map(Some),
                        }),
                    ) else {
                        emit("error bad-prepare");
                        std::process::exit(2);
                    };
                    let store = MutantStore::new(&pool, &pool, mutation);
                    armed = Some((trial, n, target.key(n), store));
                    emit(&format!("armed proc={proc_no} trial={trial}"));
                }
                Some("go") => {
                    let Some((trial, n, key, store)) = armed.take() else {
                        emit("error go-before-prepare");
                        std::process::exit(2);
                    };
                    let t = race_obtain(
                        &[&store],
                        CONNECTIONS_PER_PROCESS,
                        &key,
                        proc_no,
                        |instance, conn| candidate_of(n, instance, conn),
                        NOW,
                    )
                    .await;
                    let (won, conn) = match t.winner() {
                        Some((_, conn)) => (1, conn),
                        None => (0, 0),
                    };
                    emit(&format!(
                        "tally proc={proc_no} trial={trial} os={} calls={} inserted={} already={} failed={} mismatched={} won={won} conn={conn}",
                        std::process::id(),
                        t.calls(),
                        t.inserted(),
                        t.already_stored(),
                        t.failed(),
                        t.mismatched()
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
    tally: ObtainTally,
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
    let winner = match n("won")? {
        0 => None,
        1 => Some((proc_no, n("conn")?)),
        _ => return None,
    };
    Some(Reading {
        proc_no,
        trial: u32::try_from(*f.get("trial")?).ok()?,
        os: u32::try_from(*f.get("os")?).ok()?,
        tally: ObtainTally::for_process(
            proc_no,
            n("calls")?,
            n("inserted")?,
            n("already")?,
            n("failed")?,
            n("mismatched")?,
            winner,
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

/// 組に保存された値（値は比較にだけ使い、出力しない）。
async fn stored_value(store: &PgPairwiseIdStore, key: &PairwiseKey) -> Option<String> {
    match key {
        PairwiseKey::Sub(k) => store
            .find_pairwise_sub(k)
            .await
            .expect("find")
            .map(|v| v.as_str().to_owned()),
        PairwiseKey::Sid(k) => store
            .find_pairwise_sid(k)
            .await
            .expect("find")
            .map(|v| v.as_str().to_owned()),
    }
}

/// 「準備 → 武装 → 開始 → 集計」を 1 試行流し、全プロセスの件数の和を返す。`oses` には子の OS プロセス番号を足す。
fn run_trial(
    procs: &mut [Child],
    trial: u32,
    target: PairwiseTarget,
    implementation: &str,
    oses: &mut Vec<u32>,
) -> ObtainTally {
    let n = u64::from(trial);
    for p in procs.iter_mut() {
        {
            let mut st = p.state.lock().expect("state");
            st.armed = None;
            st.tally = None;
        }
        p.send(&format!(
            "prepare {trial} {} {n} {implementation}",
            target.label()
        ));
    }
    for p in procs.iter_mut() {
        p.wait_until("armed", |s| s.armed == Some(trial));
    }
    for p in procs.iter_mut() {
        p.send("go");
    }
    let mut merged = ObtainTally::default();
    for (i, p) in procs.iter_mut().enumerate() {
        p.wait_until("tally", |s| s.tally.is_some());
        let r = p.state.lock().expect("state").tally.take().expect("tally");
        assert_eq!((r.proc_no, r.trial), (i, trial), "tally of another trial");
        oses.push(r.os);
        merged.merge(&r.tally);
    }
    merged
}

fn spawn_ready_children(ep: &DatabaseEndpoint) -> Vec<Child> {
    let mut procs: Vec<Child> = (0..PROCESSES).map(|p| spawn_child(ep, p)).collect();
    for p in &mut procs {
        p.wait_until("ready", |s| s.ready);
    }
    procs
}

/// 別々の OS プロセスで流したこと（この試験のプロセスとも別）。
fn assert_distinct_processes(mut oses: Vec<u32>) {
    oses.sort_unstable();
    oses.dedup();
    assert_eq!(oses.len(), PROCESSES, "distinct os processes");
    assert!(!oses.contains(&std::process::id()), "child is not parent");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn two_os_processes_share_the_first_pairwise_id() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let pool = connect_pool(&ep).await;
    install_pairwise_id_schema(&pool).await.expect("schema");
    let store = PgPairwiseIdStore::new(pool.clone());

    let mut procs = spawn_ready_children(&ep);

    let mut oses = Vec::new();
    let mut trial = 0;
    for target in PairwiseTarget::ALL {
        for _ in 0..TRIALS {
            trial += 1;
            let n = u64::from(trial);
            let merged = run_trial(&mut procs, trial, target, FIXED, &mut oses);
            // 全プロセスが 32 本ずつ呼び、保存がちょうど 1 件、失敗と不一致が 0。
            assert_eq!(judge_processes(&merged), Ok(()), "trial {trial}");
            // 保存値は、保存した呼び出し元の候補。
            let (proc_no, conn) = merged.winner().expect("winner");
            let stored = stored_value(&store, &target.key(n)).await;
            assert!(
                stored == Some(candidate_of(n, proc_no, conn)),
                "trial {trial}: stored value is not the winner's"
            );
        }
    }
    assert_distinct_processes(oses);

    // 組ごとに 1 行（`sub` と `sid` は 2 種の対象ずつ）。
    let (subs, sids): (i64, i64) = sqlx::query_as(concat!(
        "SELECT (SELECT count(*) FROM pairwise_subs), ",
        "(SELECT count(*) FROM pairwise_sids)",
    ))
    .fetch_one(&pool)
    .await
    .expect("count");
    let per_table = i64::from(TRIALS * 2);
    assert_eq!((subs, sids), (per_table, per_table));

    for p in &mut procs {
        p.finish();
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// (b) に当てる変異は、並行でだけ破れる 2 つ。値だけを壊す 2 つは (a)(d) で並行によらず落ちる。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn two_os_processes_detect_the_split_and_dropped_unique_mutants() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let pool = connect_pool(&ep).await;
    install_pairwise_id_schema(&pool).await.expect("schema");
    let mut procs = spawn_ready_children(&ep);

    let mut oses = Vec::new();
    let mut trial = 0;
    // 一意の制約は戻さないので、制約を外す変異を最後に流す。
    for mutation in [
        None,
        Some(PairwiseMutation::Split),
        Some(PairwiseMutation::DropUnique),
    ] {
        truncate(&pool).await;
        if mutation == Some(PairwiseMutation::DropUnique) {
            drop_unique_constraints(&pool).await;
        }
        let label = mutation.map_or(FIXED, PairwiseMutation::label);
        for target in PairwiseTarget::ALL {
            let (mut passed, mut detected, mut not_measured) = (0, 0, 0);
            let mut inserted = Vec::new();
            for _ in 0..MUTANT_TRIALS {
                trial += 1;
                let t = run_trial(&mut procs, trial, target, label, &mut oses);
                inserted.push(t.inserted());
                if t.failed() != 0 || !t.every_instance_called(PROCESSES, CONNECTIONS_PER_PROCESS) {
                    not_measured += 1;
                } else if judge_processes(&t).is_ok() {
                    passed += 1;
                } else if t.inserted() >= 2 {
                    detected += 1;
                }
            }
            eprintln!(
                concat!(
                    "pairwise-mutation-2proc id={} target={} trials={} passed={} ",
                    "detected={} not_measured={} inserted={:?}"
                ),
                label,
                target.label(),
                MUTANT_TRIALS,
                passed,
                detected,
                not_measured,
                inserted
            );
            assert_eq!(not_measured, 0, "{label} {}", target.label());
            if mutation.is_none() {
                assert_eq!(passed, MUTANT_TRIALS, "{label} {}", target.label());
            } else {
                assert!(detected >= 1, "{label} {}: undetected", target.label());
            }
        }
    }
    assert_distinct_processes(oses);

    for p in &mut procs {
        p.finish();
    }
    pool.close().await;
    running.stop().expect("stops");
}
