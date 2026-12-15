//! 一度だけの消費の契約を 2 つの OS プロセス × 32 接続から同時に呼ぶ枠（AUDB-15・ADB-7。TASK-593 1/8）。Docker が要る試験は `#[ignore]`。
//!
//! この段は枠だけ。各プロセスが別々の 32 接続を同時に持つことを確かめる。「成功がちょうど 1 件」の判定は 2/8、変異は 3/8。
//! 子はこの試験のバイナリを引数付きで起動し直したもの（`consume_once_child`）。接続先は stdin の 1 行で渡し、
//! argv・環境変数に置かない（SECR-6）。役割を環境変数・feature で切り替えない（DPOL-30〜32）。
//! 子の入口は argv に自分の名前があるときだけ動き、`make it-db` の `--ignored` の全件の流しでは何もしない。
//! 規模・待ちの上限は試験の値で要件の値ではない（AUDB-23）。出力・失敗の文言は件数と番号だけ（SECR-23〜27）。
//! 参照実装での合格は `AUDB-15` の確定にも組込み先の合格にも数えない（ACPT-7）。
#![cfg(unix)]

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_db_tests::contract::consume_once::{
    CONNECTIONS_PER_PROCESS, ConsumeOnceTally, PROCESSES,
};
use fandhe_auth_it_harness::fault::InstanceFaultHandle;
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 子の試験名。argv にこの名前があるときだけ子として動く。
const CHILD_NAME: &str = "consume_once_child";
/// 子の出力の行の印。libtest の出力が混ざっても読めるようにする。
const EV: &str = "consume-once-event ";
/// 待ちの上限（試験の値）。
const WAIT_LIMIT: Duration = Duration::from_secs(120);

/// hex を既存の文字列へ追記する（新しい `String` を作らない。パスワードの変換にも使う）。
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

/// hex を直接 `SecretString` へ復号する（SECR-10・SECR-22）。途中の `Vec<u8>`・`String` を作らず、
/// 容量を先に確保して再確保（ゼロ化されない複製）を避ける。ASCII 以外・不正な hex は固定の文言で `None`。
fn unhex_secret(s: &str) -> Option<SecretString> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    let mut out = String::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
        if !b.is_ascii() {
            return None;
        }
        out.push(char::from(b));
    }
    Some(SecretString::new(out))
}

/// 子の集計の行。2/8 で子の結果を親が取り込む入口。
fn format_tally_line(proc_no: usize, t: &ConsumeOnceTally) -> String {
    format!(
        "tally proc={proc_no} calls={} succeeded={} already={} rejected={} failed={}",
        t.calls(),
        t.succeeded(),
        t.already_consumed(),
        t.rejected(),
        t.failed()
    )
}

fn parse_tally_line(line: &str) -> Option<ConsumeOnceTally> {
    let rest = line.strip_prefix("tally ")?;
    let mut f = std::collections::HashMap::new();
    for kv in rest.split_whitespace() {
        let (k, v) = kv.split_once('=')?;
        f.insert(k, v.parse::<usize>().ok()?);
    }
    // 試験の道具の確保が子の出力で膨らまないよう、範囲外の番号は受けない。
    let proc_no = *f.get("proc")?;
    if proc_no >= PROCESSES {
        return None;
    }
    Some(ConsumeOnceTally::for_process(
        proc_no,
        *f.get("calls")?,
        *f.get("succeeded")?,
        *f.get("already")?,
        *f.get("rejected")?,
        *f.get("failed")?,
    ))
}

/// 1 行を 1 回の書き込みで出して flush する。
fn emit(body: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("{EV}{body}\n").as_bytes());
    let _ = out.flush();
}

// ---------------------------------------------------------------- 子プロセス側

/// 子の入口。stdin の 1 行目の設定（`host port user dbname password proc_no connections`。文字列は hex）で接続を
/// 全部同時に取って保持し、`ready` を出す。続く行のコマンドで動く。知らないコマンドは非 0 で終わる。
/// 2/8 で `round <対象> <値>` を足す。stdin が閉じたら正常に終わる。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn consume_once_child() {
    if !std::env::args().any(|a| a == CHILD_NAME) {
        return;
    }
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    // 設定の行は容量を先に確保して読む（再確保でゼロ化されない複製を残さない）。読んだ直後に包む。
    let mut raw = String::with_capacity(4096);
    if input.read_line(&mut raw).unwrap_or(0) == 0 {
        return;
    }
    // SECR-23・SECR-10: パスワードの hex を含む行は検証の前に包む（panic でもゼロ化される）。
    let line = SecretString::new(raw);
    let f: Vec<&str> = line.expose().split_whitespace().collect();
    assert_eq!(f.len(), 7, "child config");
    // 変換の失敗は固定の文言だけで落とす（FromUtf8Error の Debug に生バイト列が出るため。SECR-23）。
    let text = |i: usize| {
        let bytes = unhex(f[i]).unwrap_or_else(|| panic!("child config: hex"));
        String::from_utf8(bytes).unwrap_or_else(|_| panic!("child config: utf8"))
    };
    let (host, user, dbname) = (text(0), text(2), text(3));
    let password = unhex_secret(f[4]).unwrap_or_else(|| panic!("child config: password"));
    let port: u16 = f[1].parse().expect("port");
    let proc_no: usize = f[5].parse().expect("proc");
    let conns: u32 = f[6].parse().expect("connections");
    // SECR-10・SECR-22: パスワードの hex を含む設定の行は、使い終えたら包んで破棄する。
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
        // 接続を全部同時に取って保持する（別々の接続が同時に開いていることの確認の土台）。
        let mut held = Vec::new();
        for _ in 0..conns {
            held.push(pool.acquire().await.expect("acquire"));
        }
        emit("ready");
        let mut cmd = String::new();
        loop {
            cmd.clear();
            if input.read_line(&mut cmd).unwrap_or(0) == 0 {
                break;
            }
            match cmd.trim() {
                "probe" => {
                    let mut pids = Vec::new();
                    for c in held.iter_mut() {
                        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                            .fetch_one(&mut **c)
                            .await
                            .expect("probe");
                        pids.push(pid.to_string());
                    }
                    emit(&format!(
                        "probe proc={proc_no} os={} backends={}",
                        std::process::id(),
                        pids.join(",")
                    ));
                }
                _ => {
                    emit("error unknown-command");
                    std::process::exit(2);
                }
            }
        }
        drop(held);
        pool.close().await;
    });
}

// ---------------------------------------------------------------- 親プロセス側

#[derive(Default)]
struct ChildState {
    ready: bool,
    probe: Option<(u32, Vec<i32>)>,
    errors: usize,
}

struct ConsumeProcess {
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
        let Ok(line) = std::str::from_utf8(&buf) else {
            continue;
        };
        // libtest が「test 名 ... 」を改行なしで出すので、最初の行は印が行の途中に来る。
        let line = line.trim_end();
        let Some(at) = line.find(EV) else {
            continue;
        };
        let body = &line[at + EV.len()..];
        let mut st = state.lock().expect("state");
        if body == "ready" {
            st.ready = true;
        } else if let Some(rest) = body.strip_prefix("probe ") {
            let field = |k: &str| {
                rest.split_whitespace()
                    .find_map(|kv| kv.strip_prefix(k))
                    .map(str::to_owned)
            };
            let os = field("os=").and_then(|v| v.parse::<u32>().ok());
            let backends = field("backends=")
                .map(|v| v.split(',').filter_map(|p| p.parse::<i32>().ok()).collect());
            if let (Some(os), Some(b)) = (os, backends) {
                st.probe = Some((os, b));
            }
        } else if body.starts_with("error ") {
            st.errors += 1;
        }
    }
}

fn spawn_consume_process(
    ep: &DatabaseEndpoint,
    proc_no: usize,
    connections: usize,
) -> ConsumeProcess {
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
    // SECR-10・SECR-22・SECR-30・SECR-33: パスワードの hex は生の `String` を経ず、容量を先に確保した設定の行へ
    // 直接書く（再確保で残るゼロ化されない複製を作らない）。書き終えたら 1 回だけ包み、送信の引数で借りて直後に破棄する。
    let cfg = {
        let pw = ep.password.expose().as_bytes();
        let cap = (ep.host.len() + ep.user.len() + ep.dbname.len() + pw.len()) * 2 + 64;
        let mut line = String::with_capacity(cap);
        push_hex(&mut line, ep.host.as_bytes());
        let _ = write!(line, " {} ", ep.port);
        push_hex(&mut line, ep.user.as_bytes());
        line.push(' ');
        push_hex(&mut line, ep.dbname.as_bytes());
        line.push(' ');
        push_hex(&mut line, pw);
        let _ = writeln!(line, " {proc_no} {connections}");
        assert!(line.len() <= cap, "config line capacity");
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
    ConsumeProcess {
        // 試験が panic しても、drop で子を kill して回収する。
        handle: InstanceFaultHandle::adopt(child),
        stdin: Some(stdin),
        state,
        reader: Some(reader),
    }
}

impl ConsumeProcess {
    /// 条件を待つ。子が条件の成立前に終了したら、待ち続けずに失敗する。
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
                // 読み取りスレッドが残りの出力を読み切る（EOF）のを join で待ってから、もう一度だけ確かめる。
                if let Some(r) = self.reader.take() {
                    r.join().expect("reader");
                }
                let st = self.state.lock().expect("state");
                assert_eq!(st.errors, 0, "child reported an error: {what}");
                if cond(&st) {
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
        stdin
            .write_all(format!("{cmd}\n").as_bytes())
            .expect("send");
        stdin.flush().expect("flush");
    }

    /// stdin を閉じて、正常終了（終了コード 0）を確かめる。
    fn finish(&mut self) {
        drop(self.stdin.take());
        let exit = self.handle.wait_exit(WAIT_LIMIT).expect("child exits");
        assert_eq!((exit.code, exit.signal), (Some(0), None), "child exit");
        if let Some(r) = self.reader.take() {
            r.join().expect("reader");
        }
    }
}

#[test]
fn tally_line_round_trips() {
    let t = ConsumeOnceTally::for_process(1, 32, 1, 30, 0, 1);
    let parsed = parse_tally_line(&format_tally_line(1, &t)).expect("parses");
    assert_eq!(parsed, t);
    assert_eq!(parse_tally_line("tally proc=1 calls=3"), None);
    assert_eq!(
        parse_tally_line("tally proc=x calls=1 succeeded=1 already=0 rejected=0 failed=0"),
        None
    );
    assert_eq!(parse_tally_line("probe proc=0"), None);
    assert_eq!(
        parse_tally_line(
            "tally proc=99999999999 calls=1 succeeded=1 already=0 rejected=0 failed=0"
        ),
        None
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn two_processes_hold_32_connections_each() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let mut procs: Vec<ConsumeProcess> = (0..PROCESSES)
        .map(|p| spawn_consume_process(&ep, p, CONNECTIONS_PER_PROCESS))
        .collect();
    for p in procs.iter_mut() {
        p.wait_until("ready", |s| s.ready);
    }
    for p in procs.iter_mut() {
        p.send("probe");
    }
    let mut oses = Vec::new();
    let mut all_backends = Vec::new();
    for p in procs.iter_mut() {
        p.wait_until("probe", |s| s.probe.is_some());
        let (os, backends) = p.state.lock().expect("state").probe.clone().expect("probe");
        assert_eq!(backends.len(), CONNECTIONS_PER_PROCESS, "connections held");
        oses.push(os);
        all_backends.extend(backends);
    }
    // 別々の OS プロセス（親とも違う）が、それぞれ別々の接続を同時に開いている。
    oses.sort_unstable();
    oses.dedup();
    assert_eq!(oses.len(), PROCESSES, "distinct os processes");
    assert!(
        !oses.contains(&std::process::id()),
        "child differs from parent"
    );
    all_backends.sort_unstable();
    all_backends.dedup();
    assert_eq!(
        all_backends.len(),
        PROCESSES * CONNECTIONS_PER_PROCESS,
        "distinct backends"
    );

    for p in procs.iter_mut() {
        p.finish();
    }
    running.stop().expect("stops");
}
