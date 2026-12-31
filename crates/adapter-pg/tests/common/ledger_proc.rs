//! 台帳へ追記する子プロセス・親の読み取り・途中で止める DDL の補助（試験専用。TASK-617 2/8。AUDB-68・ORST-3）。
//!
//! 子の入口は呼び出す試験のバイナリが `#[test] #[ignore]` で持ち、argv に自分の名前があるときだけ動く。
//! 接続先は stdin の 1 行で渡し、argv・環境変数に置かない（SECR-6）。出力は印と番号だけ（SECR-23）。
//! 止める仕組みは試験の DDL（trigger と advisory lock）だけで、本番の経路に切り替えの口を作らない（DPOL-30〜32）。

use std::io::{BufRead, BufReader, Read, Write};
use std::num::NonZeroU32;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use fandhe_auth_adapter_pg::PgTombstoneLedger;
use fandhe_auth_core::db_contract::{
    LedgerHead, LedgerPage, LedgerReceipt, LedgerSeq, NewLedgerEntry, StoreError, TombstoneLedger,
};
use fandhe_auth_db_tests::contract::consume_once::CONNECTIONS_PER_PROCESS;
use fandhe_auth_db_tests::contract::tombstone_ledger::race::{
    AppendEvent, ProcessAppends, run_appenders,
};
use fandhe_auth_it_harness::DatabaseEndpoint;
use fandhe_auth_it_harness::fault::{FaultTimeline, InstanceFaultHandle};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgConnection, PgPool};

use super::outbox_proc::{WAIT_LIMIT, connect_options, hex, pause, unhex, wait_for};

/// 生き残る側と、途中で止める側の接続の `application_name`。trigger は後者だけを止める。
pub const SURVIVOR_APP: &str = "it-ledger-survivor";
pub const STOPPED_APP: &str = "it-ledger-stopped";
/// 止める点（採番の後で書き込みの前・書き込みの後で commit の前・commit の処理の中）。
pub const POINTS: [&str; 3] = ["before_write", "after_write", "at_commit"];
/// 試験の advisory lock の鍵（試験の値）。[`STOP_FUNCTION`] の値とそろえる。
const LOCK_KEY: i64 = 61_700_200_001;
const EV: &str = "ledger-race-event ";

const STOP_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS public.ledger_stop_points (point text PRIMARY KEY)";
// 追記の関数は `search_path = pg_catalog, pg_temp` で動くので、表は `public.` で指す。
const STOP_FUNCTION: &str = "CREATE OR REPLACE FUNCTION public.ledger_stop() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    IF current_setting('application_name') = 'it-ledger-stopped' \
    AND EXISTS (SELECT 1 FROM public.ledger_stop_points WHERE point = TG_ARGV[0]) THEN \
        PERFORM pg_advisory_xact_lock(61700200001); \
    END IF; RETURN NEW; END $f$";
const STOP_TRIGGERS: [&str; 3] = [
    "CREATE TRIGGER x_before_write BEFORE INSERT ON public.tombstone_ledger_records FOR EACH ROW EXECUTE FUNCTION public.ledger_stop('before_write')",
    "CREATE TRIGGER x_after_write AFTER INSERT ON public.tombstone_ledger_records FOR EACH ROW EXECUTE FUNCTION public.ledger_stop('after_write')",
    "CREATE CONSTRAINT TRIGGER x_at_commit AFTER INSERT ON public.tombstone_ledger_records DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.ledger_stop('at_commit')",
];

// ---------------------------------------------------------------- 子プロセス側

/// `pause_at` 番目以降の追記を、合図が来るまで保存先へ出さずに待たせる包み。
///
/// 待つのは追記の文を出す前なので、行の lock を持たず、他方のプロセスを妨げない。
struct Gated {
    inner: PgTombstoneLedger,
    pause_at: u32,
    resumed: Arc<AtomicBool>,
}

impl TombstoneLedger for Gated {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        // `planned_entry` の `at_ms` は追記の index で、やり直しでも変わらない。
        while entry.at_ms() >= i64::from(self.pause_at) && !self.resumed.load(Ordering::SeqCst) {
            pause(10).await;
        }
        self.inner.append_ledger_entry(entry).await
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        self.inner.ledger_head().await
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        self.inner.read_ledger_records_after(after, limit).await
    }
}

/// 子の入口の本体。argv に `child_name` があるときだけ動く。
///
/// stdin の 1 行目は `host port user dbname password instance run limit stopped pause_at`（文字列は hex）。
/// 接続を開き切って `ready` を出し、`go` の行で追記を始める。`pause_at` 番目以降の追記は `resume` の行まで待つ。
/// stdin が閉じたら新しい追記をやめ、`done` を出す。
pub fn run_ledger_child(child_name: &str) {
    if !std::env::args().any(|a| a == child_name) {
        return;
    }
    let mut raw = String::with_capacity(4096);
    if std::io::stdin().read_line(&mut raw).unwrap_or(0) == 0 {
        return;
    }
    // SECR-10: パスワードの hex を含む行は検証の前に包む。
    let line = SecretString::new(raw);
    let f: Vec<&str> = line.expose().split_whitespace().collect();
    assert_eq!(f.len(), 10, "child config");
    let text = |i: usize| String::from_utf8(unhex(f[i]).expect("hex")).expect("utf8");
    let (host, user, dbname) = (text(0), text(2), text(3));
    let password = SecretString::new(text(4));
    let port: u16 = f[1].parse().expect("port");
    let instance: usize = f[5].parse().expect("instance");
    let run: u32 = f[6].parse().expect("run");
    let limit: u32 = f[7].parse().expect("limit");
    let app = if f[8] == "1" {
        STOPPED_APP
    } else {
        SURVIVOR_APP
    };
    let pause_at: u32 = f[9].parse().expect("pause_at");
    drop(f);
    drop(line);
    let opts = connect_options(&host, port, &user, &dbname, &password).application_name(app);
    drop(password);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let conns = u32::try_from(CONNECTIONS_PER_PROCESS).expect("connections");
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
        let mut go = String::new();
        if std::io::stdin().read_line(&mut go).unwrap_or(0) == 0 || go.trim_end() != "go" {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let closed = Arc::clone(&stop);
        let resumed = Arc::new(AtomicBool::new(false));
        let opened = Arc::clone(&resumed);
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines().map_while(Result::ok) {
                if line == "resume" {
                    opened.store(true, Ordering::SeqCst);
                }
            }
            // 閉じたら止める。待たせた追記も放して、子が終われるようにする。
            closed.store(true, Ordering::SeqCst);
            opened.store(true, Ordering::SeqCst);
        });
        let store = Gated {
            inner: PgTombstoneLedger::new(pool.clone()),
            pause_at,
            resumed,
        };
        run_appenders(
            &[&store],
            CONNECTIONS_PER_PROCESS,
            run,
            instance,
            limit,
            &|| stop.load(Ordering::SeqCst),
            &|_, event| match event {
                AppendEvent::Started(i) => emit(&format!("started {i}")),
                AppendEvent::Acked(i, seq) => emit(&format!("acked {i} {}", seq.get())),
                AppendEvent::Failed(i) => emit(&format!("failed {i}")),
                _ => emit("error unknown-event"),
            },
        )
        .await
        .expect("appenders");
        pool.close().await;
        emit("done");
    });
}

/// 1 行を 1 回の書き込みで出して flush する（kill の直前までの行を親が読める）。
fn emit(body: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("{EV}{body}\n").as_bytes());
    let _ = out.flush();
}

// ---------------------------------------------------------------- 親プロセス側

#[derive(Default)]
struct ChildState {
    ready: bool,
    done: bool,
    appends: ProcessAppends,
    errors: usize,
}

/// 追記する子プロセス。落とすと kill して回収する。
pub struct LedgerChild {
    handle: InstanceFaultHandle,
    stdin: Option<ChildStdin>,
    state: Arc<Mutex<ChildState>>,
    reader: Option<JoinHandle<()>>,
}

/// 番号の行を事象にする。読めない行は `None`。
fn parse_event(body: &str) -> Option<AppendEvent> {
    let mut f = body.split_whitespace();
    let name = f.next()?;
    let index: u32 = f.next()?.parse().ok()?;
    match name {
        "started" => Some(AppendEvent::Started(index)),
        "acked" => {
            let seq = LedgerSeq::new(f.next()?.parse().ok()?)?;
            Some(AppendEvent::Acked(index, seq))
        }
        "failed" => Some(AppendEvent::Failed(index)),
        _ => None,
    }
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
        // kill で切れた末尾の行は数えない（応答なしとして扱う）。
        if buf.last() != Some(&b'\n') {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            continue;
        };
        // libtest の出力が同じ行の前に来ることがある。
        let line = line.trim_end();
        let Some(at) = line.find(EV) else {
            continue;
        };
        let body = &line[at + EV.len()..];
        let mut st = state.lock().expect("state");
        match body {
            "ready" => st.ready = true,
            "done" => st.done = true,
            _ => match parse_event(body) {
                Some(event) => st.appends.record(event),
                None => st.errors += 1,
            },
        }
    }
}

/// 子を起動し直して設定を送る。シェルを通さず、引数は配列で渡す。
///
/// `stopped` は途中で止める側（[`STOPPED_APP`] で接続する）。`pause_at` は [`LedgerChild::resume`] まで待たせる最初の追記。
pub fn spawn_child(
    child_name: &str,
    ep: &DatabaseEndpoint,
    instance: usize,
    run: u32,
    limit: u32,
    stopped: bool,
    pause_at: u32,
) -> LedgerChild {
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
    // SECR-10: パスワードの hex も設定の行も生成直後に包み、送信の直後に破棄する。
    let pw_hex = SecretString::new(hex(ep.password.expose().as_bytes()));
    let cfg = SecretString::new(format!(
        "{} {} {} {} {} {instance} {run} {limit} {} {pause_at}\n",
        hex(ep.host.as_bytes()),
        ep.port,
        hex(ep.user.as_bytes()),
        hex(ep.dbname.as_bytes()),
        pw_hex.expose(),
        u8::from(stopped),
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
    LedgerChild {
        handle: InstanceFaultHandle::adopt(child),
        stdin: Some(stdin),
        state,
        reader: Some(reader),
    }
}

impl LedgerChild {
    fn wait_state(&self, what: &str, cond: impl Fn(&ChildState) -> bool) {
        let start = Instant::now();
        loop {
            {
                let st = self.state.lock().expect("state");
                assert_eq!(st.errors, 0, "child reported an unreadable line: {what}");
                if cond(&st) {
                    return;
                }
            }
            assert!(start.elapsed() < WAIT_LIMIT, "timeout: {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn wait_ready(&self) {
        self.wait_state("child ready", |s| s.ready);
    }

    pub fn go(&mut self) {
        self.send("go\n");
    }

    /// 待たせた追記を放す。
    pub fn resume(&mut self) {
        self.send("resume\n");
    }

    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(line.as_bytes()).expect("send line");
        stdin.flush().expect("flush line");
    }

    /// 応答が `n` 件以上になるまで待つ。
    pub fn wait_acked(&self, n: usize) {
        self.wait_state("child acked", |s| s.appends.acked.len() >= n);
    }

    /// `mark` より大きい番号の応答が `n` 件以上になるまで待つ。
    pub fn wait_acked_above(&self, mark: LedgerSeq, n: usize) {
        self.wait_state("child acked above the mark", |s| {
            s.appends.acked.iter().filter(|(_, q)| *q > mark).count() >= n
        });
    }

    fn join_reader(&mut self) {
        if let Some(r) = self.reader.take() {
            r.join().expect("reader");
        }
    }

    /// 控えを取り出す。子の出力を読み切った後（`finish`・`kill` の後）に呼ぶ。
    fn appends(&self, killed: bool) -> ProcessAppends {
        assert!(self.reader.is_none(), "reader is still running");
        let st = self.state.lock().expect("state");
        assert_eq!(st.errors, 0, "child reported an unreadable line");
        let mut appends = st.appends.clone();
        appends.killed = killed;
        appends
    }

    /// stdin を閉じて止め、正常終了と `done` を確かめる。
    pub fn finish(&mut self) -> ProcessAppends {
        drop(self.stdin.take());
        let exit = self.handle.wait_exit(WAIT_LIMIT).expect("child exits");
        assert_eq!((exit.code, exit.signal), (Some(0), None), "child exit");
        self.join_reader();
        assert!(self.state.lock().expect("state").done, "child done line");
        self.appends(false)
    }

    /// SIGKILL し、signal 9 で終わったことを確かめる。
    pub fn kill(&mut self) -> ProcessAppends {
        let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
        self.handle.sigkill(&mut tl).expect("sigkill");
        let exit = self.handle.wait_exit(WAIT_LIMIT).expect("child exits");
        assert_eq!(exit.signal, Some(9), "child signal");
        self.join_reader();
        self.appends(true)
    }
}

// ---------------------------------------------------------------- DDL・待ちの補助（親）

/// 失敗は SQLSTATE だけを出す（DB の誤りの文は値を含みうる）。
pub fn sql_ok<T>(what: &str, result: Result<T, sqlx::Error>) -> T {
    match result {
        Ok(value) => value,
        Err(e) => {
            let code = e.as_database_error().and_then(|db| db.code());
            panic!("{what}: sqlstate={code:?}")
        }
    }
}

/// 止める仕組みの DDL を入れる。点は [`set_point`] で有効にするまで働かない。
pub async fn install_stop_points(pool: &PgPool) {
    for ddl in [STOP_TABLE, STOP_FUNCTION].into_iter().chain(STOP_TRIGGERS) {
        sql_ok("stop ddl", sqlx::query(ddl).execute(pool).await);
    }
}

pub async fn set_point(pool: &PgPool, point: &str, on: bool) {
    let sql = if on {
        "INSERT INTO public.ledger_stop_points (point) VALUES ($1) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM public.ledger_stop_points WHERE point = $1"
    };
    sql_ok(
        "set point",
        sqlx::query(sql).bind(point).execute(pool).await,
    );
}

/// 親の専用の接続で、止める lock をセッションの lock として取る。
pub async fn hold(conn: &mut PgConnection) {
    let q = sqlx::query("SELECT pg_advisory_lock($1)").bind(LOCK_KEY);
    sql_ok("advisory lock", q.execute(conn).await);
}

pub async fn release(conn: &mut PgConnection) {
    let q = sqlx::query_scalar("SELECT pg_advisory_unlock($1)").bind(LOCK_KEY);
    let ok: bool = sql_ok("advisory unlock", q.fetch_one(conn).await);
    assert!(ok, "advisory lock was not held");
}

/// 止める側の全接続が lock の待ちで、advisory lock の待ちがちょうど 1 本になるまで待つ。
///
/// この状態では止める側の追記がすべて応答待ちで、commit 済みで応答の未読の追記が無い。
pub async fn wait_parked(pool: &PgPool) {
    let want = i64::try_from(CONNECTIONS_PER_PROCESS).expect("connections");
    wait_for("stopped side parked", || async {
        let q = sqlx::query_as::<_, (i64, i64)>(concat!(
            "SELECT count(*) FILTER (WHERE wait_event_type = 'Lock'), ",
            "count(*) FILTER (WHERE wait_event = 'advisory') ",
            "FROM pg_stat_activity WHERE application_name = $1 AND datname = current_database()",
        ))
        .bind(STOPPED_APP);
        sql_ok("parked count", q.fetch_one(pool).await) == (want, 1)
    })
    .await;
}

/// 止めた側の接続を全て切る。
pub async fn terminate_stopped(pool: &PgPool) {
    let q = sqlx::query_scalar::<_, i64>(concat!(
        "SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) FROM pg_stat_activity ",
        "WHERE application_name = $1 AND datname = current_database()",
    ))
    .bind(STOPPED_APP);
    let n = sql_ok("terminate", q.fetch_one(pool).await);
    assert!(n > 0, "no backend was terminated");
}

/// `app` の接続が全て消えるまで待つ。
pub async fn wait_backends_gone(pool: &PgPool, app: &'static str) {
    wait_for("backends gone", || async {
        let q = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND datname = current_database()",
        )
        .bind(app);
        sql_ok("backend count", q.fetch_one(pool).await) == 0
    })
    .await;
}
