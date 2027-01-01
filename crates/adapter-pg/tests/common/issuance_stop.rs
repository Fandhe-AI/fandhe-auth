//! 発行の途中で子プロセスを決まった時点に止め、signal を送るための補助（試験専用。TASK-480 3/6・AAUD-9）。
//!
//! 止める仕組みは試験の DDL（trigger と advisory lock）だけで、本番の経路に切り替えの口を作らない（DPOL-30〜32）。
//! DB のパスワードと試行の seed は stdin の 1 行で子へ渡し、argv・環境変数に置かない（SECR-6・SECR-10）。
//! 子の出力は印だけで、値・jti・ハッシュを出さない（SECR-23・AAUD-30）。参照実装の確認で、`AAUD-9` の確定に数えない（ACPT-7）。

use super::client;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_adapter_pg::{PgAuthCodeStore, PgSessionStore, PgTokenStore};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrant, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind,
    IssuedTokenSet, NewAuthCode, NewRefresh, PresentedRefresh, Recorded, RefreshJti,
    RefreshRotation, RefreshRotationOutcome, SessionId, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_it_harness::DatabaseEndpoint;
use fandhe_auth_it_harness::fault::InstanceFaultHandle;
use fandhe_auth_it_harness::scan_registry::RegistryKind;
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgConnection, PgPool};

/// 子の接続の application_name。trigger はこの名前の接続だけを止める。
pub const CHILD_APP: &str = "it-issuance-stop";
/// 止める位置の trigger の点（発行物の行の前・行の後記録の前・記録の後・commit の処理の中）。
pub const POINTS: [&str; 4] = ["before_issue", "after_issue", "after_record", "at_commit"];
/// trigger を使わない点。操作が `Ok` を返した後に止める。
pub const AFTER_RETURN: &str = "after_return";
pub const NOW_MS: i64 = 1_700_000_000_000;
pub const EXPIRES_MS: i64 = NOW_MS + 86_400_000;
/// 試験の advisory lock の鍵（試験の値）。
const LOCK_KEY: i64 = 80_622_229_147_472;
pub(crate) const EV: &str = "issuance-stop-event ";

const STOP_TABLE: &str = "CREATE TABLE IF NOT EXISTS issuance_stop_points (point text PRIMARY KEY)";
const STOP_FUNCTION: &str = "CREATE OR REPLACE FUNCTION issuance_stop() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    IF current_setting('application_name') = 'it-issuance-stop' \
    AND EXISTS (SELECT 1 FROM issuance_stop_points WHERE point = TG_ARGV[0]) THEN \
        PERFORM pg_advisory_xact_lock(80622229147472); \
    END IF; RETURN NEW; END $f$";
const STOP_TRIGGERS: [&str; 8] = [
    "CREATE TRIGGER x_before_issue BEFORE INSERT ON auth_code_issued_tokens FOR EACH ROW EXECUTE FUNCTION issuance_stop('before_issue')",
    "CREATE TRIGGER x_after_issue AFTER INSERT ON auth_code_issued_tokens FOR EACH ROW EXECUTE FUNCTION issuance_stop('after_issue')",
    "CREATE TRIGGER x_after_record AFTER INSERT ON auth_code_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION issuance_stop('after_record')",
    "CREATE CONSTRAINT TRIGGER x_at_commit AFTER INSERT ON auth_code_change_records DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION issuance_stop('at_commit')",
    "CREATE TRIGGER r_before_issue BEFORE INSERT ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION issuance_stop('before_issue')",
    "CREATE TRIGGER r_after_issue AFTER INSERT ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION issuance_stop('after_issue')",
    "CREATE TRIGGER r_after_record AFTER INSERT ON refresh_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION issuance_stop('after_record')",
    "CREATE CONSTRAINT TRIGGER r_at_commit AFTER INSERT ON refresh_change_records DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION issuance_stop('at_commit')",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    Exchange,
    Rotate,
}

impl Route {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Route::Exchange => "exchange",
            Route::Rotate => "rotate",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "exchange" => Some(Route::Exchange),
            "rotate" => Some(Route::Rotate),
            _ => None,
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// seed とラベルから導く 64 桁の 16 進の値。親と子で同じ値になる。
pub fn derive(seed: &str, label: &str) -> String {
    hex(&super::sha256(&format!("{seed}:{label}")))
}

fn derive_bytes(seed: &str, label: &str, len: usize) -> Vec<u8> {
    let mut v = super::sha256(&format!("{seed}:{label}"));
    v.truncate(len);
    v
}

fn exchange_inputs(seed: &str) -> (AuthCodeValue, AuthCodeGrant, IssuedTokenSet) {
    let value = AuthCodeValue::new(SecretString::new(derive(seed, "code"))).expect("code");
    let grant = test_grant(
        AuthCodeGrantId::new(derive_bytes(seed, "grant", 32)).expect("grant id"),
        0xD1,
    )
    .expect("grant");
    let set = IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new(derive_bytes(seed, "refreshjti", 16)).expect("refresh jti"),
            SecretString::new(derive(seed, "refresh")),
            EXPIRES_MS,
        )
        .expect("refresh"),
        AccessTokenJti::new(derive_bytes(seed, "access", 24)).expect("jti"),
        EXPIRES_MS,
    );
    (value, grant, set)
}

fn rotation_input(seed: &str) -> Recorded<RefreshRotation> {
    let next = NewRefresh::new(
        RefreshJti::new(derive_bytes(seed, "nextjti", 16)).expect("jti"),
        SecretString::new(derive(seed, "next")),
        EXPIRES_MS,
    )
    .expect("next");
    let presented =
        PresentedRefresh::new(SecretString::new(derive(seed, "cur"))).expect("presented");
    let rotation = RefreshRotation::new(presented, client(), next, NOW_MS).expect("rotation");
    Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

/// `prepare`・`run_op` が `seed` で使う秘密値と種類。秘密値の走査の登録に使う。
pub fn route_secrets(route: Route, seed: &str) -> Vec<(RegistryKind, SecretString)> {
    let value = |kind, label| (kind, SecretString::new(derive(seed, label)));
    match route {
        Route::Exchange => vec![
            value(RegistryKind::AuthorizationCode, "code"),
            value(RegistryKind::SessionValue, "session"),
            value(RegistryKind::RefreshToken, "refresh"),
        ],
        Route::Rotate => vec![
            value(RegistryKind::RefreshToken, "cur"),
            value(RegistryKind::RefreshToken, "next"),
        ],
    }
}

/// 親の準備。交換ならセッションと認可コード、回転なら系列の最初の refresh を作る。
pub async fn prepare(pool: &PgPool, route: Route, seed: &str) {
    match route {
        Route::Exchange => {
            let (value, grant, _) = exchange_inputs(seed);
            let session = SessionId::new(derive(seed, "session")).expect("session");
            PgSessionStore::new(pool.clone())
                .seed_standard_session(&session, NOW_MS - 1_000, NOW_MS - 1_000, NOW_MS + 3_600_000)
                .await
                .expect("seed session");
            let new = NewAuthCode::new(value, grant, session, NOW_MS + 60_000);
            PgAuthCodeStore::new(pool.clone())
                .issue_auth_code(&new)
                .await
                .expect("issue code");
        }
        Route::Rotate => {
            let first = NewRefresh::new(
                RefreshJti::new(derive_bytes(seed, "firstjti", 16)).expect("jti"),
                SecretString::new(derive(seed, "cur")),
                EXPIRES_MS,
            )
            .expect("first");
            PgTokenStore::new(pool.clone())
                .seed_refresh(&first, &client())
                .await
                .expect("seed refresh");
        }
    }
}

/// 発行の操作を 1 回呼ぶ。成功（交換は認可の控え、回転は `Rotated`）なら true。
pub async fn run_op(pool: &PgPool, route: Route, seed: &str) -> bool {
    let codes = PgAuthCodeStore::new(pool.clone());
    let tokens = PgTokenStore::new(pool.clone());
    run_op_on(&codes, &tokens, route, seed).await == Ok(OpOutcome::Issued)
}

/// [`run_op_on`] の保存先が誤りを返さなかったときの応答。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpOutcome {
    /// 期待どおりの発行。
    Issued,
    /// 新しい発行の無い応答（再利用の検知など）。
    NotIssued,
    /// 交換は成功したが、返った grant が期待と違う（拒否ではない）。
    Mismatch,
}

/// [`run_op`] と同じ操作を渡した保存先へ呼ぶ。
pub async fn run_op_on(
    codes: &impl AuthCodeStore,
    tokens: &impl TokenStore,
    route: Route,
    seed: &str,
) -> Result<OpOutcome, StoreError> {
    match route {
        Route::Exchange => {
            let (value, grant, set) = exchange_inputs(seed);
            let out = codes
                .exchange_auth_code(&value, &binding_for(&grant), NOW_MS, recorded_issued(&set))
                .await;
            out.map(|got| {
                if got == grant {
                    OpOutcome::Issued
                } else {
                    OpOutcome::Mismatch
                }
            })
        }
        Route::Rotate => {
            let out = tokens.rotate_refresh(rotation_input(seed)).await;
            out.map(|o| {
                if o == RefreshRotationOutcome::Rotated {
                    OpOutcome::Issued
                } else {
                    OpOutcome::NotIssued
                }
            })
        }
    }
}

// ---------------------------------------------------------------- DDL・待ちの補助（親）

/// 止める仕組みの DDL を入れる。点は `set_point` で有効にするまで働かない。
pub async fn install_stop_points(pool: &PgPool) {
    install_stop_function(pool).await;
    for ddl in STOP_TRIGGERS {
        sqlx::query(ddl).execute(pool).await.expect("stop trigger");
    }
}

/// 停止点の表と trigger 関数だけを入れる（trigger は呼び出し元が張る）。
pub async fn install_stop_function(pool: &PgPool) {
    sqlx::query(STOP_TABLE)
        .execute(pool)
        .await
        .expect("stop table");
    sqlx::query(STOP_FUNCTION)
        .execute(pool)
        .await
        .expect("stop fn");
}

pub async fn set_point(pool: &PgPool, point: &str, on: bool) {
    let sql = if on {
        "INSERT INTO issuance_stop_points (point) VALUES ($1) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM issuance_stop_points WHERE point = $1"
    };
    sqlx::query(sql)
        .bind(point)
        .execute(pool)
        .await
        .expect("set point");
}

/// 親の専用の接続で、止める lock をセッションの lock として取る。
pub async fn hold(conn: &mut PgConnection) {
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(LOCK_KEY)
        .execute(conn)
        .await
        .expect("advisory lock");
}

pub async fn release(conn: &mut PgConnection) {
    let ok: bool = sqlx::query_scalar("SELECT pg_advisory_unlock($1)")
        .bind(LOCK_KEY)
        .fetch_one(conn)
        .await
        .expect("advisory unlock");
    assert!(ok, "advisory lock was not held");
}

/// ブロッキングの待ちを別スレッドへ出す 1 刻み。
pub async fn pause(ms: u64) {
    let _ =
        tokio::task::spawn_blocking(move || std::thread::sleep(Duration::from_millis(ms))).await;
}

/// 子の接続がちょうど 1 本 lock の待ちに入るまで待つ。`limit` で入らなければ false。
pub async fn wait_parked(pool: &PgPool, limit: Duration) -> bool {
    let start = Instant::now();
    loop {
        let n: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid ",
            "WHERE l.locktype = 'advisory' AND NOT l.granted ",
            "AND a.application_name = $1 AND a.datname = current_database()",
        ))
        .bind(CHILD_APP)
        .fetch_one(pool)
        .await
        .expect("parked count");
        if n == 1 {
            return true;
        }
        if start.elapsed() >= limit {
            return false;
        }
        pause(10).await;
    }
}

/// 子の接続が全て消えるまで待つ。`limit` で消えなければ false。
pub async fn wait_backends_gone(pool: &PgPool, limit: Duration) -> bool {
    let start = Instant::now();
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND datname = current_database()",
        )
        .bind(CHILD_APP)
        .fetch_one(pool)
        .await
        .expect("backend count");
        if n == 0 {
            return true;
        }
        if start.elapsed() >= limit {
            return false;
        }
        pause(10).await;
    }
}

// ---------------------------------------------------------------- 子プロセス側

/// 子の入口の本体。argv に `child_name` があるときだけ動く。
///
/// stdin の 1 行は `host port user dbname password route seed`（欄は hex か数。seed は 16 進）。
/// `ready` を出し、操作を 1 回呼ぶ。成功なら `returned`、誤りなら `error` を出し、stdin が閉じるまで待つ。
/// signal の handler は入れず、`SIGTERM`・`SIGKILL` は既定の扱いで子を終わらせる。
pub fn run_issuance_child(child_name: &str) {
    if !std::env::args().any(|a| a == child_name) {
        return;
    }
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let f: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(f.len(), 7, "child config");
    let text = |i: usize| String::from_utf8(unhex(f[i]).expect("hex")).expect("utf8");
    let (host, user, dbname) = (text(0), text(2), text(3));
    let password = SecretString::new(text(4));
    let port: u16 = f[1].parse().expect("port");
    let route = Route::parse(f[5]).expect("route");
    let seed = SecretString::new(f[6].to_owned());
    // SECR-10・SECR-22: 設定の行（パスワードの hex を含む）は使い終えたら包んで破棄する。
    drop(f);
    drop(SecretString::new(line));

    let opts = PgConnectOptions::new()
        .host(&host)
        .port(port)
        .username(&user)
        .database(&dbname)
        .password(password.expose())
        .application_name(CHILD_APP)
        .ssl_mode(PgSslMode::Require);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let ok = rt.block_on(async {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .expect("connect");
        emit("ready");
        let ok = run_op(&pool, route, seed.expose()).await;
        pool.close().await;
        ok
    });
    emit(if ok { "returned" } else { "error" });
    let mut sink = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut sink);
}

/// 1 行を 1 回の書き込みで出して flush する（signal の直前までの行を親が読める）。
pub(crate) fn emit(body: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("{EV}{body}\n").as_bytes());
    let _ = out.flush();
}

// ---------------------------------------------------------------- 親プロセス側

#[derive(Default)]
pub struct ChildState {
    pub ready: bool,
    pub returned: bool,
    pub errored: bool,
}

pub struct StopChild {
    pub handle: InstanceFaultHandle,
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
        if buf.last() != Some(&b'\n') {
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
        let mut st = state.lock().expect("state");
        match &line[at + EV.len()..] {
            "ready" => st.ready = true,
            "returned" => st.returned = true,
            "error" => st.errored = true,
            _ => {}
        }
    }
}

/// 子を起動し直して設定を送る。シェルを通さず、引数は配列で渡す。
pub fn spawn_child(
    child_name: &str,
    ep: &DatabaseEndpoint,
    route: Route,
    seed: &SecretString,
) -> StopChild {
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
        "{} {} {} {} {} {} {}\n",
        hex(ep.host.as_bytes()),
        ep.port,
        hex(ep.user.as_bytes()),
        hex(ep.dbname.as_bytes()),
        pw_hex.expose(),
        route.as_str(),
        seed.expose(),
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
    StopChild {
        handle: InstanceFaultHandle::adopt(child),
        stdin: Some(stdin),
        state,
        reader: Some(reader),
    }
}

impl StopChild {
    /// (returned, errored)。
    pub fn flags(&self) -> (bool, bool) {
        let st = self.state.lock().expect("state");
        (st.returned, st.errored)
    }

    /// `returned` か `error` の行が来るまで待つ。来なければ None、来たら Some(returned)。
    pub async fn wait_outcome(&self, limit: Duration) -> Option<bool> {
        let start = Instant::now();
        loop {
            let (returned, errored) = self.flags();
            if returned || errored {
                return Some(returned);
            }
            if start.elapsed() >= limit {
                return None;
            }
            pause(10).await;
        }
    }

    /// stdin を閉じる（子の待ちが解け、正常に終わる）。
    pub fn close_stdin(&mut self) {
        drop(self.stdin.take());
    }

    /// 出力の読みを終える。子が終わった後に呼ぶ。
    pub fn join_reader(&mut self) {
        if let Some(r) = self.reader.take() {
            r.join().expect("reader");
        }
    }
}
