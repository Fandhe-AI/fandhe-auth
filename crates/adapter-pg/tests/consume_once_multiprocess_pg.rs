//! 一度だけの消費の 6 つの契約を 2 つの OS プロセス × 32 接続から同時に呼び、成功がちょうど 1 件になることを確かめる（AUDB-15・ADB-7。TASK-593 2/8）。Docker が要る試験は `#[ignore]`。
//!
//! 各プロセスが別々の 32 接続を同時に持つこと（1/8）と、対象ごとの判定（`judge_exactly_one`）。変異は 3/8。
//! 入力は親が試行ごとに実行時に作る seed から導き、子へは stdin だけで渡す（リテラルを書かない。SECR-23・SECR-26）。
//! 子はこの試験のバイナリを引数付きで起動し直したもの（`consume_once_child`）。接続先は stdin の 1 行で渡し、
//! argv・環境変数に置かない（SECR-6）。役割を環境変数・feature で切り替えない（DPOL-30〜32）。
//! 子の入口は argv に自分の名前があるときだけ動き、`make it-db` の `--ignored` の全件の流しでは何もしない。
//! 規模・待ちの上限は試験の値で要件の値ではない（AUDB-23）。出力・失敗の文言は件数と番号だけ（SECR-23〜27）。
//! 参照実装での合格は `AUDB-15` の確定にも組込み先の合格にも数えない（ACPT-7）。
#![cfg(unix)]

mod common;

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgDeviceRequestStore, PgInvitationStore, PgRecoveryCodeStore, PgSessionStore,
    PgTokenStore, PgWebauthnStateStore, install_auth_code_schema, install_device_request_schema,
    install_invitation_schema, install_recovery_code_schema, install_session_schema,
    install_token_schema, install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind, CredentialId,
    DeviceRequestId, DeviceRequestStore, InvitationRedemption, InvitationStore, IssuedTokenSet,
    NewAuthCode, NewDeviceRequest, NewRefresh, PresentedInvitation, PresentedRecoveryCode,
    PresentedRefresh, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeStore, RefreshJti,
    RefreshRotation, SessionId, TokenStore, WebauthnState, WebauthnStateId, WebauthnStatePayload,
    WebauthnStateStore,
};
use fandhe_auth_db_tests::contract::consume_once::{
    AttemptOp, CONNECTIONS_PER_PROCESS, ConsumeAttempt, ConsumeOnceTally, ConsumeOnceTarget,
    PROCESSES, classify_auth_code, classify_refresh, classify_state, judge_exactly_one,
    race_consume_attempts,
};
use fandhe_auth_it_harness::fault::InstanceFaultHandle;
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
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

/// 子の集計の行。親が `(target, trial)` を照合して取り込む。
fn format_tally_line(
    proc_no: usize,
    target: ConsumeOnceTarget,
    trial: u32,
    t: &ConsumeOnceTally,
) -> String {
    format!(
        "tally proc={proc_no} target={} trial={trial} calls={} succeeded={} already={} rejected={} failed={}",
        target.label(),
        t.calls(),
        t.succeeded(),
        t.already_consumed(),
        t.rejected(),
        t.failed()
    )
}

/// 集計の行を読む。範囲外の番号・知らない対象・欠けた欄は受けない。知らない欄は無視する。
fn parse_tally_line(line: &str) -> Option<(usize, ConsumeOnceTarget, u32, ConsumeOnceTally)> {
    let rest = line.strip_prefix("tally ")?;
    let mut f = std::collections::HashMap::new();
    for kv in rest.split_whitespace() {
        let (k, v) = kv.split_once('=')?;
        f.insert(k, v);
    }
    let num = |k: &str| f.get(k)?.parse::<usize>().ok();
    // 試験の道具の確保が子の出力で膨らまないよう、範囲外の番号は受けない。
    let proc_no = num("proc")?;
    if proc_no >= PROCESSES {
        return None;
    }
    let target = ConsumeOnceTarget::from_label(f.get("target")?)?;
    let trial = u32::try_from(num("trial")?).ok()?;
    Some((
        proc_no,
        target,
        trial,
        ConsumeOnceTally::for_process(
            proc_no,
            num("calls")?,
            num("succeeded")?,
            num("already")?,
            num("rejected")?,
            num("failed")?,
        ),
    ))
}

// ---------------------------------------------------------------- 入力の導き方（親と子で同じ）

/// 試験の値（要件の値ではない。AUDB-23）。時刻は固定で、時計を読まない（AUDB-16）。
const TRIALS: u32 = 100;
const NOW: i64 = 1_700_000_000_000;
const EXPIRES: i64 = NOW + 3_600_000;
const SESSION_EXPIRES: i64 = NOW + 7_200_000;
const TOKEN_EXPIRES: i64 = NOW + 86_400_000;

/// seed・ラベル・番号から決まる 32 バイト（`ring` の SHA-256。暗号は自作しない。DPOL-47）。
fn d32(seed: &str, label: &str, n: usize) -> Vec<u8> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(seed.as_bytes());
    ctx.update(b"|");
    ctx.update(label.as_bytes());
    ctx.update(b"|");
    ctx.update(&(n as u64).to_be_bytes());
    ctx.finish().as_ref().to_vec()
}

fn dsecret(seed: &str, label: &str, n: usize) -> SecretString {
    SecretString::new(dstring(seed, label, n))
}

/// 導出した値の `String` を返す。呼び出し側は複製せず、所有権をそのまま秘密値の型へ移す（SECR-10・SECR-22）。
fn dstring(seed: &str, label: &str, n: usize) -> String {
    let mut s = String::with_capacity(64);
    push_hex(&mut s, &d32(seed, label, n));
    s
}

fn d16(seed: &str, label: &str, n: usize) -> Vec<u8> {
    d32(seed, label, n)[..16].to_vec()
}

/// 1 つの試行・1 つの対象の入力と実行。親は準備と読み戻し、子は呼び出しに使う。
struct Ctx {
    pool: PgPool,
    target: ConsumeOnceTarget,
    seed: SecretString,
    /// 呼び出しの通し番号の基点（`proc_no * 接続数`）。
    base: usize,
}

impl Ctx {
    fn seed(&self) -> &str {
        self.seed.expose()
    }

    /// 対象を 1 件置く。準備の失敗（`Unknown` を含む）は呼び出し側が不合格にする。
    async fn prepare(&self) -> Result<(), String> {
        let sd = self.seed();
        let pool = self.pool.clone();
        let fail = |_| "prepare failed".to_owned();
        match self.target {
            ConsumeOnceTarget::State => {
                let id = WebauthnStateId::new(d32(sd, "sid", 0)).ok_or("id")?;
                let payload = WebauthnStatePayload::new(d32(sd, "pl", 0)).ok_or("payload")?;
                PgWebauthnStateStore::new(pool)
                    .issue_webauthn_state(&WebauthnState::new(id, EXPIRES, payload))
                    .await
                    .map_err(fail)
            }
            ConsumeOnceTarget::AuthCode => {
                let sess = SessionStoreSeed::new(&pool);
                sess.seed(&session_id(sd)).await.map_err(fail)?;
                let new = NewAuthCode::new(
                    auth_code_value(sd).ok_or("code")?,
                    grant(sd).ok_or("grant")?,
                    session_id(sd),
                    NOW + 60_000,
                );
                PgAuthCodeStore::new(pool)
                    .issue_auth_code(&new)
                    .await
                    .map_err(fail)
            }
            ConsumeOnceTarget::RecoveryCode => PgRecoveryCodeStore::new(pool)
                .seed_recovery_code(&recovery_code(sd).ok_or("code")?)
                .await
                .map_err(fail),
            ConsumeOnceTarget::DeviceCode => {
                let id = device_id(sd).ok_or("id")?;
                let store = PgDeviceRequestStore::new(pool);
                store
                    .start_device_request(&NewDeviceRequest::new(id.clone(), EXPIRES))
                    .await
                    .map_err(fail)?;
                store.approve_device_request(&id, NOW).await.map_err(fail)
            }
            ConsumeOnceTarget::Invitation => PgInvitationStore::new(pool)
                .seed_invitation(&invitation(sd).ok_or("inv")?, EXPIRES)
                .await
                .map_err(fail),
            ConsumeOnceTarget::Refresh => PgTokenStore::new(pool)
                .seed_refresh(&new_refresh(sd, "first", 0).ok_or("refresh")?)
                .await
                .map_err(fail),
        }
    }

    /// 接続 `c` の 1 回の呼び出し。成功・消費済み・拒否・失敗のどれかに分類する。
    fn attempt(&self, c: usize) -> AttemptOp<'_> {
        let g = self.base + c;
        let sd = self.seed();
        let pool = self.pool.clone();
        match self.target {
            ConsumeOnceTarget::State => Box::pin(async move {
                let Some(id) = WebauthnStateId::new(d32(sd, "sid", 0)) else {
                    return ConsumeAttempt::Failed;
                };
                let r = PgWebauthnStateStore::new(pool)
                    .consume_webauthn_state(&id, NOW)
                    .await;
                classify_state(&r)
            }),
            ConsumeOnceTarget::AuthCode => Box::pin(async move {
                let (Some(v), Some(want), Some(set)) =
                    (auth_code_value(sd), grant(sd), issued_set(sd, g))
                else {
                    return ConsumeAttempt::Failed;
                };
                let r = PgAuthCodeStore::new(pool)
                    .exchange_auth_code(&v, NOW, &set)
                    .await;
                classify_auth_code(&r, &want)
            }),
            ConsumeOnceTarget::RecoveryCode => Box::pin(async move {
                let Some(code) = recovery_code(sd) else {
                    return ConsumeAttempt::Failed;
                };
                ConsumeAttempt::classify(
                    &PgRecoveryCodeStore::new(pool)
                        .consume_recovery_code(&code)
                        .await,
                )
            }),
            ConsumeOnceTarget::DeviceCode => Box::pin(async move {
                let Some(id) = device_id(sd) else {
                    return ConsumeAttempt::Failed;
                };
                ConsumeAttempt::classify(
                    &PgDeviceRequestStore::new(pool)
                        .exchange_device_request(&id, NOW)
                        .await,
                )
            }),
            ConsumeOnceTarget::Invitation => Box::pin(async move {
                let (Some(inv), Some(principal), Some(cred)) = (
                    invitation(sd),
                    PrincipalId::new(d16(sd, "principal", g)),
                    CredentialId::new(d16(sd, "credential", g)),
                ) else {
                    return ConsumeAttempt::Failed;
                };
                let r = Recorded::new(
                    InvitationRedemption::new(inv, principal, cred),
                    ChangeKind::PrincipalCreation,
                );
                ConsumeAttempt::classify(
                    &PgInvitationStore::new(pool).redeem_invitation(r, NOW).await,
                )
            }),
            ConsumeOnceTarget::Refresh => Box::pin(async move {
                let (Some(from), Some(next)) = (
                    PresentedRefresh::new(dsecret(sd, "first", 0)),
                    new_refresh(sd, "next", g),
                ) else {
                    return ConsumeAttempt::Failed;
                };
                let Some(rot) = RefreshRotation::new(from, next, NOW) else {
                    return ConsumeAttempt::Failed;
                };
                let rec =
                    Recorded::new(rot, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
                classify_refresh(&PgTokenStore::new(pool).rotate_refresh(rec).await)
            }),
        }
    }
}

struct SessionStoreSeed(PgSessionStore);

impl SessionStoreSeed {
    fn new(pool: &PgPool) -> Self {
        Self(PgSessionStore::new(pool.clone()))
    }
    async fn seed(&self, id: &SessionId) -> Result<(), fandhe_auth_core::db_contract::StoreError> {
        self.0
            .seed_session(id, NOW - 1_000, NOW - 1_000, SESSION_EXPIRES)
            .await
    }
}

fn session_id(sd: &str) -> SessionId {
    SessionId::new(dstring(sd, "session", 0)).expect("session id")
}
fn auth_code_value(sd: &str) -> Option<AuthCodeValue> {
    AuthCodeValue::new(dsecret(sd, "code", 0))
}
fn grant(sd: &str) -> Option<AuthCodeGrantId> {
    AuthCodeGrantId::new(d32(sd, "grant", 0))
}
fn issued_set(sd: &str, g: usize) -> Option<IssuedTokenSet> {
    IssuedTokenSet::new(
        dsecret(sd, "set-refresh", g),
        AccessTokenJti::new(d32(sd, "set-jti", g)[..24].to_vec())?,
        TOKEN_EXPIRES,
        TOKEN_EXPIRES,
    )
}
fn recovery_code(sd: &str) -> Option<PresentedRecoveryCode> {
    PresentedRecoveryCode::new(
        PrincipalId::new(d16(sd, "rc-principal", 0))?,
        RecoveryCodeId::new(d32(sd, "rc-id", 0))?,
        dsecret(sd, "rc-secret", 0),
    )
}
fn device_id(sd: &str) -> Option<DeviceRequestId> {
    DeviceRequestId::new(d32(sd, "device", 0))
}
fn invitation(sd: &str) -> Option<PresentedInvitation> {
    PresentedInvitation::new(dsecret(sd, "invitation", 0))
}
fn new_refresh(sd: &str, label: &str, n: usize) -> Option<NewRefresh> {
    NewRefresh::new(
        RefreshJti::new(d16(sd, &format!("{label}-jti"), n))?,
        dsecret(sd, label, n),
        TOKEN_EXPIRES,
    )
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
/// `prepare <対象> <試行> <seed>`・`probe`・`go` で 1 つの対象を流す。stdin が閉じたら正常に終わる。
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
        // 再確保でゼロ化されない複製を残さないよう、容量を先に確保する。
        let mut cmd = String::with_capacity(4096);
        let mut armed: Option<(Ctx, ConsumeOnceTarget, u32)> = None;
        loop {
            cmd.clear();
            if input.read_line(&mut cmd).unwrap_or(0) == 0 {
                break;
            }
            // seed を含む行は読んだ直後に包む（SECR-6・SECR-10）。
            if cmd.starts_with("prepare ") {
                // SECR-10・SECR-22: seed は別の `String` へ複製せず、読んだ行の先頭を詰めて所有権のまま包む。
                // 詰めた後の残りの領域も、包んだ値の破棄時に容量の全体がゼロ化される。
                let mut line = std::mem::replace(&mut cmd, String::with_capacity(4096));
                line.truncate(line.trim_end().len());
                let head = {
                    let mut it = line.splitn(4, ' ');
                    match (it.next(), it.next(), it.next(), it.next()) {
                        (Some(_), Some(label), Some(trial), Some(seed))
                            if !seed.is_empty() && !seed.contains(char::is_whitespace) =>
                        {
                            ConsumeOnceTarget::from_label(label)
                                .zip(trial.parse::<u32>().ok())
                                .map(|(t, n)| (t, n, line.len() - seed.len()))
                        }
                        _ => None,
                    }
                };
                let parsed = head.map(|(t, n, off)| {
                    line.drain(..off);
                    (t, n, SecretString::new(line))
                });
                let Some((target, trial, seed)) = parsed else {
                    emit("error bad-prepare");
                    std::process::exit(2);
                };
                // 接続を全部返してから、呼び出しごとに取れるようにする（プールの上限が接続数のため）。
                held.clear();
                let ctx = Ctx {
                    pool: pool.clone(),
                    target,
                    seed,
                    base: proc_no * CONNECTIONS_PER_PROCESS,
                };
                armed = Some((ctx, target, trial));
                emit(&format!(
                    "armed proc={proc_no} target={} trial={trial}",
                    target.label()
                ));
                continue;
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
                "go" => {
                    let Some((ctx, target, trial)) = armed.take() else {
                        emit("error go-before-prepare");
                        std::process::exit(2);
                    };
                    let t = race_consume_attempts(
                        &[&ctx],
                        CONNECTIONS_PER_PROCESS,
                        |c: &Ctx, _, conn| c.attempt(conn),
                    )
                    .await;
                    emit(&format_tally_line(proc_no, target, trial, &t));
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
    armed: Option<(String, u32)>,
    tally: Option<(usize, ConsumeOnceTarget, u32, ConsumeOnceTally)>,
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
        } else if let Some(rest) = body.strip_prefix("armed ") {
            let field = |k: &str| {
                rest.split_whitespace()
                    .find_map(|kv| kv.strip_prefix(k))
                    .map(str::to_owned)
            };
            if let (Some(t), Some(n)) = (
                field("target="),
                field("trial=").and_then(|v| v.parse::<u32>().ok()),
            ) {
                st.armed = Some((t, n));
            }
        } else if body.starts_with("tally ") {
            if let Some((p, target, trial, t)) = parse_tally_line(body) {
                st.tally = Some((p, target, trial, t));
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
        // 行を組み立て直さず、そのまま書き出す（秘密を含みうる複製を作らない。SECR-10）。
        stdin.write_all(cmd.as_bytes()).expect("send");
        stdin.write_all(b"\n").expect("send");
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
    let line = format_tally_line(1, ConsumeOnceTarget::Refresh, 7, &t);
    let (p, target, trial, parsed) = parse_tally_line(&line).expect("parses");
    assert_eq!(
        (p, target, trial, &parsed),
        (1, ConsumeOnceTarget::Refresh, 7, &t)
    );
    assert_eq!(parse_tally_line("tally proc=1 calls=3"), None);
    assert_eq!(
        parse_tally_line(
            "tally proc=x target=state trial=0 calls=1 succeeded=1 already=0 rejected=0 failed=0"
        ),
        None
    );
    assert_eq!(
        parse_tally_line(
            "tally proc=0 target=nope trial=0 calls=1 succeeded=1 already=0 rejected=0 failed=0"
        ),
        None
    );
    assert_eq!(parse_tally_line("probe proc=0"), None);
    assert_eq!(
        parse_tally_line(
            "tally proc=99999999999 target=state trial=0 calls=1 succeeded=1 already=0 rejected=0 failed=0"
        ),
        None
    );
}

#[test]
fn derived_inputs_are_stable_and_distinct() {
    assert_eq!(d32("a", "x", 0), d32("a", "x", 0));
    assert_ne!(d32("a", "x", 0), d32("a", "x", 1));
    assert_ne!(d32("a", "x", 0), d32("b", "x", 0));
    assert_eq!(d16("a", "x", 0).len(), 16);
}

const COUNT_PRINCIPALS: &str = "SELECT count(*) FROM principals WHERE principal_id = ANY($1)";
const COUNT_CREDENTIALS: &str = "SELECT count(*) FROM credentials WHERE principal_id = ANY($1)";
const COUNT_RECORDS: &str = "SELECT count(*) FROM change_records WHERE principal_id = ANY($1)";

/// 招待で作られた本人・credential・記録が、全部ちょうど 1 件であること（AUDB-15）。
async fn invitation_effects_are_one(pool: &PgPool, seed: &str) -> Result<(), String> {
    let ids: Vec<Vec<u8>> = (0..PROCESSES * CONNECTIONS_PER_PROCESS)
        .map(|g| d16(seed, "principal", g))
        .collect();
    let mut n = [0i64; 3];
    for (slot, sql) in n
        .iter_mut()
        .zip([COUNT_PRINCIPALS, COUNT_CREDENTIALS, COUNT_RECORDS])
    {
        *slot = sqlx::query_scalar(sql)
            .bind(&ids)
            .fetch_one(pool)
            .await
            .map_err(|_| "read back failed".to_owned())?;
    }
    if n == [1, 1, 1] {
        Ok(())
    } else {
        Err(format!(
            "principals={} credentials={} records={}",
            n[0], n[1], n[2]
        ))
    }
}

async fn run_target(target: ConsumeOnceTarget) {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    install_webauthn_state_schema(&pool).await.expect("schema");
    install_session_schema(&pool).await.expect("schema");
    install_auth_code_schema(&pool).await.expect("schema");
    install_recovery_code_schema(&pool).await.expect("schema");
    install_device_request_schema(&pool).await.expect("schema");
    install_invitation_schema(&pool).await.expect("schema");
    install_token_schema(&pool).await.expect("schema");

    let mut procs: Vec<ConsumeProcess> = (0..PROCESSES)
        .map(|p| spawn_consume_process(&ep, p, CONNECTIONS_PER_PROCESS))
        .collect();
    for p in procs.iter_mut() {
        p.wait_until("ready", |s| s.ready);
    }
    // 別々の OS プロセスの 64 本の別々の接続で流すことを、流す前に確かめる（1/8 と同じ確かめ）。
    for p in procs.iter_mut() {
        p.send("probe");
    }
    let mut oses = Vec::new();
    let mut backends_all = Vec::new();
    for p in procs.iter_mut() {
        p.wait_until("probe", |s| s.probe.is_some());
        let (os, b) = p.state.lock().expect("state").probe.clone().expect("probe");
        oses.push(os);
        backends_all.extend(b);
    }
    oses.sort_unstable();
    oses.dedup();
    backends_all.sort_unstable();
    backends_all.dedup();
    assert_eq!(oses.len(), PROCESSES, "distinct os processes");
    assert_eq!(
        backends_all.len(),
        PROCESSES * CONNECTIONS_PER_PROCESS,
        "distinct backends"
    );

    let mut failures: Vec<String> = Vec::new();
    for trial in 0..TRIALS {
        // 生成直後に包む（SECR-10）。親はこの 1 つだけを持つ。
        let ctx = Ctx {
            pool: pool.clone(),
            target,
            seed: SecretString::new(common::rand_secret()),
            base: 0,
        };
        if let Err(e) = ctx.prepare().await {
            failures.push(format!("trial {trial}: {e}"));
            break;
        }
        for p in procs.iter_mut() {
            {
                let mut st = p.state.lock().expect("state");
                st.armed = None;
                st.tally = None;
            }
            // seed を含む行は、親でも包んで送る（SECR-6）。
            let line =
                SecretString::new(format!("prepare {} {trial} {}", target.label(), ctx.seed()));
            p.send(line.expose());
        }
        for p in procs.iter_mut() {
            let (label, n) = (target.label().to_owned(), trial);
            p.wait_until("armed", |s| s.armed == Some((label.clone(), n)));
        }
        for p in procs.iter_mut() {
            p.send("go");
        }
        let mut merged = ConsumeOnceTally::default();
        for (i, p) in procs.iter_mut().enumerate() {
            p.wait_until("tally", |s| s.tally.is_some());
            let (proc_no, t, n, tally) = {
                let st = p.state.lock().expect("state");
                let (a, b, c, d) = st.tally.clone().expect("tally");
                (a, b, c, d)
            };
            if (proc_no, t, n) != (i, target, trial) {
                failures.push(format!("trial {trial}: tally for another trial or process"));
            }
            merged.merge(&tally);
        }
        if let Err(e) = judge_exactly_one(target, &merged) {
            failures.push(format!("trial {trial}: {e}"));
        }
        if target == ConsumeOnceTarget::Invitation
            && let Err(e) = invitation_effects_are_one(&pool, ctx.seed()).await
        {
            failures.push(format!("trial {trial}: {e}"));
        }
        // 最初の失敗で止める（失敗した試行の後は、残った処理が次の試行を詰まらせうる）。
        if !failures.is_empty() {
            break;
        }
    }

    for p in procs.iter_mut() {
        p.finish();
    }
    pool.close().await;
    running.stop().expect("stops");
    assert!(
        failures.is_empty(),
        "{} failed trial(s) of {TRIALS}: {}",
        failures.len(),
        failures
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ")
    );
}

macro_rules! target_test {
    ($name:ident, $target:expr) => {
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "requires docker (dev/postgres); run via make it-db"]
        async fn $name() {
            run_target($target).await;
        }
    };
}

target_test!(state_exactly_one_success, ConsumeOnceTarget::State);
target_test!(auth_code_exactly_one_success, ConsumeOnceTarget::AuthCode);
target_test!(
    recovery_code_exactly_one_success,
    ConsumeOnceTarget::RecoveryCode
);
target_test!(
    device_code_exactly_one_success,
    ConsumeOnceTarget::DeviceCode
);
target_test!(
    invitation_exactly_one_success,
    ConsumeOnceTarget::Invitation
);
target_test!(refresh_exactly_one_success, ConsumeOnceTarget::Refresh);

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
