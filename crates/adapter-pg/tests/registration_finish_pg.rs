//! 登録の完了の入口を PostgreSQL の参照実装につないで確かめる（`TASK-247` の残り・#7970。`LIFE-10`・`LIFE-11`・`AUDB-6`・`AUDB-14`）。
//! Docker が要るので `#[ignore]`。
//!
//! 役割: core の試験の子（`finish_bridge_tests.rs`）を起こし、転送される契約の操作を参照実装で実行して、行の数を数える。
//! 照会と応答の検証は子の模擬。参照実装での合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。
//! 値は stdin・stdout のパイプだけで渡し、argv・環境変数・失敗の文言に置かない（`SECR-6`・`SECR-23`）。
//! 行と欄は `SecretString` で持つ。入出力の内部のバッファと、契約の型が返す `Vec` は消去の対象外（`SECR-22`）。
//! 壊し方（陰性対照）は親の中の非公開の切り替えで、本番の経路に無い（DPOL-30〜32）。
#![cfg(unix)]

use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fandhe_auth_adapter_pg::{
    PgInvitationStore, PgSessionStore, PgWebauthnStateStore, install_invitation_schema,
    install_session_schema, install_token_schema, install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, RegistrationBinding, RegistrationReplay, Rejection, SessionId,
    StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const CHILD_NAME: &str = "invitation::tests::finish_bridge_tests::registration_finish_bridge_child";
const MARK: &str = "@registration-bridge ";
/// 1 つの招待への同時の完了の数（子と同じ値）。
const PARALLEL: usize = 16;
/// 競合の回数と再送の回数（試験の値）。
const ROUNDS: usize = 10;
const REPLAYED_INVITATIONS: usize = 3;
const RESENDS: usize = 3;
const INVITE_EXPIRES_AT_MS: i64 = 4_000;
/// 待ちの上限（試験の値）。子の起動は core の試験の build を含む。
const START_WAIT: Duration = Duration::from_secs(900);
const COMMAND_WAIT: Duration = Duration::from_secs(120);
const GATE_WAIT: Duration = Duration::from_secs(30);

/// `(表, 件数の SQL)`。`public` の全ての表で、増減の漏れを `information_schema` と照らす。
// 本人・role・状態の表は、準備専用の招待の発行者の行を数えない。
const TABLES: [(&str, &str); 26] = [
    (
        "agent_registrations",
        "SELECT count(*) FROM agent_registrations",
    ),
    ("auth_sessions", "SELECT count(*) FROM auth_sessions"),
    ("change_records", "SELECT count(*) FROM change_records"),
    (
        "credential_revocations",
        "SELECT count(*) FROM credential_revocations",
    ),
    ("credentials", "SELECT count(*) FROM credentials"),
    ("invitations", "SELECT count(*) FROM invitations"),
    (
        "ledger_application_state",
        "SELECT count(*) FROM ledger_application_state",
    ),
    ("outbox_notices", "SELECT count(*) FROM outbox_notices"),
    (
        "principal_contacts",
        "SELECT count(*) FROM principal_contacts",
    ),
    (
        "principal_enrollments",
        "SELECT count(*) FROM principal_enrollments",
    ),
    (
        "principal_ledger_states",
        "SELECT count(*) FROM principal_ledger_states WHERE principal_id <> convert_to('seed-invitation-issuer', 'UTF8')",
    ),
    (
        "principal_roles",
        "SELECT count(*) FROM principal_roles WHERE principal_id <> convert_to('seed-invitation-issuer', 'UTF8')",
    ),
    (
        "principals",
        "SELECT count(*) FROM principals WHERE principal_id <> convert_to('seed-invitation-issuer', 'UTF8')",
    ),
    (
        "refresh_change_records",
        "SELECT count(*) FROM refresh_change_records",
    ),
    (
        "refresh_lineage_notice_targets",
        "SELECT count(*) FROM refresh_lineage_notice_targets",
    ),
    (
        "refresh_lineage_owners",
        "SELECT count(*) FROM refresh_lineage_owners",
    ),
    ("refresh_lineages", "SELECT count(*) FROM refresh_lineages"),
    ("refresh_tokens", "SELECT count(*) FROM refresh_tokens"),
    (
        "registration_attempts",
        "SELECT count(*) FROM registration_attempts",
    ),
    ("reinvitations", "SELECT count(*) FROM reinvitations"),
    (
        "revocation_change_records",
        "SELECT count(*) FROM revocation_change_records",
    ),
    (
        "revocation_notice_targets",
        "SELECT count(*) FROM revocation_notice_targets",
    ),
    (
        "session_change_records",
        "SELECT count(*) FROM session_change_records",
    ),
    (
        "session_principals",
        "SELECT count(*) FROM session_principals",
    ),
    (
        "session_token_clients",
        "SELECT count(*) FROM session_token_clients",
    ),
    ("webauthn_states", "SELECT count(*) FROM webauthn_states"),
];

const CONSUMED_INVITATIONS: &str = "SELECT count(*) FROM invitations WHERE consumed";
/// セッションの発行で行が増える表。
const SESSION_TABLES: [&str; 3] = [
    "auth_sessions",
    "session_change_records",
    "session_principals",
];

/// 親の側の壊し方。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Defect {
    None,
    /// 招待を未消費に戻してから確定する。
    ForgetsConsumption,
    /// 鍵を照らさず、最初の記録の本人を返す。
    ReturnsFirstPrincipal,
}

struct Db {
    pool: PgPool,
    invitations: PgInvitationStore,
    states: PgWebauthnStateStore,
    defect: Mutex<Defect>,
    /// 競合の場面の確定を、全部そろうまで止める。
    gate: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    arrived: AtomicUsize,
    serial: tokio::sync::Mutex<()>,
    seeded: AtomicUsize,
    nonce: u64,
}

impl Db {
    fn new(pool: PgPool) -> Self {
        Self {
            invitations: PgInvitationStore::new(pool.clone()),
            states: PgWebauthnStateStore::new(pool.clone()),
            pool,
            defect: Mutex::new(Defect::None),
            gate: Mutex::new(None),
            arrived: AtomicUsize::new(0),
            serial: tokio::sync::Mutex::new(()),
            seeded: AtomicUsize::new(0),
            nonce: std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish(),
        }
    }

    fn defect(&self) -> Defect {
        *self.defect.lock().unwrap()
    }

    /// 子の要求 1 件を実行し、応答の行を返す。読めない要求は `None`。
    async fn execute(&self, op: &str, f: &[SecretString]) -> Option<SecretString> {
        let bytes = |v: &SecretString| unhex(v.expose());
        let number = |v: &SecretString| std::str::from_utf8(&bytes(v)?).ok()?.parse::<i64>().ok();
        let secret = |v: &SecretString| String::from_utf8(bytes(v)?).ok().map(SecretString::new);
        let invitation = |v: &SecretString| PresentedInvitation::new(secret(v)?);
        let reply = match (op, f) {
            ("seed", [value]) => {
                // SECR-23: 連絡先は実行時の値と予約済みの無効なドメインで作る（IDLK-26）。
                let n = self.seeded.fetch_add(1, Ordering::SeqCst);
                let contact = Contact::new(format!("c{:016x}-{n}@mail.invalid", self.nonce))?;
                done(
                    self.invitations
                        .seed_invitation_with_contact(
                            &invitation(value)?,
                            &contact,
                            INVITE_EXPIRES_AT_MS,
                        )
                        .await,
                )
            }
            ("issue", [id, expires, payload]) => {
                let state = WebauthnState::new(
                    WebauthnStateId::new(bytes(id)?)?,
                    number(expires)?,
                    WebauthnStatePayload::new(bytes(payload)?)?,
                );
                done(self.states.issue_webauthn_state(&state).await)
            }
            ("consume", [id, now]) => {
                let id = WebauthnStateId::new(bytes(id)?)?;
                match self.states.consume_webauthn_state(&id, number(now)?).await {
                    Ok(None) => SecretString::new("ok"),
                    Ok(Some(s)) => ok_with(&[
                        hex(s.expires_at_ms().to_string().as_bytes()),
                        hex(&s.payload().expose()),
                    ]),
                    Err(e) => failure(e),
                }
            }
            ("match", [state, value, credential, binding]) => {
                if self.defect() == Defect::ReturnsFirstPrincipal {
                    let first: Option<Vec<u8>> = sqlx::query_scalar(
                        "SELECT principal_id FROM registration_attempts ORDER BY ctid LIMIT 1",
                    )
                    .fetch_optional(&self.pool)
                    .await
                    .ok()?;
                    return Some(ok_with(first.map(|p| hex(&p)).as_slice()));
                }
                let replay = RegistrationReplay::new(
                    WebauthnStateId::new(bytes(state)?)?,
                    invitation(value)?,
                    CredentialId::new(bytes(credential)?)?,
                    RegistrationBinding::new(secret(binding)?)?,
                );
                match self.invitations.match_registration_attempt(&replay).await {
                    Ok(None) => SecretString::new("ok"),
                    Ok(Some(p)) => ok_with(&[hex(p.as_bytes())]),
                    Err(e) => failure(e),
                }
            }
            ("redeem", [state, value, principal, credential, binding, now]) => {
                let gate = self.gate.lock().unwrap().clone();
                if let Some(gate) = gate {
                    self.arrived.fetch_add(1, Ordering::SeqCst);
                    if tokio::time::timeout(GATE_WAIT, gate.wait()).await.is_err() {
                        // そろわない。後の要求を待たせずに失敗させる。
                        *self.gate.lock().unwrap() = None;
                        eprintln!(
                            "gate timed out: arrived={}",
                            self.arrived.load(Ordering::SeqCst)
                        );
                        return Some(SecretString::new("unknown"));
                    }
                }
                let redemption = InvitationRedemption::new(
                    invitation(value)?,
                    PrincipalId::new(bytes(principal)?)?,
                    CredentialId::new(bytes(credential)?)?,
                    WebauthnStateId::new(bytes(state)?)?,
                    RegistrationBinding::new(secret(binding)?)?,
                );
                let redemption = Recorded::new(redemption, ChangeKind::PrincipalCreation);
                let now = number(now)?;
                if self.defect() == Defect::ForgetsConsumption {
                    let _one = self.serial.lock().await;
                    sqlx::query("UPDATE invitations SET consumed = FALSE")
                        .execute(&self.pool)
                        .await
                        .ok()?;
                    done(self.invitations.redeem_invitation(redemption, now).await)
                } else {
                    done(self.invitations.redeem_invitation(redemption, now).await)
                }
            }
            _ => return None,
        };
        Some(reply)
    }
}

/// `ok` と欄を 1 行にする。`join` は長さを先に数えるので伸長の写しを残さない。
fn ok_with(fields: &[SecretString]) -> SecretString {
    let mut parts = vec!["ok"];
    parts.extend(fields.iter().map(SecretString::expose));
    SecretString::new(parts.join(" "))
}

fn done(result: Result<(), StoreError>) -> SecretString {
    result.map_or_else(failure, |()| SecretString::new("ok"))
}

fn failure(error: StoreError) -> SecretString {
    SecretString::new(match error {
        StoreError::Rejected(Rejection::AlreadyConsumed) => "rej consumed",
        StoreError::Rejected(Rejection::Expired) => "rej expired",
        StoreError::Rejected(Rejection::AlreadyRegistered) => "rej registered",
        StoreError::Retryable => "retryable",
        _ => "unknown",
    })
}

/// 欄の形（空でない偶数桁の 16 進）。
fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 欄の符号化。容量を先に取り、伸長で写しを残さない（SECR-10）。
fn hex(bytes: &[u8]) -> SecretString {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        text.push(char::from(DIGITS[usize::from(b >> 4)]));
        text.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    SecretString::new(text)
}

/// 使う直前の復号。戻りは写さず、そのまま型へ移す。
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !is_hex(text) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for i in (0..text.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&text[i..i + 2], 16).ok()?);
    }
    Some(bytes)
}

/// 子のプロセス。drop で必ず止める。
struct ChildProcess {
    process: Child,
    stdin: Option<Arc<Mutex<ChildStdin>>>,
    lines: UnboundedReceiver<SecretString>,
    passed: Arc<AtomicUsize>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// 行を組み立てず、部分ごとに書く。
fn write_line(stdin: &Mutex<ChildStdin>, head: &str, rest: &SecretString) {
    let mut stdin = stdin.lock().unwrap();
    let _ = stdin
        .write_all(head.as_bytes())
        .and_then(|()| stdin.write_all(rest.expose().as_bytes()))
        .and_then(|()| stdin.write_all(b"\n"))
        .and_then(|()| stdin.flush());
}

impl ChildProcess {
    async fn start() -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut process = Command::new(env!("CARGO"))
            .args(["test", "-p", "fandhe-auth-core", "--lib", "--locked", "--"])
            .args([CHILD_NAME, "--exact", "--ignored", "--nocapture"])
            .current_dir(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn child");
        let stdin = Arc::new(Mutex::new(process.stdin.take().expect("child stdin")));
        let stdout = process.stdout.take().expect("child stdout");
        let (tx, lines) = unbounded_channel();
        let passed = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&passed);
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let line = SecretString::new(line);
                let line = line.expose();
                if let Some(at) = line.find(MARK) {
                    if tx
                        .send(SecretString::new(&line[at + MARK.len()..]))
                        .is_err()
                    {
                        break;
                    }
                } else if line.starts_with("test result: ok. 1 passed;") {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let mut child = Self {
            process,
            stdin: Some(stdin),
            lines,
            passed,
            reader: Some(reader),
        };
        let first = tokio::time::timeout(START_WAIT, child.lines.recv())
            .await
            .expect("child start in time")
            .expect("child started");
        // 失敗の文言に行の中身を出さない（SECR-23）。
        assert!(first.expose() == "0 ready", "child ready");
        child
    }

    /// 指示を 1 つ送り、子の要求を `db` で実行しながら結果の行を待つ。
    async fn run(&mut self, db: &Arc<Db>, command: &str) -> Vec<String> {
        let stdin = Arc::clone(self.stdin.as_ref().expect("child stdin"));
        write_line(&stdin, "cmd ", &SecretString::new(command));
        loop {
            let line = tokio::time::timeout(COMMAND_WAIT, self.lines.recv())
                .await
                .expect("child answered in time")
                .expect("child is running");
            let mut words = line.expose().split(' ');
            let id: u64 = words
                .next()
                .and_then(|w| w.parse().ok())
                .expect("request id");
            let op = words.next().expect("operation");
            if op == "result" {
                return words.map(str::to_owned).collect();
            }
            let fields: Vec<SecretString> = words
                .map(|w| {
                    // 失敗の文言に欄の中身を出さない（SECR-23）。
                    assert!(is_hex(w), "hex field");
                    SecretString::new(w)
                })
                .collect();
            let (db, stdin, op) = (Arc::clone(db), Arc::clone(&stdin), op.to_owned());
            tokio::spawn(async move {
                // 読めない要求には子の知らない応答を返し、子を失敗させる。
                let reply = db.execute(&op, &fields).await;
                let reply = reply.unwrap_or_else(|| SecretString::new("unreadable"));
                write_line(&stdin, &format!("{id} "), &reply);
            });
        }
    }

    async fn finish(mut self) {
        let stdin = self.stdin.take().expect("child stdin");
        write_line(&stdin, "cmd ", &SecretString::new("quit"));
        drop(stdin);
        let until = Instant::now() + COMMAND_WAIT;
        let status = loop {
            if let Some(status) = self.process.try_wait().expect("child status") {
                break status;
            }
            assert!(Instant::now() < until, "child did not stop");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(status.success(), "child failed");
        self.reader.take().expect("reader").join().expect("reader");
        // 子の試験名が変わって 0 件のまま通ることを防ぐ。
        assert_eq!(self.passed.load(Ordering::SeqCst), 1, "child test count");
    }
}

async fn connect(ep: &DatabaseEndpoint, dbname: &str) -> PgPool {
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    PgPoolOptions::new()
        .max_connections(20)
        .min_connections(PARALLEL as u32)
        .connect_with(opts)
        .await
        .expect("connect")
}

async fn install(pool: &PgPool) {
    install_invitation_schema(pool)
        .await
        .expect("invitation schema");
    install_webauthn_state_schema(pool)
        .await
        .expect("state schema");
    install_session_schema(pool).await.expect("session schema");
    install_token_schema(pool).await.expect("token schema");
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// 表ごとの件数と、消費済みの招待の件数。
async fn snapshot(pool: &PgPool) -> Vec<(&'static str, i64)> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables WHERE table_schema = 'public' \
        ORDER BY table_name COLLATE \"C\"",
    )
    .fetch_all(pool)
    .await
    .expect("tables");
    assert_eq!(names, TABLES.map(|(name, _)| name), "数える表の一覧");
    let mut out = Vec::new();
    for (name, sql) in TABLES {
        out.push((name, count(pool, sql).await));
    }
    out.push((
        "consumed_invitations",
        count(pool, CONSUMED_INVITATIONS).await,
    ));
    out
}

/// 増えた表だけを `(表, 増分)` で返す。
fn delta(
    before: &[(&'static str, i64)],
    after: &[(&'static str, i64)],
) -> Vec<(&'static str, i64)> {
    before
        .iter()
        .zip(after)
        .filter(|((_, b), (_, a))| a != b)
        .map(|((name, b), (_, a))| (*name, a - b))
        .collect()
}

fn session_rows(rows: &[(&'static str, i64)]) -> i64 {
    rows.iter()
        .filter(|(name, _)| SESSION_TABLES.contains(name) || name.starts_with("refresh_"))
        .map(|(_, n)| n)
        .sum()
}

/// 16 並列の完了 1 回分の判定。成功 1・招待の使用済み 15 で、本人・認証手段・招待の消費が 1 組だけ残る。
fn judge_race(report: &[String], added: &[(&'static str, i64)]) -> bool {
    let mut want = vec![
        ("change_records", 1),
        ("consumed_invitations", 1),
        ("credentials", 1),
        ("invitations", 1),
        ("principal_contacts", 1),
        ("principal_enrollments", 1),
        ("principal_roles", 1),
        ("principals", 1),
        ("registration_attempts", 1),
        ("webauthn_states", PARALLEL as i64),
    ];
    let mut got = added.to_vec();
    want.sort_unstable();
    got.sort_unstable();
    report.len() == 5 && report[..3] == ["1", "15", "0"] && got == want
}

/// 競合の場面を 1 回流し、子の報告と増えた行を返す。
async fn race(child: &mut ChildProcess, db: &Arc<Db>) -> (Vec<String>, Vec<(&'static str, i64)>) {
    let before = snapshot(&db.pool).await;
    db.arrived.store(0, Ordering::SeqCst);
    *db.gate.lock().unwrap() = Some(Arc::new(tokio::sync::Barrier::new(PARALLEL)));
    let report = child.run(db, "race").await;
    *db.gate.lock().unwrap() = None;
    // 確定の要求が同時にそろったこと（そろわなければ競合を見ていない）。
    assert_eq!(db.arrived.load(Ordering::SeqCst), PARALLEL, "同時の確定");
    let after = snapshot(&db.pool).await;
    assert_eq!(session_rows(&after), 0, "セッションの行");
    (report, delta(&before, &after))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn registration_finish_through_the_entry_on_postgres() {
    let harness_db = Database::new(DatabaseConfig::new());
    let handle = harness_db.endpoint_handle();
    let running =
        Harness::start(HarnessConfig::new().with(Box::new(harness_db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let pool = connect(&ep, &ep.dbname).await;
    install(&pool).await;
    let db = Arc::new(Db::new(pool.clone()));
    let mut child = ChildProcess::start().await;

    assert_eq!(session_rows(&snapshot(&pool).await), 0);

    // A: 16 並列の完了を繰り返す。C: 前後でセッションの行は 0。
    for round in 0..ROUNDS {
        let (report, added) = race(&mut child, &db).await;
        assert!(judge_race(&report, &added), "round {round}: {added:?}");
        // 残った本人と認証手段は、成功を返した要求のもの。
        let owner: Vec<u8> =
            sqlx::query_scalar("SELECT principal_id FROM credentials WHERE credential_id = $1")
                .bind(unhex(&report[4]).expect("credential"))
                .fetch_one(&pool)
                .await
                .expect("winner credential");
        assert_eq!(Some(owner), unhex(&report[3]), "round {round}: owner");
    }

    // B: 確定済みの要求の再送は同じ本人で、どの表の行も増えない。
    let prepared = child
        .run(&db, &format!("prepare {REPLAYED_INVITATIONS}"))
        .await;
    assert_eq!(prepared, [REPLAYED_INVITATIONS.to_string()]);
    let before = snapshot(&pool).await;
    let replayed = child.run(&db, &format!("replay {RESENDS}")).await;
    let resent = REPLAYED_INVITATIONS * RESENDS;
    assert_eq!(replayed, [resent.to_string(), "0".into(), "0".into()]);
    let after = snapshot(&pool).await;
    assert_eq!(before, after, "再送で行が変わった");
    assert_eq!(session_rows(&after), 0);

    // 陰性対照 B: 鍵を照らさない照合では、同じ本人の件数が減る。
    *db.defect.lock().unwrap() = Defect::ReturnsFirstPrincipal;
    let broken = child.run(&db, &format!("replay {RESENDS}")).await;
    let same: usize = broken[0].parse().expect("count");
    assert!(same < resent, "壊した照合が合格した");
    assert_ne!(broken[1], "0", "別の本人が返っていない");
    *db.defect.lock().unwrap() = Defect::None;

    // 陰性対照 A: 専用の DB で連絡先の一意制約を外し、消費を忘れる保存先は同じ判定で落ちる。
    sqlx::query("CREATE DATABASE finish_control")
        .execute(&pool)
        .await
        .expect("control database");
    let control_pool = connect(&ep, "finish_control").await;
    install(&control_pool).await;
    sqlx::query("ALTER TABLE principal_contacts DROP CONSTRAINT principal_contacts_contact_key")
        .execute(&control_pool)
        .await
        .expect("drop constraint");
    let control = Arc::new(Db::new(control_pool.clone()));
    *control.defect.lock().unwrap() = Defect::ForgetsConsumption;
    let (report, added) = race(&mut child, &control).await;
    assert!(!judge_race(&report, &added), "壊した保存先が合格した");
    let successes: usize = report[0].parse().expect("count");
    assert!(successes >= 2, "二重の成功が起きていない: {successes}");

    child.finish().await;

    // 陰性対照 C: 1 行入れると同じ数え方が 1 を返す。
    let id = SessionId::new(format!("s{:016x}", db.nonce)).expect("session id");
    PgSessionStore::new(pool.clone())
        .seed_session(&id, 1, 1, 2)
        .await
        .expect("seed session");
    assert_eq!(session_rows(&snapshot(&pool).await), 1);

    println!(
        "registration-finish: rounds={ROUNDS} parallel={PARALLEL} resent={resent} \
        broken_replay_same={same} broken_race_successes={successes}"
    );
    control_pool.close().await;
    pool.close().await;
    running.stop().expect("harness stops");
}
