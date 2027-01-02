//! 停止・再開の入口を PostgreSQL の参照実装につないで通す（`LIFE-49`・`AUDB-68`・`HOST-14`・`AUDB-6`）。
//! Docker が要るので `#[ignore]`。
//!
//! 役割: core の試験の子（`entry_bridge_tests.rs`）を起こし、転送される契約の操作を参照実装で実行する。
//! 認可と監査は子の模擬。セッションの値は子へ渡さず、親が本物に置き換える（提示の値が保存先まで届くことは見ない）。
//! 参照実装での合格は組込み先の合格にも行の確定にも数えない（`ACPT-7`）。
//! 壊した形は親の中の非公開の切り替えで、本番の経路に無い（DPOL-30〜32）。
#![cfg(unix)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

mod common;

use fandhe_auth_adapter_pg::{
    PgInvitationStore, PgLedgerApplicationStore, PgPrincipalStateStore, PgSessionStore,
    PgTombstoneLedger, install_invitation_schema, install_ledger_application_schema,
    install_session_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, LedgerActor, LedgerApplicationStore,
    LedgerChange, LedgerEntryKind, LedgerIdRegistration, LedgerReceipt, LedgerRecord,
    LedgerWriterId, NewLedgerEntry, PresentedSession, PrincipalId, PrincipalResumption,
    PrincipalState, PrincipalStateStore, PrincipalSuspension, Recorded, Rejection, SessionId,
    SessionScope, SessionStore, StoreError, TombstoneLedger,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::num::NonZeroU32;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const CHILD_NAME: &str =
    "principal_state_change::tests::entry_bridge_tests::principal_state_bridge_child";
const MARK: &str = "@principal-state-bridge ";
/// 子の操作の時刻と同じ値（子の要求の時刻と照らす）。
const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;
/// 待ちの上限（試験の値）。子の起動は core の試験の build を含む。
const START_WAIT: Duration = Duration::from_secs(900);
const COMMAND_WAIT: Duration = Duration::from_secs(120);

/// 親の側の壊し方。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Defect {
    None,
    /// 台帳へ書かずに番号を返す。
    NoAppend,
    /// DB を更新せずに成功を返す。
    NoUpdate,
    /// 入口が渡した変更の記録の種別を、最初の 1 つだけにする。
    DropsExtraKind,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn principal_id(text: &str) -> Option<PrincipalId> {
    PrincipalId::new(unhex(text)?)
}

fn failure(error: StoreError) -> String {
    match error {
        StoreError::Rejected(Rejection::StateMismatch) => "rej mismatch",
        StoreError::Rejected(Rejection::AlreadyConsumed) => "rej consumed",
        StoreError::Retryable => "retryable",
        _ => "unknown",
    }
    .to_owned()
}

/// 業務の DB・台帳の DB と、その上の参照実装。
struct Env {
    pool: PgPool,
    ledger: PgTombstoneLedger,
    sessions: PgSessionStore,
    states: PgPrincipalStateStore,
    application: PgLedgerApplicationStore,
    /// 操作者の本物のセッションの提示の値。子へは渡さない。
    value: SecretString,
    /// 提示の値から参照実装が導くセッションの ID。
    sid: SecretString,
    admin: PrincipalId,
    target: PrincipalId,
    defect: Defect,
    /// 追記した記録（番号ごと）。子の更新の要求と照らす。
    appended: HashMap<i64, LedgerRecord>,
}

async fn connect(ep: &DatabaseEndpoint, dbname: &str) -> PgPool {
    let options = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .expect("connect")
}

impl Env {
    /// 業務の DB と、同じインスタンスの別のデータベースの台帳を作る（名前は固定の文字列。AUDB-44）。
    async fn new(
        server: &PgPool,
        ep: &DatabaseEndpoint,
        (business, create_business): (&str, &'static str),
        (ledger_name, create_ledger): (&str, &'static str),
        defect: Defect,
    ) -> Self {
        for create in [create_business, create_ledger] {
            sqlx::query(create)
                .execute(server)
                .await
                .expect("create database");
        }
        let pool = connect(ep, business).await;
        install_session_schema(&pool).await.expect("sessions");
        install_invitation_schema(&pool).await.expect("invitations");
        install_ledger_application_schema(&pool)
            .await
            .expect("application");
        let ledger_pool = connect(ep, ledger_name).await;
        install_tombstone_ledger_schema(&ledger_pool)
            .await
            .expect("ledger");
        let ledger = PgTombstoneLedger::new(ledger_pool);
        let application = PgLedgerApplicationStore::new(pool.clone());
        let id = ledger.ledger_head().await.expect("head").ledger();
        let registered = application.register_ledger_id(id).await.expect("register");
        assert_eq!(registered, LedgerIdRegistration::Registered);
        let admin = PrincipalId::new(vec![0xA1]).expect("principal");
        let target = PrincipalId::new(vec![0xB2]).expect("principal");
        for principal in [&admin, &target] {
            sqlx::query("INSERT INTO principals (principal_id) VALUES ($1)")
                .bind(principal.as_bytes())
                .execute(&pool)
                .await
                .expect("principal row");
        }
        let value = SecretString::new(common::rand_secret());
        // 参照実装は、提示の値の SHA-256 の 16 進をセッションの ID にする。
        let sid_value = SecretString::new(hex(&common::sha256(value.expose())));
        let sid = SessionId::new(sid_value.expose()).expect("session id");
        let sessions = PgSessionStore::new(pool.clone());
        sessions
            .seed_standard_session(&sid, NOW, NOW, EXPIRES)
            .await
            .expect("session");
        sqlx::query(concat!(
            "INSERT INTO session_principals (session_row_id, principal_id) ",
            "SELECT row_id, $2 FROM auth_sessions WHERE session_id_sha256 = $1"
        ))
        .bind(common::sha256(sid_value.expose()))
        .bind(admin.as_bytes())
        .execute(&pool)
        .await
        .expect("session owner");
        // 対象が発行した未消費の招待。停止で取り消される。
        PgInvitationStore::new(pool.clone())
            .seed_issuer(&target)
            .await
            .expect("issuer");
        sqlx::query(concat!(
            "INSERT INTO invitations (secret_sha256, expires_at_ms, issuer_principal_id) ",
            "VALUES ($1, $2, $3)"
        ))
        .bind(common::sha256(&common::rand_secret()))
        .bind(EXPIRES)
        .bind(target.as_bytes())
        .execute(&pool)
        .await
        .expect("invitation");
        Self {
            states: PgPrincipalStateStore::new(pool.clone()),
            sessions,
            application,
            ledger,
            pool,
            value,
            sid: sid_value,
            admin,
            target,
            defect,
            appended: HashMap::new(),
        }
    }

    /// 子の要求 1 件を実行し、応答の行を返す。読めない要求は `None`。
    async fn execute(&mut self, op: &str, fields: &[&str]) -> Option<String> {
        let number = |text: &str| text.parse::<i64>().ok();
        let reply = match (op, fields) {
            ("authenticate", [at]) => {
                let presented = PresentedSession::new(SecretString::new(self.value.expose()))?;
                match self
                    .sessions
                    .authenticate_session(&presented, number(at)?)
                    .await
                {
                    Ok(None) => "none".to_owned(),
                    Ok(Some(s)) => format!("ok {}", hex(s.principal().as_bytes())),
                    Err(e) => failure(e),
                }
            }
            ("authentication", [at]) => {
                let sid = SessionId::new(self.sid.expose())?;
                match self
                    .sessions
                    .session_authentication(&sid, number(at)?)
                    .await
                {
                    Ok(None) => "none".to_owned(),
                    Ok(Some(a)) => {
                        let time = a
                            .auth_time_ms()
                            .map_or_else(|| "-".to_owned(), |t| t.to_string());
                        let scope = match a.scope() {
                            None => "-",
                            Some(SessionScope::Standard) => "standard",
                            Some(SessionScope::RecoveryPasskeyRegistration) => "recovery",
                            Some(_) => return None,
                        };
                        format!("ok {time} {scope}")
                    }
                    Err(e) => failure(e),
                }
            }
            ("head", []) => match self.ledger.ledger_head().await {
                Ok(head) => {
                    let last = head
                        .last()
                        .map_or_else(|| "-".to_owned(), |s| s.get().to_string());
                    format!("ok {} {last}", hex(&head.ledger().to_bytes()))
                }
                Err(e) => failure(e),
            },
            ("registered", []) => match self.application.registered_ledger_id().await {
                Ok(id) => {
                    let id = id.map_or_else(|| "-".to_owned(), |id| hex(&id.to_bytes()));
                    format!("ok {id}")
                }
                Err(e) => failure(e),
            },
            ("append", [kind, target, actor, at, writer]) => {
                let target = principal_id(target)?;
                let change = match *kind {
                    "suspension" => LedgerChange::principal_suspension(target),
                    "reactivation" => LedgerChange::principal_reactivation(target),
                    _ => return None,
                };
                let actor = LedgerActor::Principal(principal_id(actor)?);
                let writer = LedgerWriterId::new(unhex(writer)?.try_into().ok()?);
                let entry = NewLedgerEntry::new(change, actor, number(at)?, writer).ok()?;
                let appended = match self.defect {
                    Defect::NoAppend => match self.ledger.ledger_head().await {
                        Ok(head) => {
                            let next = head.last().map_or(1, |s| s.get() + 1);
                            let next = fandhe_auth_core::db_contract::LedgerSeq::new(next)?;
                            Ok(LedgerReceipt::new(head.ledger(), next))
                        }
                        Err(e) => Err(e),
                    },
                    _ => self.ledger.append_ledger_entry(&entry).await,
                };
                let receipt = match appended {
                    Ok(receipt) => receipt,
                    Err(e) => return Some(failure(e)),
                };
                let seq = receipt.seq().get();
                self.appended
                    .insert(seq, LedgerRecord::from_entry(receipt, &entry));
                format!("ok {} {seq}", hex(&receipt.ledger().to_bytes()))
            }
            ("state", [principal]) => {
                match self.states.principal_state(&principal_id(principal)?).await {
                    Ok(None) => "none".to_owned(),
                    Ok(Some(s)) => {
                        let state = match s.state() {
                            PrincipalState::Active => "active",
                            PrincipalState::Suspended => "suspended",
                            PrincipalState::Deleted => "deleted",
                            _ => return None,
                        };
                        let version = s
                            .version()
                            .map_or_else(|| "-".to_owned(), |v| v.get().to_string());
                        format!("ok {state} {version}")
                    }
                    Err(e) => failure(e),
                }
            }
            (
                "suspend" | "resume",
                [
                    principal,
                    version,
                    actor,
                    at,
                    ledger,
                    seq,
                    entry,
                    subject,
                    kinds,
                ],
            ) => {
                let record = self.appended.get(&number(seq)?)?.clone();
                let word = match record.kind() {
                    LedgerEntryKind::PrincipalSuspension => "suspension",
                    LedgerEntryKind::PrincipalReactivation => "reactivation",
                    _ => return None,
                };
                let matches = word == *entry
                    && hex(&record.ledger().to_bytes()) == *ledger
                    && record.target()
                        == LedgerChange::principal_suspension(principal_id(subject)?).target();
                if !matches {
                    return None;
                }
                let version = match *version {
                    "-" => None,
                    v => Some(fandhe_auth_core::db_contract::LedgerSeq::new(number(v)?)?),
                };
                let kinds: Option<Vec<ChangeKind>> = kinds
                    .split(',')
                    .map(|k| match k {
                        "suspension" => Some(ChangeKind::Suspension),
                        "resumption" => Some(ChangeKind::Resumption),
                        "revocation" => Some(ChangeKind::Revocation),
                        _ => None,
                    })
                    .collect();
                let mut kinds = kinds?.into_iter();
                let first = kinds.next()?;
                if self.defect == Defect::DropsExtraKind {
                    kinds.by_ref().for_each(drop);
                }
                let sid = SessionId::new(self.sid.expose())?;
                let session = AuthenticatedSession::new(sid, principal_id(actor)?);
                let acting = ActingSessionCondition::new(session, number(at)?);
                let principal = principal_id(principal)?;
                let result = if self.defect == Defect::NoUpdate {
                    Ok(())
                } else if op == "suspend" {
                    let input = PrincipalSuspension::new(principal, version, acting)
                        .with_ledger_entry(record)?;
                    let recorded = kinds.fold(Recorded::new(input, first), Recorded::with_kind);
                    self.states.suspend_principal(recorded).await
                } else {
                    let input = PrincipalResumption::new(principal, version, acting)
                        .with_ledger_entry(record)?;
                    let recorded = kinds.fold(Recorded::new(input, first), Recorded::with_kind);
                    self.states.resume_principal(recorded).await
                };
                result.map_or_else(failure, |()| "ok".to_owned())
            }
            _ => return None,
        };
        Some(reply)
    }

    async fn ledger_records(&self) -> Vec<LedgerRecord> {
        let limit = NonZeroU32::new(100).expect("limit");
        self.ledger
            .read_ledger_records_after(None, limit)
            .await
            .expect("records")
            .into_records()
    }

    /// 業務の DB の停止・再開が書く表の写しと、台帳の最後の番号。
    async fn image(&self) -> (String, usize) {
        let image = sqlx::query_scalar(
            "SELECT concat_ws('|', \
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.principal_ledger_states AS t), \
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.change_records AS t), \
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.invitations AS t), \
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.ledger_applied_records AS t), \
            (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.ledger_application_state AS t))",
        )
        .fetch_one(&self.pool)
        .await
        .expect("image");
        (image, self.ledger_records().await.len())
    }

    /// 対象の（状態, 版, 鍵の失効の番号）、適用済みの番号、招待の取り消し、変更の記録の種別。
    async fn target_row(&self) -> TargetRow {
        let (state, version, keys): (Option<String>, Option<i64>, Option<i64>) = sqlx::query_as(
            "SELECT state, state_seq, api_keys_revoked_seq FROM public.principal_ledger_states \
            WHERE principal_id = $1",
        )
        .bind(self.target.as_bytes())
        .fetch_optional(&self.pool)
        .await
        .expect("state")
        .unwrap_or_default();
        let applied = sqlx::query_scalar(
            "SELECT applied_seq FROM public.ledger_application_state WHERE state_id = 1",
        )
        .fetch_one(&self.pool)
        .await
        .expect("applied");
        let revoked =
            sqlx::query_scalar("SELECT revoked FROM invitations WHERE issuer_principal_id = $1")
                .bind(self.target.as_bytes())
                .fetch_one(&self.pool)
                .await
                .expect("invitation");
        let kinds = sqlx::query_scalar(
            "SELECT kind FROM change_records WHERE principal_id = $1 ORDER BY kind",
        )
        .bind(self.target.as_bytes())
        .fetch_all(&self.pool)
        .await
        .expect("records");
        TargetRow {
            state,
            version,
            keys,
            applied,
            revoked,
            kinds,
        }
    }

    /// 最初の停止の後として正しいか。本物と壊した形に同じものを使う。
    async fn judge_suspension(&self, result: &str) -> bool {
        let records = self.ledger_records().await;
        let [record] = records.as_slice() else {
            return false;
        };
        let n = record.seq().get();
        let expected = TargetRow {
            state: Some("suspended".to_owned()),
            version: Some(n),
            keys: Some(n),
            applied: n,
            revoked: true,
            kinds: ["revocation", "suspension"].map(str::to_owned).to_vec(),
        };
        result == "ok"
            && record.kind() == LedgerEntryKind::PrincipalSuspension
            && record.target() == LedgerChange::principal_suspension(self.target.clone()).target()
            && record.actor() == Some(&LedgerActor::Principal(self.admin.clone()))
            && record.at_ms() == NOW
            && self.target_row().await == expected
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct TargetRow {
    state: Option<String>,
    version: Option<i64>,
    keys: Option<i64>,
    applied: i64,
    revoked: bool,
    kinds: Vec<String>,
}

/// 子のプロセス。drop で必ず止める。
struct ChildProcess {
    process: Child,
    stdin: Option<ChildStdin>,
    lines: UnboundedReceiver<String>,
    passed: Arc<AtomicUsize>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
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
        let stdin = process.stdin.take().expect("child stdin");
        let stdout = process.stdout.take().expect("child stdout");
        let (tx, lines) = unbounded_channel();
        let passed = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&passed);
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if let Some(at) = line.find(MARK) {
                    if tx.send(line[at + MARK.len()..].to_owned()).is_err() {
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
        assert_eq!(child.line(START_WAIT).await, "ready", "child ready");
        child
    }

    async fn line(&mut self, wait: Duration) -> String {
        tokio::time::timeout(wait, self.lines.recv())
            .await
            .expect("child answered in time")
            .expect("child is running")
    }

    fn write(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("child stdin");
        // 子が先に落ちていれば、次の読み取りで分かる。
        let _ = writeln!(stdin, "{line}").and_then(|()| stdin.flush());
    }

    /// 入口を 1 回呼ばせ、子の要求を `env` で実行しながら結果の語を待つ。
    async fn run(&mut self, env: &mut Env, op: &str, human_confirmed: bool) -> String {
        let command = format!(
            "cmd {op} {} {}",
            hex(env.target.as_bytes()),
            u8::from(human_confirmed)
        );
        self.write(&command);
        loop {
            let line = self.line(COMMAND_WAIT).await;
            let words: Vec<&str> = line.split(' ').collect();
            let (op, fields) = words.split_first().expect("operation");
            if *op == "result" {
                return fields.concat();
            }
            // 読めない要求には子の知らない応答を返し、子を失敗させる。
            let reply = env.execute(op, fields).await;
            self.write(reply.as_deref().unwrap_or("unreadable"));
        }
    }

    async fn finish(mut self) {
        self.write("cmd quit");
        drop(self.stdin.take());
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

/// データベースの名前と作成の文の組。
macro_rules! database {
    ($name:literal) => {
        ($name, concat!("CREATE DATABASE ", $name))
    };
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn suspension_and_resumption_through_the_entry_on_postgres() {
    let harness_db = Database::new(DatabaseConfig::new());
    let handle = harness_db.endpoint_handle();
    let running =
        Harness::start(HarnessConfig::new().with(Box::new(harness_db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let server = connect(&ep, &ep.dbname).await;
    let mut env = Env::new(
        &server,
        &ep,
        database!("entry"),
        database!("entry_ledger"),
        Defect::None,
    )
    .await;
    let mut child = ChildProcess::start().await;

    let result = child.run(&mut env, "suspend", true).await;
    assert!(env.judge_suspension(&result).await, "suspend: {result}");
    let suspended = env.target_row().await;

    // 停止中の本人の停止は入口が拒み、何も書かない。
    let before = env.image().await;
    let result = child.run(&mut env, "suspend", true).await;
    assert_eq!(result, "denied");
    // 行の中身は失敗の表示に出さない（SECR-23）。
    assert!(env.image().await == before, "suspended principal");

    let result = child.run(&mut env, "resume", true).await;
    assert_eq!(result, "ok", "resume");
    let records = env.ledger_records().await;
    let [_, record] = records.as_slice() else {
        panic!("records: {}", records.len());
    };
    assert_eq!(record.kind(), LedgerEntryKind::PrincipalReactivation);
    let n = record.seq().get();
    assert!(Some(n) > suspended.version);
    let expected = TargetRow {
        state: Some("active".to_owned()),
        version: Some(n),
        keys: suspended.keys,
        applied: n,
        // 招待の取り消しは戻らない。
        revoked: true,
        kinds: ["resumption", "revocation", "suspension"]
            .map(str::to_owned)
            .to_vec(),
    };
    assert_eq!(env.target_row().await, expected);

    let before = env.image().await;
    assert_eq!(child.run(&mut env, "suspend", false).await, "refused");
    assert!(env.image().await == before, "no human confirmation");
    sqlx::query("UPDATE auth_sessions SET revoked_at_ms = $1")
        .bind(NOW)
        .execute(&env.pool)
        .await
        .expect("revoke");
    assert_eq!(child.run(&mut env, "suspend", true).await, "gate-session");
    assert!(env.image().await == before, "revoked session");

    // 壊した形は同じ判定で落ちる。
    let mut unlogged = Env::new(
        &server,
        &ep,
        database!("entry_no_append"),
        database!("entry_no_append_ledger"),
        Defect::NoAppend,
    )
    .await;
    let result = child.run(&mut unlogged, "suspend", true).await;
    assert_eq!(result, "ok");
    assert!(
        !unlogged.judge_suspension(&result).await,
        "no append passed"
    );
    let mut unchanged = Env::new(
        &server,
        &ep,
        database!("entry_no_update"),
        database!("entry_no_update_ledger"),
        Defect::NoUpdate,
    )
    .await;
    let result = child.run(&mut unchanged, "suspend", true).await;
    assert_eq!(result, "ok");
    assert!(
        !unchanged.judge_suspension(&result).await,
        "no update passed"
    );

    let mut narrowed = Env::new(
        &server,
        &ep,
        database!("entry_drops_kind"),
        database!("entry_drops_kind_ledger"),
        Defect::DropsExtraKind,
    )
    .await;
    let result = child.run(&mut narrowed, "suspend", true).await;
    assert_eq!(result, "ok");
    assert!(
        !narrowed.judge_suspension(&result).await,
        "dropped kind passed"
    );
    // 落ちる理由は種別だけ。
    let row = narrowed.target_row().await;
    assert_eq!(row.kinds, ["suspension"]);
    let kinds = suspended.kinds.clone();
    assert_eq!(TargetRow { kinds, ..row }, suspended);

    child.finish().await;
    server.close().await;
    running.stop().expect("harness stops");
}
