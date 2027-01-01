//! 停止・再開と、台帳の削除の記録の再適用・招待の消費の重なりを PostgreSQL の参照実装で見る
//! （`LIFE-50`・`LIFE-55`・`AUDB-68`・`HOST-11`・`AUDB-6`）。Docker が要るので `#[ignore]`。
//!
//! - 順序は、門を持つ接続と待ちの相手（`pg_blocking_pids`）で作る。眠って順序を仮定しない。
//! - 壊した形は試験の中だけに置き、本番の経路に切り替えを足さない（DPOL-30〜32）。
//! - 時間の値は試験の値で、要件の値ではない。合格は行の確定にも組込み先の合格にも数えない（`ACPT-7`）。
//! - 失敗の表示に ID・秘密値を出さない（`SECR-23`）。

mod common;
#[path = "common/ledger_wrapper.rs"]
mod ledger_wrapper;

use common::acting_change::blocked_by;
use common::refresh::{deadlocks, settled_delta};
use fandhe_auth_adapter_pg::{
    PgInvitationStore, PgLedgerApplicationStore, PgPrincipalStateStore, PgSessionStore,
    PgTombstoneLedger, install_invitation_schema, install_ledger_application_schema,
    install_session_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, Contact, CredentialId,
    InvitationRedemption, InvitationStore, LedgerActor, LedgerApplicationStore, LedgerApplyError,
    LedgerChange, LedgerIdRegistration, LedgerReapplyBatch, LedgerReceipt, LedgerRecord, LedgerSeq,
    LedgerWriterId, NewLedgerEntry, PresentedInvitation, PrincipalId, PrincipalResumption,
    PrincipalStateStore, PrincipalSuspension, Recorded, RegistrationBinding, Rejection, SessionId,
    StoreError, TombstoneLedger, WebauthnStateId,
};
use fandhe_auth_db_tests::contract::ledger_invitations::LedgerInvitationSeed;
use fandhe_auth_secret::SecretString;
use ledger_wrapper::{LedgerInvitations, sha256, start};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Postgres, Transaction};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::time::Duration;
use tokio::task::JoinHandle;

const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;
/// 待ちの確認の上限（20 ms を 500 回）と、両方の終了を待つ上限。
const ROUNDS: usize = 500;
const PAUSE: Duration = Duration::from_millis(20);
const JOIN_LIMIT: Duration = Duration::from_secs(20);
/// 負ける側と勝つ側の `deadlock_timeout`。待ちの上限より長い側は、循環の検出を始めない。
const SHORT: &str = "1s";
const LONG: &str = "60s";

const MISMATCH: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::StateMismatch));
const CONSUMED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));

/// 門: 適用済みの番号の行。停止・再開と再適用が最後の段で取る。
const LOCK_APPLIED: &str =
    "SELECT applied_seq FROM public.ledger_application_state WHERE state_id = 1 FOR UPDATE";
/// 門: 操作中のセッションの行。
const LOCK_SESSIONS: &str = "SELECT row_id FROM auth_sessions FOR UPDATE";
const LOCK_STATE_ROW: &str = "SELECT principal_id FROM public.principal_ledger_states \
    WHERE principal_id = $1 FOR UPDATE";
/// 門: 消費が作る予定の本人と同じ ID の、未確定の行。
const RESERVE_PRINCIPAL: &str = "INSERT INTO principals (principal_id) VALUES ($1)";

/// 空のデータベースの名前と作成の文（固定の文字列。AUDB-44）。
macro_rules! database {
    ($name:literal) => {
        ($name, concat!("CREATE DATABASE ", $name))
    };
}
type Database = (&'static str, &'static str);

/// 1 つの場面の DB。操作者は有効な本人で、通常のセッションを 1 つ持つ。
struct Scenario {
    options: PgConnectOptions,
    /// 準備と観測の接続。
    pool: PgPool,
    admin: PrincipalId,
    target: PrincipalId,
    session: AuthenticatedSession,
}

async fn connect(options: PgConnectOptions, max: u32) -> PgPool {
    PgPoolOptions::new()
        .max_connections(max)
        .connect_with(options)
        .await
        .expect("connect")
}

impl Scenario {
    async fn new(server: &PgPool, (name, create): Database) -> Self {
        sqlx::query(create)
            .execute(server)
            .await
            .expect("create database");
        let options = (*server.connect_options()).clone().database(name);
        let pool = connect(options.clone(), 4).await;
        install_session_schema(&pool).await.expect("sessions");
        install_invitation_schema(&pool).await.expect("invitations");
        install_ledger_application_schema(&pool)
            .await
            .expect("application");
        install_tombstone_ledger_schema(&pool)
            .await
            .expect("ledger");
        let id = PgTombstoneLedger::new(pool.clone())
            .ledger_head()
            .await
            .expect("head")
            .ledger();
        let registered = PgLedgerApplicationStore::new(pool.clone())
            .register_ledger_id(id)
            .await
            .expect("register");
        assert_eq!(registered, LedgerIdRegistration::Registered);
        // 操作者の ID を対象より小さくする（停止・再開は ID の順に行をロックする）。
        let admin = PrincipalId::new(vec![0xA1]).expect("principal");
        let target = PrincipalId::new(vec![0xB2]).expect("principal");
        for principal in [&admin, &target] {
            sqlx::query(RESERVE_PRINCIPAL)
                .bind(principal.as_bytes())
                .execute(&pool)
                .await
                .expect("principal row");
        }
        let value = common::rand_secret();
        let sid = SessionId::new(value.clone()).expect("session id");
        PgSessionStore::new(pool.clone())
            .seed_standard_session(&sid, NOW, NOW, EXPIRES)
            .await
            .expect("session");
        sqlx::query(concat!(
            "INSERT INTO session_principals (session_row_id, principal_id) ",
            "SELECT row_id, $2 FROM auth_sessions WHERE session_id_sha256 = $1"
        ))
        .bind(sha256(&SecretString::new(value)))
        .bind(admin.as_bytes())
        .execute(&pool)
        .await
        .expect("session owner");
        let session = AuthenticatedSession::new(sid, admin.clone());
        Self {
            options,
            pool,
            admin,
            target,
            session,
        }
    }

    /// 役割ごとの 1 本の接続。`deadlock_timeout` を指定したら効いていることを確かめる。
    async fn role(&self, deadlock_timeout: Option<&'static str>) -> PgPool {
        let mut options = self.options.clone();
        if let Some(value) = deadlock_timeout {
            options = options.options([("deadlock_timeout", value)]);
        }
        let pool = connect(options, 1).await;
        if let Some(value) = deadlock_timeout {
            let shown: String = sqlx::query_scalar("SHOW deadlock_timeout")
                .fetch_one(&pool)
                .await
                .expect("show");
            let want = if value == LONG { "1min" } else { value };
            assert_eq!(shown, want, "deadlock_timeout");
        }
        pool
    }

    async fn append(&self, change: LedgerChange) -> LedgerRecord {
        let actor = LedgerActor::Principal(self.admin.clone());
        let writer = LedgerWriterId::new([7; 16]);
        let entry = NewLedgerEntry::new(change, actor, NOW, writer).expect("entry");
        let ledger = PgTombstoneLedger::new(self.pool.clone());
        let seq = ledger.append_ledger_entry(&entry).await.expect("append");
        let head = ledger.ledger_head().await.expect("head").ledger();
        LedgerRecord::from_entry(LedgerReceipt::new(head, seq.seq()), &entry)
    }

    /// 適用済みの番号より後の記録を本物の台帳から読む。
    async fn rest_batch(&self) -> LedgerReapplyBatch {
        let applied = PgLedgerApplicationStore::new(self.pool.clone())
            .applied_ledger_seq()
            .await
            .expect("applied");
        let ledger = PgTombstoneLedger::new(self.pool.clone());
        let limit = NonZeroU32::new(100).expect("limit");
        LedgerReapplyBatch::from_ledger(&ledger, applied, limit)
            .await
            .expect("batch")
    }

    async fn version(&self) -> Option<LedgerSeq> {
        PgPrincipalStateStore::new(self.pool.clone())
            .principal_state(&self.target)
            .await
            .expect("state")
            .expect("principal")
            .version()
    }

    /// `other` は、対象でない本人の鍵の失効の番号を見る相手。
    async fn snapshot(&self, other: &PrincipalId) -> Snapshot {
        type Row = (Option<String>, Option<i64>, Option<i64>);
        const ROW: &str = "SELECT state, state_seq, api_keys_revoked_seq \
            FROM public.principal_ledger_states WHERE principal_id = $1";
        let read = |id: &PrincipalId| {
            sqlx::query_as::<_, Row>(ROW)
                .bind(id.as_bytes().to_vec())
                .fetch_optional(&self.pool)
        };
        let (state, version, keys) = read(&self.target)
            .await
            .expect("target")
            .unwrap_or_default();
        let other_keys = read(other).await.expect("other").and_then(|r| r.2);
        let applied = sqlx::query_scalar(
            "SELECT applied_seq FROM public.ledger_application_state WHERE state_id = 1",
        )
        .fetch_one(&self.pool)
        .await
        .expect("applied");
        let marks =
            sqlx::query_scalar("SELECT seq FROM public.ledger_applied_records ORDER BY seq")
                .fetch_all(&self.pool)
                .await
                .expect("marks");
        let kinds = sqlx::query_scalar(
            "SELECT kind FROM change_records WHERE principal_id = $1 ORDER BY kind",
        )
        .bind(self.target.as_bytes())
        .fetch_all(&self.pool)
        .await
        .expect("records");
        Snapshot {
            state,
            version,
            keys,
            other_keys,
            applied,
            marks,
            kinds,
        }
    }

    async fn invitations(&self) -> Invitations {
        let rows =
            sqlx::query_as("SELECT consumed, revoked FROM invitations ORDER BY consumed, revoked")
                .fetch_all(&self.pool)
                .await
                .expect("invitations");
        let mut counts = [0i64; 4];
        let queries = [
            "SELECT count(*) FROM principals",
            "SELECT count(*) FROM credentials",
            "SELECT count(*) FROM principal_contacts",
            "SELECT count(*) FROM registration_attempts",
        ];
        for (count, sql) in counts.iter_mut().zip(queries) {
            *count = sqlx::query_scalar(sql)
                .fetch_one(&self.pool)
                .await
                .expect("count");
        }
        Invitations { rows, counts }
    }
}

/// 対象の状態・版・鍵の失効の番号と、適用済みの番号・番号の記録・変更の記録の種別。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Snapshot {
    state: Option<String>,
    version: Option<i64>,
    keys: Option<i64>,
    other_keys: Option<i64>,
    applied: i64,
    marks: Vec<i64>,
    kinds: Vec<String>,
}

/// 招待の（消費, 取り消し）と、[本人, 認証手段, 連絡先, 登録の記録] の件数。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Invitations {
    rows: Vec<(bool, bool)>,
    counts: [i64; 4],
}

/// 重ねた 2 つの操作の結果（1 つ目・2 つ目）と、後の状態が期待どおりか。本物と壊した形に同じものを使う。
fn judge<T: PartialEq>(
    got: [Result<(), StoreError>; 2],
    after: &T,
    want: [Result<(), StoreError>; 2],
    expected: &T,
) -> bool {
    got == want && after == expected
}

type Job = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send>>;

/// 停止・再開の 1 回分。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Suspend,
    Resume,
}

impl Op {
    fn change(self, target: PrincipalId) -> LedgerChange {
        match self {
            Op::Suspend => LedgerChange::principal_suspension(target),
            Op::Resume => LedgerChange::principal_reactivation(target),
        }
    }

    fn kinds(self) -> &'static [&'static str] {
        match self {
            Op::Suspend => &["revocation", "suspension"],
            Op::Resume => &["resumption"],
        }
    }
}

/// 参照実装の停止・再開。
fn real_change(
    scenario: &Scenario,
    pool: PgPool,
    op: Op,
    version: Option<LedgerSeq>,
    record: LedgerRecord,
) -> Job {
    let target = scenario.target.clone();
    let acting = ActingSessionCondition::new(scenario.session.clone(), NOW);
    Box::pin(async move {
        let store = PgPrincipalStateStore::new(pool);
        match op {
            Op::Suspend => {
                let input = PrincipalSuspension::new(target, version, acting)
                    .with_ledger_entry(record)
                    .expect("record");
                let recorded =
                    Recorded::new(input, ChangeKind::Suspension).with_kind(ChangeKind::Revocation);
                store.suspend_principal(recorded).await
            }
            Op::Resume => {
                let input = PrincipalResumption::new(target, version, acting)
                    .with_ledger_entry(record)
                    .expect("record");
                store
                    .resume_principal(Recorded::new(input, ChangeKind::Resumption))
                    .await
            }
        }
    })
}

/// 参照実装の再適用。
fn real_reapply(pool: PgPool, batch: LedgerReapplyBatch) -> Job {
    Box::pin(async move {
        match PgLedgerApplicationStore::new(pool)
            .reapply_ledger_records(&batch)
            .await
        {
            Ok(_) => Ok(()),
            Err(LedgerApplyError::Store(e)) => Err(e),
            Err(_) => panic!("unexpected reapply error"),
        }
    })
}

const OVERWRITE_STATE: &str = "INSERT INTO public.principal_ledger_states AS t \
    (principal_id, state, state_seq) VALUES ($1, $2, $3) ON CONFLICT ((sha256(principal_id))) \
    DO UPDATE SET state = EXCLUDED.state, state_seq = EXCLUDED.state_seq";
const DELETE_IF_NEWER: &str = "INSERT INTO public.principal_ledger_states AS t \
    (principal_id, state, state_seq) VALUES ($1, $2, $3) ON CONFLICT ((sha256(principal_id))) \
    DO UPDATE SET state = EXCLUDED.state, state_seq = EXCLUDED.state_seq \
    WHERE t.state_seq IS NULL OR t.state_seq < EXCLUDED.state_seq";

/// 壊した形の再適用: 状態の書き方だけが違い、鍵の失効の番号・番号の記録・適用済みの番号は実物と同じに書く。
fn broken_reapply(scenario: &Scenario, pool: PgPool, seq: LedgerSeq) -> Job {
    const KEYS: &str = "UPDATE public.principal_ledger_states \
        SET api_keys_revoked_seq = GREATEST(api_keys_revoked_seq, $2) WHERE principal_id = $1";
    const MARK: &str = "INSERT INTO public.ledger_applied_records (seq, writer) VALUES ($1, $2)";
    // この場面の番号の記録は欠番が無いので、最大の番号まで進める。
    const ADVANCE: &str = "UPDATE public.ledger_application_state SET applied_seq = \
        GREATEST(applied_seq, (SELECT max(seq) FROM public.ledger_applied_records)) WHERE state_id = 1";
    let target = scenario.target.as_bytes().to_vec();
    Box::pin(async move {
        let mut tx = pool.begin().await.expect("begin");
        // 状態を最初に書く（先の停止・再開の行ロックを待つ）。
        sqlx::query(DELETE_IF_NEWER)
            .bind(&target)
            .bind("deleted")
            .bind(seq.get())
            .execute(&mut *tx)
            .await
            .expect("write");
        sqlx::query(KEYS)
            .bind(&target)
            .bind(seq.get())
            .execute(&mut *tx)
            .await
            .expect("keys");
        sqlx::query(MARK)
            .bind(seq.get())
            .bind(vec![7u8; 16])
            .execute(&mut *tx)
            .await
            .expect("mark");
        sqlx::query(ADVANCE)
            .execute(&mut *tx)
            .await
            .expect("advance");
        tx.commit().await.expect("commit");
        Ok(())
    })
}

/// 壊した形: 状態の 1 文の書き込みと変更の記録だけを行う。
fn broken_write(
    scenario: &Scenario,
    pool: PgPool,
    sql: &'static str,
    state: &'static str,
    seq: LedgerSeq,
    kinds: &'static [&'static str],
) -> Job {
    let target = scenario.target.as_bytes().to_vec();
    Box::pin(async move {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query(sql)
            .bind(&target)
            .bind(state)
            .bind(seq.get())
            .execute(&mut *tx)
            .await
            .expect("write");
        for kind in kinds {
            sqlx::query("INSERT INTO change_records (principal_id, kind) VALUES ($1, $2)")
                .bind(&target)
                .bind(kind)
                .execute(&mut *tx)
                .await
                .expect("record");
        }
        tx.commit().await.expect("commit");
        Ok(())
    })
}

/// 門を持つトランザクションと、その接続の pid。
async fn hold(
    pool: &PgPool,
    sql: &'static str,
    id: Option<&PrincipalId>,
) -> (Transaction<'static, Postgres>, i32) {
    let mut tx = pool.begin().await.expect("begin");
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("pid");
    let mut query = sqlx::query(sql);
    if let Some(id) = id {
        query = query.bind(id.as_bytes().to_vec());
    }
    query.execute(&mut *tx).await.expect("gate");
    (tx, pid)
}

/// `holder` を待つ接続が現れるまで待ち、その pid を返す。
async fn waits_on(observer: &PgPool, holder: i32) -> i32 {
    for _ in 0..ROUNDS {
        if let Some(pid) = blocked_by(observer, holder).await.expect("observe") {
            return pid;
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("no waiter");
}

async fn joined(handle: JoinHandle<Result<(), StoreError>>) -> Result<(), StoreError> {
    tokio::time::timeout(JOIN_LIMIT, handle)
        .await
        .expect("finished in time")
        .expect("task")
}

/// 1 つ目を門で止め、2 つ目が 1 つ目を待ったことを確かめてから門を戻す。
async fn overlap(
    observer: &PgPool,
    gate: (Transaction<'static, Postgres>, i32),
    first: Job,
    second: Job,
) -> [Result<(), StoreError>; 2] {
    let (tx, holder) = gate;
    let first = tokio::spawn(first);
    let first_pid = waits_on(observer, holder).await;
    let second = tokio::spawn(second);
    waits_on(observer, first_pid).await;
    tx.rollback().await.expect("release");
    [joined(first).await, joined(second).await]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Broken {
    No,
    /// 状態と版を比べずに上書きする停止・再開。
    Overwrites,
    /// 番号が小さい削除を捨てる再適用。
    DropsOlderDeletion,
}

#[derive(Debug, Clone, Copy)]
struct Order {
    op: Op,
    /// 削除の記録の番号が停止・再開の記録より小さい。
    delete_numbered_first: bool,
    /// 再適用が先に確定する。
    reapply_first: bool,
}

/// 停止・再開と削除の記録の再適用を 1 回重ねて判定する。本物の形では、残りの再適用の後も確かめる。
async fn run_order(server: &PgPool, database: Database, order: Order, broken: Broken) -> bool {
    let s = Scenario::new(server, database).await;
    let other = s.admin.clone();
    let observer = &s.pool;
    if order.op == Op::Resume {
        let record = s.append(Op::Suspend.change(s.target.clone())).await;
        let done = real_change(&s, s.pool.clone(), Op::Suspend, None, record).await;
        assert_eq!(done, Ok(()), "prepare");
    }
    let base = s.snapshot(&other).await;
    let version = s.version().await;
    let deletion = LedgerChange::principal_deletion(s.target.clone());
    let (deleted, changed, batch) = if order.delete_numbered_first {
        let deleted = s.append(deletion).await;
        let batch = s.rest_batch().await;
        let changed = s.append(order.op.change(s.target.clone())).await;
        (deleted, changed, batch)
    } else {
        let changed = s.append(order.op.change(s.target.clone())).await;
        let deleted = s.append(deletion).await;
        (deleted, changed, s.rest_batch().await)
    };
    let (d, c) = (deleted.seq(), changed.seq());
    assert_eq!(d < c, order.delete_numbered_first);

    let op_pool = s.role(None).await;
    let reapply_pool = s.role(None).await;
    let gate_pool = s.role(None).await;
    let op_job = match broken {
        Broken::Overwrites => {
            let state = match order.op {
                Op::Suspend => "suspended",
                Op::Resume => "active",
            };
            let kinds = order.op.kinds();
            broken_write(&s, op_pool, OVERWRITE_STATE, state, c, kinds)
        }
        _ => real_change(&s, op_pool, order.op, version, changed),
    };
    let reapply_job = match broken {
        Broken::DropsOlderDeletion => broken_reapply(&s, reapply_pool, deleted.seq()),
        _ => real_reapply(reapply_pool, batch),
    };
    let (first, second) = if order.reapply_first {
        (reapply_job, op_job)
    } else {
        (op_job, reapply_job)
    };
    let gate = hold(&gate_pool, LOCK_APPLIED, None).await;
    let got = overlap(observer, gate, first, second).await;

    let max = d.max(c).get();
    let keys_at_end = match order.op {
        Op::Suspend => max,
        Op::Resume => d.get(),
    };
    let mut all_marks = base.marks.clone();
    all_marks.extend([d.get().min(c.get()), max]);
    // 削除の番号が小さく、停止・再開が先に確定した並びでは、版が c から d へ下がる。今の参照実装の動きを写した
    // もので、`LIFE-55` の「版が減る件数 0 件」を満たす根拠にしない。TODO(#2694)
    let mut expected = Snapshot {
        state: Some("deleted".to_owned()),
        version: Some(d.get()),
        keys: Some(keys_at_end),
        applied: max,
        marks: all_marks.clone(),
        ..base.clone()
    };
    let want = if order.reapply_first {
        expected.keys = Some(d.get());
        expected.applied = d.get();
        if order.delete_numbered_first {
            // 拒否された操作の番号は未適用のまま。
            expected.marks = base.marks.clone();
            expected.marks.push(d.get());
        }
        [Ok(()), MISMATCH]
    } else {
        expected
            .kinds
            .extend(order.op.kinds().iter().map(|k| (*k).to_owned()));
        expected.kinds.sort();
        [Ok(()), Ok(())]
    };
    let after = s.snapshot(&other).await;
    let passed = judge(got, &after, want, &expected);
    if broken == Broken::DropsOlderDeletion {
        // 落ちる理由は、捨てた削除の状態と版だけ。
        let others = Snapshot {
            state: after.state.clone(),
            version: after.version,
            ..expected.clone()
        };
        assert_eq!(got, want, "{order:?}: drops");
        assert_eq!(after, others, "{order:?}: drops");
    }
    if broken == Broken::Overwrites {
        // 落ちる理由に、削除済みの状態の上書きを含むことを固定する。
        let overwritten = match order.op {
            Op::Suspend => "suspended",
            Op::Resume => "active",
        };
        assert_eq!(got, [Ok(()), Ok(())], "{order:?}: overwrites");
        assert_eq!(after.state.as_deref(), Some(overwritten), "{order:?}");
    }
    if broken != Broken::No {
        return passed;
    }
    assert!(passed, "{order:?}: {got:?} {after:?} != {expected:?}");

    let rest = s.rest_batch().await;
    let done = real_reapply(s.pool.clone(), rest).await;
    assert_eq!(done, Ok(()), "{order:?}: rest");
    let end = Snapshot {
        keys: Some(keys_at_end),
        applied: max,
        marks: all_marks,
        ..expected
    };
    assert_eq!(s.snapshot(&other).await, end, "{order:?}: end");
    true
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn suspension_or_resumption_overlapping_a_deletion_reapply_follows_the_numbers() {
    const DATABASES: [Database; 8] = [
        database!("order_0"),
        database!("order_1"),
        database!("order_2"),
        database!("order_3"),
        database!("order_4"),
        database!("order_5"),
        database!("order_6"),
        database!("order_7"),
    ];
    let (running, server) = start().await;
    let mut databases = DATABASES.into_iter();
    for op in [Op::Suspend, Op::Resume] {
        for delete_numbered_first in [true, false] {
            for reapply_first in [true, false] {
                let order = Order {
                    op,
                    delete_numbered_first,
                    reapply_first,
                };
                let database = databases.next().expect("database");
                assert!(run_order(&server, database, order, Broken::No).await);
            }
        }
    }
    // 壊した形は同じ判定で落ちる。
    let overwrites = Order {
        op: Op::Suspend,
        delete_numbered_first: true,
        reapply_first: true,
    };
    let database = database!("order_overwrites");
    assert!(!run_order(&server, database, overwrites, Broken::Overwrites).await);
    let resumes = Order {
        op: Op::Resume,
        ..overwrites
    };
    let database = database!("order_overwrites_resume");
    assert!(!run_order(&server, database, resumes, Broken::Overwrites).await);
    let drops = Order {
        reapply_first: false,
        ..overwrites
    };
    let database = database!("order_drops");
    assert!(!run_order(&server, database, drops, Broken::DropsOlderDeletion).await);
    server.close().await;
    running.stop().expect("stops");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// 再適用の並びに、実行中の停止自身の記録が入る（削除 → 無関係の本人の鍵の失効 → 停止）。
    OwnRecord,
    /// 再適用が対象 → 操作者の順に行へ触れる（停止は ID の順で操作者 → 対象）。
    RowOrder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Loser {
    Suspension,
    Reapply,
}

/// デッドロックを 1 回起こして判定し、呼び直しの後まで確かめる。`mark_first` は壊した形（番号の記録だけを
/// 先に別のトランザクションで確定する停止）で、負けた後の判定の結果を返す。
async fn run_deadlock(
    server: &PgPool,
    database: Database,
    shape: Shape,
    loser: Loser,
    mark_first: bool,
) -> bool {
    let s = Scenario::new(server, database).await;
    let third = PrincipalId::new(vec![0xC3]).expect("principal");
    for principal in [&s.admin, &s.target, &third] {
        sqlx::query("INSERT INTO public.principal_ledger_states (principal_id) VALUES ($1)")
            .bind(principal.as_bytes())
            .execute(&s.pool)
            .await
            .expect("state row");
    }
    // 再適用が鍵の失効で触れる、対象でない本人。
    let other = match shape {
        Shape::OwnRecord => third,
        Shape::RowOrder => s.admin.clone(),
    };
    let deleted = s
        .append(LedgerChange::principal_deletion(s.target.clone()))
        .await;
    let keys = s
        .append(LedgerChange::principal_api_keys_revocation(other.clone()))
        .await;
    let (batch, suspended) = match shape {
        Shape::OwnRecord => {
            let suspended = s.append(Op::Suspend.change(s.target.clone())).await;
            (s.rest_batch().await, suspended)
        }
        Shape::RowOrder => {
            let batch = s.rest_batch().await;
            (batch, s.append(Op::Suspend.change(s.target.clone())).await)
        }
    };
    let (d, k, n) = (deleted.seq().get(), keys.seq().get(), suspended.seq().get());

    let (suspension_timeout, reapply_timeout) = match loser {
        Loser::Suspension => (SHORT, LONG),
        Loser::Reapply => (LONG, SHORT),
    };
    let suspension_pool = s.role(Some(suspension_timeout)).await;
    let reapply_pool = s.role(Some(reapply_timeout)).await;
    let gate_pool = s.role(None).await;
    let suspend = |pool: PgPool| real_change(&s, pool, Op::Suspend, None, suspended.clone());
    if mark_first {
        sqlx::query("INSERT INTO public.ledger_applied_records (seq, writer) VALUES ($1, $2)")
            .bind(n)
            .bind(vec![7u8; 16])
            .execute(&s.pool)
            .await
            .expect("mark");
    }
    let suspension = suspend(suspension_pool.clone());
    let reapply = real_reapply(reapply_pool.clone(), batch.clone());
    let before = deadlocks(&s.pool).await;
    // 負ける側が後から待ち始めて循環を閉じる並びにする。
    let got = match (shape, loser) {
        (Shape::OwnRecord, Loser::Suspension) => {
            let gate = hold(&gate_pool, LOCK_SESSIONS, None).await;
            overlap(&s.pool, gate, suspension, reapply).await
        }
        (Shape::OwnRecord, Loser::Reapply) => {
            let gate = hold(&gate_pool, LOCK_STATE_ROW, Some(&other)).await;
            let [r, t] = overlap(&s.pool, gate, reapply, suspension).await;
            [t, r]
        }
        (Shape::RowOrder, _) => {
            let gate = hold(&gate_pool, LOCK_STATE_ROW, Some(&s.admin)).await;
            overlap(&s.pool, gate, suspension, reapply).await
        }
    };

    // 勝った側だけの結果。
    let deleted_state = Some("deleted".to_owned());
    let (want, expected) = match loser {
        Loser::Suspension => {
            let (keys_at, applied, marks) = match shape {
                Shape::OwnRecord => (n, n, vec![d, k, n]),
                Shape::RowOrder => (d, k, vec![d, k]),
            };
            let expected = Snapshot {
                state: deleted_state.clone(),
                version: Some(d),
                keys: Some(keys_at),
                other_keys: Some(k),
                applied,
                marks,
                kinds: Vec::new(),
            };
            ([Err(StoreError::Retryable), Ok(())], expected)
        }
        Loser::Reapply => {
            let expected = Snapshot {
                state: Some("suspended".to_owned()),
                version: Some(n),
                keys: Some(n),
                other_keys: None,
                applied: 0,
                marks: vec![n],
                kinds: vec!["revocation".to_owned(), "suspension".to_owned()],
            };
            ([Ok(()), Err(StoreError::Retryable)], expected)
        }
    };
    let after = s.snapshot(&other).await;
    let passed = judge(got, &after, want, &expected);
    if mark_first {
        // 落ちる理由は、先に残した番号の記録と、それに続いて進んだ適用済みの番号だけ。
        let kept = Snapshot {
            applied: n,
            marks: vec![d, k, n],
            ..expected.clone()
        };
        assert_eq!(got, want, "mark first");
        assert_eq!(after, kept, "mark first");
    }
    if !mark_first {
        assert!(
            passed,
            "{shape:?} {loser:?}: {got:?} {after:?} != {expected:?}"
        );
        // 負けた側を呼び直し、残りを再適用すると、重ならない場合と同じ終わりになる。
        match loser {
            Loser::Suspension => {
                let retried = suspend(suspension_pool.clone()).await;
                assert_eq!(retried, MISMATCH, "{shape:?}: retry");
            }
            Loser::Reapply => {
                let retried = real_reapply(reapply_pool.clone(), batch).await;
                assert_eq!(retried, Ok(()), "{shape:?}: retry");
            }
        }
        let rest = s.rest_batch().await;
        assert_eq!(real_reapply(s.pool.clone(), rest).await, Ok(()), "rest");
        let end = Snapshot {
            state: deleted_state,
            version: Some(d),
            keys: Some(n),
            other_keys: Some(k),
            applied: n,
            marks: vec![d, k, n],
            kinds: expected.kinds,
        };
        assert_eq!(s.snapshot(&other).await, end, "{shape:?} {loser:?}: end");
    }
    // 接続を閉じて統計を書き出させてから数える。
    suspension_pool.close().await;
    reapply_pool.close().await;
    let delta = settled_delta(&s.pool, before).await;
    assert_eq!(delta, Some(1), "{shape:?} {loser:?}: deadlocks");
    passed
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_deadlock_between_suspension_and_reapply_is_only_retryable() {
    let (running, server) = start().await;
    for (database, shape, loser) in [
        (database!("own_s"), Shape::OwnRecord, Loser::Suspension),
        (database!("own_r"), Shape::OwnRecord, Loser::Reapply),
        (database!("rows_s"), Shape::RowOrder, Loser::Suspension),
        (database!("rows_r"), Shape::RowOrder, Loser::Reapply),
    ] {
        assert!(run_deadlock(&server, database, shape, loser, false).await);
    }
    let database = database!("rows_mark_first");
    let passed = run_deadlock(&server, database, Shape::RowOrder, Loser::Suspension, true).await;
    assert!(!passed, "a suspension that keeps its mark passed");
    server.close().await;
    running.stop().expect("stops");
}

/// 招待の値。`PresentedInvitation` は写せないので、使うたびに作る。
fn presented(value: &SecretString) -> PresentedInvitation {
    PresentedInvitation::new(SecretString::new(value.expose())).expect("invitation")
}

/// 消費が作る本人の ID。
fn newcomer(n: u8) -> PrincipalId {
    PrincipalId::new(vec![0xD0, n]).expect("principal")
}

fn real_consume(pool: PgPool, value: &SecretString, n: u8) -> Job {
    let redemption = InvitationRedemption::new(
        presented(value),
        newcomer(n),
        CredentialId::new(vec![0xE0, n]).expect("credential"),
        WebauthnStateId::new(vec![0xF0, n]).expect("state"),
        RegistrationBinding::new(SecretString::new(common::rand_secret())).expect("binding"),
    );
    Box::pin(async move {
        PgInvitationStore::new(pool)
            .redeem_invitation(
                Recorded::new(redemption, ChangeKind::PrincipalCreation),
                NOW,
            )
            .await
    })
}

/// 壊した形: 発行者と取り消しを見ない消費。
fn broken_consume(pool: PgPool, value: &SecretString, n: u8) -> Job {
    let hash = sha256(value);
    let principal = newcomer(n);
    Box::pin(async move {
        let mut tx = pool.begin().await.expect("begin");
        let rows = sqlx::query(
            "UPDATE invitations SET consumed = TRUE WHERE secret_sha256 = $1 AND NOT consumed",
        )
        .bind(hash)
        .execute(&mut *tx)
        .await
        .expect("consume")
        .rows_affected();
        sqlx::query(RESERVE_PRINCIPAL)
            .bind(principal.as_bytes())
            .execute(&mut *tx)
            .await
            .expect("principal");
        tx.commit().await.expect("commit");
        if rows == 1 { Ok(()) } else { CONSUMED }
    })
}

/// 停止される発行者（対象）と、その未消費の招待 2 件。操作者は別の本人。
async fn issuer_scenario(server: &PgPool, database: Database) -> (Scenario, [SecretString; 2]) {
    let s = Scenario::new(server, database).await;
    let seeder = LedgerInvitations {
        ledger: PgTombstoneLedger::new(s.pool.clone()),
        application: PgLedgerApplicationStore::new(s.pool.clone()),
        invitations: PgInvitationStore::new(s.pool.clone()),
        pool: s.pool.clone(),
    };
    let values = [(); 2].map(|()| SecretString::new(common::rand_secret()));
    for (n, value) in values.iter().enumerate() {
        let contact = Contact::new(format!("invitee{n}@mail.invalid")).expect("contact");
        seeder
            .seed_ledger_invitation(&s.target, &presented(value), &contact, EXPIRES)
            .await
            .expect("invitation");
    }
    (s, values)
}

/// 停止を先に確定させる重なりを判定する。
async fn suspension_then_consume(server: &PgPool, database: Database, broken: Defect) -> bool {
    let (s, values) = issuer_scenario(server, database).await;
    if broken == Defect::NoRevocationTrigger {
        sqlx::raw_sql(
            "DROP TRIGGER invitations_issuer_stop_recorded ON public.principal_ledger_states; \
            DROP TRIGGER invitations_issuer_stopped ON public.principal_ledger_states",
        )
        .execute(&s.pool)
        .await
        .expect("drop triggers");
    }
    let before = s.invitations().await;
    let record = s.append(Op::Suspend.change(s.target.clone())).await;
    let suspension = real_change(&s, s.role(None).await, Op::Suspend, None, record);
    let consume_pool = s.role(None).await;
    let consume = match broken {
        Defect::IgnoresIssuer => broken_consume(consume_pool, &values[0], 1),
        _ => real_consume(consume_pool, &values[0], 1),
    };
    let gate_pool = s.role(None).await;
    let gate = hold(&gate_pool, LOCK_APPLIED, None).await;
    let got = overlap(&s.pool, gate, suspension, consume).await;
    let expected = Invitations {
        rows: vec![(false, true), (false, true)],
        counts: before.counts,
    };
    let after = s.invitations().await;
    let passed = judge(got, &after, [Ok(()), CONSUMED], &expected);
    // 落ちる理由を固定する。
    match broken {
        Defect::None => {}
        Defect::IgnoresIssuer => {
            assert_eq!(got, [Ok(()), Ok(())], "ignores issuer");
            assert_eq!(after.rows, [(false, true), (true, true)], "ignores issuer");
        }
        Defect::NoRevocationTrigger => {
            assert_eq!(got, [Ok(()), CONSUMED], "no trigger");
            assert_eq!(after.rows, [(false, false), (false, false)], "no trigger");
            assert_eq!(after.counts, before.counts, "no trigger");
        }
    }
    if broken == Defect::None {
        assert!(passed, "{got:?} {after:?} != {expected:?}");
    }
    passed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Defect {
    None,
    /// 発行者と取り消しを見ない消費。
    IgnoresIssuer,
    /// 停止での招待の取り消しの trigger を外した DB。
    NoRevocationTrigger,
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn no_invitation_is_accepted_after_its_issuer_is_suspended() {
    let (running, server) = start().await;
    let first = database!("invite_suspend_first");
    assert!(suspension_then_consume(&server, first, Defect::None).await);

    // 消費が先: 受諾の確定は停止より前で、残りの 1 件は取り消される。
    let (s, values) = issuer_scenario(&server, database!("invite_consume_first")).await;
    let before = s.invitations().await;
    let record = s.append(Op::Suspend.change(s.target.clone())).await;
    let consume = real_consume(s.role(None).await, &values[0], 1);
    let suspension = real_change(&s, s.role(None).await, Op::Suspend, None, record);
    let gate_pool = s.role(None).await;
    let gate = hold(&gate_pool, RESERVE_PRINCIPAL, Some(&newcomer(1))).await;
    let got = overlap(&s.pool, gate, consume, suspension).await;
    let mut counts = before.counts;
    counts.iter_mut().for_each(|c| *c += 1);
    let expected = Invitations {
        rows: vec![(false, true), (true, false)],
        counts,
    };
    let after = s.invitations().await;
    assert!(
        judge(got, &after, [Ok(()), Ok(())], &expected),
        "{got:?} {after:?} != {expected:?}"
    );
    let later = real_consume(s.pool.clone(), &values[1], 2).await;
    assert_eq!(later, CONSUMED, "after the suspension");
    assert_eq!(s.invitations().await, expected);

    // 壊した形は同じ判定で落ちる。
    let database = database!("invite_ignores_issuer");
    assert!(!suspension_then_consume(&server, database, Defect::IgnoresIssuer).await);
    let database = database!("invite_no_trigger");
    assert!(!suspension_then_consume(&server, database, Defect::NoRevocationTrigger).await);
    server.close().await;
    running.stop().expect("stops");
}
