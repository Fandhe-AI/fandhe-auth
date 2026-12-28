//! 復旧の開始 `start_recovery` の同時使用と他人のコードの確認（`LIFE-24` の (2)(3)・`AUDB-12`・`THRT-25`）と、
//! 再発行の後の旧い組の拒否と、復旧セッションを条件にした再発行の拒否（`LIFE-28`・`LIFE-29`）。
//! Docker が要るので `#[ignore]`。
//!
//! 参照実装での合格で、組込み先の合格にも `LIFE-24` の確定にも数えない（`ACPT-7`）。
//! 失敗の表示は件数と本人の番号だけで、ID・秘密部の値を出さない（`SECR-23`）。

mod common;
mod consume_gate;

use std::sync::Arc;

use common::acting_change::drive_write_first;
use common::rand_secret;
use common::recovery_acting::standard_session;
use consume_gate::{drive_before_consume, install_consume_gate};
use fandhe_auth_adapter_pg::{
    PgRecoveryCodeStore, PgRecoveryFlowStore, install_recovery_flow_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, NewRecoveryCode,
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeStore, RecoveryFlowStore, RecoveryStart, Rejection, SessionId, StoreError,
};
use fandhe_auth_db_tests::contract::acting_change::InterleavedOperation;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use tokio::sync::Barrier;

const REJECTED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const T0: i64 = 1_000;
const EXPIRES: i64 = 100_000;

const PARALLEL: u32 = 64;
const PRINCIPALS: u8 = 10;
const CODES: u8 = 8;
/// 他の本人として使う件数と、その分を置く本人の数。
const FOREIGN_ATTEMPTS: usize = 100;
const FOREIGN_PRINCIPALS: u8 = 13;
/// 開始が最後に書き、再発行は触れない表を押さえて、開始を確定の前で止める。
const START_GATE: &str = "LOCK TABLE session_change_records IN EXCLUSIVE MODE";
/// 復旧セッションで再発行を試す回数。
const REISSUE_ATTEMPTS: usize = 100;

async fn setup() -> (RunningHarness, PgPool) {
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
    // 64 本が別々の接続から出るよう、接続数を並列数に合わせる。
    let pool = PgPoolOptions::new()
        .max_connections(PARALLEL)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_flow_schema(&pool).await.expect("schema");
    (running, pool)
}

fn pid(p: u8) -> PrincipalId {
    PrincipalId::new(vec![p; 16]).expect("principal")
}

/// 置いたコード 1 本。
struct Seeded {
    owner: u8,
    index: u8,
    secret: SecretString,
}

impl Seeded {
    /// このコードを本人 `p` として提示する。
    fn presented_by(&self, p: u8) -> PresentedRecoveryCode {
        let mut id = vec![self.owner; 16];
        id[15] = 100 + self.index;
        PresentedRecoveryCode::new(
            pid(p),
            RecoveryCodeId::new(id).expect("id"),
            SecretString::new(self.secret.expose().to_owned()),
        )
        .expect("code")
    }
}

/// 本人 `1..=principals` の 8 本ずつを置く。
async fn seed(pool: &PgPool, principals: u8) -> Vec<Seeded> {
    let store = PgRecoveryCodeStore::new(pool.clone());
    let mut all = Vec::new();
    for owner in 1..=principals {
        for index in 0..CODES {
            let code = Seeded {
                owner,
                index,
                secret: SecretString::new(rand_secret()),
            };
            store
                .seed_recovery_code(&code.presented_by(owner))
                .await
                .expect("seed");
            all.push(code);
        }
    }
    all
}

async fn start(flow: &PgRecoveryFlowStore, code: PresentedRecoveryCode) -> Result<(), StoreError> {
    let session = SessionId::new(rand_secret()).expect("sid");
    start_as(flow, code, session).await
}

/// 復旧セッションの ID を指定して開始する。
async fn start_as(
    flow: &PgRecoveryFlowStore,
    code: PresentedRecoveryCode,
    session: SessionId,
) -> Result<(), StoreError> {
    let start = RecoveryStart::new(code, session, EXPIRES, T0).expect("start");
    flow.start_recovery(
        Recorded::new(start, ChangeKind::Revocation).with_kind(ChangeKind::Issuance),
    )
    .await
}

/// 本人 1 の置き換え先の 8 本。秘密部は呼ぶたびに作る。
fn replacement_of_1() -> Vec<Seeded> {
    (CODES..CODES * 2)
        .map(|index| Seeded {
            owner: 1,
            index,
            secret: SecretString::new(rand_secret()),
        })
        .collect()
}

/// `current` を操作中のセッションとして、契約の口から `new` への再発行を試す。
async fn reissue(
    pool: &PgPool,
    current: AuthenticatedSession,
    new: &[Seeded],
) -> Result<(), StoreError> {
    let codes = new
        .iter()
        .map(|c| {
            let presented = c.presented_by(c.owner);
            let secret = SecretString::new(c.secret.expose().to_owned());
            NewRecoveryCode::new(presented.id().clone(), secret).expect("new code")
        })
        .collect();
    let acting = ActingSessionCondition::new(current, T0);
    let reissue = RecoveryCodeReissue::new(acting, codes).expect("reissue");
    PgRecoveryCodeStore::new(pool.clone())
        .reissue_recovery_codes(
            Recorded::new(reissue, ChangeKind::Revocation).with_kind(ChangeKind::Issuance),
        )
        .await
}

async fn revoked_of(pool: &PgPool, p: u8) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND revoked")
        .bind(pid(p).as_bytes())
        .fetch_one(pool)
        .await
        .expect("count")
}

/// （使用済みのコードの数, 復旧セッションの数）を本人 `p` について返す。
async fn used_and_sessions_of(pool: &PgPool, p: u8) -> (i64, i64) {
    let mut out = [0i64; 2];
    for (slot, sql) in out.iter_mut().zip([
        "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND consumed",
        "SELECT count(*) FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id \
        WHERE p.principal_id = $1 AND s.scope = 'recovery_passkey_registration'",
    ]) {
        *slot = sqlx::query_scalar(sql)
            .bind(pid(p).as_bytes())
            .fetch_one(pool)
            .await
            .expect("count");
    }
    (out[0], out[1])
}

/// 状態の写し。値は出さず件数だけ。
async fn snapshot(pool: &PgPool) -> Vec<i64> {
    let mut v = Vec::new();
    for sql in [
        "SELECT count(*) FROM recovery_codes",
        "SELECT count(*) FROM recovery_codes WHERE consumed",
        "SELECT count(*) FROM recovery_codes WHERE revoked",
        "SELECT count(*) FROM recovery_code_change_records",
        "SELECT count(*) FROM auth_sessions",
        "SELECT count(*) FROM session_principals",
        "SELECT count(*) FROM session_change_records",
    ] {
        v.push(
            sqlx::query_scalar(sql)
                .fetch_one(pool)
                .await
                .expect("count"),
        );
    }
    v
}

// LIFE-24・AUDB-12: 10 本人のそれぞれで同じコードの開始を 64 本同時に出しても、成功はちょうど 1 件。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn parallel_starts_with_one_code_succeed_once_for_each_principal() {
    let (running, pool) = setup().await;
    let codes = seed(&pool, PRINCIPALS).await;
    // 接続の確立が競合より後ろにずれないよう、先に全部開く。
    let mut held = Vec::new();
    for _ in 0..PARALLEL {
        held.push(pool.acquire().await.expect("warm up"));
    }
    drop(held);
    let flow = Arc::new(PgRecoveryFlowStore::new(pool.clone()));

    let mut not_once = 0;
    for code in codes.iter().step_by(usize::from(CODES)) {
        // 全タスクがそろってから開始を呼ぶ（順に起動した分が先に終わらないようにする）。
        let gate = Arc::new(Barrier::new(usize::try_from(PARALLEL).expect("parallel")));
        let tasks: Vec<_> = (0..PARALLEL)
            .map(|_| {
                let flow = flow.clone();
                let gate = gate.clone();
                let presented = code.presented_by(code.owner);
                tokio::spawn(async move {
                    gate.wait().await;
                    start(&flow, presented).await
                })
            })
            .collect();
        let (mut ok, mut rejected) = (0, 0);
        for task in tasks {
            match task.await.expect("join") {
                Ok(()) => ok += 1,
                // 再試行可・成否不明は拒否に数えない（AUDB-28）。
                got if got == REJECTED => rejected += 1,
                Err(_) => {}
            }
        }
        assert!(rejected == PARALLEL - 1, "principal {}", code.owner);
        if ok != 1 {
            not_once += 1;
        }
        assert!(
            used_and_sessions_of(&pool, code.owner).await == (1, 1),
            "principal {}",
            code.owner
        );
    }
    assert!(not_once == 0, "{not_once} trials were not accepted once");
    running.stop().expect("stops");
}

// LIFE-24・THRT-25: 別の本人のコード 100 件は同じ拒否で何も変えず、持ち主は後で全て使える。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn codes_of_other_principals_change_nothing_and_stay_usable() {
    let (running, pool) = setup().await;
    let mut targets = seed(&pool, FOREIGN_PRINCIPALS).await;
    targets.truncate(FOREIGN_ATTEMPTS);
    assert!(targets.len() == FOREIGN_ATTEMPTS);
    let flow = PgRecoveryFlowStore::new(pool.clone());
    let before = snapshot(&pool).await;

    let mut rejected = 0;
    for code in &targets {
        // 提示する側は、自分も未使用のコードを持つ次の本人。
        let other = code.owner % FOREIGN_PRINCIPALS + 1;
        if start(&flow, code.presented_by(other)).await == REJECTED {
            rejected += 1;
        }
    }
    assert!(rejected == FOREIGN_ATTEMPTS, "{rejected} rejected");
    assert!(snapshot(&pool).await == before);

    let mut ok = 0;
    for code in &targets {
        if start(&flow, code.presented_by(code.owner)).await.is_ok() {
            ok += 1;
        }
    }
    assert!(ok == FOREIGN_ATTEMPTS, "{ok} accepted");
    let after = snapshot(&pool).await;
    let added = i64::try_from(FOREIGN_ATTEMPTS).expect("count");
    assert!(after[1] == before[1] + added && after[4] == before[4] + added);
    running.stop().expect("stops");
}

// LIFE-28・AUDB-49: 再発行の後は旧い 8 本の開始が全て拒否され、新しい 8 本と別の本人の 8 本は開始できる。
// 本体の発行の入口は crate 内だけの公開なので、契約の口から再発行する。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn after_a_reissue_only_the_new_codes_start_a_recovery() {
    let (running, pool) = setup().await;
    install_session_schema(&pool).await.expect("session schema");
    let old = seed(&pool, 2).await;
    let current = standard_session(&pool, &pid(1)).await;

    let new = replacement_of_1();
    reissue(&pool, current, &new).await.expect("reissued");

    let flow = PgRecoveryFlowStore::new(pool.clone());
    let before = snapshot(&pool).await;
    let (old_of_1, other): (Vec<Seeded>, Vec<Seeded>) = old.into_iter().partition(|c| c.owner == 1);
    let mut rejected = 0;
    for code in &old_of_1 {
        if start(&flow, code.presented_by(1)).await == REJECTED {
            rejected += 1;
        }
    }
    assert!(rejected == usize::from(CODES), "{rejected} rejected");
    assert!(snapshot(&pool).await == before);

    for (p, set) in [(1, &new), (2, &other)] {
        let mut ok = 0;
        for code in set {
            if start(&flow, code.presented_by(p)).await.is_ok() {
                ok += 1;
            }
        }
        assert!(ok == usize::from(CODES), "principal {p}: {ok} accepted");
    }
    let revoked = revoked_of(&pool, 1).await;
    assert!(revoked == i64::from(CODES), "{revoked} revoked");
    assert!(used_and_sessions_of(&pool, 1).await == (8, 8));
    running.stop().expect("stops");
}

// LIFE-28・LIFE-29・AUDB-49: 開始で作った復旧セッションを条件にした再発行は 100 件とも拒否し、何も変えない。
// 契約の口は鮮度を見ないので、窓を過ぎたセッションの拒否はここでは試せない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_recovery_session_cannot_reissue_the_codes() {
    let (running, pool) = setup().await;
    install_session_schema(&pool).await.expect("session schema");
    let old = seed(&pool, 1).await;
    let flow = PgRecoveryFlowStore::new(pool.clone());
    let sid = rand_secret();
    let session = SessionId::new(sid.clone()).expect("sid");
    start_as(&flow, old[0].presented_by(1), session)
        .await
        .expect("started");
    assert!(used_and_sessions_of(&pool, 1).await == (1, 1));
    let before = snapshot(&pool).await;

    let mut rejected = 0;
    for _ in 0..REISSUE_ATTEMPTS {
        let session = SessionId::new(sid.clone()).expect("sid");
        let current = AuthenticatedSession::new(session, pid(1));
        if reissue(&pool, current, &replacement_of_1()).await == REJECTED {
            rejected += 1;
        }
    }
    assert!(rejected == REISSUE_ATTEMPTS, "{rejected} rejected");
    assert!(snapshot(&pool).await == before);
    assert!(revoked_of(&pool, 1).await == 0);

    // 陽性対照: 通常のセッションなら同じ形の再発行が成功し、残りの未使用の 7 本が失効する。
    let current = standard_session(&pool, &pid(1)).await;
    reissue(&pool, current, &replacement_of_1())
        .await
        .expect("reissued");
    let revoked = revoked_of(&pool, 1).await;
    assert!(revoked == i64::from(CODES) - 1, "{revoked} revoked");
    running.stop().expect("stops");
}

// AUDB-2・LIFE-28: 開始の書き込みが確定する前に出した再発行と同じコードの開始は、確定を待つ。
// 先に操作を始める形は、確認と書き込みを 2 つのトランザクションに分けた実装を見分けないため。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn an_uncommitted_start_holds_back_a_reissue_and_a_same_code_start() {
    let (running, pool) = setup().await;
    install_session_schema(&pool).await.expect("session schema");
    let old = seed(&pool, 2).await;
    let flow = PgRecoveryFlowStore::new(pool.clone());

    // 再発行: 開始が確定した後に、残りの 7 本を失効させて新しい組を置く。
    let current = standard_session(&pool, &pid(1)).await;
    let new = replacement_of_1();
    let write = start(&flow, old[0].presented_by(1));
    let operation: InterleavedOperation<'_> = Box::pin(reissue(&pool, current, &new));
    let (started, reissued) = drive_write_first(&pool, START_GATE, write, operation).await;
    assert!(started == Ok(()) && reissued == Ok(()));
    assert!(used_and_sessions_of(&pool, 1).await == (1, 1));
    assert!(revoked_of(&pool, 1).await == i64::from(CODES) - 1);

    // 同じコードの開始: 後の開始は拒否され、成立は 1 件だけ。
    let code = &old[usize::from(CODES)];
    let write = start(&flow, code.presented_by(2));
    let operation: InterleavedOperation<'_> = Box::pin(start(&flow, code.presented_by(2)));
    let (first, second) = drive_write_first(&pool, START_GATE, write, operation).await;
    assert!(first == Ok(()) && second == REJECTED);
    assert!(used_and_sessions_of(&pool, 2).await == (1, 1));
    running.stop().expect("stops");
}

// AUDB-2・LIFE-28: 確認を終えて消費の前にある開始より先に、再発行・同じコードの開始が確定したら、開始は拒否される。
// 上の門は消費の後にあり、確認と消費を分けた実装の窓を通らない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_start_that_has_not_consumed_yet_is_not_overtaken() {
    let (running, pool) = setup().await;
    install_session_schema(&pool).await.expect("session schema");
    let old = seed(&pool, 2).await;
    let flow = PgRecoveryFlowStore::new(pool.clone());
    install_consume_gate(&pool).await;

    let current = standard_session(&pool, &pid(1)).await;
    let new = replacement_of_1();
    let write = start(&flow, old[0].presented_by(1));
    let operation: InterleavedOperation<'_> = Box::pin(reissue(&pool, current, &new));
    let (started, reissued, overtaken) = drive_before_consume(&pool, write, operation).await;
    assert!(reissued == Ok(()));
    let used = used_and_sessions_of(&pool, 1).await;
    if overtaken {
        assert!(
            started == REJECTED && used == (0, 0),
            "consumed after a committed reissue: check and consume are split"
        );
    } else {
        assert!(started == Ok(()) && used == (1, 1));
    }

    let code = &old[usize::from(CODES)];
    let write = start(&flow, code.presented_by(2));
    let operation: InterleavedOperation<'_> = Box::pin(start(&flow, code.presented_by(2)));
    let (first, second, overtaken) = drive_before_consume(&pool, write, operation).await;
    if overtaken {
        assert!(
            first == REJECTED && second == Ok(()),
            "same code accepted twice: check and consume are split"
        );
    } else {
        assert!(first == Ok(()) && second == REJECTED);
    }
    assert!(used_and_sessions_of(&pool, 2).await == (1, 1));
    running.stop().expect("stops");
}
