//! 登録の系列のロック順（登録の行、系列の行）の確認（TASK-622 3/6。AUDB-55）。Docker が要るので `#[ignore]`。
//! 回転・再利用・登録の失効・系列の失効を同時に流しても、デッドロックで確定しない試行が 0 件であることを数える。
//! 試行回数・並列数は試験の値で要件の値ではない（AUDB-23）。出力は件数だけ（SECR-23〜27）。
//! 参照実装での結果は `AUDB-55` の確定にも組込み先の合格にも数えない（ACPT-7）。CI は it-db を流さない。

mod common;

use common::rand_secret;
use fandhe_auth_adapter_pg::{PgRevocationStore, PgTokenStore, install_token_schema};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AgentRegistrationRevocation, ChangeKind, NewRefresh, PresentedRefresh,
    PrincipalId, Recorded, RefreshJti, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, RevocationStore, StoreError, TokenStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};
use std::time::Duration;

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

const LIMIT: Duration = Duration::from_secs(120);
const TRIALS: u8 = 8;

fn jti() -> RefreshJti {
    RefreshJti::new(rand_secret().as_bytes()[..16].to_vec()).expect("jti")
}

fn new_refresh(plain: &str) -> NewRefresh {
    NewRefresh::new(jti(), SecretString::new(plain.to_owned()), 1_000_000).expect("refresh")
}

fn both(from: &str, to: &str, now: i64) -> Recorded<RefreshRotation> {
    let r = RefreshRotation::new(
        PresentedRefresh::new(SecretString::new(from.to_owned())).expect("presented"),
        client(),
        new_refresh(to),
        now,
    )
    .expect("rotation");
    Recorded::new(r, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

async fn start() -> (fandhe_auth_it_harness::RunningHarness, PgPool, PgPool) {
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
    let stats = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts.clone())
        .await
        .expect("connect stats");
    let pool = PgPoolOptions::new()
        .max_connections(24)
        .connect_with(opts)
        .await
        .expect("connect");
    install_token_schema(&pool).await.expect("schema");
    (running, pool, stats)
}

struct Fixture {
    reg: AgentRegistrationId,
    /// 回転の対象（未消費）。
    fresh: String,
    /// 消費済みの値（再提示で再利用になる）。
    consumed: String,
    /// 系列 1 本の失効の対象。
    third: String,
}

async fn seed(pool: &PgPool, tag: u8) -> Fixture {
    let rev = PgRevocationStore::new(pool.clone());
    let tokens = PgTokenStore::new(pool.clone());
    let reg = AgentRegistrationId::new([&[0xB5, tag][..], &rand_secret().as_bytes()[..4]].concat())
        .expect("reg");
    let principal = PrincipalId::new(reg.as_bytes().to_vec()).expect("principal");
    rev.seed_agent_registration(&reg, &principal, b"client")
        .await
        .expect("agent");
    let (fresh, consumed, third) = (rand_secret(), rand_secret(), rand_secret());
    for p in [&fresh, &consumed, &third] {
        rev.seed_agent_lineage(&reg, &new_refresh(p), &client())
            .await
            .expect("lineage");
    }
    let outcome = tokens
        .rotate_refresh(both(&consumed, &rand_secret(), 100))
        .await;
    assert_eq!(outcome, Ok(RefreshRotationOutcome::Rotated));
    Fixture {
        reg,
        fresh,
        consumed,
        third,
    }
}

async fn blocked_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar(concat!(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() ",
        "AND cardinality(pg_blocking_pids(pid)) > 0",
    ))
    .fetch_one(pool)
    .await
    .expect("blocked count")
}

async fn wait_blocked(pool: &PgPool) {
    for _ in 0..100 {
        if blocked_count(pool).await >= 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("operation never started waiting on the lock");
}

async fn lineages_of(pool: &PgPool, reg: &AgentRegistrationId) -> Vec<i64> {
    sqlx::query_scalar(concat!(
        "SELECT lineage_id FROM refresh_lineage_owners WHERE agent_registration_id = $1 ",
        "ORDER BY lineage_id",
    ))
    .bind(reg.as_bytes())
    .fetch_all(pool)
    .await
    .expect("lineages")
}

const LOCK_REG: &str = "SELECT 1 FROM agent_registrations WHERE registration_id = $1 FOR UPDATE";
const LOCK_LINEAGE: &str = "SELECT 1 FROM refresh_lineages WHERE lineage_id = $1 FOR UPDATE";

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()))
}

/// 登録の行を別接続が持つ間、回転・再利用は系列の行に触れずに待つ（登録、系列の順）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_waits_on_registration_before_touching_lineage() {
    let (running, pool, stats) = start().await;
    for reuse in [false, true] {
        let fx = seed(&pool, u8::from(reuse)).await;
        let lineages = lineages_of(&pool, &fx.reg).await;
        let mut holder = pool.begin().await.expect("holder");
        sqlx::query(LOCK_REG)
            .bind(fx.reg.as_bytes())
            .execute(&mut *holder)
            .await
            .expect("hold registration");
        let presented = if reuse { &fx.consumed } else { &fx.fresh };
        let store = PgTokenStore::new(pool.clone());
        let (from, to) = (presented.clone(), rand_secret());
        let task = tokio::spawn(async move { store.rotate_refresh(both(&from, &to, 200)).await });
        tokio::time::timeout(LIMIT, wait_blocked(&pool))
            .await
            .expect("blocked in time");
        // 待っている間、系列の行は未ロックのまま取れる。
        for l in &lineages {
            let mut probe = pool.begin().await.expect("probe");
            let got = sqlx::query(
                "SELECT 1 FROM refresh_lineages WHERE lineage_id = $1 FOR UPDATE NOWAIT",
            )
            .bind(l)
            .fetch_optional(&mut *probe)
            .await;
            assert!(got.is_ok(), "lineage locked before registration");
            probe.rollback().await.expect("rollback probe");
        }
        holder.commit().await.expect("release");
        let out = tokio::time::timeout(LIMIT, task)
            .await
            .expect("finish")
            .expect("join");
        let want = if reuse {
            RefreshRotationOutcome::ReuseDetected
        } else {
            RefreshRotationOutcome::Rotated
        };
        assert_eq!(out, Ok(want));
        if reuse {
            let revoked: bool = sqlx::query_scalar(
                "SELECT revoked_at_ms IS NOT NULL FROM agent_registrations WHERE registration_id = $1",
            )
            .bind(fx.reg.as_bytes())
            .fetch_one(&pool)
            .await
            .expect("registration");
            assert!(revoked, "registration not revoked");
            let open: i64 = sqlx::query_scalar(concat!(
                "SELECT count(*) FROM refresh_lineages l JOIN refresh_lineage_owners o ",
                "ON o.lineage_id = l.lineage_id WHERE o.agent_registration_id = $1 ",
                "AND l.revoked_at_ms IS NULL",
            ))
            .bind(fx.reg.as_bytes())
            .fetch_one(&pool)
            .await
            .expect("lineages");
            assert_eq!(open, 0, "lineage left open");
        }
    }
    pool.close().await;
    stats.close().await;
    running.stop().expect("stops");
}

/// 登録の失効は系列より先に登録の行を取る（変えていない側の順の確認）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revocation_locks_registration_before_lineage() {
    let (running, pool, stats) = start().await;
    let fx = seed(&pool, 9).await;
    let lineages = lineages_of(&pool, &fx.reg).await;
    let mut holder = pool.begin().await.expect("holder");
    sqlx::query(LOCK_LINEAGE)
        .bind(lineages[0])
        .execute(&mut *holder)
        .await
        .expect("hold lineage");
    let rev = PgRevocationStore::new(pool.clone());
    let reg = fx.reg.clone();
    let task = tokio::spawn(async move {
        let g = AgentRegistrationRevocation::new(reg, 300);
        rev.revoke_agent_registration_with_notice(Recorded::new(g, ChangeKind::Revocation))
            .await
    });
    tokio::time::timeout(LIMIT, wait_blocked(&pool))
        .await
        .expect("blocked in time");
    let mut probe = pool.begin().await.expect("probe");
    let got = sqlx::query(
        "SELECT 1 FROM agent_registrations WHERE registration_id = $1 FOR UPDATE NOWAIT",
    )
    .bind(fx.reg.as_bytes())
    .fetch_optional(&mut *probe)
    .await;
    let code = got.err().and_then(|e| sqlstate(&e));
    assert_eq!(
        code.as_deref(),
        Some("55P03"),
        "registration not locked first"
    );
    probe.rollback().await.expect("rollback probe");
    holder.commit().await.expect("release");
    let out = tokio::time::timeout(LIMIT, task)
        .await
        .expect("finish")
        .expect("join");
    assert_eq!(out, Ok(()));
    pool.close().await;
    stats.close().await;
    running.stop().expect("stops");
}

/// 対照: 逆順（系列、登録）と（登録、系列）を混ぜると 40P01 になる。検出の道具が空振りしないことの確認。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reverse_order_control_raises_deadlock() {
    let (running, pool, stats) = start().await;
    let fx = seed(&pool, 7).await;
    let lineage = lineages_of(&pool, &fx.reg).await[0];
    let reg = fx.reg.as_bytes().to_vec();
    let mut tx1 = pool.begin().await.expect("tx1");
    let mut tx2 = pool.begin().await.expect("tx2");
    sqlx::query(LOCK_LINEAGE)
        .bind(lineage)
        .execute(&mut *tx1)
        .await
        .expect("tx1 lineage");
    sqlx::query(LOCK_REG)
        .bind(&reg)
        .execute(&mut *tx2)
        .await
        .expect("tx2 registration");
    let reg1 = reg.clone();
    let t1 = tokio::spawn(async move {
        let r = sqlx::query(LOCK_REG).bind(&reg1).execute(&mut *tx1).await;
        (r.map(|_| ()), tx1)
    });
    tokio::time::timeout(LIMIT, wait_blocked(&pool))
        .await
        .expect("blocked in time");
    let r2 = sqlx::query(LOCK_LINEAGE)
        .bind(lineage)
        .execute(&mut *tx2)
        .await
        .map(|_| ());
    let (r1, tx1) = tokio::time::timeout(LIMIT, t1)
        .await
        .expect("finish")
        .expect("join");
    let codes = [
        r1.err().and_then(|e| sqlstate(&e)),
        r2.err().and_then(|e| sqlstate(&e)),
    ];
    let hits = codes
        .iter()
        .filter(|c| c.as_deref() == Some("40P01"))
        .count();
    assert_eq!(hits, 1, "exactly one side is the deadlock victim");
    drop((tx1, tx2));
    pool.close().await;
    stats.close().await;
    running.stop().expect("stops");
}

async fn deadlocks(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()")
        .fetch_one(pool)
        .await
        .expect("read deadlocks")
}

/// 回転・再利用・登録の失効・系列の失効を同時に流す。確定しない失敗とデッドロックが 0 件で、整合が保たれる。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn mixed_rotate_reuse_revoke_never_deadlocks() {
    let (running, pool, stats) = start().await;
    let before = deadlocks(&stats).await;
    let mut unsettled = 0usize;
    let mut total = 0usize;
    let mut regs = Vec::new();
    for trial in 0..TRIALS {
        let fx = seed(&pool, 20 + trial).await;
        let mut tasks = Vec::new();
        for i in 0..4 {
            let s = PgTokenStore::new(pool.clone());
            let (from, to) = (fx.fresh.clone(), rand_secret());
            tasks.push(tokio::spawn(async move {
                s.rotate_refresh(both(&from, &to, 400 + i))
                    .await
                    .map(|_| ())
            }));
            let s = PgTokenStore::new(pool.clone());
            let (from, to) = (fx.consumed.clone(), rand_secret());
            tasks.push(tokio::spawn(async move {
                s.rotate_refresh(both(&from, &to, 500 + i))
                    .await
                    .map(|_| ())
            }));
        }
        for _ in 0..2 {
            let r = PgRevocationStore::new(pool.clone());
            let reg = fx.reg.clone();
            tasks.push(tokio::spawn(async move {
                let g = AgentRegistrationRevocation::new(reg, 600);
                r.revoke_agent_registration_with_notice(Recorded::new(g, ChangeKind::Revocation))
                    .await
            }));
            let s = PgTokenStore::new(pool.clone());
            let third = fx.third.clone();
            tasks.push(tokio::spawn(async move {
                let p = PresentedRefresh::new(SecretString::new(third)).expect("presented");
                let g = RefreshLineageRevocation::new(p, client(), 700);
                s.revoke_refresh_lineage(Recorded::new(g, ChangeKind::Revocation))
                    .await
            }));
        }
        for t in tasks {
            let r = tokio::time::timeout(LIMIT, t)
                .await
                .expect("finish")
                .expect("join");
            total += 1;
            if matches!(r, Err(StoreError::Retryable | StoreError::Unknown)) {
                unsettled += 1;
            }
        }
        regs.push(fx.reg);
    }
    // 整合: 登録が失効なら全系列が失効で通知がある。再利用で失効した系列があれば登録も失効している。
    let mut broken = 0usize;
    for reg in &regs {
        let row = sqlx::query(concat!(
            "SELECT a.revoked_at_ms IS NOT NULL AS reg_revoked, ",
            "count(*) FILTER (WHERE l.revoked_at_ms IS NULL) AS open, ",
            "(SELECT count(*) FROM refresh_lineage_notice_targets n ",
            "JOIN refresh_lineage_owners o2 ON o2.lineage_id = n.lineage_id ",
            "WHERE o2.agent_registration_id = a.registration_id) AS notices ",
            "FROM agent_registrations a JOIN refresh_lineage_owners o ",
            "ON o.agent_registration_id = a.registration_id ",
            "JOIN refresh_lineages l ON l.lineage_id = o.lineage_id ",
            "WHERE a.registration_id = $1 GROUP BY a.registration_id, a.revoked_at_ms",
        ))
        .bind(reg.as_bytes())
        .fetch_one(&pool)
        .await
        .expect("state");
        let (rr, open, notices): (bool, i64, i64) = (row.get(0), row.get(1), row.get(2));
        // 混在の中に登録の失効が必ず入るので、登録が未失効のまま終わるのも不整合に数える。
        if !rr || open != 0 || notices == 0 {
            broken += 1;
        }
    }
    // 統計はバックエンドの終了時に書き出されるので、接続を閉じてから安定するまで読み直す。
    pool.close().await;
    let mut delta = 0;
    let mut last = -1;
    for _ in 0..20 {
        delta = deadlocks(&stats).await - before;
        if delta == last {
            break;
        }
        last = delta;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    stats.close().await;
    eprintln!(
        "agent-lock-order trials={TRIALS} ops={total} unsettled={unsettled} deadlocks={delta} broken={broken}"
    );
    assert_eq!(unsettled, 0, "operations left unsettled");
    assert_eq!(delta, 0, "deadlocks detected");
    assert_eq!(broken, 0, "inconsistent registration state");
    running.stop().expect("stops");
}
