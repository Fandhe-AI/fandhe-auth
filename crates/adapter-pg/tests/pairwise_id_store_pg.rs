//! `PgPairwiseIdStore` の書き込みと読み返しの確認（TASK-707 3/8。AUDB-72）。Docker が要るので `#[ignore]`。
//! 6 通りの契約テストは別の段。参照実装での合格で、組込み先の合格に数えない（ACPT-7）。
//! 失敗の表示には件数と区分だけを出す（SECR-23）。

use std::time::Duration;

use fandhe_auth_adapter_pg::{PgPairwiseIdStore, install_pairwise_id_schema};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, ObtainOutcome, ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSector,
    PairwiseSid, PairwiseSidKey, PairwiseSub, PairwiseSubKey, PrincipalId, SessionLineageId,
    SidClientId, SidLineage,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const LIMIT: Duration = Duration::from_secs(120);

const SUB_ROWS: &str = "SELECT sub, stored_at_ms FROM pairwise_subs ORDER BY sub";
const SID_ROWS: &str = "SELECT sid, stored_at_ms FROM pairwise_sids ORDER BY sid";

/// (ハーネス, 操作用のプール, 待ちの観測用のプール)。
async fn start() -> (RunningHarness, PgPool, PgPool) {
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
    let probe = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts.clone())
        .await
        .expect("connect probe");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    install_pairwise_id_schema(&pool).await.expect("schema");
    (running, pool, probe)
}

fn sub_key(sector: PairwiseSector) -> PairwiseSubKey {
    PairwiseSubKey::new(PrincipalId::new(vec![1; 16]).expect("principal"), sector)
}

fn registered(sector: &str) -> PairwiseSector {
    PairwiseSector::from_registered_sector(sector.to_owned()).expect("sector")
}

fn deemed(client: &str) -> PairwiseSector {
    PairwiseSector::client_id_deemed(client.to_owned()).expect("sector")
}

fn session(b: u8) -> SidLineage {
    SidLineage::session(SessionLineageId::new(vec![b; 16]).expect("lineage"))
}

fn agent(b: u8) -> SidLineage {
    SidLineage::agent_registration(AgentRegistrationId::new(vec![b; 16]).expect("lineage"))
}

fn sid_key(lineage: SidLineage) -> PairwiseSidKey {
    let client = SidClientId::new("client-a".to_owned()).expect("client");
    PairwiseSidKey::new(lineage, client)
}

fn sub(v: &str) -> PairwiseSub {
    PairwiseSub::new(v.to_owned()).expect("sub")
}

fn sid(v: &str) -> PairwiseSid {
    PairwiseSid::new(v.to_owned()).expect("sid")
}

fn got_sub(v: &str, outcome: ObtainOutcome) -> ObtainedSub {
    ObtainedSub::new(sub(v), outcome)
}

fn got_sid(v: &str, outcome: ObtainOutcome) -> ObtainedSid {
    ObtainedSid::new(sid(v), outcome)
}

async fn assert_rows(pool: &PgPool, sql: &'static str, expected: &[(&str, i64)]) {
    let rows: Vec<(String, i64)> = sqlx::query_as(sql).fetch_all(pool).await.expect("rows");
    let same = rows.len() == expected.len()
        && rows
            .iter()
            .zip(expected)
            .all(|((v, at), (ev, eat))| v == ev && at == eat);
    assert!(same, "stored rows differ: {}", rows.len());
}

/// 別接続の未 commit の書き込みを待っている接続が現れるまで待つ。
async fn wait_blocked(probe: &PgPool) {
    for _ in 0..200 {
        let blocked: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() ",
            "AND cardinality(pg_blocking_pids(pid)) > 0",
        ))
        .fetch_one(probe)
        .await
        .expect("blocked count");
        if blocked >= 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("operation never started waiting on the lock");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn first_value_is_kept_and_returned() {
    use ObtainOutcome::{AlreadyStored, Inserted};
    let (_running, pool, _probe) = start().await;
    let store = PgPairwiseIdStore::new(pool.clone());

    // 区分が違えば、同じ文字列でも別の組。時刻は渡した値がそのまま残る。
    let subs = [
        (registered("same-text"), "sub-a", "sub-a2", 0),
        (deemed("same-text"), "sub-b", "sub-b2", i64::MAX),
    ];
    for (sector, first, second, at) in subs {
        let key = sub_key(sector);
        assert_eq!(store.find_pairwise_sub(&key).await, Ok(None));
        let got = store.obtain_pairwise_sub(&key, &sub(first), at).await;
        assert_eq!(got, Ok(got_sub(first, Inserted)));
        let got = store.obtain_pairwise_sub(&key, &sub(second), 7).await;
        assert_eq!(got, Ok(got_sub(first, AlreadyStored)));
        assert_eq!(store.find_pairwise_sub(&key).await, Ok(Some(sub(first))));
    }
    assert_rows(&pool, SUB_ROWS, &[("sub-a", 0), ("sub-b", i64::MAX)]).await;

    // 区分が違えば、同じバイト列でも別の組。
    let sids = [
        (session(7), "sid-a", "sid-a2", 0),
        (agent(7), "sid-b", "sid-b2", i64::MAX),
    ];
    for (lineage, first, second, at) in sids {
        let key = sid_key(lineage);
        assert_eq!(store.find_pairwise_sid(&key).await, Ok(None));
        let got = store.obtain_pairwise_sid(&key, &sid(first), at).await;
        assert_eq!(got, Ok(got_sid(first, Inserted)));
        let got = store.obtain_pairwise_sid(&key, &sid(second), 7).await;
        assert_eq!(got, Ok(got_sid(first, AlreadyStored)));
        assert_eq!(store.find_pairwise_sid(&key).await, Ok(Some(sid(first))));
    }
    assert_rows(&pool, SID_ROWS, &[("sid-a", 0), ("sid-b", i64::MAX)]).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn find_does_not_write() {
    let (_running, pool, _probe) = start().await;
    let store = PgPairwiseIdStore::new(pool.clone());
    let key = sub_key(registered("sector.example"));
    assert_eq!(store.find_pairwise_sub(&key).await, Ok(None));
    let key = sid_key(session(1));
    assert_eq!(store.find_pairwise_sid(&key).await, Ok(None));
    assert_rows(&pool, SUB_ROWS, &[]).await;
    assert_rows(&pool, SID_ROWS, &[]).await;
}

/// 未 commit の競合行を待った後、勝者が commit すれば勝者の値、rollback すれば自分の値。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn waits_for_the_uncommitted_sub() {
    let (_running, pool, probe) = start().await;
    for (commit, sector) in [(true, "committed.example"), (false, "rolled.example")] {
        let mut holder = pool.begin().await.expect("holder");
        sqlx::query(concat!(
            "INSERT INTO pairwise_subs (principal_id, sector_kind, sector, sub, stored_at_ms) ",
            "VALUES ($1, 'registered', $2, $3, 1)",
        ))
        .bind(vec![1_u8; 16])
        .bind(sector)
        .bind(format!("winner-{commit}"))
        .execute(&mut *holder)
        .await
        .map(|_| ())
        .map_err(|_| "holder insert failed")
        .expect("holder insert");

        let store = PgPairwiseIdStore::new(pool.clone());
        let key = sub_key(registered(sector));
        let task = tokio::spawn(async move {
            let own = sub(&format!("loser-{commit}"));
            store.obtain_pairwise_sub(&key, &own, 2).await
        });
        tokio::time::timeout(LIMIT, wait_blocked(&probe))
            .await
            .expect("blocked in time");
        if commit {
            holder.commit().await.expect("commit");
        } else {
            holder.rollback().await.expect("rollback");
        }
        let got = tokio::time::timeout(LIMIT, task)
            .await
            .expect("finish")
            .expect("join");
        let want = if commit {
            got_sub("winner-true", ObtainOutcome::AlreadyStored)
        } else {
            got_sub("loser-false", ObtainOutcome::Inserted)
        };
        assert_eq!(got, Ok(want), "commit={commit}");
    }
    assert_rows(&pool, SUB_ROWS, &[("loser-false", 2), ("winner-true", 1)]).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn waits_for_the_uncommitted_sid() {
    let (_running, pool, probe) = start().await;
    for (commit, lineage) in [(true, 1_u8), (false, 2_u8)] {
        let mut holder = pool.begin().await.expect("holder");
        sqlx::query(concat!(
            "INSERT INTO pairwise_sids (lineage_kind, lineage_id, client_id, sid, stored_at_ms) ",
            "VALUES ('session', $1, 'client-a', $2, 1)",
        ))
        .bind(vec![lineage; 16])
        .bind(format!("winner-{commit}"))
        .execute(&mut *holder)
        .await
        .map(|_| ())
        .map_err(|_| "holder insert failed")
        .expect("holder insert");

        let store = PgPairwiseIdStore::new(pool.clone());
        let key = sid_key(session(lineage));
        let task = tokio::spawn(async move {
            let own = sid(&format!("loser-{commit}"));
            store.obtain_pairwise_sid(&key, &own, 2).await
        });
        tokio::time::timeout(LIMIT, wait_blocked(&probe))
            .await
            .expect("blocked in time");
        if commit {
            holder.commit().await.expect("commit");
        } else {
            holder.rollback().await.expect("rollback");
        }
        let got = tokio::time::timeout(LIMIT, task)
            .await
            .expect("finish")
            .expect("join");
        let want = if commit {
            got_sid("winner-true", ObtainOutcome::AlreadyStored)
        } else {
            got_sid("loser-false", ObtainOutcome::Inserted)
        };
        assert_eq!(got, Ok(want), "commit={commit}");
    }
    assert_rows(&pool, SID_ROWS, &[("loser-false", 2), ("winner-true", 1)]).await;
}
