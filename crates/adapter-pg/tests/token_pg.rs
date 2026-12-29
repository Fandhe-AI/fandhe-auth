//! refresh の回転の PostgreSQL 参照実装の確認（TASK-594 2/6。AUDB-17）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。失効の通知の記録は 4/6（#780）。失敗の注入の行の不変は 3/6（#779）。

mod common;

use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{PgTokenStore, RefreshFault, ReuseFault, install_token_schema};
use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, PresentedRefresh, Recorded, RefreshJti, RefreshRotation,
    RefreshRotationOutcome, Rejection, StoreError, TokenStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

const REJECTED: Result<RefreshRotationOutcome, StoreError> =
    Err(StoreError::Rejected(Rejection::Expired));
const ROTATED: Result<RefreshRotationOutcome, StoreError> = Ok(RefreshRotationOutcome::Rotated);

fn new_refresh(jti: u8, plain: &str, exp: i64) -> NewRefresh {
    NewRefresh::new(
        RefreshJti::new(vec![jti; 16]).expect("jti"),
        SecretString::new(plain.to_owned()),
        exp,
    )
    .expect("refresh")
}

fn rotation(from: &str, jti: u8, to: &str, to_exp: i64, now: i64) -> RefreshRotation {
    RefreshRotation::new(
        PresentedRefresh::new(SecretString::new(from.to_owned())).expect("presented"),
        client(),
        new_refresh(jti, to, to_exp),
        now,
    )
    .expect("rotation")
}

fn both(r: RefreshRotation) -> Recorded<RefreshRotation> {
    Recorded::new(r, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

async fn start() -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect");
    install_token_schema(&pool).await.expect("schema");
    (running, pool)
}

type TokenRow = (Vec<u8>, Vec<u8>, i64, i64, Option<i64>);

type Snapshot = (
    Vec<TokenRow>,
    Vec<(i64, Option<i64>)>,
    Vec<(i64, String, i64)>,
    i64,
    Vec<i64>,
);

/// 3 表と失効の通知（outbox の件数・系列との結び付け）の写し。拒否のあとに何も変わらないことの比較に使う。
async fn snapshot(pool: &PgPool) -> Snapshot {
    let tokens = sqlx::query_as(concat!(
        "SELECT refresh_sha256, jti, lineage_id, expires_at_ms, consumed_at_ms ",
        "FROM refresh_tokens ORDER BY refresh_sha256"
    ))
    .fetch_all(pool)
    .await
    .expect("tokens");
    let lineages = sqlx::query_as(
        "SELECT lineage_id, revoked_at_ms FROM refresh_lineages ORDER BY lineage_id",
    )
    .fetch_all(pool)
    .await
    .expect("lineages");
    let records = sqlx::query_as(
        "SELECT lineage_id, kind, at_ms FROM refresh_change_records ORDER BY lineage_id, kind, at_ms",
    )
    .fetch_all(pool)
    .await
    .expect("records");
    let notices = sqlx::query_scalar("SELECT count(*) FROM outbox_notices")
        .fetch_one(pool)
        .await
        .expect("notices");
    let targets = sqlx::query_scalar(
        "SELECT lineage_id FROM refresh_lineage_notice_targets ORDER BY lineage_id",
    )
    .fetch_all(pool)
    .await
    .expect("targets");
    (tokens, lineages, records, notices, targets)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_is_one_transaction_hashed_and_uniformly_rejected() {
    let (running, pool) = start().await;
    let store = PgTokenStore::new(pool.clone());

    // (g) Debug は固定の文字列。
    assert_eq!(format!("{store:?}"), "PgTokenStore(..)");

    // (a) 3 表の列と型、制約名、平文の列が無いこと。
    let cols: Vec<(String, String, String)> = sqlx::query_as(concat!(
        "SELECT table_name::text, column_name::text, data_type::text FROM information_schema.columns ",
        "WHERE table_name IN ('refresh_lineages', 'refresh_tokens', 'refresh_change_records') ",
        "ORDER BY table_name, column_name"
    ))
    .fetch_all(&pool)
    .await
    .expect("columns");
    let got: Vec<(&str, &str, &str)> = cols
        .iter()
        .map(|c| (c.0.as_str(), c.1.as_str(), c.2.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("refresh_change_records", "at_ms", "bigint"),
            ("refresh_change_records", "jti", "bytea"),
            ("refresh_change_records", "kind", "text"),
            ("refresh_change_records", "lineage_id", "bigint"),
            ("refresh_lineages", "client_id", "bytea"),
            ("refresh_lineages", "lineage_id", "bigint"),
            ("refresh_lineages", "revoked_at_ms", "bigint"),
            ("refresh_tokens", "consumed_at_ms", "bigint"),
            ("refresh_tokens", "expires_at_ms", "bigint"),
            ("refresh_tokens", "jti", "bytea"),
            ("refresh_tokens", "lineage_id", "bigint"),
            ("refresh_tokens", "refresh_sha256", "bytea"),
        ]
    );
    let names: Vec<String> = sqlx::query_scalar(concat!(
        "SELECT constraint_name::text FROM information_schema.table_constraints ",
        "WHERE table_name = 'refresh_tokens' AND constraint_type IN ('PRIMARY KEY', 'UNIQUE') ",
        "ORDER BY constraint_name"
    ))
    .fetch_all(&pool)
    .await
    .expect("constraints");
    assert_eq!(
        names,
        ["refresh_tokens_jti_key", "refresh_tokens_sha256_key"]
    );

    // (b) 回転: 旧いものは消費済み、新しいものは同じ系列にハッシュで入り、発行の記録が 1 行。
    let (r0, r1) = (rand_secret(), rand_secret());
    store
        .seed_refresh(&new_refresh(1, &r0, 10_000), &client())
        .await
        .expect("seed");
    assert_eq!(
        store
            .rotate_refresh(both(rotation(&r0, 2, &r1, 20_000, 100)))
            .await,
        ROTATED
    );
    let (tokens, lineages, records, _, _) = snapshot(&pool).await;
    assert_eq!(tokens.len(), 2);
    let old = tokens.iter().find(|t| t.0 == sha256(&r0)).expect("old");
    let new = tokens.iter().find(|t| t.0 == sha256(&r1)).expect("new");
    assert_eq!((old.4, old.3), (Some(100), 10_000));
    assert_eq!(
        (new.4, new.3, new.1.as_slice()),
        (None, 20_000, &[2u8; 16][..])
    );
    assert_eq!(old.2, new.2);
    assert_eq!(lineages, vec![(old.2, None)]);
    assert_eq!(records, vec![(old.2, "issuance".to_owned(), 100)]);
    for plain in [&r0, &r1] {
        for col in [&old.0, &old.1, &new.0, &new.1] {
            assert!(!col.windows(plain.len()).any(|w| w == plain.as_bytes()));
        }
    }

    // (c) 一様の拒否では、どの表も変わらない。
    let before = snapshot(&pool).await;
    let (rx, nx) = (rand_secret(), rand_secret());
    assert_eq!(
        store
            .rotate_refresh(both(rotation(&rx, 3, &nx, 20_000, 100)))
            .await,
        REJECTED
    );
    // 期限 20_000 の r1 は now == exp・now > exp で拒否される。
    for now in [20_000, 20_001] {
        assert_eq!(
            store
                .rotate_refresh(both(rotation(&r1, 4, &rand_secret(), now + 5_000, now)))
                .await,
            REJECTED
        );
    }
    // 系列の失効済み（試験から直接作る）。
    sqlx::query("UPDATE refresh_lineages SET revoked_at_ms = 150")
        .execute(&pool)
        .await
        .expect("revoke");
    let revoked_before = snapshot(&pool).await;
    assert_eq!(
        store
            .rotate_refresh(both(rotation(&r1, 5, &rand_secret(), 30_000, 200)))
            .await,
        REJECTED
    );
    assert_eq!(snapshot(&pool).await, revoked_before);
    sqlx::query("UPDATE refresh_lineages SET revoked_at_ms = NULL")
        .execute(&pool)
        .await
        .expect("restore");
    assert_eq!(snapshot(&pool).await, before);

    // (d) 消費済みの再提示は ReuseDetected。系列の失効と jti の記録を commit し、新しいものは発行しない。
    assert_eq!(
        store
            .rotate_refresh(both(rotation(&r0, 6, &rand_secret(), 30_000, 200)))
            .await,
        Ok(RefreshRotationOutcome::ReuseDetected)
    );
    let (tokens_after, lineages_after, _, notices_after, targets_after) = snapshot(&pool).await;
    assert_eq!(tokens_after, before.0);
    assert_eq!(lineages_after, vec![(old.2, Some(200))]);
    // 失効の通知が同じトランザクションで 1 件記録され、その系列に結び付く（AUDB-18）。
    assert_eq!((notices_after, targets_after), (1, vec![old.2]));
    let revoked_jti: Vec<(String, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT kind, jti FROM refresh_change_records WHERE kind = 'revocation'")
            .fetch_all(&pool)
            .await
            .expect("revocation records");
    // 系列内の jti が全件（提示された旧値と後続値の両方）記録される。
    let mut lineage_jtis: Vec<Option<Vec<u8>>> =
        sqlx::query_scalar("SELECT jti FROM refresh_tokens")
            .fetch_all(&pool)
            .await
            .expect("jtis");
    let mut recorded: Vec<Option<Vec<u8>>> = revoked_jti.into_iter().map(|(_, j)| j).collect();
    lineage_jtis.sort();
    recorded.sort();
    assert!(lineage_jtis.len() >= 2);
    assert_eq!(recorded, lineage_jtis);
    // 失効済みの系列への再提示でも ReuseDetected のまま、記録も通知も重ねない（冪等）。
    let settled = snapshot(&pool).await;
    assert_eq!(
        store
            .rotate_refresh(both(rotation(&r0, 11, &rand_secret(), 30_000, 250)))
            .await,
        Ok(RefreshRotationOutcome::ReuseDetected)
    );
    assert_eq!(snapshot(&pool).await, settled);
    // 失効後は、同系列の新しいものでも回転できない。
    assert_eq!(
        store
            .rotate_refresh(both(rotation(&r1, 10, &rand_secret(), 30_000, 300)))
            .await,
        REJECTED
    );
    // 以降の確認のため、系列の失効と記録を元に戻す。
    sqlx::query("UPDATE refresh_lineages SET revoked_at_ms = NULL")
        .execute(&pool)
        .await
        .expect("restore");
    sqlx::query("DELETE FROM refresh_change_records WHERE kind = 'revocation'")
        .execute(&pool)
        .await
        .expect("restore records");
    for ddl in [
        "DELETE FROM refresh_lineage_notice_targets",
        "DELETE FROM outbox_notices",
    ] {
        sqlx::query(ddl)
            .execute(&pool)
            .await
            .expect("restore notices");
    }
    assert_eq!(snapshot(&pool).await, before);

    // (e) 記録に Issuance が無い・未知の種別では Unknown で、どの表も変わらない。
    let only_rev = Recorded::new(
        rotation(&r1, 7, &rand_secret(), 30_000, 200),
        ChangeKind::Revocation,
    );
    assert_eq!(
        store.rotate_refresh(only_rev).await,
        Err(StoreError::Unknown)
    );
    let with_link = Recorded::new(
        rotation(&r1, 8, &rand_secret(), 30_000, 200),
        ChangeKind::Issuance,
    )
    .with_kind(ChangeKind::Link);
    assert_eq!(
        store.rotate_refresh(with_link).await,
        Err(StoreError::Unknown)
    );
    assert_eq!(snapshot(&pool).await, before);

    // (f) 発行の文が失敗すると消費も巻き戻る（同じトランザクション）。新しい jti を既にある jti と同じにする。
    assert_eq!(
        store
            .rotate_refresh(both(rotation(&r1, 2, &rand_secret(), 30_000, 200)))
            .await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(
        store
            .rotate_refresh(both(rotation(&r1, 9, &rand_secret(), 30_000, 200)))
            .await,
        ROTATED
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 注入点ごとに 100 回: 失敗の後は 3 表とも変わらず（旧いものは未消費、新しいものも記録も無い）、同じ値で回転できる（AUDB-17）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn injection_leaves_no_partial_rows_on_postgres() {
    let (running, pool) = start().await;
    let store = PgTokenStore::new(pool.clone());
    let points = [
        RefreshFault::AfterConsume,
        RefreshFault::AfterIssue,
        RefreshFault::BeforeCommit,
    ];
    for (p, at) in points.into_iter().enumerate() {
        for n in 0..100u32 {
            let jti = |role: u8| {
                let mut v = vec![p as u8, role, 0, 0];
                v.extend_from_slice(&n.to_be_bytes());
                v.extend_from_slice(&[0; 8]);
                RefreshJti::new(v).expect("jti")
            };
            let (old, new) = (rand_secret(), rand_secret());
            let first =
                NewRefresh::new(jti(0), SecretString::new(old.clone()), 10_000).expect("refresh");
            store.seed_refresh(&first, &client()).await.expect("seed");
            let mk = || {
                both(
                    RefreshRotation::new(
                        PresentedRefresh::new(SecretString::new(old.clone())).expect("presented"),
                        client(),
                        NewRefresh::new(jti(1), SecretString::new(new.clone()), 20_000)
                            .expect("refresh"),
                        100,
                    )
                    .expect("rotation"),
                )
            };
            let before = snapshot(&pool).await;
            assert_eq!(
                store.rotate_refresh_interrupted(mk(), at).await,
                Err(StoreError::Unknown),
                "{at:?} attempt {n}: not interrupted"
            );
            assert!(
                snapshot(&pool).await == before,
                "{at:?} attempt {n}: rows changed"
            );
            assert_eq!(
                store.rotate_refresh(mk()).await,
                ROTATED,
                "{at:?} attempt {n}: retry failed"
            );
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 再利用の経路の注入点ごとに 100 回: 失敗の後は系列の失効・jti の記録・通知が 1 行も残らず、
/// 同じ旧値の再提示は 3 つとも揃って確定する（AUDB-18）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reuse_injection_leaves_no_partial_rows_on_postgres() {
    let (running, pool) = start().await;
    let store = PgTokenStore::new(pool.clone());
    let points = [
        ReuseFault::AfterRevokeLineage,
        ReuseFault::AfterRevocationRecords,
        ReuseFault::AfterNotice,
    ];
    for (p, at) in points.into_iter().enumerate() {
        for n in 0..100u32 {
            let jti = |role: u8| {
                let mut v = vec![p as u8, role, 0, 0];
                v.extend_from_slice(&n.to_be_bytes());
                v.extend_from_slice(&[0; 8]);
                RefreshJti::new(v).expect("jti")
            };
            let (old, new) = (rand_secret(), rand_secret());
            let first =
                NewRefresh::new(jti(0), SecretString::new(old.clone()), 10_000).expect("refresh");
            store.seed_refresh(&first, &client()).await.expect("seed");
            let rotate = both(
                RefreshRotation::new(
                    PresentedRefresh::new(SecretString::new(old.clone())).expect("presented"),
                    client(),
                    NewRefresh::new(jti(1), SecretString::new(new), 20_000).expect("refresh"),
                    100,
                )
                .expect("rotation"),
            );
            assert_eq!(
                store.rotate_refresh(rotate).await,
                ROTATED,
                "{at:?} {n}: rotate"
            );
            let mk = || both(rotation(&old, 200, &rand_secret(), 30_000, 200));
            let before = snapshot(&pool).await;
            assert_eq!(
                store.rotate_refresh_reuse_interrupted(mk(), at).await,
                Err(StoreError::Unknown),
                "{at:?} attempt {n}: not interrupted"
            );
            assert!(
                snapshot(&pool).await == before,
                "{at:?} attempt {n}: rows changed"
            );
            assert_eq!(
                store.rotate_refresh(mk()).await,
                Ok(RefreshRotationOutcome::ReuseDetected),
                "{at:?} attempt {n}: reuse not detected"
            );
            let after = snapshot(&pool).await;
            assert_eq!(after.3, before.3 + 1, "{at:?} attempt {n}: notice missing");
            assert_eq!(after.4.len(), before.4.len() + 1);
            // 確定後に失効した系列はちょうど 1 つで、通知の結び付けが増えた系列と一致する。
            let revoked: Vec<i64> = after
                .1
                .iter()
                .filter(|l| l.1.is_some() && !before.1.contains(l))
                .map(|l| l.0)
                .collect();
            let targeted: Vec<i64> = after
                .4
                .iter()
                .filter(|t| !before.4.contains(t))
                .copied()
                .collect();
            assert_eq!(revoked.len(), 1, "{at:?} attempt {n}: revoked lineages");
            assert_eq!(revoked, targeted, "{at:?} attempt {n}: notice lineage");
            // 失効した jti の記録は、系列の保存済みの jti と集合で一致し、重複が無い（AUDB-18。TASK-595 4/8）。
            let lineage = revoked[0];
            let stored: Vec<Vec<u8>> = after
                .0
                .iter()
                .filter(|t| t.2 == lineage)
                .map(|t| t.1.clone())
                .collect();
            let recorded: Vec<Vec<u8>> = sqlx::query_scalar(concat!(
                "SELECT jti FROM refresh_change_records ",
                "WHERE lineage_id = $1 AND kind = 'revocation' ORDER BY jti"
            ))
            .bind(lineage)
            .fetch_all(&pool)
            .await
            .expect("revocation records");
            let mut stored = stored;
            stored.sort();
            assert!(
                recorded == stored,
                "{at:?} attempt {n}: revocation records differ from stored jtis"
            );
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 登録・登録の変更記録・登録の通知の結び付けの写し。登録の失効の段の全表の比較に使う。
async fn registration_snapshot(pool: &PgPool) -> (Vec<(Vec<u8>, Option<i64>)>, i64, i64) {
    let regs = sqlx::query_as(
        "SELECT registration_id, revoked_at_ms FROM agent_registrations ORDER BY registration_id",
    )
    .fetch_all(pool)
    .await
    .expect("registrations");
    let records = sqlx::query_scalar("SELECT count(*) FROM revocation_change_records")
        .fetch_one(pool)
        .await
        .expect("change records");
    let targets = sqlx::query_scalar("SELECT count(*) FROM revocation_notice_targets")
        .fetch_one(pool)
        .await
        .expect("notice targets");
    (regs, records, targets)
}

/// 登録つきの系列の再利用の経路の全段（9 点）で注入した失敗の後は、登録も系列も他の系列も失効せず記録・通知も増えない。
/// 同じ旧値の再提示で、登録・系列・他の系列・変更記録・通知が揃って確定する（AUDB-55。全表の比較。100 回は契約テスト側）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reuse_with_registration_is_all_or_nothing_on_postgres() {
    use fandhe_auth_adapter_pg::PgRevocationStore;
    use fandhe_auth_core::db_contract::{AgentRegistrationId, PrincipalId};
    let (running, pool) = start().await;
    let store = PgTokenStore::new(pool.clone());
    let rev = PgRevocationStore::new(pool.clone());
    let points = [
        ReuseFault::AfterRevokeLineage,
        ReuseFault::AfterRevocationRecords,
        ReuseFault::AfterNotice,
        ReuseFault::AfterRegistrationRevoke,
        ReuseFault::AfterSiblingLineages,
        ReuseFault::AfterSiblingRecords,
        ReuseFault::AfterChangeRecord,
        ReuseFault::AfterRegistrationNotice,
        ReuseFault::BeforeCommit,
    ];
    for (p, at) in points.into_iter().enumerate() {
        let p = u8::try_from(p).expect("point");
        let reg = AgentRegistrationId::new(vec![0xA5, p, 1, 2]).expect("reg");
        let principal = PrincipalId::new(vec![0xA6, p, 1, 2]).expect("principal");
        rev.seed_agent_registration(&reg, &principal, b"client")
            .await
            .expect("agent");
        let (old, new) = (rand_secret(), rand_secret());
        rev.seed_agent_lineage(&reg, &new_refresh(0x50 + p, &old, 10_000), &client())
            .await
            .expect("lineage");
        // 同じ登録の別の系列。他の系列の段が空振りにならない。
        rev.seed_agent_lineage(
            &reg,
            &new_refresh(0x80 + p, &rand_secret(), 10_000),
            &client(),
        )
        .await
        .expect("sibling lineage");
        assert_eq!(
            store
                .rotate_refresh(both(rotation(&old, 0x60 + p, &new, 20_000, 100)))
                .await,
            ROTATED
        );
        let mk = || both(rotation(&old, 0x70 + p, &rand_secret(), 30_000, 200));
        let before = (snapshot(&pool).await, registration_snapshot(&pool).await);
        assert_eq!(
            store.rotate_refresh_reuse_interrupted(mk(), at).await,
            Err(StoreError::Unknown),
            "{at:?}: not interrupted"
        );
        let after = (snapshot(&pool).await, registration_snapshot(&pool).await);
        assert!(after == before, "{at:?}: rows changed");
        let revoked = |reg: &AgentRegistrationId| {
            let pool = pool.clone();
            let id = reg.as_bytes().to_vec();
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT revoked_at_ms IS NOT NULL FROM agent_registrations WHERE registration_id = $1",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("registration")
            }
        };
        assert!(
            !revoked(&reg).await,
            "{at:?}: registration revoked after rollback"
        );
        assert_eq!(
            store.rotate_refresh(mk()).await,
            Ok(RefreshRotationOutcome::ReuseDetected),
            "{at:?}: reuse not detected"
        );
        assert!(revoked(&reg).await, "{at:?}: registration not revoked");
        let done = (snapshot(&pool).await, registration_snapshot(&pool).await);
        // 登録の通知 1 件と系列ごとの通知 2 件（主・他の系列）、登録の変更記録が増える。
        assert_eq!(
            done.0.4.len(),
            before.0.4.len() + 2,
            "{at:?}: lineage notices"
        );
        assert_eq!(done.1.2, before.1.2 + 1, "{at:?}: registration notice");
        assert!(done.1.1 > before.1.1, "{at:?}: change record missing");
        let live = done.0.1.iter().filter(|l| l.1.is_none()).count();
        let live_before = before.0.1.iter().filter(|l| l.1.is_none()).count();
        assert_eq!(live + 2, live_before, "{at:?}: lineages not all revoked");
    }
    pool.close().await;
    running.stop().expect("stops");
}
