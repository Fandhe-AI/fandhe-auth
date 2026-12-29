//! 回転と無操作の期限のうち、共通の契約ケースが見ない範囲を PostgreSQL 参照実装で確かめる（TASK-224 4/8。SESS-19・AUDB-2・AUDB-33）。
//! 拒否が記録と通知の行を変えないことと、同じセッションの別の系列の同時の回転がデッドロックしないことを見る。
//! Docker が要るので `#[ignore]`。参照実装の合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, PgTokenStore, install_token_schema,
};
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, ChangeKind, NewRefresh, PresentedRefresh, Recorded, RefreshJti,
    RefreshRotation, RefreshRotationOutcome, Rejection, SessionId, SessionScopeAssignment,
    SessionStore, StoreError, TokenStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::hash::{BuildHasher, Hasher, RandomState};

const CREATED: i64 = 1_000_000;
const HOUR_MS: i64 = 60 * 60 * 1_000;
const EXPIRES: i64 = CREATED + 24 * HOUR_MS;
const CHAIN: u32 = 100;

/// 実行時に作る値（SECR-26・SECR-27）。暗号用の乱数ではない（試験専用）。
fn random_value() -> String {
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

struct Refresh {
    plain: SecretString,
    jti: Vec<u8>,
}

impl Refresh {
    fn new(lineage: u8, n: u32) -> Self {
        let mut jti = vec![0xFB, lineage];
        jti.extend_from_slice(&n.to_be_bytes());
        Self {
            plain: SecretString::new(random_value()),
            jti,
        }
    }

    fn issue(&self) -> NewRefresh {
        NewRefresh::new(
            RefreshJti::new(self.jti.clone()).expect("jti"),
            SecretString::new(self.plain.expose().to_owned()),
            EXPIRES,
        )
        .expect("new refresh")
    }
}

fn client() -> AuthCodeClientId {
    AuthCodeClientId::new(b"idle-pg-client".to_vec()).expect("client")
}

fn rotation(from: &Refresh, to: &Refresh, now_ms: i64) -> Recorded<RefreshRotation> {
    let presented = PresentedRefresh::new(SecretString::new(from.plain.expose().to_owned()))
        .expect("presented");
    let rotation = RefreshRotation::new(presented, client(), to.issue(), now_ms).expect("rotation");
    Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

/// 無操作の期限 1 時間のセッションを置き、`lineages` の最初の refresh をそれぞれ結ぶ。
async fn place(pool: &PgPool, id: &SessionId, lineages: &[&Refresh]) {
    let sessions = PgSessionStore::new(pool.clone());
    sessions
        .seed_session(id, CREATED, CREATED, EXPIRES)
        .await
        .expect("session");
    let scope = SessionScopeAssignment::standard(id.clone(), CREATED);
    sessions
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("scope");
    let revocation = PgRevocationStore::new(pool.clone());
    for first in lineages {
        revocation
            .seed_session_lineage(id, &first.issue(), &client())
            .await
            .expect("lineage");
    }
}

/// (記録, 通知, 失効した系列, 消費済み, refresh の行, 最後の操作の時刻の合計)。
async fn state(pool: &PgPool) -> (i64, i64, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM refresh_change_records), \
        (SELECT count(*) FROM outbox_notices), \
        (SELECT count(*) FROM refresh_lineages WHERE revoked_at_ms IS NOT NULL), \
        (SELECT count(*) FROM refresh_tokens WHERE consumed_at_ms IS NOT NULL), \
        (SELECT count(*) FROM refresh_tokens), \
        (SELECT COALESCE(sum(last_active_at_ms), 0)::bigint FROM auth_sessions)",
    )
    .fetch_one(pool)
    .await
    .expect("state")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn idle_rejection_writes_nothing_and_shared_session_rotations_do_not_deadlock() {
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
    install_token_schema(&pool).await.expect("schema");
    let store = PgTokenStore::new(pool.clone());

    // 期限ちょうどの拒否は、どの行も変えない。
    let dead = SessionId::new(random_value()).expect("session id");
    let (d0, d1) = (Refresh::new(1, 0), Refresh::new(1, 1));
    place(&pool, &dead, &[&d0]).await;
    let before = state(&pool).await;
    assert_eq!(
        store
            .rotate_refresh(rotation(&d0, &d1, CREATED + HOUR_MS))
            .await,
        Err(StoreError::Rejected(Rejection::Expired))
    );
    assert_eq!(state(&pool).await, before);
    // 陽性対照: 1 ms 前は成立し、発行の記録と時刻が進む。
    assert_eq!(
        store
            .rotate_refresh(rotation(&d0, &d1, CREATED + HOUR_MS - 1))
            .await,
        Ok(RefreshRotationOutcome::Rotated)
    );
    let after = state(&pool).await;
    assert_eq!(
        (after.0 - before.0, after.1 - before.1, after.5 - before.5),
        (1, 0, HOUR_MS - 1)
    );

    // 同じセッションの 2 つの系列を同時に回転する。共有ロックからの格上げがあると 40P01 になる。
    let shared = SessionId::new(random_value()).expect("session id");
    let mut left = Refresh::new(2, 0);
    let mut right = Refresh::new(3, 0);
    place(&pool, &shared, &[&left, &right]).await;
    for n in 1..=CHAIN {
        let (l, r) = (Refresh::new(2, n), Refresh::new(3, n));
        let now = CREATED + i64::from(n);
        let (a, b) = tokio::join!(
            store.rotate_refresh(rotation(&left, &l, now)),
            store.rotate_refresh(rotation(&right, &r, now)),
        );
        assert_eq!(a, Ok(RefreshRotationOutcome::Rotated), "trial {n}");
        assert_eq!(b, Ok(RefreshRotationOutcome::Rotated), "trial {n}");
        left = l;
        right = r;
    }

    pool.close().await;
    running.stop().expect("stops");
}
