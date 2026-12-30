//! 回転と無操作の期限のうち、共通の契約ケースが見ない範囲を PostgreSQL 参照実装で確かめる（TASK-224 4/8。SESS-19・AUDB-2・AUDB-33）。
//! 拒否が記録と通知の行を変えないこと、期限切れの後の再利用が失効・記録・通知を書くこと（`AUDB-18`）、期限の和が `bigint` の上限の近くでも誤りにならないこと、同じセッションの別の系列の同時の回転がデッドロックしないことを見る。
//! Docker が要るので `#[ignore]`。参照実装の合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, PgTokenStore, install_token_schema,
};
use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, ChangeKind, NewRefresh, PresentedRefresh, PresentedSession, PrincipalId,
    Recorded, RefreshJti, RefreshRotation, RefreshRotationOutcome, Rejection, SessionId,
    SessionLineageId, SessionRecord, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionValueHash, StoreError, TokenStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::time::Duration;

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

fn touch_interval() -> SessionTouchInterval {
    SessionTouchInterval::from_config(&AuthConfig::new()).expect("default interval")
}

/// 値を実行時に作って、無操作の期限 1 時間の行を契約の操作で置く。
async fn insert_presented(sessions: &PgSessionStore, n: u8) -> (PresentedSession, SessionId) {
    let value = PresentedSession::new(SecretString::new(random_value())).expect("presented");
    // SECR-16: expose はハッシュ化の直前だけ。
    let digest = ring::digest::digest(&ring::digest::SHA256, value.secret().expose().as_bytes());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(digest.as_ref());
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![0x4F, n]).expect("lineage"),
        PrincipalId::new(vec![0x4F, n]).expect("principal"),
        SessionValueHash::new(hash),
        CREATED,
        EXPIRES,
        Duration::from_millis(HOUR_MS.unsigned_abs()),
        CREATED,
    )
    .expect("record");
    sessions
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .expect("insert");
    let found = sessions
        .authenticate_session(&value, CREATED)
        .await
        .expect("authenticate")
        .expect("found");
    let id = found.session().clone();
    let scope = SessionScopeAssignment::standard(id.clone(), CREATED);
    sessions
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("scope");
    (value, id)
}

async fn set_last_active(pool: &PgPool, lineage: &Refresh, last_active: i64) {
    let done = sqlx::query(
        "UPDATE auth_sessions s SET last_active_at_ms = $1 FROM refresh_lineage_owners o, refresh_tokens t \
        WHERE o.session_row_id = s.row_id AND t.lineage_id = o.lineage_id AND t.jti = $2",
    )
    .bind(last_active)
    .bind(lineage.jti.clone())
    .execute(pool)
    .await
    .expect("update");
    assert_eq!(done.rows_affected(), 1);
}

/// 系列の持ち主の行の、無操作の期限の長さと最後の操作の時刻を置き直す。
async fn set_idle(pool: &PgPool, lineage: &Refresh, idle_ms: i64, last_active: i64) {
    let done = sqlx::query(
        "UPDATE auth_sessions s SET idle_timeout_ms = $1 FROM refresh_lineage_owners o, refresh_tokens t \
        WHERE o.session_row_id = s.row_id AND t.lineage_id = o.lineage_id AND t.jti = $2",
    )
    .bind(idle_ms)
    .bind(lineage.jti.clone())
    .execute(pool)
    .await
    .expect("update");
    assert_eq!(done.rows_affected(), 1);
    set_last_active(pool, lineage, last_active).await;
}

/// (記録, 通知, 失効した系列, 消費済み, refresh の行, 最後の操作の時刻の合計)。
async fn state(pool: &PgPool) -> (i64, i64, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM refresh_change_records), \
        (SELECT count(*) FROM outbox_notices), \
        (SELECT count(*) FROM refresh_lineages WHERE revoked_at_ms IS NOT NULL), \
        (SELECT count(*) FROM refresh_tokens WHERE consumed_at_ms IS NOT NULL), \
        (SELECT count(*) FROM refresh_tokens), \
        (SELECT (COALESCE(sum(last_active_at_ms::numeric), 0) % 1000000000000000)::bigint FROM auth_sessions)",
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

    // 切れた後に発行先が消費済みの値を出すと、再利用として系列の失効・記録・通知を書く（時刻は進めない）。
    let replay = Refresh::new(1, 2);
    let idle_at = CREATED + HOUR_MS - 1 + HOUR_MS;
    assert_eq!(
        store.rotate_refresh(rotation(&d0, &replay, idle_at)).await,
        Ok(RefreshRotationOutcome::ReuseDetected)
    );
    let reused = state(&pool).await;
    // 記録は系列の 2 つの jti の失効。通知 1 件、失効した系列 1 本。
    assert_eq!(
        (
            reused.0 - after.0,
            reused.1 - after.1,
            reused.2 - after.2,
            reused.3,
            reused.4,
            reused.5
        ),
        (2, 1, 1, after.3, after.4, after.5)
    );

    // 期限の和が `bigint` に収まらない行。照会・延長・回転は誤りにならず拒否し、消費済みの値の再利用の検知は残る。
    let sessions = PgSessionStore::new(pool.clone());
    let (value, huge) = insert_presented(&sessions, 4).await;
    let (h0, h1) = (Refresh::new(4, 0), Refresh::new(4, 1));
    PgRevocationStore::new(pool.clone())
        .seed_session_lineage(&huge, &h0.issue(), &client())
        .await
        .expect("lineage");
    assert_eq!(
        store.rotate_refresh(rotation(&h0, &h1, CREATED + 1)).await,
        Ok(RefreshRotationOutcome::Rotated)
    );
    for (last_active, accepted) in [(i64::MAX - HOUR_MS, true), (i64::MAX - HOUR_MS + 1, false)] {
        set_last_active(&pool, &h0, last_active).await;
        let found = sessions.authenticate_session(&value, CREATED + 2).await;
        assert_eq!(found.expect("no db error").is_some(), accepted);
        let touched = sessions
            .touch_session(&huge, CREATED + 2, touch_interval())
            .await;
        assert_eq!(touched.is_ok(), accepted, "{touched:?}");
        if !accepted {
            assert_eq!(touched, Err(StoreError::Rejected(Rejection::Expired)));
            let before = state(&pool).await;
            let h2 = Refresh::new(4, 2);
            assert_eq!(
                store.rotate_refresh(rotation(&h1, &h2, CREATED + 2)).await,
                Err(StoreError::Rejected(Rejection::Expired))
            );
            assert_eq!(state(&pool).await, before);
            assert_eq!(
                store.rotate_refresh(rotation(&h0, &h2, CREATED + 2)).await,
                Ok(RefreshRotationOutcome::ReuseDetected)
            );
        }
    }

    // 期限の和は表せ、延長の間引きの間隔との和だけを表せない行。延長は成功にせず、何も書かない。
    let (value, edge) = insert_presented(&sessions, 5).await;
    let e0 = Refresh::new(5, 0);
    PgRevocationStore::new(pool.clone())
        .seed_session_lineage(&edge, &e0.issue(), &client())
        .await
        .expect("lineage");
    set_idle(&pool, &e0, 30_000, i64::MAX - 45_000).await;
    let found = sessions.authenticate_session(&value, CREATED + 2).await;
    assert!(found.expect("no db error").is_some());
    let before = state(&pool).await;
    assert_eq!(
        sessions
            .touch_session(&edge, CREATED + 2, touch_interval())
            .await,
        Err(StoreError::Rejected(Rejection::Expired))
    );
    assert_eq!(state(&pool).await, before);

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
