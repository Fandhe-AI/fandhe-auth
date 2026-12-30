//! セッションの値から 1 文で（セッション ID, 本人）を引く参照実装の確認（TASK-625 2/6。AUDB-59・AUDB-21）。
//! Docker が要るので `#[ignore]`。参照実装での合格で、組込み先の合格・`AUDB-59` の確定に数えない（ACPT-7）。
//! 往復の回数の実測は session_roundtrip_pg.rs（#874）、契約ケースの追加は #875。

mod common;

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, install_revocation_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionId, SessionRevocation, SessionStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn presented(v: &str) -> PresentedSession {
    PresentedSession::new(SecretString::new(v.to_owned())).expect("presented")
}

fn principal(tag: u8) -> PrincipalId {
    PrincipalId::new(vec![tag; 8]).expect("principal")
}

/// 以前の 2 文の経路: 未失効と絶対期限だけの有効判定 → 本人の引き当て。無操作の期限は見ない（準備の行では絶対期限が先に来る）。
async fn two_statement(pool: &PgPool, id: &SessionId, now: i64) -> Option<Vec<u8>> {
    let hash = common::sha256(id.expose());
    let row: Option<(i64,)> = sqlx::query_as(concat!(
        "SELECT row_id FROM auth_sessions ",
        "WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms"
    ))
    .bind(hash)
    .bind(now)
    .fetch_optional(pool)
    .await
    .expect("live");
    let (row_id,) = row?;
    sqlx::query_scalar("SELECT principal_id FROM session_principals WHERE session_row_id = $1")
        .bind(row_id)
        .fetch_optional(pool)
        .await
        .expect("principal")
}

async fn snapshot(pool: &PgPool) -> (Vec<(i64, i64, i64, i64, Option<i64>)>, i64) {
    let rows = sqlx::query_as(concat!(
        "SELECT created_at_ms, auth_time_ms, expires_at_ms, last_active_at_ms, revoked_at_ms ",
        "FROM auth_sessions ORDER BY row_id"
    ))
    .fetch_all(pool)
    .await
    .expect("rows");
    let n = sqlx::query_scalar("SELECT count(*) FROM session_change_records")
        .fetch_one(pool)
        .await
        .expect("records");
    (rows, n)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn authenticate_session_in_one_statement() {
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
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");
    let sessions = PgSessionStore::new(pool.clone());
    let seeds = PgRevocationStore::new(pool.clone());

    let (me, other) = (principal(1), principal(2));
    seeds.seed_principal(&me).await.expect("p");
    seeds.seed_principal(&other).await.expect("p");

    // 有効 / 別の本人 / 失効済み / 本人の行なし / 期限 1_000。
    let mut cases = Vec::new();
    for (tag, owner) in [
        ("live", Some(&me)),
        ("other", Some(&other)),
        ("revoked", Some(&me)),
        ("orphan", None),
    ] {
        let v = SecretString::new(common::rand_secret());
        let p = presented(v.expose());
        let id = sessions.session_id_for_presented(&p);
        sessions
            .seed_session(&id, 100, 90, 1_000)
            .await
            .expect("seed");
        if let Some(o) = owner {
            seeds.seed_session_principal(&id, o).await.expect("owner");
        }
        cases.push((tag, v, id));
    }
    let revoked = &cases[2].2;
    sessions
        .revoke_session(Recorded::new(
            SessionRevocation::new(revoked.clone(), 200),
            ChangeKind::Revocation,
        ))
        .await
        .expect("revoke");

    // (b) 既存の 2 文の経路と同じ結果（境界 999 / 1_000 を含む）。
    for (tag, v, id) in &cases {
        for now in [150, 999, 1_000, 1_001] {
            let got = sessions
                .authenticate_session(&presented(v.expose()), now)
                .await
                .expect(tag);
            let want = two_statement(&pool, id, now).await;
            let same = got.map(|a| a.principal().as_bytes().to_vec()) == want;
            assert!(same, "{tag} {now}");
        }
    }
    // 未知の値は None。
    let unknown = sessions
        .authenticate_session(&presented(&common::rand_secret()), 150)
        .await
        .expect("unknown");
    assert!(unknown.is_none());
    // 有効な行は本人つきで返り、失効後は None（AUDB-21）。
    let (_, v, id) = &cases[0];
    let a = sessions
        .authenticate_session(&presented(v.expose()), 150)
        .await
        .expect("auth")
        .expect("some");
    assert!(a.principal().as_bytes() == me.as_bytes());
    assert!(a.session().expose() == id.expose());

    // 読み取り専用: 行も記録も変えない。
    let before = snapshot(&pool).await;
    for now in [150, 999, 1_000] {
        let _ = sessions
            .authenticate_session(&presented(v.expose()), now)
            .await;
    }
    assert_eq!(snapshot(&pool).await, before);

    // 返した SessionId は他の操作で使える。失効後は None。
    assert_eq!(
        sessions
            .touch_session(a.session(), 300, touch_interval())
            .await,
        Ok(fandhe_auth_core::db_contract::SessionTouchOutcome::Recorded)
    );
    sessions
        .revoke_session(Recorded::new(
            SessionRevocation::new(a.session().clone(), 400),
            ChangeKind::Revocation,
        ))
        .await
        .expect("revoke");
    assert!(
        sessions
            .authenticate_session(&presented(v.expose()), 450)
            .await
            .expect("after revoke")
            .is_none()
    );

    // 平文（生・16 進）が DB に無い（SESS-2・AAUD-30）。
    for needle in [
        SecretString::new(v.expose().to_owned()),
        SecretString::new(id.expose().to_owned()),
    ] {
        let leaked: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM auth_sessions a ",
            "WHERE position(convert_to($1, 'UTF8') IN a.session_id_sha256) > 0 ",
            "OR position($1 IN a::text) > 0"
        ))
        .bind(needle.expose())
        .fetch_one(&pool)
        .await
        .expect("leak");
        assert_eq!(leaked, 0);
    }
    drop(running);
}

/// 時刻の差が小さいので、最小の間引きを渡す。
fn touch_interval() -> fandhe_auth_core::db_contract::SessionTouchInterval {
    let config = fandhe_auth_core::auth_config::AuthConfig::new()
        .with_session_touch_interval(std::time::Duration::from_millis(1));
    fandhe_auth_core::db_contract::SessionTouchInterval::from_config(&config).expect("interval")
}
