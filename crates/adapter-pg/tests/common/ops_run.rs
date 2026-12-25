//! 鍵の更新・復元・再起動・障害・監査を 1 つの DB に順に流し、使った秘密値を登録簿へ集める駆動部
//! （TASK-510 2/8。SECR-6・SECR-24。試験専用）。
//!
//! 値は使う前に登録し、各段の最後に DB のハッシュや行で操作が起きたことを確かめる。SQL は固定の文字列と
//! バインドだけで、`DROP DATABASE` はハーネスの使い捨ての DB にだけ流す。失敗の文言は固定の語だけ（SECR-23）。
//! 参照実装・〔仮想〕の結果で、確定に数えない（ACPT-7・CG-2）。

use std::time::{Duration, Instant, SystemTime};

use super::issuance_stop::{
    Route, pause, prepare, route_secrets, run_op, spawn_child, wait_backends_gone,
};
use super::issuance_stop_run::StopSignal;
use super::ops_registry::{OpsCollector, OpsRun, OpsStage};
use super::storage_dump::run_all;
use super::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    PgAuditStore, PgSigningKeyStore, install_audit_schema, install_signing_key_schema,
};
use fandhe_auth_core::db_contract::{
    AuditKind, AuditStore, NewAuditEntry, NewSigningKey, SigningKeyId, SigningKeyStore,
};
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_it_harness::fault::{DbFaultProxy, FaultTimeline};
use fandhe_auth_it_harness::scan_registry::RegistryKind;
use fandhe_auth_it_harness::{DatabaseEndpoint, EndpointHandle};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{Connection, PgConnection, PgPool};

const WAIT: Duration = Duration::from_secs(30);
/// 遮断中の呼び出しが諦めるまで（試験の値）。
const FAULT_ACQUIRE: Duration = Duration::from_secs(2);
const KEY_GENERATIONS: usize = 3;

fn options(ep: &DatabaseEndpoint, dbname: &str) -> PgConnectOptions {
    PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
}

pub async fn connect(ep: &DatabaseEndpoint) -> PgPool {
    PgPoolOptions::new()
        .max_connections(8)
        .connect_with(options(ep, &ep.dbname))
        .await
        .expect("connect")
}

/// 値を作った時点で登録してから、seed を返す。
fn new_seed(c: &mut OpsCollector, stage: OpsStage, route: Route) -> SecretString {
    let seed = SecretString::new(rand_secret());
    for (kind, value) in route_secrets(route, seed.expose()) {
        c.record(stage, kind, &value);
    }
    seed
}

async fn issue(c: &mut OpsCollector, pool: &PgPool, stage: OpsStage, route: Route) -> SecretString {
    let seed = new_seed(c, stage, route);
    prepare(pool, route, seed.expose()).await;
    assert!(run_op(pool, route, seed.expose()).await, "issuance failed");
    seed
}

/// `route` と `seed` の秘密値のうち、DB にハッシュがあるものの数と、全体の数。
async fn stored(pool: &PgPool, route: Route, seed: &SecretString) -> (usize, usize) {
    let secrets = route_secrets(route, seed.expose());
    let mut found = 0;
    for (kind, value) in &secrets {
        let sql = match kind {
            RegistryKind::SessionValue => {
                "SELECT EXISTS (SELECT 1 FROM auth_sessions WHERE session_id_sha256 = $1)"
            }
            RegistryKind::AuthorizationCode => {
                "SELECT EXISTS (SELECT 1 FROM auth_codes WHERE code_sha256 = $1)"
            }
            RegistryKind::RefreshToken => concat!(
                "SELECT EXISTS (SELECT 1 FROM refresh_tokens WHERE refresh_sha256 = $1) ",
                "OR EXISTS (SELECT 1 FROM auth_code_issued_tokens WHERE refresh_sha256 = $1)",
            ),
            _ => panic!("unexpected kind"),
        };
        let hit: bool = sqlx::query_scalar(sql)
            .bind(sha256(value.expose()))
            .fetch_one(pool)
            .await
            .expect("stored");
        found += usize::from(hit);
    }
    (found, secrets.len())
}

async fn assert_stored(pool: &PgPool, route: Route, seed: &SecretString) {
    let (found, all) = stored(pool, route, seed).await;
    assert!(found == all, "issued value is not stored");
}

async fn switch_key(pool: &PgPool, kid: &str, now_ms: i64) {
    let kid = SigningKeyId::new(kid.to_owned()).expect("kid");
    PgSigningKeyStore::new(pool.clone())
        .switch_active_signing_key(&NewSigningKey::new(kid, SigningAlg::Es256), now_ms)
        .await
        .expect("switch key");
}

async fn key_count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("key count")
}

async fn key_update(c: &mut OpsCollector, pool: &PgPool) {
    let stage = OpsStage::KeyUpdate;
    let mut seeds = Vec::new();
    for n in 1..=KEY_GENERATIONS {
        c.issue_signing_key(stage);
        switch_key(pool, &format!("ops-kid-{n}"), n as i64 * 1_000).await;
        seeds.push(issue(c, pool, stage, Route::Exchange).await);
    }
    for _ in 0..2 {
        c.issue_kek(stage);
        for kind in [
            RegistryKind::ClientSecret,
            RegistryKind::HmacKey,
            RegistryKind::ServiceSharedValue,
        ] {
            let _ = c.issue_stand_in(stage, kind);
        }
        c.issue_client_key(stage);
    }
    let active: String = sqlx::query_scalar("SELECT kid FROM signing_keys WHERE state = 'active'")
        .fetch_one(pool)
        .await
        .expect("active key");
    assert!(active == format!("ops-kid-{KEY_GENERATIONS}"), "active key");
    let retired = key_count(
        pool,
        "SELECT count(*) FROM signing_keys WHERE state = 'retired'",
    )
    .await;
    assert!(retired == KEY_GENERATIONS as i64 - 1, "retired keys");
    for seed in &seeds {
        assert_stored(pool, Route::Exchange, seed).await;
    }
}

/// 他の DB へつなぎ、認証 DB への接続が無くなるまで待った専用の接続。
async fn admin(ep: &DatabaseEndpoint) -> PgConnection {
    // 以下と写しの SQL は DB 名を固定で書くので、接続先が違えば操作の前に止める。
    assert!(ep.dbname == "postgres", "unexpected database name");
    let mut conn = PgConnection::connect_with(&options(ep, "template1"))
        .await
        .expect("admin connect");
    let start = Instant::now();
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = 'postgres' AND backend_type = 'client backend'",
        )
        .fetch_one(&mut conn)
        .await
        .expect("session count");
        if n == 0 {
            return conn;
        }
        assert!(start.elapsed() < WAIT, "sessions remain");
        pause(10).await;
    }
}

async fn run_admin(conn: &mut PgConnection, sql: &'static str) {
    sqlx::query(sql).execute(conn).await.expect("admin sql");
}

// TODO(TASK-510): DB の写しは復元の代用。#1399 のバックアップ・リストアの手順ができたら差し替える。
/// 今の認証 DB の写しを作る。呼び出し元はプールを閉じておく。
async fn take_snapshot(ep: &DatabaseEndpoint) {
    let mut conn = admin(ep).await;
    run_admin(&mut conn, "CREATE DATABASE ops_snapshot TEMPLATE postgres").await;
    conn.close().await.expect("admin close");
}

/// 認証 DB を捨てて写しに差し替える。呼び出し元はプールを閉じておく。
async fn rewind_to_snapshot(ep: &DatabaseEndpoint) {
    let mut conn = admin(ep).await;
    run_admin(&mut conn, "DROP DATABASE postgres WITH (FORCE)").await;
    run_admin(&mut conn, "ALTER DATABASE ops_snapshot RENAME TO postgres").await;
    conn.close().await.expect("admin close");
}

/// 復元を挟むのでプールを受け取り、つなぎ直したプールを返す。
async fn restore(c: &mut OpsCollector, pool: PgPool, ep: &DatabaseEndpoint) -> PgPool {
    let stage = OpsStage::Restore;
    let kept = issue(c, &pool, stage, Route::Rotate).await;
    pool.close().await;
    take_snapshot(ep).await;

    let pool = connect(ep).await;
    let lost = issue(c, &pool, stage, Route::Rotate).await;
    assert_stored(&pool, Route::Rotate, &lost).await;
    pool.close().await;
    rewind_to_snapshot(ep).await;

    let pool = connect(ep).await;
    assert_stored(&pool, Route::Rotate, &kept).await;
    assert!(
        stored(&pool, Route::Rotate, &lost).await.0 == 0,
        "database was not rewound"
    );
    c.issue_signing_key(stage);
    switch_key(&pool, "ops-kid-restored", 10_000).await;
    let resumed = issue(c, &pool, stage, Route::Rotate).await;
    assert_stored(&pool, Route::Rotate, &resumed).await;
    pool
}

/// 子で発行し、`signal` があれば返った後に送り、無ければ正常に終わらせる。
async fn issue_in_child(
    c: &mut OpsCollector,
    pool: &PgPool,
    ep: &DatabaseEndpoint,
    child_name: &str,
    signal: Option<StopSignal>,
) {
    let seed = new_seed(c, OpsStage::Restart, Route::Exchange);
    prepare(pool, Route::Exchange, seed.expose()).await;
    let mut child = spawn_child(child_name, ep, Route::Exchange, &seed);
    assert!(
        child.wait_outcome(WAIT).await == Some(true),
        "child did not issue"
    );
    let expected = match signal {
        Some(signal) => {
            let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
            signal.send(&mut child.handle, &mut tl);
            (Some(signal.expected_signal()), None)
        }
        None => {
            child.close_stdin();
            (None, Some(0))
        }
    };
    let exit = child.handle.wait_exit(WAIT).expect("child exits");
    assert!((exit.signal, exit.code) == expected, "child exit");
    child.close_stdin();
    child.join_reader();
    assert!(wait_backends_gone(pool, WAIT).await, "backend remains");
    assert_stored(pool, Route::Exchange, &seed).await;
}

async fn restart(c: &mut OpsCollector, pool: &PgPool, ep: &DatabaseEndpoint, child_name: &str) {
    for signal in [StopSignal::Term, StopSignal::Kill] {
        issue_in_child(c, pool, ep, child_name, Some(signal)).await;
        issue_in_child(c, pool, ep, child_name, None).await;
    }
}

async fn fault(c: &mut OpsCollector, pool: &PgPool, handle: EndpointHandle) {
    let mut proxy = DbFaultProxy::start_for(handle).expect("proxy starts");
    let proxied = proxy.proxied_endpoint().expect("proxied endpoint");
    let through = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(FAULT_ACQUIRE)
        .connect_with(options(&proxied, &proxied.dbname))
        .await
        .expect("connect through proxy");
    let seed = new_seed(c, OpsStage::Fault, Route::Exchange);
    prepare(pool, Route::Exchange, seed.expose()).await;

    let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
    proxy.block(&mut tl).expect("block");
    assert!(
        !run_op(&through, Route::Exchange, seed.expose()).await,
        "issuance passed a blocked database"
    );
    let (found, all) = stored(pool, Route::Exchange, &seed).await;
    assert!(found == all - 1, "blocked issuance left a token");
    proxy.release_block(&mut tl).expect("release");
    assert!(
        run_op(&through, Route::Exchange, seed.expose()).await,
        "issuance after release"
    );
    assert_stored(pool, Route::Exchange, &seed).await;
    through.close().await;
    proxy.stop();
}

async fn audit_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_entries")
        .fetch_one(pool)
        .await
        .expect("audit count")
}

async fn audit(c: &mut OpsCollector, pool: &PgPool) {
    let before = audit_count(pool).await;
    let seed = issue(c, pool, OpsStage::Audit, Route::Rotate).await;
    let kind = AuditKind::new("ops_probe").expect("kind");
    PgAuditStore::new(pool.clone())
        .append_audit_entry(&NewAuditEntry::new(kind, 20_000))
        .await
        .expect("append audit");
    assert!(audit_count(pool).await == before + 1, "audit entry");
    assert_stored(pool, Route::Rotate, &seed).await;
}

/// 起動済みのハーネスの DB に、発行・消費・失効の流れと 5 段を順に流す。接続は閉じて返る。
pub async fn run_operations(handle: EndpointHandle, child_name: &str) -> OpsRun {
    let ep = handle.get().expect("endpoint");
    let pool = connect(&ep).await;
    let mut c = OpsCollector::new(run_all(&pool).await.registry);
    c.record(OpsStage::Setup, RegistryKind::DbPassword, &ep.password);
    install_signing_key_schema(&pool)
        .await
        .expect("signing key schema");
    install_audit_schema(&pool).await.expect("audit schema");

    key_update(&mut c, &pool).await;
    let pool = restore(&mut c, pool, &ep).await;
    restart(&mut c, &pool, &ep, child_name).await;
    fault(&mut c, &pool, handle).await;
    audit(&mut c, &pool).await;
    pool.close().await;
    c.finish().expect("every stage has values")
}
