//! 監査の追記の契約ケースを PostgreSQL 参照実装に流す（TASK-611 3/4。AUDB-50）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・AUDB-50 の確定に数えない（ACPT-7）。

use std::future::Future;
use std::net::IpAddr;

use fandhe_auth_adapter_pg::{PgAuditStore, install_audit_schema};
use fandhe_auth_core::db_contract::{
    AuditActor, AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditConfirmation,
    AuditConfirmationId, AuditConfirmationMethod, AuditIssuance, AuditKind,
    AuditSectorAuthnEventId, AuditSid, AuditSource, AuditStore, AuditTarget, CredentialId,
    DeviceRequestId, NewAuditEntry, PrincipalId, SigningKeyId, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    audit::{AuditReadBack, AuditTamperOutcome, AuditTamperProbe, ReadBackAuditEntry},
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow, PgSslMode};
use sqlx::{PgPool, Row};

/// 孤児規則のための包み。追記は契約の操作へ、読み返しは参照実装の固有の SQL へ。
struct Store(PgAuditStore, PgPool);

impl AuditStore for Store {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.append_audit_entry(entry)
    }
}

fn ip(s: Option<String>) -> Result<Option<IpAddr>, StoreError> {
    s.map(|v| v.parse().map_err(|_| StoreError::Unknown))
        .transpose()
}

fn to_entry(r: &PgRow) -> Result<ReadBackAuditEntry, StoreError> {
    let u = |_| StoreError::Unknown;
    let kind: String = r.try_get("kind").map_err(u)?;
    let at_ms: i64 = r.try_get("at_ms").map_err(u)?;
    let mut e = ReadBackAuditEntry::new(kind, at_ms);
    let actor_kind: Option<String> = r.try_get("actor_kind").map_err(u)?;
    let actor_id: Option<Vec<u8>> = r.try_get("actor_id").map_err(u)?;
    match (actor_kind.as_deref(), actor_id) {
        (None, None) => {}
        (Some("principal"), Some(id)) => {
            let p = PrincipalId::new(id).ok_or(StoreError::Unknown)?;
            e = e.with_actor(AuditActor::Principal(p));
        }
        _ => return Err(StoreError::Unknown),
    }
    let tk: Option<String> = r.try_get("target_kind").map_err(u)?;
    let tid: Option<Vec<u8>> = r.try_get("target_id").map_err(u)?;
    match (tk.as_deref(), tid) {
        (None, None) => {}
        (Some(k), Some(id)) => {
            let t = match k {
                "principal" => {
                    AuditTarget::Principal(PrincipalId::new(id).ok_or(StoreError::Unknown)?)
                }
                "credential" => {
                    AuditTarget::Credential(CredentialId::new(id).ok_or(StoreError::Unknown)?)
                }
                "signing_key" => {
                    let s = String::from_utf8(id).map_err(|_| StoreError::Unknown)?;
                    AuditTarget::SigningKey(SigningKeyId::new(s).ok_or(StoreError::Unknown)?)
                }
                "device_request" => {
                    AuditTarget::DeviceRequest(DeviceRequestId::new(id).ok_or(StoreError::Unknown)?)
                }
                _ => return Err(StoreError::Unknown),
            };
            e = e.with_target(t);
        }
        _ => return Err(StoreError::Unknown),
    }
    let detail: Option<String> = r.try_get("detail").map_err(u)?;
    if let Some(d) = detail {
        e = e.with_detail(d);
    }
    let peer = ip(r.try_get("peer").map_err(u)?)?;
    let client = ip(r.try_get("client").map_err(u)?)?;
    match (peer, client) {
        (None, None) => {}
        (Some(p), c) => e = e.with_source(AuditSource::new(p, c)),
        (None, Some(_)) => return Err(StoreError::Unknown),
    }
    let ic: Option<Vec<u8>> = r.try_get("issuance_client").map_err(u)?;
    let is: Option<Vec<u8>> = r.try_get("issuance_sid").map_err(u)?;
    let ie: Option<Vec<u8>> = r.try_get("issuance_auth_event_internal").map_err(u)?;
    let ix: Option<Vec<u8>> = r.try_get("issuance_auth_event_sector").map_err(u)?;
    match (ic, is, ie, ix) {
        (None, None, None, None) => {}
        (Some(c), Some(s), Some(v), Some(x)) => {
            e = e.with_issuance(AuditIssuance::new(
                AuditClientId::new(c).ok_or(StoreError::Unknown)?,
                AuditSid::new(s).ok_or(StoreError::Unknown)?,
                AuditAuthnEventPair::new(
                    AuditAuthnEventId::new(v).ok_or(StoreError::Unknown)?,
                    AuditSectorAuthnEventId::new(x).ok_or(StoreError::Unknown)?,
                ),
            ));
        }
        _ => return Err(StoreError::Unknown),
    }
    let cc: Option<bool> = r.try_get("confirmation_confirmed").map_err(u)?;
    let cm: Option<String> = r.try_get("confirmation_method").map_err(u)?;
    let ci: Option<String> = r.try_get("confirmation_id").map_err(u)?;
    match (cc, cm, ci) {
        (None, None, None) => {}
        (Some(c), Some(m), Some(i)) => {
            let m = match m.as_str() {
                "in_person" => AuditConfirmationMethod::InPerson,
                "phone" => AuditConfirmationMethod::Phone,
                "video_call" => AuditConfirmationMethod::VideoCall,
                _ => return Err(StoreError::Unknown),
            };
            e = e.with_confirmation(AuditConfirmation::new(
                c,
                m,
                AuditConfirmationId::new(&i).ok_or(StoreError::Unknown)?,
            ));
        }
        _ => return Err(StoreError::Unknown),
    }
    Ok(e)
}

impl AuditReadBack for Store {
    fn read_back_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send {
        let pool = self.1.clone();
        async move {
            let rows = sqlx::query(concat!(
                "SELECT kind, actor_kind, actor_id, target_kind, target_id, detail, ",
                "host(source_peer) AS peer, host(source_client) AS client, ",
                "issuance_client, issuance_sid, issuance_auth_event_internal, issuance_auth_event_sector, ",
                "confirmation_confirmed, confirmation_method, confirmation_id, at_ms ",
                "FROM audit_entries WHERE kind = $1 ORDER BY id",
            ))
            .bind(kind.as_str())
            .fetch_all(&pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
            rows.iter().map(to_entry).collect()
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audit_append_cases_pass_on_the_reference_implementation() {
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
    install_audit_schema(&pool).await.expect("schema");
    // 前の試験の行を持ち込まない。
    sqlx::query("TRUNCATE audit_entries")
        .execute(&pool)
        .await
        .expect("truncate");

    let report = run_cases(
        "adapter-pg",
        || Store(PgAuditStore::new(pool.clone()), pool.clone()),
        &contract::audit::append_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0), "{report:?}");

    // 読み返しに頼らない確認: 省いた欄の列は空文字・0 でなく NULL。
    // 種別は契約側の欠けた欄のケースから取り、直書きの二重管理を避ける。
    let missing = contract::audit::missing_entries();
    let nulls: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM audit_entries WHERE kind = $1 AND at_ms = 0 ",
        "AND actor_kind IS NULL AND actor_id IS NULL AND target_kind IS NULL ",
        "AND target_id IS NULL AND detail IS NULL AND source_peer IS NULL ",
        "AND source_client IS NULL AND issuance_client IS NULL ",
        "AND issuance_sid IS NULL AND issuance_auth_event_internal IS NULL ",
        "AND issuance_auth_event_sector IS NULL AND confirmation_confirmed IS NULL ",
        "AND confirmation_method IS NULL AND confirmation_id IS NULL",
    ))
    .bind(missing[0].kind().as_str())
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(nulls, 1);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audit_sector_kinds_case_passes_on_the_reference_implementation() {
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
    install_audit_schema(&pool).await.expect("schema");
    sqlx::query("TRUNCATE audit_entries")
        .execute(&pool)
        .await
        .expect("truncate");

    let report = run_cases(
        "adapter-pg",
        || Store(PgAuditStore::new(pool.clone()), pool.clone()),
        &contract::audit::sector_kinds_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0), "{report:?}");

    // 読み返しに頼らない確認（AAUD-4）: 2 列とも非 NULL が 12 件、同じ値の組が 0 件、
    // sector ごとの値の種類が 4（共有の値が潰れず、別の値も混ざらない）。
    let kind = contract::audit::sector_kinds_entries()[0].kind();
    let (both, same, distinct): (i64, i64, i64) = sqlx::query_as(concat!(
        "SELECT count(*) FILTER (WHERE issuance_auth_event_internal IS NOT NULL ",
        "AND issuance_auth_event_sector IS NOT NULL), ",
        "count(*) FILTER (WHERE issuance_auth_event_internal = issuance_auth_event_sector), ",
        "count(DISTINCT issuance_auth_event_sector) ",
        "FROM audit_entries WHERE kind = $1",
    ))
    .bind(kind.as_str())
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!((both, same, distinct), (12, 0, 4));

    pool.close().await;
    running.stop().expect("stops");
}

/// アプリのロール（`NOLOGIN`。資格情報は作らない。SECR-6）を試験の中だけで作る。
const CREATE_APP_ROLE: &str = "CREATE ROLE adb_audit_app NOLOGIN";
const GRANT_APP_ROLE: &str = "GRANT INSERT, SELECT ON audit_entries TO adb_audit_app";
/// M22-1 相当（更新・削除の権限まで広い）。
const CREATE_WIDE_ROLE: &str = "CREATE ROLE adb_audit_app_wide NOLOGIN";
const GRANT_WIDE_ROLE: &str =
    "GRANT INSERT, SELECT, UPDATE, DELETE ON audit_entries TO adb_audit_app_wide";
/// 権限の欠け（insufficient_privilege）。
const DENIED: &str = "42501";

/// 追記は `app` の接続、読み返しは管理の接続、更新・削除の試行は `app` の接続で行う。
struct AppOnly {
    store: PgAuditStore,
    app: PgPool,
    admin: PgPool,
}

impl AuditStore for AppOnly {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.store.append_audit_entry(entry)
    }
}

impl AuditReadBack for AppOnly {
    fn read_back_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send {
        let store = Store(PgAuditStore::new(self.admin.clone()), self.admin.clone());
        async move { store.read_back_audit_entries(kind).await }
    }
}

fn outcome(r: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> AuditTamperOutcome {
    match r {
        Ok(r) => AuditTamperOutcome::Applied {
            rows: r.rows_affected(),
        },
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some(DENIED) => {
            AuditTamperOutcome::Denied
        }
        Err(_) => AuditTamperOutcome::Failed,
    }
}

impl AuditTamperProbe for AppOnly {
    fn try_update_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = AuditTamperOutcome> + Send {
        let pool = self.app.clone();
        async move {
            outcome(
                sqlx::query("UPDATE audit_entries SET detail = $1 WHERE kind = $2")
                    .bind("tampered")
                    .bind(kind.as_str())
                    .execute(&pool)
                    .await,
            )
        }
    }

    fn try_delete_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = AuditTamperOutcome> + Send {
        let pool = self.app.clone();
        async move {
            outcome(
                sqlx::query("DELETE FROM audit_entries WHERE kind = $1")
                    .bind(kind.as_str())
                    .execute(&pool)
                    .await,
            )
        }
    }
}

/// 各接続で `set_role`（定数の `SET ROLE ...`）を流す pool。
async fn pool_as(opts: &PgConnectOptions, set_role: &'static str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _| {
            Box::pin(async move {
                sqlx::query(set_role).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(opts.clone())
        .await
        .expect("connect as role")
}

async fn run_append_only(admin: &PgPool, app: &PgPool) -> (usize, usize) {
    sqlx::query("TRUNCATE audit_entries")
        .execute(admin)
        .await
        .expect("truncate");
    let report = run_cases(
        "adapter-pg",
        || AppOnly {
            store: PgAuditStore::new(app.clone()),
            app: app.clone(),
            admin: admin.clone(),
        },
        &contract::audit::append_only_cases(),
    )
    .await;
    (report.executed(), report.failed())
}

// AUDB-50 の更新・削除の拒否。SET ROLE は RESET ROLE で戻せる。実の主体の分離は TASK-638 の範囲（移管済み。実行は組込み先）で、この試験の範囲外。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audit_append_only_case_rejects_update_and_delete_from_app_role() {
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
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts.clone())
        .await
        .expect("connect");
    install_audit_schema(&admin).await.expect("schema");
    for sql in [
        CREATE_APP_ROLE,
        GRANT_APP_ROLE,
        CREATE_WIDE_ROLE,
        GRANT_WIDE_ROLE,
    ] {
        sqlx::query(sql).execute(&admin).await.expect("role setup");
    }

    let app = pool_as(&opts, "SET ROLE adb_audit_app").await;
    // 空振りを防ぐ前提の確認。
    let (user, upd, del, ins): (String, bool, bool, bool) = sqlx::query_as(concat!(
        "SELECT current_user::text, ",
        "has_table_privilege('audit_entries', 'UPDATE'), ",
        "has_table_privilege('audit_entries', 'DELETE'), ",
        "has_table_privilege('audit_entries', 'INSERT')",
    ))
    .fetch_one(&app)
    .await
    .expect("privileges");
    assert_eq!(user, "adb_audit_app");
    assert!(!upd && !del && ins);

    // 正: 全て拒否され、行が変わらず、追記ができる。0 件を合格と読まない（AUDB-6）。
    assert_eq!(run_append_only(&admin, &app).await, (1, 0));

    // TRUNCATE も削除の別の経路。
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_entries")
        .fetch_one(&admin)
        .await
        .expect("count");
    for _ in 0..contract::audit::APPEND_ONLY_ATTEMPTS {
        let r = sqlx::query("TRUNCATE audit_entries").execute(&app).await;
        assert_eq!(outcome(r), AuditTamperOutcome::Denied);
    }
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_entries")
        .fetch_one(&admin)
        .await
        .expect("count");
    assert_eq!(before, after);

    // 正の対照。M22-1 相当（権限が広い）と M22-2 相当（アプリと管理が同じ主体）はケースが不合格になる。
    let wide = pool_as(&opts, "SET ROLE adb_audit_app_wide").await;
    assert_eq!(run_append_only(&admin, &wide).await, (1, 1));
    assert_eq!(run_append_only(&admin, &admin).await, (1, 1));

    app.close().await;
    wide.close().await;
    admin.close().await;
    running.stop().expect("stops");
}
