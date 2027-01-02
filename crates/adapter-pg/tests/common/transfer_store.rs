//! 発行の記録の追記専用の保存先を、業務の DB と別の PostgreSQL に置く部品（試験専用。TASK-483 4/6・AAUD-11）。
//!
//! 保存先の主体は追記と読み取りだけで、値は全て bind で渡す。突き合わせの失敗は件数だけで出す（SECR-23）。
//! 準備・読み取りの失敗は `expect` が DB の誤りの文を出す（秘密値は SQL に平文で渡さない）。
//! 参照実装の確認で、`AAUD-11` の確定に数えない（ACPT-7）。

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::time::Duration;

use fandhe_auth_adapter_pg::{
    IssuanceRecordCopy, IssuanceRecordSink, IssuanceRoute, IssuanceSinkError,
};
use fandhe_auth_core::auth_config::{AuthConfig, ValidConfig};
use fandhe_auth_it_harness::DatabaseEndpoint;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 保存先への追記の主体。ログインできず、接続の `role` の指定で使う。
const SINK_ROLE: &str = "issuance_sink_writer";

const SINK_DDL: [&str; 3] = [
    concat!(
        "CREATE TABLE issuance_record_copies (record_id uuid PRIMARY KEY, route text NOT NULL, ",
        "at_ms bigint NOT NULL, principal_id bytea NOT NULL, client_id bytea NOT NULL, ",
        "lineage_id uuid NOT NULL)",
    ),
    "CREATE ROLE issuance_sink_writer NOLOGIN",
    "GRANT INSERT, SELECT ON issuance_record_copies TO issuance_sink_writer",
];

/// 記録 1 件。`Debug` は出さない（失敗の出力に ID を出さないため）。
#[derive(Clone, PartialEq, Eq)]
pub struct Copied {
    pub id: String,
    pub route: String,
    pub at_ms: i64,
    pub principal: Vec<u8>,
    pub client: Vec<u8>,
    pub lineage: String,
}

/// 業務の DB の記録と保存先の写しの突き合わせの結果（ID の集合）。
#[derive(Default)]
pub struct Difference {
    /// commit 済みで保存先に無い。
    pub missing: BTreeSet<String>,
    /// 保存先にあって commit されていない。
    pub extra: BTreeSet<String>,
    /// 同じ ID で中身が違う。
    pub mismatched: BTreeSet<String>,
}

impl Difference {
    /// (欠け, 余分, 食い違い) の件数。
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.missing.len(), self.extra.len(), self.mismatched.len())
    }
}

/// 中身の比較はここだけに置く。
pub fn reconcile(committed: &[Copied], stored: &[Copied]) -> Difference {
    let index = |list: &[Copied]| -> BTreeMap<String, Copied> {
        list.iter().map(|c| (c.id.clone(), c.clone())).collect()
    };
    let (committed, stored) = (index(committed), index(stored));
    let mut diff = Difference::default();
    for (id, content) in &committed {
        match stored.get(id) {
            None => diff.missing.insert(id.clone()),
            Some(other) if other != content => diff.mismatched.insert(id.clone()),
            Some(_) => false,
        };
    }
    diff.extra = stored
        .keys()
        .filter(|id| !committed.contains_key(*id))
        .cloned()
        .collect();
    diff
}

type StoredRow = (String, String, i64, Vec<u8>, Vec<u8>, String);

fn copied(rows: Vec<StoredRow>) -> Vec<Copied> {
    rows.into_iter()
        .map(|(id, route, at_ms, principal, client, lineage)| Copied {
            id,
            route,
            at_ms,
            principal,
            client,
            lineage,
        })
        .collect()
}

fn route_name(route: IssuanceRoute) -> &'static str {
    match route {
        IssuanceRoute::Exchange => "exchange",
        IssuanceRoute::Rotation => "rotation",
    }
}

/// 業務の DB の commit 済みの発行の記録の全件。本人・クライアント・系列を引けない記録も落とさず、空の値で返して食い違いにする。
/// 本番の写しの文は使わず、試験の側の文で読む。
pub async fn committed_issuances(pool: &PgPool) -> Vec<Copied> {
    copied(
        sqlx::query_as(concat!(
            "WITH issued AS (",
            "SELECT r.record_id, 'exchange' AS route, r.at_ms, i.lineage_id FROM auth_code_change_records r ",
            "LEFT JOIN auth_code_issued_tokens i ON i.code_sha256 = r.code_sha256 WHERE r.kind = 'issuance' ",
            "UNION ALL SELECT record_id, 'rotation', at_ms, lineage_id FROM refresh_change_records ",
            "WHERE kind = 'issuance') ",
            "SELECT x.record_id::text, x.route, x.at_ms, ",
            "COALESCE((SELECT p.principal_id FROM refresh_lineage_owners o ",
            "JOIN session_principals p ON p.session_row_id = o.session_row_id WHERE o.lineage_id = x.lineage_id), ",
            "(SELECT a.principal_id FROM refresh_lineage_owners o ",
            "JOIN agent_registrations a ON a.registration_id = o.agent_registration_id ",
            "WHERE o.lineage_id = x.lineage_id), ''::bytea), ",
            "COALESCE(l.client_id, ''::bytea), COALESCE(l.lineage_uid::text, '') ",
            "FROM issued x LEFT JOIN refresh_lineages l ON l.lineage_id = x.lineage_id",
        ))
        .fetch_all(pool)
        .await
        .expect("committed issuances"),
    )
}

/// 保存先の写しの全件。
pub async fn stored_copies(pool: &PgPool) -> Vec<Copied> {
    copied(
        sqlx::query_as(concat!(
            "SELECT record_id::text, route, at_ms, principal_id, client_id, lineage_id::text ",
            "FROM issuance_record_copies",
        ))
        .fetch_all(pool)
        .await
        .expect("stored copies"),
    )
}

/// 業務の DB と保存先を読んで突き合わせる。
pub async fn compare(business: &PgPool, sink_admin: &PgPool) -> Difference {
    reconcile(
        &committed_issuances(business).await,
        &stored_copies(sink_admin).await,
    )
}

/// 接続の設定（TLS 必須）。
pub fn connect_options(ep: &DatabaseEndpoint) -> PgConnectOptions {
    PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
}

/// 追記の主体で接続する pool。`app` は接続の application_name。
pub async fn writer_pool(ep: &DatabaseEndpoint, app: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(4)
        .connect_with(
            connect_options(ep)
                .application_name(app)
                .options([("role", SINK_ROLE)]),
        )
        .await
        .expect("sink connect")
}

/// 保存先の表と主体を作る（管理用の接続で呼ぶ）。
pub async fn install_sink_schema(admin: &PgPool) {
    for ddl in SINK_DDL {
        sqlx::query(ddl).execute(admin).await.expect("sink ddl");
    }
}

/// 待つ上限を指定した設定。`None` は本体の既定値のまま。
pub fn config(wait: Option<Duration>) -> ValidConfig {
    let minute = Duration::from_secs(60);
    let config = AuthConfig::new()
        .with_max_partition(minute)
        .with_first_passkey_grant_ttl(minute * 10)
        .with_status_probe_interval(minute)
        .with_status_snapshot_max_age(minute * 2)
        .with_external_login_flow_ttl(minute * 5)
        .with_outbox_lease(minute)
        .with_rp_iat_future_tolerance(minute)
        .with_client_assertion_max_lifetime(minute);
    match wait {
        Some(wait) => config.with_issuance_transfer_wait(wait),
        None => config,
    }
    .validate()
    .expect("config")
}

/// 別の DB を保存先にする追記だけの実装。
#[derive(Clone)]
pub struct PgSink {
    pool: PgPool,
}

impl PgSink {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// 切断・枠の時間切れ・バックエンドの終了は一時的、ほかは内部の誤り。
fn classify(error: sqlx::Error) -> IssuanceSinkError {
    let transient = match &error {
        sqlx::Error::Io(_)
        | sqlx::Error::Tls(_)
        | sqlx::Error::Protocol(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(db) => db
            .code()
            .is_some_and(|code| code.starts_with("08") || code.starts_with("57")),
        _ => false,
    };
    if transient {
        IssuanceSinkError::Unavailable
    } else {
        IssuanceSinkError::Internal
    }
}

impl IssuanceRecordSink for PgSink {
    /// 1 文の自動 commit で追記する（呼び出し元が待つのをやめても、届いた文は commit されうる）。
    fn append(
        &self,
        record: &IssuanceRecordCopy,
    ) -> impl Future<Output = Result<(), IssuanceSinkError>> + Send {
        let id = record.record_id().to_owned();
        let (route, at_ms) = (route_name(record.route()), record.at_ms());
        let principal = record.principal().as_bytes().to_vec();
        let client = record.client().as_bytes().to_vec();
        let lineage = record.lineage().to_owned();
        async move {
            let inserted = sqlx::query(concat!(
                "INSERT INTO issuance_record_copies ",
                "(record_id, route, at_ms, principal_id, client_id, lineage_id) ",
                "VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid) ON CONFLICT (record_id) DO NOTHING",
            ))
            .bind(&id)
            .bind(route)
            .bind(at_ms)
            .bind(&principal)
            .bind(&client)
            .bind(&lineage)
            .execute(&self.pool)
            .await
            .map_err(classify)?
            .rows_affected();
            if inserted == 1 {
                return Ok(());
            }
            let stored: (String, i64, Vec<u8>, Vec<u8>, String) = sqlx::query_as(concat!(
                "SELECT route, at_ms, principal_id, client_id, lineage_id::text ",
                "FROM issuance_record_copies WHERE record_id = $1::uuid",
            ))
            .bind(&id)
            .fetch_one(&self.pool)
            .await
            .map_err(classify)?;
            if stored == (route.to_owned(), at_ms, principal, client, lineage) {
                Ok(())
            } else {
                Err(IssuanceSinkError::Conflict)
            }
        }
    }
}
