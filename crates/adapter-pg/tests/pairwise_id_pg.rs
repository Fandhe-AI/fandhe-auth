//! pairwise の `sub`・`sid` の表の一意制約の確認（TASK-707 2/8。AUDB-72）。Docker が要るので `#[ignore]`。
//! 表の制約だけを見る。書き込みの実装と契約テストは別の段。参照実装での合格で、組込み先の合格に数えない（ACPT-7）。
//! 失敗の表示には件数・制約名・SQLSTATE だけを出す（SECR-23）。

use fandhe_auth_adapter_pg::install_pairwise_id_schema;
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, PairwiseSector, PairwiseSectorKind, PairwiseSidKey, PairwiseSubKey,
    PrincipalId, SessionLineageId, SidClientId, SidLineage, SidLineageKind,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const INSERT_SUB: &str = "INSERT INTO pairwise_subs \
    (principal_id, sector_kind, sector, sub, stored_at_ms) VALUES ($1, $2, $3, $4, $5)";
const INSERT_SID: &str = "INSERT INTO pairwise_sids \
    (lineage_kind, lineage_id, client_id, sid, stored_at_ms) VALUES ($1, $2, $3, $4, $5)";
const SUB_KEY: &str = "pairwise_subs_principal_sector_key";
const SID_KEY: &str = "pairwise_sids_lineage_client_key";

/// 拒否された挿入の (SQLSTATE, 制約名)。誤りの詳細は鍵の値を含むので持ち出さない。
type Refused = (String, Option<String>);

#[derive(Clone)]
struct Row {
    id: Option<Vec<u8>>,
    kind: Option<String>,
    name: Option<String>,
    value: Option<String>,
}

fn kind_of_sector(kind: PairwiseSectorKind) -> &'static str {
    match kind {
        PairwiseSectorKind::Registered => "registered",
        PairwiseSectorKind::ClientIdDeemed => "client_id_deemed",
        _ => panic!("unknown sector kind"),
    }
}

fn kind_of_lineage(kind: SidLineageKind) -> &'static str {
    match kind {
        SidLineageKind::Session => "session",
        SidLineageKind::AgentRegistration => "agent_registration",
        _ => panic!("unknown lineage kind"),
    }
}

fn sub_row(principal: u8, sector: PairwiseSector, value: &str) -> Row {
    let principal = PrincipalId::new(vec![principal; 16]).expect("principal");
    let key = PairwiseSubKey::new(principal, sector);
    Row {
        id: Some(key.principal().as_bytes().to_vec()),
        kind: Some(kind_of_sector(key.sector().kind()).to_owned()),
        name: Some(key.sector().as_str().to_owned()),
        value: Some(value.to_owned()),
    }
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

fn sid_row(lineage: SidLineage, client: &str, value: &str) -> Row {
    let client = SidClientId::new(client.to_owned()).expect("client");
    let key = PairwiseSidKey::new(lineage, client);
    Row {
        id: Some(key.lineage().as_bytes().to_vec()),
        kind: Some(kind_of_lineage(key.lineage().kind()).to_owned()),
        name: Some(key.client().as_str().to_owned()),
        value: Some(value.to_owned()),
    }
}

fn refused(error: sqlx::Error) -> Refused {
    let db = error.as_database_error().expect("database error");
    (
        db.code().expect("sqlstate").into_owned(),
        db.constraint().map(str::to_owned),
    )
}

fn duplicate(constraint: &str) -> Result<(), Refused> {
    Err(("23505".to_owned(), Some(constraint.to_owned())))
}

async fn insert_sub(pool: &PgPool, row: Row) -> Result<(), Refused> {
    sqlx::query(INSERT_SUB)
        .bind(row.id)
        .bind(row.kind)
        .bind(row.name)
        .bind(row.value)
        .bind(1_000_i64)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(refused)
}

async fn insert_sid(pool: &PgPool, row: Row) -> Result<(), Refused> {
    sqlx::query(INSERT_SID)
        .bind(row.kind)
        .bind(row.id)
        .bind(row.name)
        .bind(row.value)
        .bind(1_000_i64)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(refused)
}

async fn stored(pool: &PgPool, sql: &'static str) -> Vec<String> {
    sqlx::query_scalar(sql).fetch_all(pool).await.expect("rows")
}

/// 鍵と値の列の NULL・空・未知の区分が、行を作らずに拒否されること。
fn bad_rows(good: &Row) -> Vec<(&'static str, &'static str, Row)> {
    let with = |change: fn(&mut Row)| {
        let mut row = good.clone();
        change(&mut row);
        row
    };
    vec![
        ("null id", "23502", with(|r| r.id = None)),
        ("null kind", "23502", with(|r| r.kind = None)),
        ("null name", "23502", with(|r| r.name = None)),
        ("null value", "23502", with(|r| r.value = None)),
        ("empty id", "23514", with(|r| r.id = Some(Vec::new()))),
        (
            "empty name",
            "23514",
            with(|r| r.name = Some(String::new())),
        ),
        (
            "empty value",
            "23514",
            with(|r| r.value = Some(String::new())),
        ),
        (
            "unknown kind",
            "23514",
            with(|r| r.kind = Some("other".to_owned())),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn pairwise_tables_hold_one_row_per_key() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let _running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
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
    install_pairwise_id_schema(&pool).await.expect("schema");
    install_pairwise_id_schema(&pool)
        .await
        .expect("schema again");

    let constraints: Vec<(String, String)> = sqlx::query_as(concat!(
        "SELECT c.conname::text, string_agg(a.attname::text, ',' ORDER BY k.ord) ",
        "FROM pg_constraint c ",
        "CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ",
        "JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum ",
        "WHERE c.contype IN ('u', 'p') ",
        "AND c.conrelid IN ('pairwise_subs'::regclass, 'pairwise_sids'::regclass) ",
        "GROUP BY c.conname ORDER BY c.conname"
    ))
    .fetch_all(&pool)
    .await
    .expect("catalog");
    let expected = [
        (SID_KEY, "lineage_kind,lineage_id,client_id"),
        (SUB_KEY, "principal_id,sector_kind,sector"),
    ]
    .map(|(name, columns)| (name.to_owned(), columns.to_owned()));
    assert_eq!(constraints, expected);

    // sub: 本人と sector の組ごとに 1 行（登録の sector とみなしの両方）。
    for (first, second) in [
        (
            sub_row(1, registered("sector.example"), "sub-first"),
            sub_row(1, registered("sector.example"), "sub-other"),
        ),
        (
            sub_row(1, deemed("client-a"), "sub-deemed"),
            sub_row(1, deemed("client-a"), "sub-deemed-other"),
        ),
    ] {
        assert_eq!(insert_sub(&pool, first).await, Ok(()));
        assert_eq!(insert_sub(&pool, second).await, duplicate(SUB_KEY));
    }
    // 区分・本人・sector のどれかが違えば別の行。
    for row in [
        sub_row(1, registered("client-a"), "sub-same-text"),
        sub_row(2, registered("sector.example"), "sub-principal"),
        sub_row(1, registered("other.example"), "sub-sector"),
    ] {
        assert_eq!(insert_sub(&pool, row).await, Ok(()));
    }
    let subs = stored(&pool, "SELECT sub FROM pairwise_subs ORDER BY sub").await;
    let kept = [
        "sub-deemed",
        "sub-first",
        "sub-principal",
        "sub-same-text",
        "sub-sector",
    ];
    assert!(subs == kept, "sub rows: {}", subs.len());

    // sid: 系譜と client_id の組ごとに 1 行。
    let first = sid_row(session(7), "client-a", "sid-first");
    assert_eq!(insert_sid(&pool, first).await, Ok(()));
    let second = sid_row(session(7), "client-a", "sid-other");
    assert_eq!(insert_sid(&pool, second).await, duplicate(SID_KEY));
    // 区分（バイト列は同じ）・client_id・系譜のどれかが違えば別の行。
    for row in [
        sid_row(agent(7), "client-a", "sid-agent"),
        sid_row(session(7), "client-b", "sid-client"),
        sid_row(session(8), "client-a", "sid-lineage"),
    ] {
        assert_eq!(insert_sid(&pool, row).await, Ok(()));
    }
    let sids = stored(&pool, "SELECT sid FROM pairwise_sids ORDER BY sid").await;
    let kept = ["sid-agent", "sid-client", "sid-first", "sid-lineage"];
    assert!(sids == kept, "sid rows: {}", sids.len());

    let bad_sub = sub_row(3, registered("sector.example"), "sub-bad");
    for (name, state, row) in bad_rows(&bad_sub) {
        let got = insert_sub(&pool, row).await.map_err(|(code, _)| code);
        assert_eq!(got, Err(state.to_owned()), "sub {name}");
    }
    let bad_sid = sid_row(session(9), "client-a", "sid-bad");
    for (name, state, row) in bad_rows(&bad_sid) {
        let got = insert_sid(&pool, row).await.map_err(|(code, _)| code);
        assert_eq!(got, Err(state.to_owned()), "sid {name}");
    }
    let total: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pairwise_subs) + (SELECT count(*) FROM pairwise_sids)",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(total, 9);
}
