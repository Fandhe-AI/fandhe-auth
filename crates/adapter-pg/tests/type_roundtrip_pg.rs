//! 列の型の検査と、uuid・bytea・ミリ秒の整数・text の往復を PostgreSQL 参照実装に流す（TASK-593 7/8。AUDB-36・ADB-21）。
//! Docker が要るので `#[ignore]`。参照実装での合格は、組込み先の実装の合格・`AUDB-36` の確定に数えない（ACPT-7）。
//! 8/8: 一式は `contract_cases_pass_on_reference`、変異 M21-2（ミリ秒を秒に丸める）の検知は `m21_2_is_detected`。
//! 検知も `AUDB-36` の確定に数えない（ACPT-7）。結果は件数と表名・列名だけで、値を出さない（SECR-23〜27）。

use fandhe_auth_adapter_pg::{
    install_audit_schema, install_auth_code_schema, install_device_request_schema,
    install_flow_state_schema, install_invitation_schema, install_issuance_schema,
    install_ledger_application_schema, install_pairwise_id_schema, install_pending_authz_schema,
    install_principal_schema, install_recovery_code_schema, install_revocation_schema,
    install_schema, install_session_schema, install_signing_key_schema, install_token_schema,
    install_tombstone_ledger_schema, install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_db_tests::contract::type_roundtrip::{
    CASE_SEED, RoundTripKind, RoundTripSamples, TypeRoundTrip, cases, judge_roundtrip,
    run_type_roundtrip,
};
use fandhe_auth_db_tests::runner::{Case, CaseFuture, CaseOutcome, TableRun, run_cases};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};

/// 往復の表（試験専用。本体のスキーマには足さない）。
const ROUNDTRIP_DDL: &str = "CREATE TABLE type_round_trips (\
    seq integer PRIMARY KEY, u uuid NOT NULL, b bytea NOT NULL, ms bigint NOT NULL, t text NOT NULL)";
const INSERT_UUID: &str = "INSERT INTO type_round_trips (seq, u, b, ms, t) \
    SELECT s, u::uuid, ''::bytea, 0, '' FROM unnest($1::integer[], $2::text[]) AS x(s, u)";
const INSERT_BYTEA: &str = "INSERT INTO type_round_trips (seq, u, b, ms, t) \
    SELECT s, '00000000-0000-0000-0000-000000000000'::uuid, b, 0, '' FROM unnest($1::integer[], $2::bytea[]) AS x(s, b)";
const INSERT_MILLIS: &str = "INSERT INTO type_round_trips (seq, u, b, ms, t) \
    SELECT s, '00000000-0000-0000-0000-000000000000'::uuid, ''::bytea, m, '' FROM unnest($1::integer[], $2::bigint[]) AS x(s, m)";
/// 変異 M21-2: 書き込みで秒に丸める（整数の割り算だけ。PoC の `(t / 1000) * 1000`）。
const INSERT_MILLIS_M21_2: &str = "INSERT INTO type_round_trips (seq, u, b, ms, t) \
    SELECT s, '00000000-0000-0000-0000-000000000000'::uuid, ''::bytea, (m / 1000) * 1000, '' FROM unnest($1::integer[], $2::bigint[]) AS x(s, m)";
const INSERT_TEXT: &str = "INSERT INTO type_round_trips (seq, u, b, ms, t) \
    SELECT s, '00000000-0000-0000-0000-000000000000'::uuid, ''::bytea, 0, t FROM unnest($1::integer[], $2::text[]) AS x(s, t)";
const TRUNCATE: &str = "TRUNCATE type_round_trips";
const READ_UUID: &str = "SELECT uuid_send(u) FROM type_round_trips ORDER BY seq";
const READ_BYTEA: &str = "SELECT b FROM type_round_trips ORDER BY seq";
const READ_MILLIS: &str = "SELECT ms FROM type_round_trips ORDER BY seq";
const READ_TEXT: &str = "SELECT t FROM type_round_trips ORDER BY seq";

fn store_err(_: sqlx::Error) -> StoreError {
    StoreError::Retryable
}

fn seqs(n: usize) -> Vec<i32> {
    (0..n as i32).collect()
}

fn uuid_text(b: &[u8; 16]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

struct PgRoundTrip {
    pool: PgPool,
}

impl PgRoundTrip {
    async fn reset(&self) -> Result<(), StoreError> {
        sqlx::query(TRUNCATE)
            .execute(&self.pool)
            .await
            .map_err(store_err)?;
        Ok(())
    }
}

impl TypeRoundTrip for PgRoundTrip {
    async fn round_trip_uuid(&self, values: &[[u8; 16]]) -> Result<Vec<[u8; 16]>, StoreError> {
        self.reset().await?;
        let texts: Vec<String> = values.iter().map(uuid_text).collect();
        sqlx::query(INSERT_UUID)
            .bind(seqs(values.len()))
            .bind(texts)
            .execute(&self.pool)
            .await
            .map_err(store_err)?;
        let rows = sqlx::query(READ_UUID)
            .fetch_all(&self.pool)
            .await
            .map_err(store_err)?;
        rows.iter()
            .map(|r| {
                let v: Vec<u8> = r.try_get(0).map_err(store_err)?;
                <[u8; 16]>::try_from(v.as_slice()).map_err(|_| StoreError::Retryable)
            })
            .collect()
    }

    async fn round_trip_bytea(&self, values: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, StoreError> {
        self.reset().await?;
        sqlx::query(INSERT_BYTEA)
            .bind(seqs(values.len()))
            .bind(values)
            .execute(&self.pool)
            .await
            .map_err(store_err)?;
        let rows = sqlx::query(READ_BYTEA)
            .fetch_all(&self.pool)
            .await
            .map_err(store_err)?;
        rows.iter()
            .map(|r| r.try_get(0).map_err(store_err))
            .collect()
    }

    async fn round_trip_millis(&self, values: &[i64]) -> Result<Vec<i64>, StoreError> {
        self.reset().await?;
        sqlx::query(INSERT_MILLIS)
            .bind(seqs(values.len()))
            .bind(values)
            .execute(&self.pool)
            .await
            .map_err(store_err)?;
        let rows = sqlx::query(READ_MILLIS)
            .fetch_all(&self.pool)
            .await
            .map_err(store_err)?;
        rows.iter()
            .map(|r| r.try_get(0).map_err(store_err))
            .collect()
    }

    async fn round_trip_text(&self, values: &[String]) -> Result<Vec<String>, StoreError> {
        self.reset().await?;
        sqlx::query(INSERT_TEXT)
            .bind(seqs(values.len()))
            .bind(values)
            .execute(&self.pool)
            .await
            .map_err(store_err)?;
        let rows = sqlx::query(READ_TEXT)
            .fetch_all(&self.pool)
            .await
            .map_err(store_err)?;
        rows.iter()
            .map(|r| r.try_get(0).map_err(store_err))
            .collect()
    }
}

/// 変異 M21-2。時刻の型の規約（AUDB-36）に意図して反するので、本番の実装に持ち込まない。
struct M212RoundTrip {
    inner: PgRoundTrip,
}

impl TypeRoundTrip for M212RoundTrip {
    async fn round_trip_uuid(&self, values: &[[u8; 16]]) -> Result<Vec<[u8; 16]>, StoreError> {
        self.inner.round_trip_uuid(values).await
    }

    async fn round_trip_bytea(&self, values: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, StoreError> {
        self.inner.round_trip_bytea(values).await
    }

    async fn round_trip_millis(&self, values: &[i64]) -> Result<Vec<i64>, StoreError> {
        let pool = &self.inner.pool;
        self.inner.reset().await?;
        sqlx::query(INSERT_MILLIS_M21_2)
            .bind(seqs(values.len()))
            .bind(values)
            .execute(pool)
            .await
            .map_err(store_err)?;
        let rows = sqlx::query(READ_MILLIS)
            .fetch_all(pool)
            .await
            .map_err(store_err)?;
        rows.iter()
            .map(|r| r.try_get(0).map_err(store_err))
            .collect()
    }

    async fn round_trip_text(&self, values: &[String]) -> Result<Vec<String>, StoreError> {
        self.inner.round_trip_text(values).await
    }
}

#[derive(Debug, PartialEq, Eq)]
enum M212Reading {
    Detected,
    Undetected,
    /// 実測なし。検知に数えない（AUDB-6）。
    NoMeasure,
}

fn failed_ids(r: &TableRun) -> Vec<&'static str> {
    r.outcomes()
        .iter()
        .filter(|o: &&CaseOutcome| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

fn read_m21_2(control: &TableRun, mutant: &TableRun, expected_millis_diff: usize) -> M212Reading {
    if control.executed() != 4
        || mutant.executed() != 4
        || control.failed() != 0
        || expected_millis_diff == 0
    {
        return M212Reading::NoMeasure;
    }
    if failed_ids(mutant) == ["ADB-21/millis"] {
        M212Reading::Detected
    } else {
        M212Reading::Undetected
    }
}

async fn connect() -> (RunningHarness, PgPool) {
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
    (running, pool)
}

fn is_time_name(name: &str) -> bool {
    name.ends_with("_ms") || name.ends_with("_at") || name.contains("_at_")
}

#[tokio::test(flavor = "multi_thread")]
// Docker が要るため通常の `cargo test` では流さず `make it-db` で流す（追跡: TASK-593・DPOL-20）。
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn time_columns_are_bigint_and_no_timestamp_types() {
    let (_running, pool) = connect().await;
    // 契約の外へ出ない順で全部の表を作る（revocation が session・token・credential・principals を含む）。
    install_revocation_schema(&pool).await.expect("revocation");
    install_session_schema(&pool).await.expect("session");
    install_token_schema(&pool).await.expect("token");
    install_auth_code_schema(&pool).await.expect("auth_code");
    install_schema(&pool).await.expect("credential");
    install_device_request_schema(&pool).await.expect("device");
    install_invitation_schema(&pool).await.expect("invitation");
    install_issuance_schema(&pool).await.expect("issuance");
    install_principal_schema(&pool).await.expect("principal");
    install_recovery_code_schema(&pool).await.expect("recovery");
    install_signing_key_schema(&pool)
        .await
        .expect("signing_key");
    install_webauthn_state_schema(&pool)
        .await
        .expect("webauthn");
    install_audit_schema(&pool).await.expect("audit");
    install_pending_authz_schema(&pool)
        .await
        .expect("pending_authz");
    install_flow_state_schema(&pool).await.expect("flow_state");
    install_pairwise_id_schema(&pool)
        .await
        .expect("pairwise_id");
    install_tombstone_ledger_schema(&pool)
        .await
        .expect("tombstone_ledger");
    install_ledger_application_schema(&pool)
        .await
        .expect("ledger_application");

    let rows = sqlx::query(
        "SELECT table_name::text, column_name::text, data_type::text FROM information_schema.columns \
    WHERE table_schema = current_schema() ORDER BY table_name, ordinal_position",
    )
    .fetch_all(&pool)
    .await
    .expect("catalog");
    let cols: Vec<(String, String, String)> = rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    // 空振りの防止（AUDB-6）。
    assert!(cols.len() >= 50, "columns found: {}", cols.len());

    let banned = [
        "timestamp with time zone",
        "timestamp without time zone",
        "date",
        "time with time zone",
        "time without time zone",
        "interval",
    ];
    let bad_type: Vec<String> = cols
        .iter()
        .filter(|(_, _, ty)| banned.contains(&ty.as_str()))
        .map(|(t, c, ty)| format!("{t}.{c}: {ty}"))
        .collect();
    assert!(bad_type.is_empty(), "timestamp-like columns: {bad_type:?}");

    let time_cols: Vec<&(String, String, String)> =
        cols.iter().filter(|(_, c, _)| is_time_name(c)).collect();
    let not_bigint: Vec<String> = time_cols
        .iter()
        .filter(|(_, _, ty)| ty != "bigint")
        .map(|(t, c, ty)| format!("{t}.{c}: {ty}"))
        .collect();
    assert!(
        not_bigint.is_empty(),
        "time columns not bigint: {not_bigint:?}"
    );

    // 名前の規則がそろっていない列も、検出の最小の集合に入る（全数の一覧にはしない）。
    let mut known = vec![
        ("auth_sessions", "expires_at_ms"),
        ("audit_entries", "at_ms"),
        ("refresh_tokens", "expires_at_ms"),
        ("webauthn_states", "expires_at_ms"),
        ("pending_authz_requests", "expires_at_ms"),
        ("flow_states", "expires_at_ms"),
        ("pairwise_subs", "stored_at_ms"),
        ("pairwise_sids", "stored_at_ms"),
        ("tombstone_ledger_records", "at_ms"),
    ];
    let irregular = [
        ("device_requests", "expires_at"),
        ("signing_keys", "retired_at"),
    ];
    known.extend(irregular);
    for (t, c) in known {
        let hit = cols
            .iter()
            .find(|(tt, cc, _)| tt == t && cc == c)
            .unwrap_or_else(|| panic!("known column missing: {t}.{c}"));
        assert_eq!(hit.2, "bigint", "{t}.{c}");
    }
    for (t, c) in irregular {
        // 名前の規則が違う列でも、時刻の名前の判定が拾えること。
        assert!(is_time_name(c), "{t}.{c}");
    }
    println!(
        "columns={} time_columns={} timestamp_like=0",
        cols.len(),
        time_cols.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn uuid_bytea_millis_text_round_trip_10000_each() {
    let (_running, pool) = connect().await;
    let enc: String = sqlx::query_scalar("SHOW server_encoding")
        .fetch_one(&pool)
        .await
        .expect("encoding");
    assert_eq!(enc, "UTF8");
    sqlx::query(ROUNDTRIP_DDL)
        .execute(&pool)
        .await
        .expect("round trip table");
    let samples = RoundTripSamples::generate(CASE_SEED);
    let tally = run_type_roundtrip(&PgRoundTrip { pool }, &samples).await;
    if let Err(e) = judge_roundtrip(&tally) {
        panic!("round trip: {e}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contract_cases_pass_on_reference() {
    let (_running, pool) = connect().await;
    sqlx::query(ROUNDTRIP_DDL)
        .execute(&pool)
        .await
        .expect("round trip table");
    let report = run_cases(
        "pg",
        || PgRoundTrip { pool: pool.clone() },
        &cases::<PgRoundTrip>(),
    )
    .await;
    let failures: Vec<String> = report
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(str::to_string))
        .collect();
    assert_eq!(report.executed(), 4);
    assert!(failures.is_empty(), "{failures:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn m21_2_is_detected() {
    let (_running, pool) = connect().await;
    sqlx::query(ROUNDTRIP_DDL)
        .execute(&pool)
        .await
        .expect("round trip table");
    let samples = RoundTripSamples::generate(CASE_SEED);
    let non_second = samples.millis.iter().filter(|v| *v % 1000 != 0).count();

    let control = run_cases(
        "pg",
        || PgRoundTrip { pool: pool.clone() },
        &cases::<PgRoundTrip>(),
    )
    .await;
    let mutant_store = || M212RoundTrip {
        inner: PgRoundTrip { pool: pool.clone() },
    };
    let mutant = run_cases("pg-m21-2", mutant_store, &cases::<M212RoundTrip>()).await;

    // 署名: 不一致はミリ秒だけで、秒の倍数でない値の件数と等しい。
    let t = run_type_roundtrip(&mutant_store(), &samples).await;
    let m = t.of(RoundTripKind::MillisInt);
    assert_eq!(m.mismatches, non_second);
    assert_eq!((m.errored, m.returned), (0, m.sent));
    for k in [
        RoundTripKind::Uuid,
        RoundTripKind::Bytea,
        RoundTripKind::Text,
    ] {
        assert_eq!(t.of(k).mismatches, 0);
    }
    assert_eq!(
        read_m21_2(&control, &mutant, non_second),
        M212Reading::Detected
    );
}

type FailedIds = &'static [&'static str];

fn fail_if_listed<'a>(failed: &'a FailedIds, id: &str) -> CaseFuture<'a> {
    let result = if failed.contains(&id) {
        Err("x".to_string())
    } else {
        Ok(())
    };
    Box::pin(async move { result })
}

/// `ids_failed` のケースだけが落ちる表の先頭 `n` 件を流す。
async fn report(ids_failed: FailedIds, n: usize) -> TableRun {
    let table: [Case<FailedIds>; 4] = [
        Case {
            id: "ADB-21/uuid",
            run: |f| fail_if_listed(f, "ADB-21/uuid"),
        },
        Case {
            id: "ADB-21/bytea",
            run: |f| fail_if_listed(f, "ADB-21/bytea"),
        },
        Case {
            id: "ADB-21/millis",
            run: |f| fail_if_listed(f, "ADB-21/millis"),
        },
        Case {
            id: "ADB-21/text",
            run: |f| fail_if_listed(f, "ADB-21/text"),
        },
    ];
    run_cases("t", || ids_failed, &table[..n]).await
}

#[tokio::test]
async fn reading_requires_a_complete_run() {
    let ok = report(&[], 4).await;
    let millis = report(&["ADB-21/millis"], 4).await;
    let empty = report(&[], 0).await;
    assert_eq!(read_m21_2(&ok, &millis, 1), M212Reading::Detected);
    assert_eq!(read_m21_2(&empty, &millis, 1), M212Reading::NoMeasure);
    assert_eq!(read_m21_2(&ok, &empty, 1), M212Reading::NoMeasure);
    assert_eq!(read_m21_2(&millis, &millis, 1), M212Reading::NoMeasure);
    assert_eq!(read_m21_2(&ok, &millis, 0), M212Reading::NoMeasure);
    assert_eq!(read_m21_2(&ok, &ok, 1), M212Reading::Undetected);
    let other = report(&["ADB-21/uuid"], 4).await;
    assert_eq!(read_m21_2(&ok, &other, 1), M212Reading::Undetected);
    let both = report(&["ADB-21/uuid", "ADB-21/millis"], 4).await;
    assert_eq!(read_m21_2(&ok, &both, 1), M212Reading::Undetected);
}
