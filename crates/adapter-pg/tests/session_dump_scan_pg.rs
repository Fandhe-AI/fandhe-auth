//! 認証セッションの一連の操作の後の全表ダンプを、値・base64・16 進で走査する（TASK-213 7/8。SESS-2・SECR-1・SECR-34）。
//!
//! DB の試験は Docker が要るので `#[ignore]`（`make it-db`）。結果の記録は 8/8。
//! 参照実装・〔仮想〕の合格は確定に数えず、組込み先のストレージの走査の代わりにもならない（ACPT-7・CG-2）。
//! 出力には件数・表の名前・固定の語だけを出す（SECR-23）。

mod common;

use common::storage_dump::{STAGE, dump_tables, read_only_kind, scan_dump};
use common::storage_dump_session::{
    GROUP, SessionCounts, TOTAL, new_registered_value, run_sessions,
};
use common::{base64url, sha256};
use fandhe_auth_adapter_pg::{install_revocation_schema, install_session_schema};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::Form;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn contains(dump: &[u8], needle: &str) -> bool {
    dump.windows(needle.len()).any(|w| w == needle.as_bytes())
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_dump_has_no_issued_value() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let dump = db.dump_handle();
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
    install_revocation_schema(&pool).await.expect("schema");
    install_session_schema(&pool).await.expect("schema");

    let run = run_sessions(&pool).await;
    assert_eq!(
        run.counts,
        SessionCounts {
            issued: TOTAL,
            distinct: TOTAL,
            used: GROUP,
            revoked: GROUP,
            expired: GROUP,
            principal_revoked: GROUP,
            untouched: GROUP,
        }
    );
    assert_eq!(run.registry.len(), TOTAL * 2);
    let rows = TOTAL as i64;
    assert_eq!(
        count(&pool, "SELECT count(*) FROM auth_sessions").await,
        rows
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM session_principals").await,
        rows
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL"
        )
        .await,
        2 * GROUP as i64
    );
    // 作成と、再認証の組のスコープの保存と再認証の記録。
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM session_change_records WHERE kind = 'issuance'"
        )
        .await,
        (TOTAL + 2 * GROUP) as i64
    );

    // 全表がダンプに入っている。
    let bytes = dump.plain_dump().expect("dump");
    let catalog: std::collections::BTreeSet<String> =
        sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname = 'public'")
            .fetch_all(&pool)
            .await
            .expect("catalog")
            .into_iter()
            .collect();
    let tables = dump_tables(&bytes);
    assert_eq!(tables, catalog, "dump tables differ from catalog");
    for name in [
        "auth_sessions",
        "session_principals",
        "session_change_records",
    ] {
        assert!(tables.contains(name), "session table missing from dump");
    }

    // 陽性対照: 手つかずの 1 件の行の鍵。参照実装の仮置き SHA-256(hex(SHA-256(値))) に合わせた
    // 期待値で、値と `SessionId` の関係（未決）を決めるものではない。
    let row_key = hex(&sha256(&hex(&sha256(run.probe.expose()))));
    assert!(contains(&bytes, &row_key), "positive control missing");

    // 走査: 失敗の文言は summary()（件数と固定の語）だけにする。
    let checked = scan_dump(&run.registry, bytes.clone());
    println!("{}", checked.summary());
    assert!(checked.controls.passed(), "{}", checked.summary());
    assert!(checked.main.needle_count > 0, "{}", checked.summary());
    assert!(
        checked.main.bytes_scanned == bytes.len(),
        "{}",
        checked.summary()
    );
    assert!(
        checked.main.unscannable_total() == 0,
        "{}",
        checked.summary()
    );
    for form in Form::ALL {
        assert!(
            checked.main.count_by_form(form) == 0,
            "{}",
            checked.summary()
        );
    }
    assert!(
        checked.main.detail_matches() == 0
            && checked.main.wrapped_matches() == 0
            && checked.main.jwt_matches() == 0
            && checked.main.total_matches() == 0,
        "{}",
        checked.summary()
    );
    assert!(checked.exit_code() == 0, "{}", checked.summary());

    // 検出力: 平文を DB へ送るのはこの対照だけ。使い捨ての DB の試験専用の表に、走査の後で入れる。
    sqlx::query("CREATE TABLE scan_power_probe (plain text, b64 text, hexed text, raw bytea)")
        .execute(&pool)
        .await
        .expect("probe table");
    sqlx::query(concat!(
        "INSERT INTO scan_power_probe (plain, b64, hexed, raw) VALUES ($1, ",
        "encode(convert_to($1, 'UTF8'), 'base64'), encode(convert_to($1, 'UTF8'), 'hex'), ",
        "decode($2, 'hex'))"
    ))
    // SECR-16: expose は束縛の直前だけ。
    .bind(run.probe.expose())
    .bind(run.probe_raw_hex.expose())
    .execute(&pool)
    .await
    .expect("probe row");
    let checked = scan_dump(&run.registry, dump.plain_dump().expect("dump 2"));
    assert!(
        read_only_kind(&checked, RegistryKind::SessionValue).detected(),
        "{}",
        checked.summary()
    );
    // 16 進は hexed の列と raw の列で 1 件ずつ。2 以上にして raw の列だけの欠けも落とす。
    for (form, least) in [(Form::Raw, 1), (Form::Base64, 1), (Form::Hex, 2)] {
        assert!(
            checked.main.count_by_form(form) >= least,
            "{}",
            checked.summary()
        );
    }
    assert!(checked.exit_code() == 1, "{}", checked.summary());

    pool.close().await;
    running.stop().expect("stops");
}

/// Docker なしで、値そのもの・base64・16 進（と復号した 32 バイトの標準 base64・16 進）を 1 形ずつ検出し、
/// ハッシュだけでは検出しない。
#[test]
fn session_value_reading_detects_plain_forms_only() {
    let stage = StageLabel::new(STAGE).expect("stage");
    // 標準 base64 と base64url が分かれる値（`-`・`_` を含む）が出るまで作り直す。
    let (registry, value, raw_hex) = loop {
        let mut registry = ValueRegistry::new();
        let (value, raw_hex) = new_registered_value(&mut registry, &stage);
        if value.expose().contains(['-', '_']) {
            break (registry, value, raw_hex);
        }
    };
    let v = value.expose();
    assert!(
        v.len() == 43
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "value shape differs"
    );

    let hits = |line: &str| -> usize {
        let c = scan_dump(&registry, format!("COPY t\n{line}\n").into_bytes());
        assert!(c.controls.passed() && c.main.unscannable_total() == 0);
        read_only_kind(&c, RegistryKind::SessionValue).kind_matches
    };
    // 値の文字列の base64。値は ASCII の英数字と `-`・`_` だけなので、標準と url で同じになる。
    let encoded = base64url(v.as_bytes());
    // 復号した 32 バイトの標準 base64（パディングなし）。
    let raw_std = v.replace('-', "+").replace('_', "/");
    let lower = hex(v.as_bytes());
    let upper = lower.to_ascii_uppercase();
    for (name, form) in [
        ("plain", v),
        ("base64", &encoded),
        ("decoded bytes base64", &raw_std),
        ("hex lower", &lower),
        ("hex upper", &upper),
        ("decoded bytes hex", raw_hex.expose()),
    ] {
        assert!(hits(form) >= 1, "not detected: {name}");
    }
    let single = sha256(v);
    assert!(hits(&hex(&single)) == 0, "value hash detected");
    assert!(hits(&hex(&sha256(&hex(&single)))) == 0, "row key detected");
}
