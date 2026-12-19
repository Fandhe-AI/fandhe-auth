//! PostgreSQL 参照実装の監査の追記の確認（TASK-611 2/4。AUDB-50）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・AUDB-50 の確定に数えない（ACPT-7）。契約テストは `audit_contract_pg.rs`、更新・削除の拒否は `audit_contract_pg.rs` の `audit_append_only_*`。

use fandhe_auth_adapter_pg::{PgAuditStore, install_audit_schema};
use fandhe_auth_core::db_contract::{
    AuditActor, AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditConfirmation,
    AuditConfirmationId, AuditConfirmationMethod, AuditDetail, AuditIssuance, AuditKind,
    AuditSectorAuthnEventId, AuditSid, AuditSource, AuditStore, AuditTarget, CredentialId,
    DeviceRequestId, NewAuditEntry, PrincipalId, SigningKeyId,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};

const SELECT: &str = "SELECT kind, actor_kind, actor_id, target_kind, target_id, detail, \
    host(source_peer) AS peer, host(source_client) AS client, \
    issuance_client, issuance_sid, issuance_auth_event_internal, \
    issuance_auth_event_sector, confirmation_confirmed, confirmation_method, confirmation_id, \
    at_ms FROM audit_entries ORDER BY id";

fn kind() -> AuditKind {
    AuditKind::new("probe_event").expect("kind")
}

async fn rows(pool: &PgPool) -> Vec<sqlx::postgres::PgRow> {
    sqlx::query(SELECT).fetch_all(pool).await.expect("select")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audit_entries_are_appended_with_all_columns() {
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
    let store = PgAuditStore::new(pool.clone());

    // 時刻の列は NOT NULL・既定値なしの bigint で、timestamp 系の列は 0 件。
    let (ty, nullable, dflt): (String, String, Option<String>) = {
        let r = sqlx::query(concat!(
            "SELECT data_type, is_nullable, column_default FROM information_schema.columns ",
            "WHERE table_name = 'audit_entries' AND column_name = 'at_ms'"
        ))
        .fetch_one(&pool)
        .await
        .expect("column");
        (r.get(0), r.get(1), r.get(2))
    };
    assert_eq!(
        (ty.as_str(), nullable.as_str(), dflt),
        ("bigint", "NO", None)
    );
    let n: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.columns ",
        "WHERE table_name = 'audit_entries' AND data_type LIKE 'timestamp%'"
    ))
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(n, 0);

    let pid = PrincipalId::new(vec![1, 2, 3]).expect("pid");
    let targets: Vec<(AuditTarget, &str, Vec<u8>)> = vec![
        (
            AuditTarget::Principal(pid.clone()),
            "principal",
            vec![1, 2, 3],
        ),
        (
            AuditTarget::Credential(CredentialId::new(vec![4, 5]).expect("cid")),
            "credential",
            vec![4, 5],
        ),
        (
            AuditTarget::SigningKey(SigningKeyId::new("kid-a".to_owned()).expect("kid")),
            "signing_key",
            b"kid-a".to_vec(),
        ),
        (
            AuditTarget::DeviceRequest(DeviceRequestId::new(vec![6, 7]).expect("did")),
            "device_request",
            vec![6, 7],
        ),
    ];
    let src = AuditSource::new(
        "192.0.2.7".parse().unwrap(),
        Some("198.51.100.9".parse().unwrap()),
    );
    for (t, _, _) in &targets {
        let e = NewAuditEntry::new(kind(), 1_700_000_000_000)
            .with_actor(AuditActor::Principal(pid.clone()))
            .with_target(t.clone())
            .with_detail(AuditDetail::new("bad_code").unwrap())
            .with_source(src.clone())
            .with_issuance(AuditIssuance::new(
                AuditClientId::new(vec![9, 8, 7]).expect("client"),
                AuditSid::new(vec![6]).expect("sid"),
                AuditAuthnEventPair::new(
                    AuditAuthnEventId::new(vec![5, 4]).expect("event"),
                    AuditSectorAuthnEventId::new(vec![0x5E, 1]).expect("sector"),
                ),
            ))
            .with_confirmation(AuditConfirmation::new(
                true,
                AuditConfirmationMethod::VideoCall,
                AuditConfirmationId::new("conf-1").expect("id"),
            ));
        assert_eq!(store.append_audit_entry(&e).await, Ok(()));
    }
    let got = rows(&pool).await;
    assert_eq!(got.len(), 4);
    for (r, (_, tk, tid)) in got.iter().zip(&targets) {
        assert_eq!(r.get::<String, _>("kind"), "probe_event");
        assert_eq!(
            r.get::<Option<String>, _>("actor_kind").as_deref(),
            Some("principal")
        );
        assert_eq!(r.get::<Option<Vec<u8>>, _>("actor_id"), Some(vec![1, 2, 3]));
        assert_eq!(
            r.get::<Option<String>, _>("target_kind").as_deref(),
            Some(*tk)
        );
        assert_eq!(r.get::<Option<Vec<u8>>, _>("target_id").as_ref(), Some(tid));
        assert_eq!(
            r.get::<Option<String>, _>("detail").as_deref(),
            Some("bad_code")
        );
        assert_eq!(
            r.get::<Option<String>, _>("peer").as_deref(),
            Some("192.0.2.7")
        );
        assert_eq!(
            r.get::<Option<String>, _>("client").as_deref(),
            Some("198.51.100.9")
        );
        assert_eq!(
            r.get::<Option<Vec<u8>>, _>("issuance_client"),
            Some(vec![9, 8, 7])
        );
        assert_eq!(r.get::<Option<Vec<u8>>, _>("issuance_sid"), Some(vec![6]));
        assert_eq!(
            r.get::<Option<Vec<u8>>, _>("issuance_auth_event_internal"),
            Some(vec![5, 4])
        );
        // AAUD-4: 内部の値と sector ごとの値は入れ違わずに入る。
        assert_eq!(
            r.get::<Option<Vec<u8>>, _>("issuance_auth_event_sector"),
            Some(vec![0x5E, 1])
        );
        assert_eq!(
            r.get::<Option<bool>, _>("confirmation_confirmed"),
            Some(true)
        );
        assert_eq!(
            r.get::<Option<String>, _>("confirmation_method").as_deref(),
            Some("video_call")
        );
        assert_eq!(
            r.get::<Option<String>, _>("confirmation_id").as_deref(),
            Some("conf-1")
        );
        assert_eq!(r.get::<i64, _>("at_ms"), 1_700_000_000_000);
    }
    sqlx::query("TRUNCATE audit_entries")
        .execute(&pool)
        .await
        .expect("truncate");

    // 最小の追記は、ほかの欄が全て NULL。
    assert_eq!(
        store
            .append_audit_entry(&NewAuditEntry::new(kind(), 0))
            .await,
        Ok(())
    );
    let r = &rows(&pool).await[0];
    assert_eq!(r.get::<i64, _>("at_ms"), 0);
    for c in ["actor_kind", "target_kind", "detail", "peer", "client"] {
        assert!(r.get::<Option<String>, _>(c).is_none(), "{c}");
    }
    assert!(r.get::<Option<Vec<u8>>, _>("actor_id").is_none());
    assert!(r.get::<Option<Vec<u8>>, _>("target_id").is_none());
    for c in [
        "issuance_client",
        "issuance_sid",
        "issuance_auth_event_internal",
        "issuance_auth_event_sector",
    ] {
        assert!(r.get::<Option<Vec<u8>>, _>(c).is_none(), "{c}");
    }
    assert!(r.get::<Option<bool>, _>("confirmation_confirmed").is_none());
    assert!(r.get::<Option<String>, _>("confirmation_method").is_none());
    assert!(r.get::<Option<String>, _>("confirmation_id").is_none());
    sqlx::query("TRUNCATE audit_entries")
        .execute(&pool)
        .await
        .expect("truncate");

    // IPv6 の peer と client なし。時刻の値はそのまま残り、同じ追記は 2 行になる。
    let v6 = AuditSource::new("2001:db8::1".parse().unwrap(), None);
    for at in [1, i64::MAX, i64::MIN, 4_102_444_800_000] {
        let e = NewAuditEntry::new(kind(), at).with_source(v6.clone());
        assert_eq!(store.append_audit_entry(&e).await, Ok(()));
    }
    let dup = NewAuditEntry::new(kind(), 9);
    assert_eq!(store.append_audit_entry(&dup).await, Ok(()));
    assert_eq!(store.append_audit_entry(&dup).await, Ok(()));
    let got = rows(&pool).await;
    let ats: Vec<i64> = got.iter().map(|r| r.get("at_ms")).collect();
    assert_eq!(ats, vec![1, i64::MAX, i64::MIN, 4_102_444_800_000, 9, 9]);
    assert_eq!(
        got[0].get::<Option<String>, _>("peer").as_deref(),
        Some("2001:db8::1")
    );
    assert!(got[0].get::<Option<String>, _>("client").is_none());

    // 素の SQL でも、契約の型と同じ規則を表が持つ。
    for bad in [
        "INSERT INTO audit_entries (kind, at_ms) VALUES ('Bad', 1)",
        "INSERT INTO audit_entries (kind, actor_kind, at_ms) VALUES ('k', 'principal', 1)",
        "INSERT INTO audit_entries (kind, target_id, at_ms) VALUES ('k', '\\x01', 1)",
        "INSERT INTO audit_entries (kind, source_client, at_ms) VALUES ('k', '192.0.2.1', 1)",
        "INSERT INTO audit_entries (kind, issuance_sid, at_ms) VALUES ('k', '\\x01', 1)",
        // AAUD-4: 内部の値だけ・sector の値だけの行は表が拒む。
        "INSERT INTO audit_entries (kind, issuance_client, issuance_sid, issuance_auth_event_internal, at_ms) VALUES ('k', '\\x01', '\\x02', '\\x03', 1)",
        "INSERT INTO audit_entries (kind, issuance_client, issuance_sid, issuance_auth_event_sector, at_ms) VALUES ('k', '\\x01', '\\x02', '\\x03', 1)",
        // AAUD-19: 確認の 3 項目は、そろうか全て NULL。方法・ID の形も表が拒む。
        "INSERT INTO audit_entries (kind, confirmation_confirmed, at_ms) VALUES ('k', true, 1)",
        "INSERT INTO audit_entries (kind, confirmation_method, confirmation_id, at_ms) VALUES ('k', 'phone', 'a', 1)",
        "INSERT INTO audit_entries (kind, confirmation_confirmed, confirmation_method, at_ms) VALUES ('k', true, 'phone', 1)",
        "INSERT INTO audit_entries (kind, confirmation_confirmed, confirmation_method, confirmation_id, at_ms) VALUES ('k', true, 'other', 'a', 1)",
        "INSERT INTO audit_entries (kind, confirmation_confirmed, confirmation_method, confirmation_id, at_ms) VALUES ('k', true, 'phone', '', 1)",
        "INSERT INTO audit_entries (kind, confirmation_confirmed, confirmation_method, confirmation_id, at_ms) VALUES ('k', true, 'phone', repeat('a', 65), 1)",
        "INSERT INTO audit_entries (kind, confirmation_confirmed, confirmation_method, confirmation_id, at_ms) VALUES ('k', true, 'phone', 'a b', 1)",
        "INSERT INTO audit_entries (kind, confirmation_confirmed, confirmation_method, confirmation_id, at_ms) VALUES ('k', true, 'phone', E'a\\n', 1)",
    ] {
        assert!(sqlx::query(bad).execute(&pool).await.is_err(), "{bad}");
    }

    pool.close().await;
    running.stop().expect("stops");
}
