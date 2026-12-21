//! TASK-504 (6/8): 使用・消費・失効・期限切れを含む一連の操作を流した認証 DB の全表をダンプし、
//! 各種 1,000 件の発行値を登録簿に残す（SECR-1・SECR-34・AAUD-30・AUDB-16）。Docker が要るので `#[ignore]`（`make it-db`）。
//! 7/8（#693）で、ダンプを値・base64・16 進で走査して一致 0 件を確かめる。変異 M25-1 は `storage_dump_m25_1_pg.rs`（#694）。
//! 参照実装・〔仮想〕での合格で、確定に数えない（ACPT-7・CG-2）。出力には件数と表の名前だけを出す（SECR-23）。

mod common;

use common::storage_dump::{PER_KIND, dump_tables, run_all, scan_dump};
use common::{rand_secret, sha256};
use fandhe_auth_it_harness::scan_registry::RegistryKind;
use fandhe_auth_it_harness::secret_scan::Form;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

async fn count(pool: &sqlx::PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn full_dump_after_use_consume_revoke_expire() {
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
        .max_connections(8)
        .connect_with(opts)
        .await
        .expect("connect");

    let run = run_all(&pool).await;

    // (a) 各種 1,000 件以上の発行値が登録されている（回転・交換の値を含むので refresh は超える）。
    for kind in [
        RegistryKind::SessionValue,
        RegistryKind::RefreshToken,
        RegistryKind::AuthorizationCode,
        RegistryKind::InvitationToken,
        RegistryKind::UserCode,
    ] {
        let n = run
            .registry
            .entries()
            .iter()
            .filter(|e| e.kind() == kind)
            .count();
        assert!(n >= PER_KIND, "registered count below {PER_KIND}");
    }
    let keys = run
        .registry
        .entries()
        .iter()
        .filter(|e| e.kind() == RegistryKind::HmacKey)
        .count();
    assert_eq!(keys, 1);

    // (b) 状態ごとの操作の数がどの種類でも 0 でない（使用・消費・失効・期限切れのどれかを必ず含む）。
    for (name, o) in &run.outcomes {
        // 招待には失効操作が未実装のため、失効は要求せず再提示の拒否を別に数える。
        let invalidated = if *name == "invitation" {
            o.replay_rejected
        } else {
            o.revoked
        };
        assert!(
            o.used + o.consumed > 0 && o.expired > 0 && invalidated > 0,
            "state coverage missing for {name}"
        );
    }
    assert!(count(&pool, "SELECT count(*) FROM auth_codes WHERE consumed").await > 0);
    assert!(count(&pool, "SELECT count(*) FROM invitations WHERE consumed").await > 0);
    assert!(
        count(
            &pool,
            "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL"
        )
        .await
            > 0
    );
    assert!(
        count(
            &pool,
            "SELECT count(*) FROM refresh_lineages WHERE revoked_at_ms IS NOT NULL"
        )
        .await
            > 0
    );
    for state in ["approved", "denied", "exchanged"] {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM device_requests WHERE state = $1")
            .bind(state)
            .fetch_one(&pool)
            .await
            .expect("state count");
        assert!(n > 0, "device state {state} missing");
    }

    // (c) 全表のダンプを取る。先頭はプレーンの形で、表の集合がカタログと一致する（全表が入った）。
    let bytes = dump.plain_dump().expect("dump");
    assert!(
        bytes
            .windows(27)
            .take(64)
            .any(|w| w == b"-- PostgreSQL database dump")
    );
    let catalog: std::collections::BTreeSet<String> =
        sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname = 'public'")
            .fetch_all(&pool)
            .await
            .expect("catalog")
            .into_iter()
            .collect();
    assert!(!catalog.is_empty());
    assert_eq!(
        dump_tables(&bytes),
        catalog,
        "dump tables differ from catalog"
    );

    // (e) 走査: 値・base64（標準・URL 安全）・16 進と JWT の形が 0 件で、検査不能が無い。対照も通る。
    // skipped_variants はユーザーコードが base64 として読めて短く復号されるための報告で、条件にしない。
    // 失敗の文言は summary()（件数と固定の語）だけにし、値・ダンプを出さない。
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

    // refresh_tokens は 32 バイトのダイジェストと ID・時刻だけで、文字列・JSON の列が 0 件（SECR-1。M25-1 の対照）。
    assert_eq!(
        count(
            &pool,
            concat!(
                "SELECT count(*) FROM information_schema.columns ",
                "WHERE table_schema = 'public' AND table_name = 'refresh_tokens' ",
                "AND data_type IN ('text', 'character varying', 'json', 'jsonb')"
            )
        )
        .await,
        0
    );

    // (d) 陽性対照: 期待のハッシュ（bytea の 16 進の出力）がダンプに入っている。ダンプが空でも列が空でも通らない。
    let probe = rand_secret();
    sqlx::query(
        "INSERT INTO device_requests (request_id, state, expires_at) VALUES ($1, 'pending', 1)",
    )
    .bind(sha256(&probe))
    .execute(&pool)
    .await
    .expect("probe");
    let bytes = dump.plain_dump().expect("dump 2");
    let hex: String = sha256(&probe).iter().map(|b| format!("{b:02x}")).collect();
    let found = bytes.windows(hex.len()).any(|w| w == hex.as_bytes());
    assert!(found, "positive control missing");

    pool.close().await;
    running.stop().expect("stops");
}
