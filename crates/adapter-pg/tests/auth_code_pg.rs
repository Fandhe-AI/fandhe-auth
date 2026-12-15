//! 認可コードの発行の PostgreSQL 参照実装の確認（TASK-589 2/8。AUDB-10・AUDB-11）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。交換・発行物の保存・再提示の失効は同ファイルの exchange_*、契約テストは `auth_code_contract_pg.rs`。

mod common;

use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgSessionStore, install_auth_code_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeGrant, AuthCodeGrantId, AuthCodeStore, AuthCodeValue,
    ChangeKind, IssuedTokenSet, NewAuthCode, Recorded, Rejection, SessionId, SessionRevocation,
    SessionStore, StoreError,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn grant_of(tag: u8) -> AuthCodeGrant {
    test_grant(AuthCodeGrantId::new(vec![tag; 16]).expect("grant"), tag).expect("grant")
}

fn binding_of(tag: u8) -> AuthCodeBinding {
    binding_for(&grant_of(tag))
}

fn new_code(value: &str, grant: u8, session: &str, expires: i64) -> NewAuthCode {
    NewAuthCode::new(
        AuthCodeValue::new(SecretString::new(value.to_owned())).expect("value"),
        grant_of(grant),
        SessionId::new(session).expect("session"),
        expires,
    )
}

const DUPLICATE: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyRegistered));

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn auth_code_is_issued_hashed_and_never_overwritten() {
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
    // 認証セッションの表は作らない: 発行はセッションの有効性を条件にしない（AUDB-11）。
    install_auth_code_schema(&pool).await.expect("schema");

    // (a) 列は 11 で平文の列が無く、型は bytea・bigint・boolean・text・ARRAY、主キーは 1 件。
    let cols: Vec<(String, String)> = sqlx::query_as(concat!(
        "SELECT column_name::text, data_type::text FROM information_schema.columns ",
        "WHERE table_name = 'auth_codes' ORDER BY column_name"
    ))
    .fetch_all(&pool)
    .await
    .expect("columns");
    let want = [
        ("auth_time_ms", "bigint"),
        ("binding_mismatch", "boolean"),
        ("client_id", "bytea"),
        ("code_sha256", "bytea"),
        ("consumed", "boolean"),
        ("expires_at_ms", "bigint"),
        ("grant_id", "bytea"),
        ("pkce_s256", "bytea"),
        ("redirect_uri", "text"),
        ("scope", "ARRAY"),
        ("session_id_sha256", "bytea"),
    ];
    assert_eq!(cols.len(), want.len());
    for (c, w) in cols.iter().zip(want) {
        assert_eq!((c.0.as_str(), c.1.as_str()), w);
    }
    let pk: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'auth_codes' AND constraint_type = 'PRIMARY KEY' ",
        "AND constraint_name = 'auth_codes_code_sha256_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("pk");
    assert_eq!(pk, 1);

    let store = PgAuthCodeStore::new(pool.clone());
    assert_eq!(format!("{store:?}"), "PgAuthCodeStore(..)");

    // (b) 発行で 1 行が入り、保存値は独立に計算した SHA-256 と一致し、平文はどの列にも無い。
    let (c1, s1) = (rand_secret(), rand_secret());
    assert_eq!(
        store.issue_auth_code(&new_code(&c1, 1, &s1, 5_000)).await,
        Ok(())
    );
    // 期待の SHA-256 は Rust 側で計算し、平文は DB へ送らない（SECR-23）。
    let (code_hash, grant, session_hash, exp, consumed): (Vec<u8>, Vec<u8>, Vec<u8>, i64, bool) =
        sqlx::query_as(
            "SELECT code_sha256, grant_id, session_id_sha256, expires_at_ms, consumed FROM auth_codes",
        )
        .fetch_one(&pool)
        .await
        .expect("row");
    assert_eq!(code_hash, sha256(&c1));
    assert_eq!(session_hash, sha256(&s1));
    assert_eq!(
        (grant.as_slice(), exp, consumed),
        (&[1u8; 16][..], 5_000, false)
    );
    for plain in [&c1, &s1] {
        for col in [&code_hash, &grant, &session_hash] {
            assert!(
                !col.windows(plain.len()).any(|w| w == plain.as_bytes()),
                "平文がどの列にも無い"
            );
        }
    }

    // (c) 同じコードの再発行は別の付与・セッション・期限でも拒否され、行は元のまま 1 件（AUDB-30）。
    assert_eq!(
        store
            .issue_auth_code(&new_code(&c1, 2, &rand_secret(), 9_000))
            .await,
        DUPLICATE
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("rows");
    let (grant, exp): (Vec<u8>, i64) =
        sqlx::query_as("SELECT grant_id, expires_at_ms FROM auth_codes")
            .fetch_one(&pool)
            .await
            .expect("row");
    assert_eq!((rows, grant, exp), (1, vec![1u8; 16], 5_000));

    // (d) 消費済みの行と同じ値の再発行も拒否され、未消費に戻らない。
    sqlx::query("UPDATE auth_codes SET consumed = TRUE")
        .execute(&pool)
        .await
        .expect("consume");
    assert_eq!(
        store.issue_auth_code(&new_code(&c1, 1, &s1, 5_000)).await,
        DUPLICATE
    );
    let consumed: bool = sqlx::query_scalar("SELECT consumed FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("consumed");
    assert!(consumed);

    // (e) 発行の条件を持たない: セッションの行が無くても、過去・遠い将来の期限でも発行できる。
    for exp in [0_i64, -1, i64::MAX] {
        assert_eq!(
            store
                .issue_auth_code(&new_code(&rand_secret(), 3, &rand_secret(), exp))
                .await,
            Ok(())
        );
    }

    // 交換は別の試験（exchange_*）で確かめる。

    // (f) 誤りの Debug にコードやセッションの値は出ない。
    let dbg = format!(
        "{:?}",
        store.issue_auth_code(&new_code(&c1, 1, &s1, 1)).await
    );
    assert!(!dbg.contains(&c1) && !dbg.contains(&s1));

    pool.close().await;
    running.stop().expect("stops");
}

fn issued_with(refresh: &str, jti: u8) -> IssuedTokenSet {
    IssuedTokenSet::new(
        SecretString::new(refresh.to_owned()),
        AccessTokenJti::new(vec![jti; 16]).expect("jti"),
        10_000,
        11_000,
    )
    .expect("issued")
}

fn issued() -> IssuedTokenSet {
    issued_with(&rand_secret(), 7)
}

type IssuedRow = (Vec<u8>, Vec<u8>, i64, i64, Option<i64>);

async fn issued_rows(pool: &sqlx::PgPool, code: &str) -> Vec<IssuedRow> {
    sqlx::query_as(concat!(
        "SELECT refresh_sha256, access_jti, refresh_expires_at_ms, access_expires_at_ms, revoked_at_ms ",
        "FROM auth_code_issued_tokens WHERE code_sha256 = $1"
    ))
    .bind(sha256(code))
    .fetch_all(pool)
    .await
    .expect("issued rows")
}

async fn issued_total(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
        .fetch_one(pool)
        .await
        .expect("count")
}

fn value_of(s: &str) -> AuthCodeValue {
    AuthCodeValue::new(SecretString::new(s.to_owned())).expect("value")
}

const CONSUMED: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);
const EXPIRED: StoreError = StoreError::Rejected(Rejection::Expired);

async fn consumed_of(pool: &sqlx::PgPool, code: &str) -> bool {
    sqlx::query_scalar("SELECT consumed FROM auth_codes WHERE code_sha256 = $1")
        .bind(sha256(code))
        .fetch_one(pool)
        .await
        .expect("consumed")
}

/// グラントの照合の確認（TASK-609 2/8。AUDB-48・OPRV-32・OPRV-34）。参照実装での合格で、組込み先の合格に数えず確定にしない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_matches_the_stored_grant_and_consumes_on_mismatch() {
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
    install_session_schema(&pool).await.expect("sessions");
    install_auth_code_schema(&pool).await.expect("codes");
    let store = PgAuthCodeStore::new(pool.clone());
    let sessions = PgSessionStore::new(pool.clone());
    let issue = async |tag: u8| {
        let sess = rand_secret();
        sessions
            .seed_session(
                &SessionId::new(sess.clone()).expect("session"),
                100,
                90,
                10_000,
            )
            .await
            .expect("seed");
        let c = rand_secret();
        assert_eq!(
            store
                .issue_auth_code(&new_code(&c, tag, &sess, 5_000))
                .await,
            Ok(())
        );
        c
    };
    let grant = grant_of(3);
    let other = grant_of(4);
    let wrong_client = AuthCodeBinding::new(
        other.client().clone(),
        Some(grant.redirect_uri().clone()),
        Some(grant.pkce().clone()),
    );
    let wrong_uri = AuthCodeBinding::new(
        grant.client().clone(),
        Some(other.redirect_uri().clone()),
        Some(grant.pkce().clone()),
    );
    let wrong_pkce = AuthCodeBinding::new(
        grant.client().clone(),
        Some(grant.redirect_uri().clone()),
        Some(other.pkce().clone()),
    );
    let no_uri = AuthCodeBinding::new(grant.client().clone(), None, Some(grant.pkce().clone()));
    let no_pkce = AuthCodeBinding::new(
        grant.client().clone(),
        Some(grant.redirect_uri().clone()),
        None,
    );

    // (a) 一致する提示は、発行時の付与を全部同じ値で返す。
    let c = issue(3).await;
    let got = store
        .exchange_auth_code(
            &value_of(&c),
            &binding_of(3),
            1_000,
            recorded_issued(&issued()),
        )
        .await;
    assert_eq!(got.expect("exchanged"), grant);

    // (b) 不一致の提示は拒否され、消費は確定し、発行物は 0 件で、その後の正しい提示も拒否される。
    for bad in [&wrong_client, &wrong_uri, &wrong_pkce, &no_uri, &no_pkce] {
        let c = issue(3).await;
        let total_before = issued_total(&pool).await;
        assert_eq!(
            store
                .exchange_auth_code(&value_of(&c), bad, 1_000, recorded_issued(&issued()))
                .await
                .err(),
            Some(CONSUMED)
        );
        assert!(consumed_of(&pool, &c).await);
        assert_eq!(issued_total(&pool).await, total_before);
        assert_eq!(
            store
                .exchange_auth_code(
                    &value_of(&c),
                    &binding_of(3),
                    1_001,
                    recorded_issued(&issued())
                )
                .await
                .err(),
            Some(CONSUMED)
        );
        assert_eq!(issued_total(&pool).await, total_before);
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 交換の確認（TASK-589 3/8。AUDB-10・AUDB-11・AUDB-16）。参照実装での合格で、組込み先の合格に数えず確定にしない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_is_once_only_and_requires_a_live_session() {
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
        .max_connections(16)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("sessions");
    install_auth_code_schema(&pool).await.expect("codes");
    let store = PgAuthCodeStore::new(pool.clone());
    let sessions = PgSessionStore::new(pool.clone());
    let seed = async |exp: i64| {
        let s = rand_secret();
        sessions
            .seed_session(&SessionId::new(s.clone()).expect("session"), 100, 90, exp)
            .await
            .expect("seed");
        s
    };

    // (a) 有効なセッションのコードは交換でき、付与が返り、行は消費済みになる。
    let sess = seed(10_000).await;
    let c = rand_secret();
    assert_eq!(
        store.issue_auth_code(&new_code(&c, 5, &sess, 5_000)).await,
        Ok(())
    );
    let first_refresh = rand_secret();
    let got = store
        .exchange_auth_code(
            &value_of(&c),
            &binding_of(5),
            1_000,
            recorded_issued(&issued_with(&first_refresh, 7)),
        )
        .await;
    assert_eq!(got.expect("exchanged"), grant_of(5));
    assert!(consumed_of(&pool, &c).await);
    // 発行物は 1 行で、refresh は独立に計算した SHA-256 だけが入り、未失効。
    let want = (sha256(&first_refresh), vec![7u8; 16], 10_000, 11_000, None);
    assert_eq!(issued_rows(&pool, &c).await, vec![want.clone()]);

    // (f) 消費済みの再提示は、時刻によらず拒否され、最初の発行物が失効する。渡した issued は保存しない。
    let second_refresh = rand_secret();
    let err = store
        .exchange_auth_code(
            &value_of(&c),
            &binding_of(5),
            1_001,
            recorded_issued(&issued_with(&second_refresh, 8)),
        )
        .await
        .err();
    assert_eq!(err, Some(CONSUMED));
    assert!(!format!("{err:?}").contains(&c));
    assert_eq!(
        issued_rows(&pool, &c).await,
        vec![(want.0.clone(), want.1.clone(), 10_000, 11_000, Some(1_001))]
    );
    let stray: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE refresh_sha256 = $1",
    )
    .bind(sha256(&second_refresh))
    .fetch_one(&pool)
    .await
    .expect("stray");
    assert_eq!(stray, 0);
    // (f2) もう一度の再提示でも拒否で、最初の失効の時刻のまま。
    assert_eq!(
        store
            .exchange_auth_code(
                &value_of(&c),
                &binding_of(5),
                9_999_999,
                recorded_issued(&issued())
            )
            .await
            .err(),
        Some(CONSUMED)
    );
    assert_eq!(issued_rows(&pool, &c).await[0].4, Some(1_001));
    // (f3) セッション失効の後の再提示も拒否で、発行物は失効する。
    let sess4 = seed(10_000).await;
    let c5 = rand_secret();
    assert_eq!(
        store
            .issue_auth_code(&new_code(&c5, 4, &sess4, 5_000))
            .await,
        Ok(())
    );
    assert!(
        store
            .exchange_auth_code(
                &value_of(&c5),
                &binding_of(4),
                1_000,
                recorded_issued(&issued())
            )
            .await
            .is_ok()
    );
    let rec = Recorded::new(
        SessionRevocation::new(SessionId::new(sess4.clone()).expect("session"), 500),
        ChangeKind::Revocation,
    );
    assert_eq!(sessions.revoke_session(rec).await, Ok(()));
    assert_eq!(
        store
            .exchange_auth_code(
                &value_of(&c5),
                &binding_of(4),
                1_500,
                recorded_issued(&issued())
            )
            .await
            .err(),
        Some(CONSUMED)
    );
    assert_eq!(issued_rows(&pool, &c5).await[0].4, Some(1_500));

    // (b) 同じコードの同時交換は成功がちょうど 1 件（AUDB-10）。
    // 負けた側の再提示が勝った側の発行物を失効させる（契約の文の帰結）。
    for _ in 0..10 {
        let c = rand_secret();
        assert_eq!(
            store.issue_auth_code(&new_code(&c, 6, &sess, 5_000)).await,
            Ok(())
        );
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let st = PgAuthCodeStore::new(pool.clone());
            let v = value_of(&c);
            tasks.push(tokio::spawn(async move {
                st.exchange_auth_code(&v, &binding_of(6), 1_000, recorded_issued(&issued()))
                    .await
                    .is_ok()
            }));
        }
        let mut ok = 0;
        for t in tasks {
            ok += usize::from(t.await.expect("join"));
        }
        assert_eq!(ok, 1);
        assert!(consumed_of(&pool, &c).await);
        let rows = issued_rows(&pool, &c).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].4, Some(1_000));
    }

    // (c) 失効したセッションのコードは成功 0 件で、行は未消費のまま（AUDB-11）。
    let sess2 = seed(10_000).await;
    let c2 = rand_secret();
    assert_eq!(
        store
            .issue_auth_code(&new_code(&c2, 7, &sess2, 5_000))
            .await,
        Ok(())
    );
    let rec = Recorded::new(
        SessionRevocation::new(SessionId::new(sess2.clone()).expect("session"), 500),
        ChangeKind::Revocation,
    );
    assert_eq!(sessions.revoke_session(rec).await, Ok(()));
    assert_eq!(
        store
            .exchange_auth_code(
                &value_of(&c2),
                &binding_of(7),
                1_000,
                recorded_issued(&issued())
            )
            .await
            .err(),
        Some(EXPIRED)
    );
    assert!(!consumed_of(&pool, &c2).await);
    assert!(issued_rows(&pool, &c2).await.is_empty());

    // (d) 期限ちょうどは期限切れ（セッション・コードの両方。AUDB-16）。行は未消費。
    let sess3 = seed(2_000).await;
    let c3 = rand_secret();
    assert_eq!(
        store
            .issue_auth_code(&new_code(&c3, 8, &sess3, 5_000))
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .exchange_auth_code(
                &value_of(&c3),
                &binding_of(8),
                2_000,
                recorded_issued(&issued())
            )
            .await
            .err(),
        Some(EXPIRED)
    );
    assert!(!consumed_of(&pool, &c3).await);
    assert!(issued_rows(&pool, &c3).await.is_empty());
    let c4 = rand_secret();
    assert_eq!(
        store.issue_auth_code(&new_code(&c4, 9, &sess, 3_000)).await,
        Ok(())
    );
    assert_eq!(
        store
            .exchange_auth_code(
                &value_of(&c4),
                &binding_of(9),
                3_000,
                recorded_issued(&issued())
            )
            .await
            .err(),
        Some(EXPIRED)
    );
    assert!(!consumed_of(&pool, &c4).await);
    assert!(issued_rows(&pool, &c4).await.is_empty());

    // (e) 保存されていない値は拒否で、どの行も変わらない。
    let (total_before, revoked_before) = (
        issued_total(&pool).await,
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM auth_code_issued_tokens WHERE revoked_at_ms IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("revoked"),
    );
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(
        store
            .exchange_auth_code(
                &value_of(&rand_secret()),
                &binding_of(1),
                1,
                recorded_issued(&issued())
            )
            .await
            .err(),
        Some(CONSUMED)
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(before, after);
    assert_eq!(issued_total(&pool).await, total_before);
    let revoked_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE revoked_at_ms IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("revoked");
    assert_eq!(revoked_after, revoked_before);

    pool.close().await;
    running.stop().expect("stops");
}

async fn record_count(pool: &sqlx::PgPool, code: &str, kind: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_change_records WHERE code_sha256 = $1 AND kind = $2",
    )
    .bind(sha256(code))
    .bind(kind)
    .fetch_one(pool)
    .await
    .expect("records")
}

async fn issued_count(pool: &sqlx::PgPool, code: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens WHERE code_sha256 = $1")
        .bind(sha256(code))
        .fetch_one(pool)
        .await
        .expect("issued")
}

/// 交換が発行の記録も同じ操作で書くことの確認（TASK-619 2/4。AUDB-52・HOST-11）。
/// 書き方だけの確認で、途中失敗の注入は 3/4。参照実装での合格で、組込み先の合格に数えず確定にしない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_writes_its_change_records_in_the_same_operation() {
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
    install_session_schema(&pool).await.expect("sessions");
    install_auth_code_schema(&pool).await.expect("codes");
    let store = PgAuthCodeStore::new(pool.clone());
    let sessions = PgSessionStore::new(pool.clone());
    let sess = rand_secret();
    sessions
        .seed_session(
            &SessionId::new(sess.clone()).expect("session"),
            100,
            90,
            10_000,
        )
        .await
        .expect("seed");

    // 成功の交換: 発行の記録が 1 行、失効の記録は 0 行、発行物は 1 行。
    let c = rand_secret();
    assert_eq!(
        store.issue_auth_code(&new_code(&c, 5, &sess, 5_000)).await,
        Ok(())
    );
    assert!(
        store
            .exchange_auth_code(
                &value_of(&c),
                &binding_of(5),
                1_000,
                recorded_issued(&issued())
            )
            .await
            .is_ok()
    );
    assert_eq!(record_count(&pool, &c, "issuance").await, 1);
    assert_eq!(record_count(&pool, &c, "revocation").await, 0);
    assert_eq!(issued_count(&pool, &c).await, 1);

    // 再提示 2 回: 失効の記録は 1 行のまま増えず、発行の記録も 1 行のまま。
    for now in [1_001, 1_002] {
        assert_eq!(
            store
                .exchange_auth_code(
                    &value_of(&c),
                    &binding_of(5),
                    now,
                    recorded_issued(&issued())
                )
                .await
                .err(),
            Some(CONSUMED)
        );
    }
    assert_eq!(record_count(&pool, &c, "revocation").await, 1);
    assert_eq!(record_count(&pool, &c, "issuance").await, 1);

    // 期限切れ・未知の値の拒否では記録も発行物も増えない。
    let late = rand_secret();
    assert_eq!(
        store
            .issue_auth_code(&new_code(&late, 6, &sess, 5_000))
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .exchange_auth_code(
                &value_of(&late),
                &binding_of(6),
                5_000,
                recorded_issued(&issued())
            )
            .await
            .err(),
        Some(EXPIRED)
    );
    assert_eq!(record_count(&pool, &late, "issuance").await, 0);
    assert_eq!(record_count(&pool, &late, "revocation").await, 0);
    assert_eq!(issued_count(&pool, &late).await, 0);

    // Issuance を含まない種別は DB に触れず Unknown で、コードは未消費のまま。
    let c2 = rand_secret();
    assert_eq!(
        store.issue_auth_code(&new_code(&c2, 7, &sess, 5_000)).await,
        Ok(())
    );
    let set = issued();
    let only_revocation = Recorded::new(&set, ChangeKind::Revocation);
    assert_eq!(
        store
            .exchange_auth_code(&value_of(&c2), &binding_of(7), 1_000, only_revocation)
            .await
            .err(),
        Some(StoreError::Unknown)
    );
    assert!(!consumed_of(&pool, &c2).await);
    assert_eq!(issued_count(&pool, &c2).await, 0);
    assert_eq!(record_count(&pool, &c2, "issuance").await, 0);

    // Issuance だけ（Revocation 無し）: 成功は通り、再提示は Unknown で、発行物の失効は確定し（AUDB-10）、失効の記録は書けない。
    // 期限切れ・未知の値は Revocation 無しでも拒否の種類のまま返る。
    let c3 = rand_secret();
    assert_eq!(
        store.issue_auth_code(&new_code(&c3, 8, &sess, 5_000)).await,
        Ok(())
    );
    let set3 = issued();
    let only_issuance = || Recorded::new(&set3, ChangeKind::Issuance);
    assert!(
        store
            .exchange_auth_code(&value_of(&c3), &binding_of(8), 1_000, only_issuance())
            .await
            .is_ok()
    );
    assert_eq!(
        store
            .exchange_auth_code(&value_of(&c3), &binding_of(8), 1_001, only_issuance())
            .await
            .err(),
        Some(StoreError::Unknown)
    );
    assert_eq!(record_count(&pool, &c3, "revocation").await, 0);
    let revoked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE code_sha256 = $1 AND revoked_at_ms IS NOT NULL",
    )
    .bind(sha256(&c3))
    .fetch_one(&pool)
    .await
    .expect("revoked");
    assert_eq!(revoked, 1);
    assert_eq!(
        store
            .exchange_auth_code(&value_of(&late), &binding_of(6), 5_000, only_issuance())
            .await
            .err(),
        Some(EXPIRED)
    );
    let unknown = rand_secret();
    assert_eq!(
        store
            .exchange_auth_code(&value_of(&unknown), &binding_of(1), 1_000, only_issuance())
            .await
            .err(),
        Some(CONSUMED)
    );
    running.stop().expect("stops");
}
