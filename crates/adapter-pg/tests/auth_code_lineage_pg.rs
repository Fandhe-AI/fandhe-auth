//! 認可コードの交換で始める refresh の系列の、行の残り方と競合の確認（TASK-594。AUDB-10・AUDB-18・AUDB-52）。
//! 契約の読み返しでは見えない行（空の系列・通知）を SQL で数える。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格にも確定にも数えない（ACPT-7）。

mod common;

use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    AuthCodeFault, PgAuthCodeStore, PgRevocationStore, PgSessionStore, PgTokenStore,
    install_auth_code_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId,
    AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet, NewAuthCode, NewRefresh,
    PresentedRefresh, Recorded, RefreshJti, RefreshRotation, RefreshRotationOutcome, Rejection,
    RevocationStore, SessionId, SessionRevocation, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 交換で始まる系列の発行先（[`seed`] のコードのクライアント）。
fn client() -> AuthCodeClientId {
    let id = AuthCodeGrantId::new(vec![1; 16]).expect("grant id");
    test_grant(id, 1).expect("grant").client().clone()
}

const NOW: i64 = 200;
const CODE_EXP: i64 = 5_000;
const TOKEN_EXP: i64 = 10_000;
const CONCURRENT_TRIALS: u32 = 50;
const CONSUMED: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);

async fn start() -> (RunningHarness, PgPool) {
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
    (running, pool)
}

/// 発行済みのコードと、そのセッション。
struct Seeded {
    value: AuthCodeValue,
    session: SessionId,
    grant: AuthCodeGrant,
    binding: AuthCodeBinding,
}

async fn seed(pool: &PgPool) -> Seeded {
    let grant = test_grant(AuthCodeGrantId::new(vec![1; 16]).expect("grant id"), 1).expect("grant");
    seed_grant(pool, grant).await
}

async fn seed_grant(pool: &PgPool, grant: AuthCodeGrant) -> Seeded {
    let session = SessionId::new(rand_secret()).expect("session");
    PgSessionStore::new(pool.clone())
        .seed_standard_session(&session, 100, 90, 10_000)
        .await
        .expect("seed session");
    // `AuthCodeValue` は写せないので、発行に渡す分と交換に使う分を同じ値から作る。
    let raw = rand_secret();
    let value = AuthCodeValue::new(SecretString::new(raw.clone())).expect("value");
    let new = NewAuthCode::new(
        AuthCodeValue::new(SecretString::new(raw)).expect("value"),
        grant.clone(),
        session.clone(),
        CODE_EXP,
    );
    PgAuthCodeStore::new(pool.clone())
        .issue_auth_code(&new)
        .await
        .expect("issue");
    Seeded {
        value,
        session,
        binding: binding_for(&grant),
        grant,
    }
}

/// refresh の値。jti は値の SHA-256 にする。
fn refresh(value: &str) -> NewRefresh {
    NewRefresh::new(
        RefreshJti::new(sha256(value)).expect("jti"),
        SecretString::new(value.to_owned()),
        TOKEN_EXP,
    )
    .expect("refresh")
}

fn set_of(first: NewRefresh) -> IssuedTokenSet {
    IssuedTokenSet::new(
        first,
        AccessTokenJti::new(sha256(&rand_secret())).expect("jti"),
        TOKEN_EXP,
    )
}

async fn exchange(
    pool: &PgPool,
    code: &Seeded,
    set: &IssuedTokenSet,
    now: i64,
) -> Result<AuthCodeGrant, StoreError> {
    PgAuthCodeStore::new(pool.clone())
        .exchange_auth_code(&code.value, &code.binding, now, recorded_issued(set))
        .await
}

async fn rotate(pool: &PgPool, from: &str, to: &str) -> Result<RefreshRotationOutcome, StoreError> {
    let presented = PresentedRefresh::new(SecretString::new(from.to_owned())).expect("presented");
    let change = RefreshRotation::new(presented, client(), refresh(to), NOW).expect("rotation");
    let recorded = Recorded::new(change, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    PgTokenStore::new(pool.clone())
        .rotate_refresh(recorded)
        .await
}

/// 系列・持ち主・refresh・refresh の記録・通知・発行物・認可コードの記録・通知の宛先の行数。
async fn row_counts(pool: &PgPool) -> [i64; 8] {
    let mut out = [0; 8];
    let queries = [
        "SELECT count(*) FROM refresh_lineages",
        "SELECT count(*) FROM refresh_lineage_owners",
        "SELECT count(*) FROM refresh_tokens",
        "SELECT count(*) FROM refresh_change_records",
        "SELECT count(*) FROM outbox_notices",
        "SELECT count(*) FROM auth_code_issued_tokens",
        "SELECT count(*) FROM auth_code_change_records",
        "SELECT count(*) FROM session_token_clients",
    ];
    for (slot, sql) in out.iter_mut().zip(queries) {
        *slot = sqlx::query_scalar(sql)
            .fetch_one(pool)
            .await
            .expect("count");
    }
    out
}

/// refresh の値の系列の (行数, 有効な行数, 失効した jti の記録の数, 通知の数)。
async fn lineage_state(pool: &PgPool, value: &str) -> (i64, i64, i64, i64) {
    sqlx::query_as(concat!(
        "WITH l AS (SELECT lineage_id FROM refresh_tokens WHERE refresh_sha256 = $1) SELECT ",
        "(SELECT count(*) FROM refresh_tokens t, l WHERE t.lineage_id = l.lineage_id), ",
        "(SELECT count(*) FROM refresh_tokens t JOIN refresh_lineages n ON n.lineage_id = t.lineage_id, l ",
        "WHERE t.lineage_id = l.lineage_id AND n.revoked_at_ms IS NULL AND t.consumed_at_ms IS NULL), ",
        "(SELECT count(DISTINCT r.jti) FROM refresh_change_records r, l ",
        "WHERE r.lineage_id = l.lineage_id AND r.kind = 'revocation'), ",
        "(SELECT count(*) FROM refresh_lineage_notice_targets n, l WHERE n.lineage_id = l.lineage_id)",
    ))
    .bind(sha256(value))
    .fetch_one(pool)
    .await
    .expect("lineage state")
}

/// クライアント ID に長さの上限は無いので、btree の索引に入らない長さでも交換が成立し、通知の宛先に残る（SESS-31）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_with_a_long_client_id_keeps_the_notice_client() {
    let (running, pool) = start().await;
    // 圧縮で縮まないように、実行時の乱数を並べる。
    let long: String = (0..128).map(|_| rand_secret()).collect();
    let base = test_grant(AuthCodeGrantId::new(vec![1; 16]).expect("grant id"), 1).expect("grant");
    let grant = AuthCodeGrant::new(
        base.id().clone(),
        AuthCodeClientId::new(long.clone().into_bytes()).expect("client id"),
        base.redirect_uri().clone(),
        base.pkce().clone(),
        base.scope().clone(),
        base.auth_time_ms(),
    );
    let code = seed_grant(&pool, grant).await;
    let ok = exchange(&pool, &code, &set_of(refresh(&rand_secret())), NOW).await;
    assert_eq!(ok, Ok(code.grant.clone()));
    let kept: Vec<Vec<u8>> = sqlx::query_scalar("SELECT client_id FROM session_token_clients")
        .fetch_all(&pool)
        .await
        .expect("clients");
    assert_eq!(kept, [long.into_bytes()]);
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn interrupted_exchange_leaves_no_lineage_rows() {
    let (running, pool) = start().await;
    let store = PgAuthCodeStore::new(pool.clone());
    let interrupted = async |code: &Seeded, at: AuthCodeFault| {
        let set = set_of(refresh(&rand_secret()));
        store
            .exchange_auth_code_interrupted(
                &code.value,
                &code.binding,
                NOW,
                recorded_issued(&set),
                at,
            )
            .await
    };
    for at in [
        AuthCodeFault::AfterConsume,
        AuthCodeFault::AfterLineageStart,
        AuthCodeFault::AfterIssue,
        AuthCodeFault::AfterIssueRecord,
    ] {
        let code = seed(&pool).await;
        let before = row_counts(&pool).await;
        assert_eq!(
            interrupted(&code, at).await,
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(row_counts(&pool).await, before, "{at:?}");
    }
    for at in [
        AuthCodeFault::AfterRevoke,
        AuthCodeFault::AfterLineageRevoke,
        AuthCodeFault::AfterRevocationRecord,
    ] {
        let code = seed(&pool).await;
        let first = rand_secret();
        let ok = exchange(&pool, &code, &set_of(refresh(&first)), NOW).await;
        assert_eq!(ok, Ok(code.grant.clone()), "{at:?}");
        let before = row_counts(&pool).await;
        assert_eq!(
            interrupted(&code, at).await,
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(row_counts(&pool).await, before, "{at:?}");
        assert_eq!(lineage_state(&pool, &first).await, (1, 1, 0, 0), "{at:?}");
    }
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn repeated_replay_keeps_the_first_revocation() {
    let (running, pool) = start().await;
    let code = seed(&pool).await;
    let (first, second) = (rand_secret(), rand_secret());
    let ok = exchange(&pool, &code, &set_of(refresh(&first)), NOW).await;
    assert_eq!(ok, Ok(code.grant.clone()));
    assert_eq!(
        rotate(&pool, &first, &second).await,
        Ok(RefreshRotationOutcome::Rotated)
    );
    for at in [NOW + 1, NOW + 2] {
        let again = set_of(refresh(&rand_secret()));
        assert_eq!(exchange(&pool, &code, &again, at).await, Err(CONSUMED));
    }
    assert_eq!(lineage_state(&pool, &first).await, (2, 0, 2, 1));
    let times: (i64, i64) = sqlx::query_as(concat!(
        "SELECT l.revoked_at_ms, i.revoked_at_ms FROM auth_code_issued_tokens i ",
        "JOIN refresh_lineages l ON l.lineage_id = i.lineage_id",
    ))
    .fetch_one(&pool)
    .await
    .expect("times");
    assert_eq!(times, (NOW + 1, NOW + 1));
    let records: i64 =
        sqlx::query_scalar("SELECT count(*) FROM refresh_change_records WHERE kind = 'revocation'")
            .fetch_one(&pool)
            .await
            .expect("records");
    assert_eq!(records, 2);
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn duplicate_refresh_is_unknown_and_leaves_the_code_unused() {
    let (running, pool) = start().await;
    let stored = seed(&pool).await;
    let value = rand_secret();
    let ok = exchange(&pool, &stored, &set_of(refresh(&value)), NOW).await;
    assert_eq!(ok, Ok(stored.grant.clone()));

    let code = seed(&pool).await;
    let before = row_counts(&pool).await;
    // 同じ値と別の jti、別の値と同じ jti。
    let same_value = NewRefresh::new(
        RefreshJti::new(sha256(&rand_secret())).expect("jti"),
        SecretString::new(value.clone()),
        TOKEN_EXP,
    )
    .expect("refresh");
    let same_jti = NewRefresh::new(
        RefreshJti::new(sha256(&value)).expect("jti"),
        SecretString::new(rand_secret()),
        TOKEN_EXP,
    )
    .expect("refresh");
    for duplicate in [same_value, same_jti] {
        assert_eq!(
            exchange(&pool, &code, &set_of(duplicate), NOW).await,
            Err(StoreError::Unknown)
        );
        assert_eq!(row_counts(&pool).await, before);
    }
    let ok = exchange(&pool, &code, &set_of(refresh(&rand_secret())), NOW).await;
    assert_eq!(ok, Ok(code.grant.clone()));
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn replay_racing_a_rotation_leaves_no_active_refresh() {
    let (running, pool) = start().await;
    for n in 0..CONCURRENT_TRIALS {
        let code = seed(&pool).await;
        let (first, next) = (rand_secret(), rand_secret());
        let ok = exchange(&pool, &code, &set_of(refresh(&first)), NOW).await;
        assert_eq!(ok, Ok(code.grant.clone()), "trial {n}");
        let again = set_of(refresh(&rand_secret()));
        let (replay, rotation) = tokio::join!(
            exchange(&pool, &code, &again, NOW),
            rotate(&pool, &first, &next)
        );
        assert_eq!(replay, Err(CONSUMED), "trial {n}");
        assert!(
            matches!(
                rotation,
                Ok(RefreshRotationOutcome::Rotated) | Err(StoreError::Rejected(Rejection::Expired))
            ),
            "trial {n}: {rotation:?}"
        );
        let (stored, active, revoked, notices) = lineage_state(&pool, &first).await;
        assert_eq!((active, revoked, notices), (0, stored, 1), "trial {n}");
    }
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_racing_a_session_revocation_leaves_no_active_refresh() {
    let (running, pool) = start().await;
    let revocations = PgRevocationStore::new(pool.clone());
    for n in 0..CONCURRENT_TRIALS {
        let code = seed(&pool).await;
        let first = rand_secret();
        let set = set_of(refresh(&first));
        let revocation = SessionRevocation::new(code.session.clone(), NOW);
        let (exchanged, revoked) = tokio::join!(
            exchange(&pool, &code, &set, NOW),
            revocations
                .revoke_session_with_notice(Recorded::new(revocation, ChangeKind::Revocation))
        );
        assert_eq!(revoked, Ok(()), "trial {n}");
        let (stored, active, records, _) = lineage_state(&pool, &first).await;
        // 交換が先に成立したら、失効はその宛先への通知を 1 件書く（SESS-31）。
        let notices: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM revocation_notice_targets t ",
            "JOIN auth_sessions s ON s.row_id = t.session_row_id ",
            "WHERE s.session_id_sha256 = $1",
        ))
        .bind(sha256(code.session.expose()))
        .fetch_one(&pool)
        .await
        .expect("notices");
        assert_eq!(notices, i64::from(exchanged.is_ok()), "trial {n}");
        match exchanged {
            Ok(_) => assert_eq!((stored, active, records), (1, 0, 1), "trial {n}"),
            Err(StoreError::Rejected(Rejection::Expired)) => assert_eq!(stored, 0, "trial {n}"),
            other => panic!("trial {n}: {other:?}"),
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}
