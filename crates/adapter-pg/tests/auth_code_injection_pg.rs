//! 認可コードの交換で、DB の実際の書き込みの失敗でも「発行だけ」「記録だけ」が残らないことの確かめ（TASK-619 3/4。AUDB-52）。
//! Docker が要るので `#[ignore]`。失敗の注入はこの試験ファイルの中の DDL（trigger）だけで行う（DPOL-30〜32）。
//! 契約の注入（`fault-injection` の口）は `auth_code_contract_pg.rs`。ここは実際の DB の誤りで同じ結果になることを見る。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-52` の確定に数えない（ACPT-7）。回数は試験の条件で要件の値ではない。

use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgSessionStore, install_auth_code_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeGrant, AuthCodeGrantId, AuthCodeStore, AuthCodeValue,
    IssuedTokenSet, NewAuthCode, Rejection, SessionId, StoreError,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const TRIALS: u8 = 10;
const NOW_MS: i64 = 1_700_000_000_000;
const TOKEN_EXPIRES_MS: i64 = NOW_MS + 86_400_000;

const FAULT_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS auth_code_fault_points (point text PRIMARY KEY)";
const FAULT_FUNCTION: &str = "CREATE OR REPLACE FUNCTION auth_code_fault() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    IF EXISTS (SELECT 1 FROM auth_code_fault_points WHERE point = TG_ARGV[0]) THEN \
        RAISE EXCEPTION 'injected' USING ERRCODE = 'P0001'; \
    END IF; RETURN NEW; END $f$";
/// 文の前と後の両方に置く。発行物の保存・発行物の失効・記録の保存のそれぞれの前後。
const FAULT_TRIGGERS: [&str; 6] = [
    "CREATE TRIGGER issue_before BEFORE INSERT ON auth_code_issued_tokens FOR EACH ROW EXECUTE FUNCTION auth_code_fault('issue_before')",
    "CREATE TRIGGER issue_after AFTER INSERT ON auth_code_issued_tokens FOR EACH ROW EXECUTE FUNCTION auth_code_fault('issue_after')",
    "CREATE TRIGGER record_before BEFORE INSERT ON auth_code_change_records FOR EACH ROW EXECUTE FUNCTION auth_code_fault('record_before')",
    "CREATE TRIGGER record_after AFTER INSERT ON auth_code_change_records FOR EACH ROW EXECUTE FUNCTION auth_code_fault('record_after')",
    "CREATE TRIGGER revoke_before BEFORE UPDATE ON auth_code_issued_tokens FOR EACH ROW EXECUTE FUNCTION auth_code_fault('revoke_before')",
    "CREATE TRIGGER revoke_after AFTER UPDATE ON auth_code_issued_tokens FOR EACH ROW EXECUTE FUNCTION auth_code_fault('revoke_after')",
];
const ISSUE_POINTS: [&str; 4] = [
    "issue_before",
    "issue_after",
    "record_before",
    "record_after",
];
/// 再提示の経路では、記録の保存の失敗も対象にする（失効の記録の保存）。
const REPLAY_POINTS: [&str; 4] = [
    "revoke_before",
    "revoke_after",
    "record_before",
    "record_after",
];

/// 実行時に作る疑似の秘密部（SECR-26・SECR-27）。ソースに値を置かない。暗号用の乱数ではない（試験専用）。
fn runtime_secret(point: usize, trial: u8, salt: u64) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |s: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(point);
        h.write_u8(trial);
        h.write_u64(salt);
        h.write_u64(s);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

struct Seeded {
    value: AuthCodeValue,
    grant: AuthCodeGrant,
    binding: AuthCodeBinding,
}

async fn seed(pool: &PgPool, kind: u8, point: usize, trial: u8) -> Seeded {
    let session =
        SessionId::new(runtime_secret(point, trial, 1 + u64::from(kind))).expect("session");
    let value = AuthCodeValue::new(SecretString::new(runtime_secret(
        point,
        trial,
        100 + u64::from(kind),
    )))
    .expect("code");
    let mut raw = vec![0xF0 + kind; 32];
    raw[30] = point as u8;
    raw[31] = trial;
    let grant =
        test_grant(AuthCodeGrantId::new(raw).expect("grant id"), 0xF0 + kind).expect("grant");
    PgSessionStore::new(pool.clone())
        .seed_session(&session, NOW_MS - 1_000, NOW_MS - 1_000, NOW_MS + 3_600_000)
        .await
        .expect("seed session");
    let new = NewAuthCode::new(
        AuthCodeValue::new(SecretString::new(value.secret().expose().to_owned())).expect("code"),
        grant.clone(),
        session,
        NOW_MS + 60_000,
    );
    PgAuthCodeStore::new(pool.clone())
        .issue_auth_code(&new)
        .await
        .expect("issue code");
    Seeded {
        binding: binding_for(&grant),
        value,
        grant,
    }
}

fn token_set(point: usize, trial: u8, n: u64) -> IssuedTokenSet {
    let mut jti = vec![0xF5; 24];
    jti[8] = point as u8;
    jti[9] = trial;
    jti[16..].copy_from_slice(&n.to_be_bytes());
    IssuedTokenSet::new(
        SecretString::new(runtime_secret(point, trial, 1000 + n)),
        AccessTokenJti::new(jti).expect("jti"),
        TOKEN_EXPIRES_MS,
        TOKEN_EXPIRES_MS,
    )
    .expect("token set")
}

fn sha256(s: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes())
        .as_ref()
        .to_vec()
}

/// (発行物の件数, 生きている発行物の件数, 発行の記録, 失効の記録, 消費済みか)。
async fn rows(pool: &PgPool, v: &AuthCodeValue) -> (i64, i64, i64, i64, bool) {
    let h = sha256(v.secret().expose());
    let (issued, live): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE revoked_at_ms IS NULL) FROM auth_code_issued_tokens WHERE code_sha256 = $1",
    )
    .bind(h.clone())
    .fetch_one(pool)
    .await
    .expect("issued rows");
    let (iss, rev): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE kind = 'issuance'), count(*) FILTER (WHERE kind = 'revocation') FROM auth_code_change_records WHERE code_sha256 = $1",
    )
    .bind(h.clone())
    .fetch_one(pool)
    .await
    .expect("record rows");
    let consumed: bool =
        sqlx::query_scalar("SELECT consumed FROM auth_codes WHERE code_sha256 = $1")
            .bind(h)
            .fetch_one(pool)
            .await
            .expect("consumed");
    (issued, live, iss, rev, consumed)
}

async fn set_fault(pool: &PgPool, point: &str, on: bool) {
    let sql = if on {
        "INSERT INTO auth_code_fault_points (point) VALUES ($1) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM auth_code_fault_points WHERE point = $1"
    };
    sqlx::query(sql)
        .bind(point)
        .execute(pool)
        .await
        .expect("fault switch");
}

async fn start() -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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
    install_session_schema(&pool).await.expect("session schema");
    install_auth_code_schema(&pool).await.expect("schema");
    sqlx::query(FAULT_TABLE)
        .execute(&pool)
        .await
        .expect("fault table");
    sqlx::query(FAULT_FUNCTION)
        .execute(&pool)
        .await
        .expect("fault function");
    for t in FAULT_TRIGGERS {
        sqlx::query(t).execute(&pool).await.expect("fault trigger");
    }
    (running, pool)
}

/// 成功の経路: 発行物・発行の記録のどの書き込みの前後で DB の誤りが出ても、全てが戻って `Unknown`（拒否・成功でない）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn db_errors_in_the_issue_path_leave_nothing() {
    let (running, pool) = start().await;
    let store = PgAuthCodeStore::new(pool.clone());
    for (p, point) in ISSUE_POINTS.iter().enumerate() {
        for trial in 0..TRIALS {
            let s = seed(&pool, 0, p, trial).await;
            set_fault(&pool, point, true).await;
            let set = token_set(p, trial, 0);
            let r = store
                .exchange_auth_code(&s.value, &s.binding, NOW_MS, recorded_issued(&set))
                .await;
            assert_eq!(r, Err(StoreError::Unknown), "{point} trial {trial}");
            // 発行物 0・記録 0・コードは未消費（「発行だけ」「記録だけ」「消費だけ」が 0 件）。
            assert_eq!(
                rows(&pool, &s.value).await,
                (0, 0, 0, 0, false),
                "{point} trial {trial}"
            );

            set_fault(&pool, point, false).await;
            let again = token_set(p, trial, 1);
            let ok = store
                .exchange_auth_code(&s.value, &s.binding, NOW_MS, recorded_issued(&again))
                .await;
            assert_eq!(ok, Ok(s.grant.clone()), "{point} trial {trial} retry");
            assert_eq!(
                rows(&pool, &s.value).await,
                (1, 1, 1, 0, true),
                "{point} trial {trial} retry"
            );
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 再提示の経路: 失効・失効の記録のどの書き込みの前後で DB の誤りが出ても、失効だけ・失効の記録だけが残らない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn db_errors_in_the_replay_path_leave_nothing() {
    let (running, pool) = start().await;
    let store = PgAuthCodeStore::new(pool.clone());
    for (p, point) in REPLAY_POINTS.iter().enumerate() {
        for trial in 0..TRIALS {
            let s = seed(&pool, 1, p, trial).await;
            let first = token_set(p, trial, 0);
            let ok = store
                .exchange_auth_code(&s.value, &s.binding, NOW_MS, recorded_issued(&first))
                .await;
            assert_eq!(ok, Ok(s.grant.clone()), "{point} trial {trial} first");

            set_fault(&pool, point, true).await;
            let second = token_set(p, trial, 1);
            let r = store
                .exchange_auth_code(&s.value, &s.binding, NOW_MS, recorded_issued(&second))
                .await;
            assert_eq!(r, Err(StoreError::Unknown), "{point} trial {trial}");
            assert_eq!(
                rows(&pool, &s.value).await,
                (1, 1, 1, 0, true),
                "{point} trial {trial}"
            );

            set_fault(&pool, point, false).await;
            let third = token_set(p, trial, 2);
            let replay = store
                .exchange_auth_code(&s.value, &s.binding, NOW_MS, recorded_issued(&third))
                .await;
            assert_eq!(
                replay,
                Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                "{point} trial {trial} replay"
            );
            assert_eq!(
                rows(&pool, &s.value).await,
                (1, 0, 1, 1, true),
                "{point} trial {trial} replay"
            );
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}
