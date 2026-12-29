//! refresh の回転が再試行の上限を超えたときの、戻り値と DB の状態の確認（TASK-799 4/6・AUDB-82・AUDB-29）。
//! Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! - 対象は直す前の形 `AbsorbingPreFixStore` で、`PgTokenStore` ではない。失効の記録と通知の巻き戻しは見ない。
//! - 失敗の注入はこのファイルの中の DDL（trigger）だけで行う（DPOL-30〜32）。`40P01` は実際のデッドロックではない。
//! - 上限・間隔・コードの組は試験の値で、要件の値ではない（AUDB-23）。
//! - 出力は件数・注入点の名前・設定値だけ（SECR-23〜27）。
//!
//! 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（ACPT-7）。CI は it-db を流さない。

mod common;

use common::deadlock_absorb::AbsorbingPreFixStore;
use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{RetryPolicy, install_token_schema};
use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, PresentedRefresh, Recorded, RefreshJti, RefreshRotation,
    RefreshRotationOutcome, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::Duration;

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

const MAX_ATTEMPTS: NonZeroU32 = NonZeroU32::new(3).unwrap();
const RETRY_INTERVAL: Duration = Duration::from_millis(1);
const WAIT_LIMIT: Duration = Duration::from_secs(60);
const NOW_MS: i64 = 1_700_000_000_000;
const EXPIRES_MS: i64 = NOW_MS + 86_400_000;

/// 失敗のたびに先頭から順に使うコードの組。
const CODE_SETS: [&[&str]; 3] = [&["40P01"], &["40001"], &["40P01", "40001"]];

const PLAN_TABLE: &str = "CREATE TABLE retry_fault_plan \
    (point text PRIMARY KEY, sqlstates text[] NOT NULL, fail_count bigint NOT NULL)";
/// 試行は毎回巻き戻るので、呼ばれた回数は巻き戻らない sequence で数える。
const PLAN_SEQUENCE: &str = "CREATE SEQUENCE retry_fault_seq";
const FAULT_FUNCTION: &str = "CREATE FUNCTION retry_fault() RETURNS trigger LANGUAGE plpgsql AS $f$ \
    DECLARE codes text[]; fails bigint; n bigint; BEGIN \
    SELECT sqlstates, fail_count INTO codes, fails FROM retry_fault_plan WHERE point = TG_ARGV[0]; \
    IF FOUND THEN \
        n := nextval('retry_fault_seq'); \
        IF n <= fails THEN \
            RAISE EXCEPTION 'injected' USING ERRCODE = codes[1 + ((n - 1) % array_length(codes, 1))]; \
        END IF; \
    END IF; \
    RETURN NEW; END $f$";
const FAULT_TRIGGERS: [&str; 4] = [
    "CREATE TRIGGER x_consume BEFORE UPDATE ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION retry_fault('consume')",
    "CREATE TRIGGER x_issue AFTER INSERT ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION retry_fault('issue')",
    "CREATE CONSTRAINT TRIGGER x_commit AFTER INSERT ON refresh_tokens DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION retry_fault('commit')",
    "CREATE TRIGGER x_revoke BEFORE UPDATE ON refresh_lineages FOR EACH ROW EXECUTE FUNCTION retry_fault('revoke')",
];

/// 注入点。`Revoke` は消費済みの値の再提示で、他は初回の提示。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Point {
    Consume,
    Issue,
    Commit,
    Revoke,
}

const POINTS: [Point; 4] = [Point::Consume, Point::Issue, Point::Commit, Point::Revoke];

impl Point {
    fn name(self) -> &'static str {
        match self {
            Point::Consume => "consume",
            Point::Issue => "issue",
            Point::Commit => "commit",
            Point::Revoke => "revoke",
        }
    }
}

fn jti(case: u32, seq: u8) -> RefreshJti {
    let mut v = vec![seq; 16];
    v[..4].copy_from_slice(&case.to_be_bytes());
    RefreshJti::new(v).expect("jti")
}

/// 試験ごとの refresh の値。生成の直後から `SecretString` で持つ（SECR-10）。
fn secret_value() -> SecretString {
    SecretString::new(rand_secret())
}

fn new_refresh(value: &SecretString, case: u32, seq: u8) -> NewRefresh {
    NewRefresh::new(jti(case, seq), value.clone(), EXPIRES_MS).expect("new refresh")
}

async fn rotate(
    store: &AbsorbingPreFixStore,
    presented: &SecretString,
    next: &SecretString,
    case: u32,
    seq: u8,
) -> Result<RefreshRotationOutcome, StoreError> {
    let presented = PresentedRefresh::new(presented.clone()).expect("p");
    let rotation = RefreshRotation::new(presented, client(), new_refresh(next, case, seq), NOW_MS)
        .expect("rotation");
    store
        .rotate_refresh(
            Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation),
        )
        .await
}

async fn clear_plan(pool: &PgPool) {
    sqlx::query("DELETE FROM retry_fault_plan")
        .execute(pool)
        .await
        .expect("clear plan");
    sqlx::query("SELECT setval('retry_fault_seq', 1, false)")
        .execute(pool)
        .await
        .expect("reset sequence");
}

async fn set_plan(pool: &PgPool, point: Point, codes: &[&str], fails: u32) {
    clear_plan(pool).await;
    sqlx::query("INSERT INTO retry_fault_plan (point, sqlstates, fail_count) VALUES ($1, $2, $3)")
        .bind(point.name())
        .bind(codes.to_vec())
        .bind(i64::from(fails))
        .execute(pool)
        .await
        .expect("set plan");
}

/// 注入点が呼ばれた回数。
async fn hits(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM retry_fault_seq")
        .fetch_one(pool)
        .await
        .expect("hits")
}

/// 保存の読み返し。`None` は行が無い。
async fn consumed(pool: &PgPool, value: &SecretString) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT consumed_at_ms IS NOT NULL FROM refresh_tokens WHERE refresh_sha256 = $1",
    )
    .bind(sha256(value.expose()))
    .fetch_optional(pool)
    .await
    .expect("consumed")
}

/// 値の属する系列の（行の件数, 失効しているか）。
async fn lineage(pool: &PgPool, value: &SecretString) -> (i64, bool) {
    sqlx::query_as(concat!(
        "SELECT (SELECT count(*) FROM refresh_tokens s WHERE s.lineage_id = l.lineage_id), ",
        "l.revoked_at_ms IS NOT NULL FROM refresh_lineages l ",
        "JOIN refresh_tokens t ON t.lineage_id = l.lineage_id WHERE t.refresh_sha256 = $1"
    ))
    .bind(sha256(value.expose()))
    .fetch_one(pool)
    .await
    .expect("lineage")
}

/// 1 ケース分の値。`presented` を提示し、`next` への回転を求める。
/// `Revoke` では `presented` を注入の前に 1 回回転させ、`winner` が有効な値になる。
async fn prepare(
    pool: &PgPool,
    store: &AbsorbingPreFixStore,
    point: Point,
    case: u32,
) -> (SecretString, SecretString, Option<SecretString>) {
    clear_plan(pool).await;
    let (presented, next) = (secret_value(), secret_value());
    store
        .seed_refresh(&new_refresh(&presented, case, 0), &client())
        .await
        .expect("seed");
    let winner = if point == Point::Revoke {
        let winner = secret_value();
        let out = rotate(store, &presented, &winner, case, 1).await;
        assert_eq!(out, Ok(RefreshRotationOutcome::Rotated), "setup rotation");
        Some(winner)
    } else {
        None
    };
    (presented, next, winner)
}

/// 呼び出しの前から何も変わっていないこと。
async fn assert_unchanged(
    pool: &PgPool,
    presented: &SecretString,
    next: &SecretString,
    winner: Option<&SecretString>,
    label: &str,
) {
    assert_eq!(consumed(pool, next).await, None, "{label}: next stored");
    match winner {
        None => {
            assert_eq!(consumed(pool, presented).await, Some(false), "{label}");
            assert_eq!(lineage(pool, presented).await, (1, false), "{label}");
        }
        Some(winner) => {
            assert_eq!(consumed(pool, presented).await, Some(true), "{label}");
            assert_eq!(consumed(pool, winner).await, Some(false), "{label}");
            assert_eq!(lineage(pool, presented).await, (2, false), "{label}");
        }
    }
}

/// 注入なしの提示の結果と、その後の保存の形。
async fn assert_resolves(
    pool: &PgPool,
    store: &AbsorbingPreFixStore,
    presented: &SecretString,
    next: &SecretString,
    point: Point,
    case: u32,
    label: &str,
) {
    clear_plan(pool).await;
    let out = rotate(store, presented, next, case, 2).await;
    if point == Point::Revoke {
        assert_eq!(out, Ok(RefreshRotationOutcome::ReuseDetected), "{label}");
        assert_eq!(lineage(pool, presented).await, (2, true), "{label}");
    } else {
        assert_eq!(out, Ok(RefreshRotationOutcome::Rotated), "{label}");
        assert_eq!(lineage(pool, presented).await, (2, false), "{label}");
        let again = rotate(store, presented, &secret_value(), case, 3).await;
        assert_eq!(again, Ok(RefreshRotationOutcome::ReuseDetected), "{label}");
        assert_eq!(lineage(pool, presented).await, (2, true), "{label}");
    }
}

async fn exhaustion_cases(pool: &PgPool, store: &AbsorbingPreFixStore, case: &mut u32) {
    let limit = MAX_ATTEMPTS.get();
    let mut errors = Vec::new();
    for point in POINTS {
        for codes in CODE_SETS {
            *case += 1;
            let label = format!("exhaust point={} codes={}", point.name(), codes.join(","));
            let (presented, next, winner) = prepare(pool, store, point, *case).await;
            set_plan(pool, point, codes, limit).await;
            let before = store.snapshot();
            let restarts = store.distribution().restarts();
            let exhausted = store.distribution().exhausted();

            let out = rotate(store, &presented, &next, *case, 2).await;

            assert_eq!(out, Err(StoreError::Retryable), "{label}");
            errors.push(out.expect_err("error"));
            assert_eq!(hits(pool).await, i64::from(limit), "{label}: injection");
            assert_eq!(
                store.distribution().restarts() - restarts,
                u64::from(limit - 1),
                "{label}: attempts"
            );
            assert_eq!(
                store.distribution().exhausted() - exhausted,
                1,
                "{label}: exhausted"
            );
            let d = store.snapshot().since(&before);
            let expected = |code: &str| {
                (0..limit as usize)
                    .filter(|i| codes[i % codes.len()] == code)
                    .count() as u64
            };
            assert_eq!(d.deadlock_detected, expected("40P01"), "{label}");
            assert_eq!(d.serialization_failure, expected("40001"), "{label}");
            assert_eq!(d.total(), u64::from(limit), "{label}: other errors");
            assert_unchanged(pool, &presented, &next, winner.as_ref(), &label).await;
            assert_resolves(pool, store, &presented, &next, point, *case, &label).await;
        }
    }

    // 失敗の理由は、原因・位置によらず 1 種類で、DB の文言を含まない（AUDB-82・SECR-23）。
    assert_eq!(errors.len(), POINTS.len() * CODE_SETS.len());
    let shown: BTreeSet<(String, String)> = errors
        .iter()
        .map(|e| (format!("{e:?}"), e.to_string()))
        .collect();
    assert_eq!(shown.len(), 1, "failure reason is not uniform");
    for (debug, display) in &shown {
        for word in ["40P01", "40001", "injected"] {
            assert!(!debug.contains(word) && !display.contains(word), "{word}");
        }
    }
    eprintln!(
        "refresh-retry-exhausted exhausted_cases={} distinct_reasons={}",
        errors.len(),
        shown.len()
    );
}

/// 失敗が上限より 1 回少なければ、最後の試行で成功する。
async fn within_limit_cases(pool: &PgPool, store: &AbsorbingPreFixStore, case: &mut u32) {
    let limit = MAX_ATTEMPTS.get();
    for point in POINTS {
        *case += 1;
        let label = format!("within-limit point={}", point.name());
        let (presented, next, _) = prepare(pool, store, point, *case).await;
        set_plan(pool, point, CODE_SETS[0], limit - 1).await;
        let restarts = store.distribution().restarts();
        let exhausted = store.distribution().exhausted();

        let out = rotate(store, &presented, &next, *case, 2).await;

        let want = if point == Point::Revoke {
            RefreshRotationOutcome::ReuseDetected
        } else {
            RefreshRotationOutcome::Rotated
        };
        assert_eq!(out, Ok(want), "{label}");
        assert_eq!(hits(pool).await, i64::from(limit), "{label}: injection");
        assert_eq!(
            store.distribution().restarts() - restarts,
            u64::from(limit - 1),
            "{label}"
        );
        assert_eq!(store.distribution().exhausted(), exhausted, "{label}");
    }
}

/// 対象外の失敗は 1 回で止まり、`Retryable` に畳まない（AUDB-28）。
async fn not_retried_cases(pool: &PgPool, store: &AbsorbingPreFixStore, case: &mut u32) {
    for point in POINTS {
        *case += 1;
        let label = format!("not-retried point={}", point.name());
        let (presented, next, winner) = prepare(pool, store, point, *case).await;
        set_plan(pool, point, &["P0001"], MAX_ATTEMPTS.get()).await;
        let before = store.snapshot();
        let restarts = store.distribution().restarts();
        let exhausted = store.distribution().exhausted();

        let out = rotate(store, &presented, &next, *case, 2).await;

        assert_eq!(out, Err(StoreError::Unknown), "{label}");
        assert_eq!(hits(pool).await, 1, "{label}: injection");
        assert_eq!(store.distribution().restarts(), restarts, "{label}");
        assert_eq!(store.distribution().exhausted(), exhausted, "{label}");
        let d = store.snapshot().since(&before);
        assert_eq!((d.other_db_error, d.total()), (1, 1), "{label}");
        assert_unchanged(pool, &presented, &next, winner.as_ref(), &label).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb82_retry_limit_returns_uniform_retryable() {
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
    install_token_schema(&pool).await.expect("schema");
    for ddl in [PLAN_TABLE, PLAN_SEQUENCE, FAULT_FUNCTION] {
        sqlx::query(ddl).execute(&pool).await.expect("fault ddl");
    }
    for ddl in FAULT_TRIGGERS {
        sqlx::query(ddl)
            .execute(&pool)
            .await
            .expect("fault trigger");
    }
    eprintln!(
        "refresh-retry-exhausted conditions max_attempts={} retry_interval_ms={}",
        MAX_ATTEMPTS,
        RETRY_INTERVAL.as_millis()
    );

    let store = AbsorbingPreFixStore::new(&pool, RetryPolicy::new(MAX_ATTEMPTS, RETRY_INTERVAL));
    let mut case = 0;
    tokio::time::timeout(WAIT_LIMIT, async {
        exhaustion_cases(&pool, &store, &mut case).await;
        within_limit_cases(&pool, &store, &mut case).await;
        not_retried_cases(&pool, &store, &mut case).await;
    })
    .await
    .expect("within wait limit");
    eprintln!("refresh-retry-exhausted summary cases={case}");

    drop(store);
    pool.close().await;
    running.stop().expect("stops");
}
