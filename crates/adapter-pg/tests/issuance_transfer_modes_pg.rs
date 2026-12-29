//! 2 方式を実の PostgreSQL・実の時計で流す試行（TASK-482 8/8。AAUD-11）。Docker が要るので `#[ignore]`。
//! 転送元は試験の準備で列を足した表を読み（`common/transfer_source.rs`）、保存先はメモリの参照実装。復元後の転送元は、
//! 復元点までの記録を読み切ってメモリへ写したモデルで、実際の復元ではない（`TASK-483`）。
//! 件数・時間の条件は試験の中だけの仮の値で要件の値ではない。合否は不変量だけで決め、遅れの値の大小では決めない。
//! 合格は AAUD-11 の確定に数えない（ACPT-7・CG-2）。方式は選ばない（`TASK-29`）。報告は `CARGO_TARGET_TMPDIR` へ書き、本文は標準出力へ出さない。

mod common;

use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Duration;

use common::rand_secret;
use common::transfer_source::{
    PgIssuanceRecordSource, install_transfer_columns, latest_issuance_record_seq,
};
use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgSessionStore, install_auth_code_schema, install_session_schema,
    install_token_schema,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
    NewRefresh, RefreshJti, SessionId,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_it_harness::transfer::await_response::SystemWaitClock;
use fandhe_auth_it_harness::transfer::lag::{MeteredSink, SystemLagClock};
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, LagPolicy, MaxLag, RpoExceptionRef, TransferMode, WaitLimit,
};
use fandhe_auth_it_harness::transfer::trial::{
    ClockKind, SourceKind, TrialError, TrialPlan, run_transfer_trial,
};
use fandhe_auth_it_harness::transfer::{TransferSeq, TransferSource};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const ISSUANCES: u32 = 10;
const TRANSFER_EVERY: u32 = 4;
const RESTORE_POINT: u32 = 8;
const BATCH: usize = 16;
const NOW_MS: i64 = 1_700_000_000_000;
const EXPIRES_MS: i64 = NOW_MS + 86_400_000;
const LABEL: &str = "test-placeholder-rpo-exception";

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).expect("non zero")
}

fn id_bytes(len: usize, tag: u8, n: u32) -> Vec<u8> {
    let mut v = vec![tag; len];
    v[len - 4..].copy_from_slice(&n.to_be_bytes());
    v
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
        .max_connections(6)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("session schema");
    install_auth_code_schema(&pool).await.expect("code schema");
    install_token_schema(&pool).await.expect("token schema");
    install_transfer_columns(&pool).await;
    (running, pool)
}

/// 認可コードを 1 つ発行して交換する（commit まで）。
async fn exchange_one(pool: &PgPool, n: u32) {
    let session = SessionId::new(rand_secret()).expect("session");
    let value = AuthCodeValue::new(SecretString::new(rand_secret())).expect("code");
    let grant = test_grant(
        AuthCodeGrantId::new(id_bytes(32, 0xF1, n)).expect("grant id"),
        0xF1,
    )
    .expect("grant");
    PgSessionStore::new(pool.clone())
        .seed_standard_session(&session, NOW_MS - 1_000, NOW_MS - 1_000, NOW_MS + 3_600_000)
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
    let set = IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new([&[0xAAu8][..], &id_bytes(24, 0xF2, n)].concat()).expect("refresh jti"),
            SecretString::new(rand_secret()),
            EXPIRES_MS,
        )
        .expect("refresh"),
        AccessTokenJti::new(id_bytes(24, 0xF2, n)).expect("jti"),
        EXPIRES_MS,
    );
    let r = PgAuthCodeStore::new(pool.clone())
        .exchange_auth_code(&value, &binding_for(&grant), NOW_MS, recorded_issued(&set))
        .await;
    assert_eq!(r, Ok(grant), "exchange {n}");
}

fn bounded() -> TransferMode {
    TransferMode::BoundedLag(LagPolicy::new(
        MaxLag::new(Duration::from_millis(50)).expect("max lag"),
        RpoExceptionRef::new(LABEL).expect("label"),
    ))
}

fn awaiting() -> TransferMode {
    TransferMode::AwaitBeforeResponse(
        AwaitPolicy::new(
            WaitLimit::new(Duration::from_secs(10)).expect("limit"),
            Duration::from_millis(5),
            nz(BATCH),
            nz(10),
        )
        .expect("policy"),
    )
}

async fn run_mode(mode: TransferMode) {
    let (running, pool) = start().await;
    let rt = tokio::runtime::Handle::current();
    let p = pool.clone();
    let report = tokio::task::spawn_blocking(move || {
        let plan = TrialPlan::new(
            ISSUANCES,
            TRANSFER_EVERY,
            RESTORE_POINT,
            BATCH,
            SourceKind::Postgres,
            ClockKind::System,
        )
        .expect("plan");
        let mut sink =
            MeteredSink::new(MemoryAppendOnlySink::new(), SystemLagClock::start(), &mode);
        let mut wait = SystemWaitClock::start();
        let mut src = PgIssuanceRecordSource::new(p.clone(), rt.clone());
        let issue_pool = p.clone();
        let issue_rt = rt.clone();
        let restore_pool = p.clone();
        let restore_rt = rt.clone();
        run_transfer_trial(
            &mode,
            &plan,
            // 遅れの起点は位置取得の後（commit から位置取得までの時間は遅れに含まない。AAUD-11）。
            &mut |i| {
                issue_rt.block_on(exchange_one(&issue_pool, i));
                issue_rt
                    .block_on(latest_issuance_record_seq(&issue_pool))
                    .map_err(|_| TrialError::Issue)
            },
            &mut src,
            &mut sink,
            &mut wait,
            &mut |point| {
                // モデル: 復元点までの記録を読み切ってメモリへ写す（実際の復元ではない）。
                let mut all = PgIssuanceRecordSource::new(restore_pool.clone(), restore_rt.clone());
                let mut kept = MemoryTransferSource::new();
                let mut after: Option<TransferSeq> = None;
                let mut taken = 0u32;
                while taken < point {
                    let batch = all
                        .read_after(after, nz(BATCH))
                        .map_err(|_| TrialError::Restore)?;
                    let Some(last) = batch.last().map(|r| r.seq()) else {
                        return Err(TrialError::Restore);
                    };
                    for r in batch {
                        if taken == point {
                            break;
                        }
                        kept.push(r).map_err(|_| TrialError::Restore)?;
                        taken += 1;
                    }
                    after = Some(last);
                }
                Ok(Box::new(kept))
            },
        )
    })
    .await
    .expect("join")
    .expect("trial");

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("transfer-trial-pg");
    report.write_new(&dir).expect("write record");

    let l = report.restore_loss();
    assert_eq!(l.committed, l.transferred + l.pending);
    assert_eq!(l.pending, l.restored + l.lost);
    assert_eq!(l.lost, l.lost_acknowledged + l.lost_unacknowledged);
    let a = report.after_catch_up();
    assert_eq!((a.pending, a.transferred), (0, a.committed));
    if matches!(mode, TransferMode::AwaitBeforeResponse(_)) {
        assert_eq!(l.lost_acknowledged, 0);
    }
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn transfer_trial_await_before_response_on_postgres() {
    run_mode(awaiting()).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn transfer_trial_bounded_lag_on_postgres() {
    run_mode(bounded()).await;
}
