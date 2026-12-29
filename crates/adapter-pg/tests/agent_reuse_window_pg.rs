//! 再利用検知の窓の実測（TASK-622 5/6。AUDB-55）。Docker が要るので `#[ignore]`。
//! 窓とは、登録が生きたまま系列だけが失効して見える状態。交換（`TASK-701`・`TKEX-5` の (f)）は本体の範囲外で実装が無く、
//! 登録の行を共有ロックで読む模擬の読み手（`TKEX-12` の形）で代える。模擬は交換そのものではない。
//! 数えるのは、窓の状態を見て commit した模擬の読みの件数（commit 時刻による測定ではない）。
//! 形 A は再利用の 1 操作、対照は系列の失効と登録の失効を 2 回に分けた旧い形で、対照は道具が窓を検知できることの確認である。
//! 窓が閉じるかの検証（実物の交換での件数）は未検証。試行数・読みの本数は試験の値で要件の値ではない（AUDB-23）。
//! 参照実装での結果は `AUDB-55` の確定にも組込み先の合格にも数えない（ACPT-7）。出力は件数・時間だけ（SECR-23〜27）。

mod common;

use common::rand_secret;
use fandhe_auth_adapter_pg::{PgRevocationStore, PgTokenStore, install_token_schema};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AgentRegistrationRevocation, ChangeKind, NewRefresh, PresentedRefresh,
    PrincipalId, Recorded, RefreshJti, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, RevocationStore, TokenStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

const LIMIT: Duration = Duration::from_secs(60);
const TRIALS: u8 = 100;
const PROBES: usize = 2;

fn jti() -> RefreshJti {
    RefreshJti::new(rand_secret().as_bytes()[..16].to_vec()).expect("jti")
}

fn new_refresh(plain: &str) -> NewRefresh {
    NewRefresh::new(jti(), SecretString::new(plain.to_owned()), 1_000_000).expect("refresh")
}

fn both(from: &str, to: &str, now: i64) -> Recorded<RefreshRotation> {
    let r = RefreshRotation::new(
        PresentedRefresh::new(SecretString::new(from.to_owned())).expect("presented"),
        client(),
        new_refresh(to),
        now,
    )
    .expect("rotation");
    Recorded::new(r, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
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
        .max_connections(16)
        .connect_with(opts)
        .await
        .expect("connect");
    install_token_schema(&pool).await.expect("schema");
    (running, pool)
}

struct Fixture {
    reg: AgentRegistrationId,
    /// 消費済みの値（再提示で再利用になる）。
    consumed: String,
    /// 系列 1 本の失効の対象。
    third: String,
}

async fn seed(pool: &PgPool, tag: u8) -> Fixture {
    let rev = PgRevocationStore::new(pool.clone());
    let tokens = PgTokenStore::new(pool.clone());
    let reg = AgentRegistrationId::new([&[0xB6, tag][..], &rand_secret().as_bytes()[..4]].concat())
        .expect("reg");
    let principal = PrincipalId::new(reg.as_bytes().to_vec()).expect("principal");
    rev.seed_agent_registration(&reg, &principal, b"client")
        .await
        .expect("agent");
    let (fresh, consumed, third) = (rand_secret(), rand_secret(), rand_secret());
    for p in [&fresh, &consumed, &third] {
        rev.seed_agent_lineage(&reg, &new_refresh(p), &client())
            .await
            .expect("lineage");
    }
    let outcome = tokens
        .rotate_refresh(both(&consumed, &rand_secret(), 100))
        .await;
    assert_eq!(outcome, Ok(RefreshRotationOutcome::Rotated));
    Fixture {
        reg,
        consumed,
        third,
    }
}

/// 試行ごとの観測の件数。
#[derive(Default)]
struct Seen {
    before: AtomicUsize,
    window: AtomicUsize,
    after: AtomicUsize,
    stop: AtomicBool,
}

/// 模擬の読み手。登録の行を共有ロックで読み、同じ登録の失効済みの系列の本数を数えて commit する。
async fn probe(pool: PgPool, reg: Vec<u8>, seen: Arc<Seen>) {
    while !seen.stop.load(Ordering::Relaxed) {
        let mut tx = pool.begin().await.expect("probe begin");
        let revoked: bool = sqlx::query_scalar(
            "SELECT revoked_at_ms IS NOT NULL FROM agent_registrations WHERE registration_id = $1 FOR SHARE",
        )
        .bind(&reg)
        .fetch_one(&mut *tx)
        .await
        .expect("probe registration");
        let lineages: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM refresh_lineages l JOIN refresh_lineage_owners o ",
            "ON o.lineage_id = l.lineage_id WHERE o.agent_registration_id = $1 ",
            "AND l.revoked_at_ms IS NOT NULL",
        ))
        .bind(&reg)
        .fetch_one(&mut *tx)
        .await
        .expect("probe lineages");
        tx.commit().await.expect("probe commit");
        let slot = match (revoked, lineages) {
            (true, _) => &seen.after,
            (false, 0) => &seen.before,
            (false, _) => &seen.window,
        };
        slot.fetch_add(1, Ordering::Relaxed);
    }
}

async fn wait_for(counter: &AtomicUsize, at_least: usize) {
    tokio::time::timeout(LIMIT, async {
        while counter.load(Ordering::Relaxed) < at_least {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("probe observation in time");
}

#[derive(Default)]
struct Totals {
    before: usize,
    window: usize,
    after: usize,
    elapsed_us: Vec<u128>,
}

impl Totals {
    fn add(&mut self, seen: &Seen) {
        self.before += seen.before.load(Ordering::Relaxed);
        self.window += seen.window.load(Ordering::Relaxed);
        self.after += seen.after.load(Ordering::Relaxed);
    }
}

/// 最終状態: 登録が失効し、有効な系列が 0 で、通知の結び付けがある。
async fn assert_final(pool: &PgPool, reg: &AgentRegistrationId) {
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at_ms IS NOT NULL FROM agent_registrations WHERE registration_id = $1",
    )
    .bind(reg.as_bytes())
    .fetch_one(pool)
    .await
    .expect("registration");
    let open: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM refresh_lineages l JOIN refresh_lineage_owners o ",
        "ON o.lineage_id = l.lineage_id WHERE o.agent_registration_id = $1 ",
        "AND l.revoked_at_ms IS NULL",
    ))
    .bind(reg.as_bytes())
    .fetch_one(pool)
    .await
    .expect("lineages");
    let notices: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM refresh_lineage_notice_targets n ",
        "JOIN refresh_lineage_owners o ON o.lineage_id = n.lineage_id ",
        "WHERE o.agent_registration_id = $1",
    ))
    .bind(reg.as_bytes())
    .fetch_one(pool)
    .await
    .expect("notices");
    assert!(revoked, "registration not revoked");
    assert_eq!(open, 0, "lineage left open");
    assert!(notices > 0, "notice missing");
}

/// `two_step` が真なら対照（系列の失効、登録の失効の 2 回）、偽なら再利用の 1 操作。
async fn run(pool: &PgPool, two_step: bool) -> Totals {
    let mut totals = Totals::default();
    for trial in 0..TRIALS {
        let fx = seed(pool, trial).await;
        let seen = Arc::new(Seen::default());
        let readers: Vec<_> = (0..PROBES)
            .map(|_| {
                tokio::spawn(probe(
                    pool.clone(),
                    fx.reg.as_bytes().to_vec(),
                    Arc::clone(&seen),
                ))
            })
            .collect();
        wait_for(&seen.before, 3).await;
        if two_step {
            let tokens = PgTokenStore::new(pool.clone());
            let rev = PgRevocationStore::new(pool.clone());
            let p = PresentedRefresh::new(SecretString::new(fx.third.clone())).expect("presented");
            let t0 = Instant::now();
            let g = RefreshLineageRevocation::new(p, client(), 300);
            tokens
                .revoke_refresh_lineage(Recorded::new(g, ChangeKind::Revocation))
                .await
                .expect("lineage revoke");
            let g = AgentRegistrationRevocation::new(fx.reg.clone(), 300);
            rev.revoke_agent_registration_with_notice(Recorded::new(g, ChangeKind::Revocation))
                .await
                .expect("registration revoke");
            totals.elapsed_us.push(t0.elapsed().as_micros());
        } else {
            let tokens = PgTokenStore::new(pool.clone());
            let out = tokens
                .rotate_refresh(both(&fx.consumed, &rand_secret(), 300))
                .await;
            assert_eq!(out, Ok(RefreshRotationOutcome::ReuseDetected));
        }
        wait_for(&seen.after, 1).await;
        seen.stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.await.expect("probe join");
        }
        assert_final(pool, &fx.reg).await;
        totals.add(&seen);
    }
    totals
}

fn report(form: &str, t: &Totals) {
    // 経過は 2 回に分けた対照だけが記録する。形 A は測っていないので 0 を出さず n/a と出す。
    let elapsed = if t.elapsed_us.is_empty() {
        "client_elapsed_us_p50=n/a client_elapsed_us_max=n/a".to_string()
    } else {
        let mut e = t.elapsed_us.clone();
        e.sort_unstable();
        let p50 = e[e.len() / 2];
        let max = e[e.len() - 1];
        format!("client_elapsed_us_p50={p50} client_elapsed_us_max={max}")
    };
    eprintln!(
        "agent-reuse-window form={form} trials={TRIALS} probes_before={} probes_in_window={} probes_after={} {elapsed}",
        t.before, t.window, t.after
    );
}

/// 形 A: 再利用の 1 操作の間に、窓の状態を見て commit した模擬の読みが 0 件。前後の読みが 0 でないこと（空振りでない。AUDB-6）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn single_tx_reuse_leaves_no_window() {
    let (running, pool) = start().await;
    let t = run(&pool, false).await;
    report("single_tx", &t);
    assert!(t.before > 0 && t.after > 0, "probe saw no before/after");
    assert_eq!(t.window, 0, "probe committed inside the window");
    pool.close().await;
    running.stop().expect("stops");
}

/// 対照: 2 回に分けた旧い形では窓に commit した読みが出る。道具が窓を検知できることの確認で、窓の実測値ではない。
/// 経過はクライアント側の上限寄りの値で、commit 時刻の定義とは別物。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn two_step_control_exposes_window() {
    let (running, pool) = start().await;
    let t = run(&pool, true).await;
    report("two_step_control", &t);
    assert!(t.window > 0, "control did not expose the window");
    pool.close().await;
    running.stop().expect("stops");
}
