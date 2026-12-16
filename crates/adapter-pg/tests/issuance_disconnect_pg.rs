//! COMMIT の前後の切断で二重の発行が起きない確認（TASK-604 5/6。AUDB-28）。Docker が要るので `#[ignore]`。
//!
//! PostgreSQL 17（dev/postgres・データは tmpfs）の参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。
//! 確定の範囲は PostgreSQL に限り、commit の応答の後の耐久性は TASK-647 で扱う。
//! 変異 M15-1 の検知は `m15_1_is_detected_by_commit_then_cut`（TASK-604 6/6）。
//!
//! 切断はハーネスの `DbFaultProxy`（TLS は素通し）で入れる。参照実装は自動 commit の 1 文なので次のように読む。
//! - 相 A（COMMIT の直後）: 文が commit された後、応答が client に届く前に接続を切る。commit は直結の別プールで確かめる。
//! - 相 B1（COMMIT の前）: 文を送る前に確立済みの接続を切る。
//! - 相 B2（COMMIT の前）: 文がロック待ちで commit できない間に client を切り、バックエンドも終わらせる。
//!
//! 待ち・遅延・回数は試験の条件で要件の値ではない（THRT-29）。時間切れは不合格に数える（AUDB-6）。
//! 失敗の文言には件数だけを出し、ポート・接続情報・DB の誤りの文は出さない（SECR-23・AUDB-5）。

use std::time::{Duration, Instant, SystemTime};

use fandhe_auth_adapter_pg::{PgIssuanceStore, install_issuance_schema};
use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance,
    PrincipalClientIssuance, PrincipalId, StoreError,
};
use fandhe_auth_it_harness::fault::DbFaultProxy;
use fandhe_auth_it_harness::record::UtcTimestamp;
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, DatabaseEndpoint, FaultTimeline, Harness, HarnessConfig,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};

const TRIALS: u16 = 100;
const APP_NAME: &str = "it-issuance-cut";
/// 応答を止める遅延（上限の目安。実際は切断で打ち切る。開発の値）。
const HOLD: Duration = Duration::from_secs(5);
/// 1 回の呼び出し・待ちの上限（開発の値）。
const CALL_LIMIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(5);

fn rid(phase: u8, n: u16) -> Vec<u8> {
    let mut v = vec![0xC5, phase];
    v.extend_from_slice(&[0; 12]);
    v.extend_from_slice(&n.to_be_bytes());
    v
}

fn issuance(phase: u8, n: u16) -> NewIssuance {
    NewIssuance::new(
        IssuanceRequestId::new(rid(phase, n)).expect("id"),
        PrincipalClientIssuance::new(
            PrincipalId::new(vec![0xA5; 16]).expect("principal"),
            IssuedClientId::new(vec![0xC5; 16]).expect("client"),
            1_000,
        ),
    )
}

fn opts(ep: &DatabaseEndpoint) -> PgConnectOptions {
    PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
}

async fn count(pool: &PgPool, phase: u8, n: u16) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM issuances WHERE request_id = $1")
        .bind(rid(phase, n))
        .fetch_one(pool)
        .await
        .expect("count")
}

/// 転送器を通る、接続を 1 本だけ持つプール。確立済みの接続を保持させるので、切断はこの接続に当たる。
async fn proxied_pool(ep: &DatabaseEndpoint) -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .test_before_acquire(false)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(opts(ep).application_name(APP_NAME))
        .await
        .expect("connect via proxy")
}

/// 試行ごとの期待外れの件数。最後にまとめて 0 を確かめる。
#[derive(Default, Debug)]
struct Tally {
    first_not_unknown: u32,
    first_succeeded: u32,
    not_committed_expected: u32,
    committed_not_seen: u32,
    exists_mismatch: u32,
    retry_mismatch: u32,
    row_count_not_one: u32,
    /// 成功を返したのに行が無い件数。
    succeeded_missing: u32,
    stalled: u32,
    /// 1 回目が `Unknown`・`Retryable` だった件数（事実の記録。判定には使わない）。
    unknown: u32,
    retryable: u32,
}

impl Tally {
    fn bad(&self) -> u32 {
        self.first_not_unknown
            + self.first_succeeded
            + self.not_committed_expected
            + self.committed_not_seen
            + self.exists_mismatch
            + self.retry_mismatch
            + self.row_count_not_one
            + self.succeeded_missing
            + self.stalled
    }

    fn note_first(&mut self, r: &Result<IssuanceOutcome, StoreError>) {
        match r {
            Ok(_) => self.first_succeeded += 1,
            Err(StoreError::Unknown) => self.unknown += 1,
            Err(StoreError::Retryable) => self.retryable += 1,
            Err(_) => self.first_not_unknown += 1,
        }
    }

    /// 再試行の前の照会と再試行。`committed` なら既に 1 行あり、そうでなければ 0 行から始まる。
    async fn retry<S: IssuanceStore>(
        &mut self,
        store: &S,
        direct: &PgPool,
        phase: u8,
        n: u16,
        committed: bool,
    ) {
        let want_exists = Ok(committed);
        if store.issuance_exists(issuance(phase, n).request_id()).await != want_exists {
            self.exists_mismatch += 1;
        }
        let want = if committed {
            IssuanceOutcome::AlreadyIssued
        } else {
            IssuanceOutcome::Issued
        };
        if store.issue_with_request_id(&issuance(phase, n)).await != Ok(want) {
            self.retry_mismatch += 1;
        }
        if count(direct, phase, n).await != 1 {
            self.row_count_not_one += 1;
        }
    }
}

async fn wait_until<F, Fut>(limit: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while start.elapsed() < limit {
        if f().await {
            return true;
        }
        tokio::time::sleep(POLL).await;
    }
    false
}

struct Rig {
    direct: PgPool,
    proxied_ep: DatabaseEndpoint,
    proxy: DbFaultProxy,
    running: fandhe_auth_it_harness::harness::RunningHarness,
}

async fn rig() -> Rig {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let proxy = DbFaultProxy::start_for(handle.clone()).expect("proxy starts");
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let proxied_ep = proxy.proxied_endpoint().expect("proxied endpoint");
    let direct = PgPoolOptions::new()
        .max_connections(3)
        .connect_with(opts(&ep))
        .await
        .expect("connect");
    install_issuance_schema(&direct).await.expect("schema");
    Rig {
        direct,
        proxied_ep,
        proxy,
        running,
    }
}

fn timeline() -> FaultTimeline {
    FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline")
}

fn finish(tl: FaultTimeline) {
    let rec = tl
        .finish(UtcTimestamp::from_system_time(SystemTime::now()).expect("ts"))
        .expect("finish");
    assert_eq!(rec.unreleased_count(), 0, "unreleased injections");
}

async fn teardown(r: Rig) {
    r.direct.close().await;
    r.proxy.stop();
    r.running.stop().expect("stops");
}

/// 相 A の本体。`make(proxied, direct)` が 1 回目の呼び出しと再試行に使う store を作る。
async fn run_commit_then_cut<S, F>(r: &mut Rig, trials: u16, make: F) -> Tally
where
    S: IssuanceStore + Send + Sync + 'static,
    F: Fn(PgPool, PgPool) -> S,
{
    let mut t = Tally::default();
    let mut succeeded: Vec<u16> = vec![];

    for n in 0..trials {
        let pool = proxied_pool(&r.proxied_ep).await;
        // 文の準備（応答待ちの往復）を済ませ、遅延の後は 1 往復で commit まで進む形にする。
        let warm = PgIssuanceStore::new(pool.clone());
        assert_eq!(
            warm.issue_with_request_id(&issuance(9, n)).await,
            Ok(IssuanceOutcome::Issued)
        );
        // 接続のプールへの返却（非同期）が遅延に掛からないよう待つ。
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut tl = timeline();
        r.proxy.delay(&mut tl, HOLD).expect("delay");
        let store = make(pool.clone(), r.direct.clone());
        let new = issuance(0, n);
        let call = tokio::spawn(async move { store.issue_with_request_id(&new).await });

        // commit 済み（応答は遅延で未着）になるまで待ってから切る。早すぎる切断を合格にしない。
        let committed = wait_until(Duration::from_secs(4), || async {
            count(&r.direct, 0, n).await >= 1
        })
        .await;
        if !committed {
            t.committed_not_seen += 1;
        }
        r.proxy.block(&mut tl).expect("block");
        let first = tokio::time::timeout(CALL_LIMIT, call).await;
        r.proxy.release_delay(&mut tl).expect("release delay");
        r.proxy.release_block(&mut tl).expect("release block");
        match first {
            Ok(Ok(res)) => {
                if res == Ok(IssuanceOutcome::Issued) || res == Ok(IssuanceOutcome::AlreadyIssued) {
                    succeeded.push(n);
                }
                t.note_first(&res);
                // 相 A では Retryable も不正（note_first は他の Err と成功を計上済みで、二重に数えない）。
                if res == Err(StoreError::Retryable) {
                    t.first_not_unknown += 1;
                }
            }
            _ => t.stalled += 1,
        }
        pool.close().await;
        if committed {
            let retry_store = make(r.direct.clone(), r.direct.clone());
            t.retry(&retry_store, &r.direct, 0, n, true).await;
        }
        finish(tl);
    }

    // 成功を返したのに DB に無い件数は 0（AUDB-28）。
    for n in succeeded {
        if count(&r.direct, 0, n).await == 0 {
            t.succeeded_missing += 1;
        }
    }
    t
}

/// 相 A: commit の後、応答が届く前に切る。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn commit_then_cut_never_double_issues() {
    let mut r = rig().await;
    let t = run_commit_then_cut(&mut r, TRIALS, |p, _| PgIssuanceStore::new(p)).await;
    // 件数だけの事実の出力（記録用）。
    eprintln!("phase A: {t:?}");
    assert_eq!(t.bad(), 0, "phase A: {t:?}");
    assert_eq!(t.unknown, u32::from(TRIALS), "phase A: {t:?}");
    teardown(r).await;
}

/// 変異 M15-1（ADB-15・AUDB-28）: 発行の中の再試行の前の照会を外し、切断（I/O の誤り）の後に
/// 同じ発行を直結で最大 3 回再実行して結果をそのまま返す。試験の中だけに置く（DPOL-31）。
struct M15Store {
    first: PgPool,
    reconnect: PgPool,
}

impl IssuanceStore for M15Store {
    fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> impl std::future::Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        let (first, reconnect) = (self.first.clone(), self.reconnect.clone());
        let issuance = issuance.clone();
        async move {
            let mut res = PgIssuanceStore::new(first)
                .issue_with_request_id(&issuance)
                .await;
            let again = PgIssuanceStore::new(reconnect);
            let mut tries = 0;
            while res.is_err() && tries < 3 {
                res = again.issue_with_request_id(&issuance).await;
                tries += 1;
            }
            res
        }
    }

    fn issuance_exists(
        &self,
        request_id: &IssuanceRequestId,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        let store = PgIssuanceStore::new(self.reconnect.clone());
        let request_id = request_id.clone();
        async move { store.issuance_exists(&request_id).await }
    }

    fn issued_clients_of_principal(
        &self,
        principal: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl std::future::Future<
        Output = Result<Vec<fandhe_auth_core::db_contract::IssuedClientId>, StoreError>,
    > + Send {
        let store = PgIssuanceStore::new(self.reconnect.clone());
        let principal = principal.clone();
        async move { store.issued_clients_of_principal(&principal).await }
    }
}

/// 変異 M15-1 を相 A に当てる。狙いの項目だけが落ち、ハーネスの不調が検知に化けないことも確かめる。
/// 相 B には当てない（相 A が主な 2 項目に当たる）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn m15_1_is_detected_by_commit_then_cut() {
    let mut r = rig().await;
    // 一意制約を外す（固定文字列。AUDB-43）。
    sqlx::query("ALTER TABLE issuances DROP CONSTRAINT issuances_request_id_key")
        .execute(&r.direct)
        .await
        .expect("drop constraint");
    let t = run_commit_then_cut(&mut r, TRIALS, |p, d| M15Store {
        first: p,
        reconnect: d,
    })
    .await;
    eprintln!("M15-1 phase A: {t:?}");
    let all = u32::from(TRIALS);
    assert_eq!(t.stalled, 0, "M15-1 phase A: {t:?}");
    assert_eq!(t.committed_not_seen, 0, "M15-1 phase A: {t:?}");
    assert_eq!(t.first_succeeded, all, "M15-1 phase A: {t:?}");
    assert_eq!(t.row_count_not_one, all, "M15-1 phase A: {t:?}");
    assert_eq!(t.retry_mismatch, all, "M15-1 phase A: {t:?}");
    teardown(r).await;
}

/// 相 B1: 文を送る前に、確立済みの接続を切る。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn cut_before_commit_never_double_issues() {
    let mut r = rig().await;
    let mut t = Tally::default();

    for n in 0..TRIALS {
        let pool = proxied_pool(&r.proxied_ep).await;
        let mut tl = timeline();
        r.proxy.block(&mut tl).expect("block");
        let store = PgIssuanceStore::new(pool.clone());
        let first =
            tokio::time::timeout(CALL_LIMIT, store.issue_with_request_id(&issuance(1, n))).await;
        match first {
            Ok(res) => {
                t.note_first(&res);
            }
            Err(_) => t.stalled += 1,
        }
        // commit されていない。
        if count(&r.direct, 1, n).await != 0 {
            t.not_committed_expected += 1;
        }
        r.proxy.release_block(&mut tl).expect("release block");
        pool.close().await;
        t.retry(
            &PgIssuanceStore::new(r.direct.clone()),
            &r.direct,
            1,
            n,
            false,
        )
        .await;
        finish(tl);
    }

    // 件数だけの事実の出力（記録用）。
    eprintln!("phase B1: {t:?}");
    assert_eq!(t.bad(), 0, "phase B1: {t:?}");
    teardown(r).await;
}

/// 相 B2: 文がサーバーに届き、ロック待ちで commit できない間に client を切り、バックエンドも終わらせる。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn cut_while_statement_waits_before_commit() {
    let mut r = rig().await;
    let mut t = Tally::default();

    for n in 0..TRIALS {
        let pool = proxied_pool(&r.proxied_ep).await;
        let mut tl = timeline();
        let mut holder = r.direct.begin().await.expect("begin");
        sqlx::query("LOCK TABLE issuances IN SHARE MODE")
            .execute(&mut *holder)
            .await
            .expect("lock");
        let store = PgIssuanceStore::new(pool.clone());
        let new = issuance(2, n);
        let call = tokio::spawn(async move { store.issue_with_request_id(&new).await });

        // 文がサーバーに届いてロック待ちになるまで待つ。
        let pid_cell = std::sync::atomic::AtomicI32::new(0);
        let waiting = wait_until(Duration::from_secs(4), || async {
            let rows = sqlx::query(concat!(
                "SELECT pid FROM pg_stat_activity ",
                "WHERE application_name = $1 AND wait_event_type = 'Lock'"
            ))
            .bind(APP_NAME)
            .fetch_all(&r.direct)
            .await
            .expect("activity");
            if rows.len() == 1 {
                pid_cell.store(
                    rows[0].get::<i32, _>(0),
                    std::sync::atomic::Ordering::SeqCst,
                );
                true
            } else {
                false
            }
        })
        .await;
        r.proxy.block(&mut tl).expect("block");
        let pid = pid_cell.load(std::sync::atomic::Ordering::SeqCst);
        if waiting && pid != 0 {
            sqlx::query("SELECT pg_terminate_backend($1)")
                .bind(pid)
                .execute(&r.direct)
                .await
                .expect("terminate");
            let gone = wait_until(Duration::from_secs(4), || async {
                let c: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE pid = $1")
                        .bind(pid)
                        .fetch_one(&r.direct)
                        .await
                        .expect("activity");
                c == 0
            })
            .await;
            if !gone {
                t.stalled += 1;
            }
        } else {
            t.stalled += 1;
        }
        holder.rollback().await.expect("rollback");
        match tokio::time::timeout(CALL_LIMIT, call).await {
            Ok(Ok(res)) => t.note_first(&res),
            _ => t.stalled += 1,
        }
        if count(&r.direct, 2, n).await != 0 {
            t.not_committed_expected += 1;
        }
        r.proxy.release_block(&mut tl).expect("release block");
        pool.close().await;
        t.retry(
            &PgIssuanceStore::new(r.direct.clone()),
            &r.direct,
            2,
            n,
            false,
        )
        .await;
        finish(tl);
    }

    // 件数だけの事実の出力（記録用）。
    eprintln!("phase B2: {t:?}");
    assert_eq!(t.bad(), 0, "phase B2: {t:?}");
    teardown(r).await;
}
