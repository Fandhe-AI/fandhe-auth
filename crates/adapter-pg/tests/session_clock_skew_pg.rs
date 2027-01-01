//! 1 インスタンスの時計をずらした段ごとの、セッションの期限の判定の記録と食い違いの数え上げ
//! （`AVLB-31`・`SESS-18`・`SESS-19`・TASK-554・TASK-224）。段ごとの表は絶対期限、食い違いは無操作の期限も数える。
//! 参照実装の今の挙動の記録。0 件を確かめるのは期限から T_skew を超えて離れた事例だけで、行を満たした記録ではない。数値は試験の値。
//! Docker が要るので `#[ignore]`。値・ID・接続情報は出力しない（`SECR-23`）。

mod common;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, install_revocation_schema, install_session_schema,
};
use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::db_contract::{
    PresentedSession, PrincipalId, SessionId, SessionStore, SessionTouchInterval,
    SessionTouchOutcome,
};
use fandhe_auth_it_harness::fault::{ClockSkewInjector, SkewedClock};
use fandhe_auth_it_harness::record::UtcTimestamp;
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, FaultTimeline, Harness, HarnessConfig, RunningHarness,
};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Session {
    Live,
    Dead,
}
use Session::{Dead, Live};

const BASE_MS: i64 = 1_700_000_000_000;
const LIFETIME_MS: i64 = 86_400_000;
// 無操作の期限（`SESS-19`）で先に切れないように、期限の少し前まで最後の操作を進める間隔と余白。
const TOUCH_STEP_MS: i64 = 1_800_000;
const LAST_TOUCH_BEFORE_MS: i64 = 60_000;
/// 無操作の期限の既定値（`SESS-19`）。準備の口が行に置く長さ。
const IDLE_MS: i64 = 3_600_000;
const INSTANCES: usize = 3;
// 5_000 は T_skew の初期値で、±5_001 はその外。
const STAGES: [i64; 9] = [0, 2_500, 5_000, 5_001, 0, -2_500, -5_000, -5_001, 0];

struct Case {
    name: &'static str,
    expires_at_ms: i64,
    /// ずれていないインスタンスの結果（全段で同じ）。
    aligned: Session,
    /// ずれを当てたインスタンスの段ごとの結果。
    target: [Session; 9],
}

fn base_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(BASE_MS.unsigned_abs())
}

fn now_ms(clock: &SkewedClock) -> i64 {
    let since = clock
        .now()
        .expect("clock")
        .duration_since(UNIX_EPOCH)
        .expect("after epoch");
    i64::try_from(since.as_millis()).expect("fits i64")
}

fn presented(value: &SecretString) -> PresentedSession {
    PresentedSession::new(SecretString::new(value.expose().to_owned())).expect("presented")
}

async fn judge(store: &PgSessionStore, value: &SecretString, now_ms: i64) -> Session {
    match store.authenticate_session(&presented(value), now_ms).await {
        Ok(Some(_)) => Live,
        Ok(None) => Dead,
        Err(_) => panic!("store error"),
    }
}

struct Setup {
    stores: Vec<PgSessionStore>,
    seeds: PgRevocationStore,
    me: PrincipalId,
    _running: RunningHarness,
}

impl Setup {
    /// 本人の行を 1 件置く。最後の操作の時刻は `created`。提示する値と識別子を返す。
    async fn seed_row(&self, created: i64, expires_at_ms: i64) -> (SecretString, SessionId) {
        let value = SecretString::new(common::rand_secret());
        let id = self.stores[0].session_id_for_presented(&presented(&value));
        self.stores[0]
            .seed_session(&id, created, created, expires_at_ms)
            .await
            .expect("seed");
        self.seeds
            .seed_session_principal(&id, &self.me)
            .await
            .expect("owner");
        (value, id)
    }

    /// 無操作の期限の境目が `deadline_ms` のセッションを作る。絶対期限は遠く、延長はしない。
    async fn seed_idle(&self, deadline_ms: i64) -> SecretString {
        let created = deadline_ms - IDLE_MS;
        self.seed_row(created, created + LIFETIME_MS).await.0
    }

    /// 指定の期限のセッションを 1 件作り、提示する値を返す。
    async fn seed(&self, expires_at_ms: i64) -> SecretString {
        let created = expires_at_ms - LIFETIME_MS;
        let (value, id) = self.seed_row(created, expires_at_ms).await;
        // 無操作の期限の中で延長を重ねる。結果が絶対期限だけで決まる形にする。
        let last = expires_at_ms - LAST_TOUCH_BEFORE_MS;
        let mut at = created;
        while at < last {
            at = (at + TOUCH_STEP_MS).min(last);
            let interval =
                SessionTouchInterval::from_config(&AuthConfig::new()).expect("default interval");
            let touched = self.stores[0].touch_session(&id, at, interval).await;
            assert_eq!(touched.expect("touch"), SessionTouchOutcome::Recorded);
        }
        value
    }

    /// `target` の時計だけを段ごとにずらして判定し、`[段][値][インスタンス]` の結果を返す。
    async fn run_stages(
        &self,
        target: usize,
        stages: &[i64],
        values: &[SecretString],
    ) -> Vec<Vec<Vec<Session>>> {
        // 注入器は 1 つの実行に 1 つなので、呼び出しごとに記録と注入器を作る。
        let mut injectors: Vec<_> = (0..INSTANCES)
            .map(|_| ClockSkewInjector::with_base_clock(base_time))
            .collect();
        let clocks: Vec<_> = injectors.iter().map(ClockSkewInjector::clock).collect();
        let mut timeline =
            FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
        let mut seen = Vec::new();
        for &skew in stages {
            // 0 の段は注入しない（`apply` は 0 を拒否する）。
            if skew != 0 {
                injectors[target].apply(&mut timeline, skew).expect("apply");
            }
            let mut stage = Vec::new();
            for value in values {
                let mut row = Vec::new();
                for (store, clock) in self.stores.iter().zip(&clocks) {
                    row.push(judge(store, value, now_ms(clock)).await);
                }
                stage.push(row);
            }
            if skew != 0 {
                injectors[target].release(&mut timeline).expect("release");
            }
            seen.push(stage);
        }
        let at = UtcTimestamp::from_system_time(SystemTime::now()).expect("timestamp");
        let record = injectors[target].finish(timeline, at).expect("finish");
        assert_eq!(record.unreleased_count(), 0);
        seen
    }
}

async fn setup() -> Setup {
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
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");
    let seeds = PgRevocationStore::new(pool.clone());
    let stores: Vec<_> = (0..INSTANCES)
        .map(|_| PgSessionStore::new(pool.clone()))
        .collect();

    let me = PrincipalId::new(vec![1; 8]).expect("principal");
    seeds.seed_principal(&me).await.expect("principal row");
    Setup {
        stores,
        seeds,
        me,
        _running: running,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn avlb31_session_expiry_results_are_recorded_stage_by_stage() {
    let setup = setup().await;

    let mut cases = Vec::new();
    for case in [
        Case {
            name: "期限まで遠い",
            expires_at_ms: BASE_MS + 3_600_000,
            aligned: Live,
            target: [Live; 9],
        },
        Case {
            name: "期限を大きく過ぎた",
            expires_at_ms: BASE_MS - 3_600_000,
            aligned: Dead,
            target: [Dead; 9],
        },
        Case {
            name: "期限の手前",
            expires_at_ms: BASE_MS + 2_500,
            aligned: Live,
            target: [Live, Dead, Dead, Dead, Live, Live, Live, Live, Live],
        },
        Case {
            name: "ちょうど期限",
            expires_at_ms: BASE_MS,
            aligned: Dead,
            target: [Dead, Dead, Dead, Dead, Dead, Live, Live, Live, Dead],
        },
        Case {
            name: "期限が +5_000 の境",
            expires_at_ms: BASE_MS + 5_000,
            aligned: Live,
            target: [Live, Live, Dead, Dead, Live, Live, Live, Live, Live],
        },
        Case {
            name: "期限が +5_001 の境",
            expires_at_ms: BASE_MS + 5_001,
            aligned: Live,
            target: [Live, Live, Live, Dead, Live, Live, Live, Live, Live],
        },
        Case {
            name: "期限が -5_000 の境",
            expires_at_ms: BASE_MS - 5_000,
            aligned: Dead,
            target: [Dead, Dead, Dead, Dead, Dead, Dead, Dead, Live, Dead],
        },
        Case {
            name: "期限が -2_500 の境",
            expires_at_ms: BASE_MS - 2_500,
            aligned: Dead,
            target: [Dead, Dead, Dead, Dead, Dead, Dead, Live, Live, Dead],
        },
    ] {
        let value = setup.seed(case.expires_at_ms).await;
        cases.push((case, value));
    }
    let (cases, values): (Vec<_>, Vec<_>) = cases.into_iter().unzip();

    // 対象を順に替える。
    for target in 0..INSTANCES {
        let seen = setup.run_stages(target, &STAGES, &values).await;
        for ((stage, results), skew) in seen.iter().enumerate().zip(STAGES) {
            assert_eq!(results.len(), cases.len());
            for (case, row) in cases.iter().zip(results) {
                let expected: Vec<_> = (0..INSTANCES)
                    .map(|i| {
                        if i == target {
                            case.target[stage]
                        } else {
                            case.aligned
                        }
                    })
                    .collect();
                assert_eq!(
                    row, &expected,
                    "{}・対象 {target}・段 {stage}（ずれ {skew}）",
                    case.name
                );
            }
        }
    }
}

// 食い違いを数える段。ずれは T_skew の内だけ。
const AGREE_STAGES: [i64; 7] = [0, 2_500, 5_000, 0, -2_500, -5_000, 0];

/// 食い違いを数える境目の種類。
#[derive(Debug, Clone, Copy)]
enum Limit {
    Absolute,
    Idle,
}
const LIMITS: [Limit; 2] = [Limit::Absolute, Limit::Idle];

/// 境目と基準の時刻の距離ごとに、3 インスタンスの結果が揃わない（ずれ, 距離）の列と、調べた組の数を返す。
async fn disagreements(
    setup: &Setup,
    target: usize,
    distances: &[i64],
    values: &[SecretString],
) -> (Vec<(i64, i64)>, usize, usize) {
    let seen = setup.run_stages(target, &AGREE_STAGES, values).await;
    let mut split = Vec::new();
    let mut examined = 0;
    // 全インスタンスが通した組の数。全部が拒否の「食い違い 0 件」を合格にしないために返す。
    let mut all_live = 0;
    for (rows, skew) in seen.iter().zip(AGREE_STAGES) {
        for (row, &distance) in rows.iter().zip(distances) {
            examined += 1;
            all_live += usize::from(row.iter().all(|r| *r == Live));
            if row.iter().any(|r| *r != row[0]) {
                split.push((skew, distance));
            }
        }
    }
    (split, examined, all_live)
}

async fn seed_distances(setup: &Setup, limit: Limit, distances: &[i64]) -> Vec<SecretString> {
    let mut values = Vec::new();
    for distance in distances {
        let deadline = BASE_MS + distance;
        values.push(match limit {
            Limit::Absolute => setup.seed(deadline).await,
            Limit::Idle => setup.seed_idle(deadline).await,
        });
    }
    values
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn avlb31_no_session_disagreement_when_expiry_is_farther_than_t_skew() {
    let distances = [-50_000, -10_000, -5_001, 5_001, 10_000, 50_000];
    let setup = setup().await;
    for limit in LIMITS {
        let values = seed_distances(&setup, limit, &distances).await;
        for target in 0..INSTANCES {
            let (split, examined, all_live) =
                disagreements(&setup, target, &distances, &values).await;
            assert_eq!(examined, 42, "{limit:?}・対象 {target}");
            assert_eq!(split, [], "{limit:?}・対象 {target}");
            // 境目が先の 3 距離は通り、過ぎた 3 距離は拒否する。
            assert_eq!(all_live, 21, "{limit:?}・対象 {target}");
        }
    }
}

// 今の挙動の記録: T_skew の内のずれでも、期限の近くでは結果が分かれる。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn avlb31_session_disagreements_remain_near_expiry() {
    let distances = [-5_000, -2_500, -1, 0, 1, 2_500, 5_000];
    let expected = [
        (2_500, 1),
        (2_500, 2_500),
        (5_000, 1),
        (5_000, 2_500),
        (5_000, 5_000),
        (-2_500, -1),
        (-2_500, 0),
        (-5_000, -2_500),
        (-5_000, -1),
        (-5_000, 0),
    ];
    let setup = setup().await;
    for limit in LIMITS {
        let values = seed_distances(&setup, limit, &distances).await;
        for target in 0..INSTANCES {
            let (split, examined, _) = disagreements(&setup, target, &distances, &values).await;
            assert_eq!(examined, 49, "{limit:?}・対象 {target}");
            assert_eq!(split, expected, "{limit:?}・対象 {target}");
        }
    }
}
