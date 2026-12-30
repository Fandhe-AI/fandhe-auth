//! 進行中の状態の契約ケースを PostgreSQL 参照実装に流す（TASK-793 5/6。AUDB-73）。Docker が要るので `#[ignore]`。
//! ケース ID の表は core の `flow_store_contract_tests.rs` と同じ（手で揃えている。機械では縛っていない）。
//! core の trait にはまだつないでいない（TASK-793 の記録の 5 章 1・2。人の判断待ち）。
//! 参照実装での合格は、組込み先の合格にも `AUDB-73` の確定にも数えない（ACPT-7）。
//! 変異は試験の中の列挙だけで選ぶ（feature・環境変数では切り替えない。DPOL-30〜32）。
//! 失敗の文言はケース ID と件数だけ（SECR-23〜27）。本体の中の `nonce`・結び付けの値・`code_verifier` の形は確かめない。

mod common;

use std::sync::Arc;

use fandhe_auth_adapter_pg::{
    PgConsumeOutcome, PgFlowKey, PgFlowPayload, PgFlowStateStore, PgPutOutcome,
    install_flow_state_schema,
};
use fandhe_auth_db_tests::contract::consume_once::{
    AttemptOp, CONNECTIONS_PER_PROCESS, ConsumeAttempt, ConsumeOnceTally, PROCESSES,
    race_consume_attempts,
};
use fandhe_auth_db_tests::contract::expiry_boundary::{BoundaryPoint, TimePlacement, Validity};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};
use tokio::sync::Barrier;

/// 参照実装で流すケース ID（core の表と同じ名前。0 件を合格と読まない。AUDB-6）。
const CASES: [&str; 9] = [
    "AUDB-73/not-found",
    "AUDB-73/roundtrip",
    "AUDB-73/replay",
    "AUDB-73/boundary",
    "AUDB-73/time-placement",
    "AUDB-73/expired-erases-content",
    "AUDB-73/consumed-any-time",
    "AUDB-73/no-overwrite",
    "AUDB-73/keys-independent",
];

/// 同時消費の繰り返し（試験の値。要件の値ではない。AUDB-23）。
const ROUNDS: usize = 20;
const EXP: i64 = 10_000;

fn body(n: u8) -> PgFlowPayload {
    PgFlowPayload::new(vec![n, 1, 2, 3]).expect("payload")
}

/// 検査の相手。`SplitConsume` は消費を「読んでから無条件に書く」2 操作に分けた変異（AUDB-73 の操作 (5)）。
enum Subject {
    Contract(PgFlowStateStore),
    SplitConsume {
        store: PgFlowStateStore,
        pool: PgPool,
        /// 全員が読み終えるまで誰も書かない関門（検知を決定的にする）。
        gate: Option<Arc<Barrier>>,
    },
}

impl Subject {
    async fn put(&self, k: &Key, exp: i64, n: u8) -> Result<PgPutOutcome, ()> {
        let store = match self {
            Self::Contract(s) | Self::SplitConsume { store: s, .. } => s,
        };
        store.put(&k.pg, exp, &body(n)).await.map_err(|_| ())
    }

    async fn consume(&self, k: &Key, now: i64) -> Result<PgConsumeOutcome, ()> {
        match self {
            Self::Contract(s) => s.consume_once(&k.pg, now).await.map_err(|_| ()),
            Self::SplitConsume { pool, gate, .. } => {
                split_consume(pool, gate.as_deref(), &k.bind_bytes(), now).await
            }
        }
    }
}

async fn split_consume(
    pool: &PgPool,
    gate: Option<&Barrier>,
    key: &[u8],
    now: i64,
) -> Result<PgConsumeOutcome, ()> {
    let row = sqlx::query(
        "SELECT consumed, expires_at_ms, payload FROM flow_states WHERE state_key = $1",
    )
    .bind(key.to_vec())
    .fetch_optional(pool)
    .await
    .map_err(|_| ())?;
    let Some(row) = row else {
        return Ok(PgConsumeOutcome::NotFound);
    };
    let consumed: bool = row.try_get("consumed").map_err(|_| ())?;
    let exp: i64 = row.try_get("expires_at_ms").map_err(|_| ())?;
    let payload: Option<Vec<u8>> = row.try_get("payload").map_err(|_| ())?;
    if consumed {
        return Ok(PgConsumeOutcome::AlreadyConsumed);
    }
    if now >= exp {
        erase(pool, key).await?;
        return Ok(PgConsumeOutcome::Expired);
    }
    if let Some(g) = gate {
        g.wait().await;
    }
    erase(pool, key).await?;
    let payload = payload.and_then(PgFlowPayload::new).ok_or(())?;
    Ok(PgConsumeOutcome::Consumed {
        expires_at_ms: exp,
        payload,
    })
}

/// 変異の側の無条件の書き込み（本体を消して消費済みにする）。
async fn erase(pool: &PgPool, key: &[u8]) -> Result<(), ()> {
    sqlx::query("UPDATE flow_states SET consumed = TRUE, payload = NULL WHERE state_key = $1")
        .bind(key.to_vec())
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(|_| ())
}

fn is_consumed(r: &Result<PgConsumeOutcome, ()>) -> bool {
    matches!(r, Ok(PgConsumeOutcome::Consumed { .. }))
}
fn is_replay(r: &Result<PgConsumeOutcome, ()>) -> bool {
    matches!(r, Ok(PgConsumeOutcome::AlreadyConsumed))
}
fn is_expired(r: &Result<PgConsumeOutcome, ()>) -> bool {
    matches!(r, Ok(PgConsumeOutcome::Expired))
}

/// 試験の鍵。変異の側が SQL に bind するため、バイト列も持つ（試験専用。`Debug` は実装しない）。
/// 持つのは実行時に生成した乱数の SHA-256 の派生値だけで、元の秘密値は保持しない。
/// 保存鍵は hex にして `SecretString` で包んで持ち、SQL に bind する直前だけ [`Key::bind_bytes`] でバイト列へ戻す
/// （SECR-30・SECR-33）。
struct Key {
    hex: SecretString,
    pg: PgFlowKey,
}

impl Key {
    /// bind の直前だけ呼ぶ。戻り値は呼び出しの間だけ生かし、保持・表示しない。
    fn bind_bytes(&self) -> Vec<u8> {
        let h = self.hex.expose().as_bytes();
        h.chunks(2)
            .map(|c| {
                let d = |b: u8| match b {
                    b'0'..=b'9' => b - b'0',
                    _ => b - b'a' + 10,
                };
                (d(c[0]) << 4) | d(c[1])
            })
            .collect()
    }
}

fn key_pair() -> Key {
    let bytes = common::sha256(&common::rand_secret());
    let pg = PgFlowKey::new(bytes.clone()).expect("key");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Key {
        hex: SecretString::new(hex),
        pg,
    }
}

/// 逐次のケース。失敗したらケース ID を返す。通ったケース ID を順に返す。
async fn check_sequential(s: &Subject) -> Result<Vec<&'static str>, &'static str> {
    let mut ran = Vec::new();

    let k = key_pair();
    if !matches!(s.consume(&k, 1).await, Ok(PgConsumeOutcome::NotFound)) {
        return Err("AUDB-73/not-found");
    }
    ran.push("AUDB-73/not-found");

    if s.put(&k, EXP, 7).await != Ok(PgPutOutcome::Stored) {
        return Err("AUDB-73/roundtrip");
    }
    match s.consume(&k, EXP - 1).await {
        Ok(PgConsumeOutcome::Consumed {
            expires_at_ms,
            payload,
        }) if expires_at_ms == EXP && payload.expose() == "07010203" => {}
        _ => return Err("AUDB-73/roundtrip"),
    }
    ran.push("AUDB-73/roundtrip");
    if !is_replay(&s.consume(&k, EXP - 1).await) {
        return Err("AUDB-73/replay");
    }
    ran.push("AUDB-73/replay");

    for p in BoundaryPoint::ALL {
        let k = key_pair();
        s.put(&k, EXP, 1).await.map_err(|()| "AUDB-73/boundary")?;
        let r = s
            .consume(&k, p.now_ms(EXP).ok_or("AUDB-73/boundary")?)
            .await;
        let ok = match p.expected() {
            Validity::Valid => is_consumed(&r),
            Validity::Expired => is_expired(&r),
        };
        if !ok {
            return Err("AUDB-73/boundary");
        }
    }
    ran.push("AUDB-73/boundary");

    for placement in TimePlacement::ALL {
        let exp = placement.expires_at_ms();
        for p in BoundaryPoint::ALL {
            let k = key_pair();
            s.put(&k, exp, 1)
                .await
                .map_err(|()| "AUDB-73/time-placement")?;
            let r = s
                .consume(&k, p.now_ms(exp).ok_or("AUDB-73/time-placement")?)
                .await;
            let ok = match p.expected() {
                Validity::Valid => is_consumed(&r),
                Validity::Expired => is_expired(&r),
            };
            if !ok {
                return Err("AUDB-73/time-placement");
            }
        }
    }
    ran.push("AUDB-73/time-placement");

    // 期限切れの消費は中身を消して消費済みにし、時刻を戻しても取り出せない。
    let k = key_pair();
    s.put(&k, EXP, 1)
        .await
        .map_err(|()| "AUDB-73/expired-erases-content")?;
    if !is_expired(&s.consume(&k, EXP + 5).await) || !is_replay(&s.consume(&k, EXP - 1).await) {
        return Err("AUDB-73/expired-erases-content");
    }
    ran.push("AUDB-73/expired-erases-content");

    let k = key_pair();
    s.put(&k, EXP, 1)
        .await
        .map_err(|()| "AUDB-73/consumed-any-time")?;
    if !is_consumed(&s.consume(&k, 1).await) {
        return Err("AUDB-73/consumed-any-time");
    }
    for now in [EXP + 5, i64::MAX - 1, 0, i64::MIN] {
        if !is_replay(&s.consume(&k, now).await) {
            return Err("AUDB-73/consumed-any-time");
        }
    }
    ran.push("AUDB-73/consumed-any-time");

    let k = key_pair();
    s.put(&k, EXP, 1)
        .await
        .map_err(|()| "AUDB-73/no-overwrite")?;
    if s.put(&k, EXP + 9, 9).await != Ok(PgPutOutcome::AlreadyExists) {
        return Err("AUDB-73/no-overwrite");
    }
    match s.consume(&k, 1).await {
        Ok(PgConsumeOutcome::Consumed {
            expires_at_ms,
            payload,
        }) if expires_at_ms == EXP && payload.expose() == "01010203" => {}
        _ => return Err("AUDB-73/no-overwrite"),
    }
    if s.put(&k, EXP, 1).await != Ok(PgPutOutcome::AlreadyExists)
        || !is_replay(&s.consume(&k, 1).await)
    {
        return Err("AUDB-73/no-overwrite");
    }
    ran.push("AUDB-73/no-overwrite");

    let (a, b) = (key_pair(), key_pair());
    s.put(&a, EXP, 1)
        .await
        .map_err(|()| "AUDB-73/keys-independent")?;
    s.put(&b, EXP, 2)
        .await
        .map_err(|()| "AUDB-73/keys-independent")?;
    if !is_consumed(&s.consume(&a, 1).await)
        || !is_consumed(&s.consume(&b, 1).await)
        || !is_replay(&s.consume(&a, 1).await)
    {
        return Err("AUDB-73/keys-independent");
    }
    ran.push("AUDB-73/keys-independent");
    Ok(ran)
}

/// 2 つの接続プール × 32 本の、時刻 `now` での同時消費の集計（AUDB-73 の操作 (1)。OS プロセスの形は `flow_state_multiprocess_pg.rs`）。
async fn race(subjects: &[&Subject], k: &Arc<Key>, now: i64) -> ConsumeOnceTally {
    race_consume_attempts(
        subjects,
        CONNECTIONS_PER_PROCESS,
        |s, _p, _c| -> AttemptOp<'_> {
            let k = Arc::clone(k);
            Box::pin(async move {
                match s.consume(&k, now).await {
                    Ok(PgConsumeOutcome::Consumed { .. }) => ConsumeAttempt::Succeeded,
                    Ok(PgConsumeOutcome::AlreadyConsumed) => ConsumeAttempt::AlreadyConsumed,
                    Ok(_) => ConsumeAttempt::Rejected,
                    Err(()) => ConsumeAttempt::Failed,
                }
            })
        },
    )
    .await
}

/// 期限切れどうし: `Expired`（`Rejected` に数える）はちょうど 1 件で、残りは消費済み。
fn expired_exactly_once(t: &ConsumeOnceTally) -> bool {
    t.every_process_called(PROCESSES, CONNECTIONS_PER_PROCESS)
        && t.succeeded() == 0
        && t.failed() == 0
        && t.rejected() == 1
        && t.already_consumed() == t.calls() - 1
}

/// 表を直接読む: (消費済みか, 本体の列が NULL か)。
async fn row_state(pool: &PgPool, k: &Key) -> (bool, bool) {
    sqlx::query_as("SELECT consumed, payload IS NULL FROM flow_states WHERE state_key = $1")
        .bind(k.bind_bytes())
        .fetch_one(pool)
        .await
        .expect("row state")
}

fn exactly_one(t: &ConsumeOnceTally) -> bool {
    t.every_process_called(PROCESSES, CONNECTIONS_PER_PROCESS)
        && t.succeeded() == 1
        && t.failed() == 0
        && t.rejected() == 0
        && t.already_consumed() == t.calls() - 1
}

async fn pool_of(ep: &fandhe_auth_it_harness::DatabaseEndpoint) -> PgPool {
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    PgPoolOptions::new()
        .max_connections(u32::try_from(CONNECTIONS_PER_PROCESS).expect("small"))
        .connect_with(opts)
        .await
        .expect("connect")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn flow_state_contract_cases_and_split_consume_mutation_on_postgres() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let (pool_a, pool_b) = (pool_of(&ep).await, pool_of(&ep).await);
    install_flow_state_schema(&pool_a).await.expect("schema");

    // 正しい実装: 逐次の全ケースと、2 プール × 32 本の同時消費。
    let good = [
        Subject::Contract(PgFlowStateStore::new(pool_a.clone())),
        Subject::Contract(PgFlowStateStore::new(pool_b.clone())),
    ];
    let ran = check_sequential(&good[0]).await;
    assert_eq!(ran.as_deref(), Ok(&CASES[..]), "sequential cases");
    for round in 0..ROUNDS {
        let k = Arc::new(key_pair());
        good[0].put(&k, EXP * 10, 3).await.expect("put");
        let t = race(&[&good[0], &good[1]], &k, 1).await;
        assert!(exactly_one(&t), "AUDB-73/concurrent-once round {round}");
    }

    // 期限切れの同時消費（期限ちょうどの時刻）。
    for round in 0..ROUNDS {
        let k = Arc::new(key_pair());
        good[0].put(&k, EXP, 3).await.expect("put");
        let t = race(&[&good[0], &good[1]], &k, EXP).await;
        assert!(
            expired_exactly_once(&t),
            "AUDB-73/concurrent-expired round {round}"
        );
        assert_eq!(row_state(&pool_a, &k).await, (true, true), "round {round}");
    }

    // 期限切れの消費の後、本体の列は NULL（期限ちょうどと後）。
    for now in [EXP, EXP + 1] {
        let k = key_pair();
        good[0].put(&k, EXP, 3).await.expect("put");
        assert_eq!(row_state(&pool_a, &k).await, (false, false), "now {now}");
        assert!(
            is_expired(&good[0].consume(&k, now).await),
            "AUDB-73/expired-erases-content now {now}"
        );
        assert_eq!(row_state(&pool_a, &k).await, (true, true), "now {now}");
    }

    // 変異（2 操作の消費）: 関門なしは逐次では見つからない。
    let split_plain = Subject::SplitConsume {
        store: PgFlowStateStore::new(pool_a.clone()),
        pool: pool_a.clone(),
        gate: None,
    };
    let ran = check_sequential(&split_plain).await;
    assert_eq!(
        ran.as_deref(),
        Ok(&CASES[..]),
        "split is invisible sequentially"
    );

    // 関門あり: 全員が未消費を読んでから書くので、成功が 2 件以上になり不合格になる。
    let calls = PROCESSES * CONNECTIONS_PER_PROCESS;
    let gate = Arc::new(Barrier::new(calls));
    let split = |p: &PgPool| Subject::SplitConsume {
        store: PgFlowStateStore::new(p.clone()),
        pool: p.clone(),
        gate: Some(gate.clone()),
    };
    let (sa, sb) = (split(&pool_a), split(&pool_b));
    let k = Arc::new(key_pair());
    sa.put(&k, EXP * 10, 3).await.expect("put");
    let t = race(&[&sa, &sb], &k, 1).await;
    assert!(!exactly_one(&t), "AUDB-73/split-consume-detected");
    assert!(
        t.succeeded() >= 2,
        "AUDB-73/split-consume-detected successes"
    );

    // 表を直接読む: 同時消費の行は消費済みで、本体は残らない。
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM flow_states WHERE consumed AND payload IS NOT NULL",
    )
    .fetch_one(&pool_a)
    .await
    .expect("count");
    assert_eq!(left, 0);
    let unconsumed_after_race: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM flow_states WHERE expires_at_ms = $1 AND NOT consumed",
    )
    .bind(EXP * 10)
    .fetch_one(&pool_a)
    .await
    .expect("count");
    assert_eq!(unconsumed_after_race, 0);

    pool_a.close().await;
    pool_b.close().await;
    running.stop().expect("stops");
}
