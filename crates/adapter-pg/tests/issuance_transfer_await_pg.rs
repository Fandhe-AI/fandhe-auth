//! 発行の記録が保存先に届いてから成功を返す参照実装の結合試験（TASK-483 2/6。AAUD-11・AAUD-9）。
//! Docker が要るので `#[ignore]`。保存先はメモリの実装で、待ちは実時計（上限は範囲の下端の 1 秒）。
//! 参照実装の合格で、組込み先の合格にも `AAUD-11` の確定にも数えない（ACPT-7）。

mod common;

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::issuance_sink::MemorySink;
use fandhe_auth_adapter_pg::{
    AuthCodeFault, IssuanceRoute, IssuanceSinkError, PgAuthCodeStore, PgSessionStore, PgTokenStore,
    PgTransferredIssuance, RefreshFault, install_auth_code_schema, install_session_schema,
};
use fandhe_auth_core::auth_config::{AuthConfig, ValidConfig};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId, AuthCodeStore, AuthCodeValue,
    ChangeKind, IssuanceRecordTransfer, IssuedTokenSet, NewAuthCode, NewRefresh, PresentedRefresh,
    Recorded, RefreshJti, RefreshRotation, RefreshRotationOutcome, Rejection, SecretString,
    SessionId, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_db_tests::contract::issuance_transfer::{IssuanceTransferProbe, TransferRoute};
use fandhe_auth_db_tests::suite;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const NOW_MS: i64 = 1_000_000;
const TOKEN_EXPIRES_MS: i64 = NOW_MS + 600_000;

type Sleep = fn(Duration) -> tokio::time::Sleep;
type Store = PgTransferredIssuance<MemorySink, Sleep>;

fn config() -> ValidConfig {
    let minute = Duration::from_secs(60);
    AuthConfig::new()
        .with_max_partition(minute)
        .with_first_passkey_grant_ttl(minute * 10)
        .with_status_probe_interval(minute)
        .with_status_snapshot_max_age(minute * 2)
        .with_external_login_flow_ttl(minute * 5)
        .with_outbox_lease(minute)
        .with_rp_iat_future_tolerance(minute)
        .with_client_assertion_max_lifetime(minute)
        .with_issuance_transfer_wait(Duration::from_secs(1))
        .validate()
        .expect("config")
}

/// 用意した 1 件。値は試験の中だけで作る。
enum Prepared {
    Code {
        value: SecretString,
        grant: AuthCodeGrant,
    },
    Refresh {
        value: SecretString,
        client: Vec<u8>,
    },
}

struct Env {
    store: Store,
    sink: MemorySink,
    pool: PgPool,
    prepared: Arc<Mutex<Vec<Arc<Prepared>>>>,
    serial: Arc<Mutex<u64>>,
}

/// 秘密でない ID（jti・grant など）に使う、実行の中で一意の番号。秘密値は `common::rand_secret` で作る。
fn next(serial: &Mutex<u64>) -> u64 {
    let mut n = serial.lock().expect("serial");
    *n += 1;
    *n
}

fn bytes(tag: u8, n: u64) -> Vec<u8> {
    let mut b = vec![tag; 24];
    b.extend_from_slice(&n.to_be_bytes());
    b
}

fn new_refresh(n: u64) -> NewRefresh {
    NewRefresh::new(
        RefreshJti::new(bytes(0xA1, n)).expect("jti"),
        SecretString::new(common::rand_secret()),
        TOKEN_EXPIRES_MS,
    )
    .expect("refresh")
}

fn token_set(n: u64) -> IssuedTokenSet {
    IssuedTokenSet::new(
        new_refresh(n),
        AccessTokenJti::new(bytes(0xB2, n)).expect("jti"),
        TOKEN_EXPIRES_MS,
    )
}

fn code_value(plain: &SecretString) -> AuthCodeValue {
    AuthCodeValue::new(SecretString::new(plain.expose().to_owned())).expect("code")
}

fn rotation(value: &SecretString, client: &[u8], n: u64) -> Recorded<RefreshRotation> {
    let change = RefreshRotation::new(
        PresentedRefresh::new(SecretString::new(value.expose().to_owned())).expect("presented"),
        AuthCodeClientId::new(client.to_vec()).expect("client"),
        new_refresh(n),
        NOW_MS,
    )
    .expect("rotation");
    Recorded::new(change, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

/// 発行の記録の表に、必ず失敗する条件を足す／外す。
const BREAK_RECORDS: [&str; 2] = [
    "ALTER TABLE auth_code_change_records ADD CONSTRAINT test_fail CHECK (false) NOT VALID",
    "ALTER TABLE refresh_change_records ADD CONSTRAINT test_fail CHECK (false) NOT VALID",
];
const REPAIR_RECORDS: [&str; 2] = [
    "ALTER TABLE auth_code_change_records DROP CONSTRAINT test_fail",
    "ALTER TABLE refresh_change_records DROP CONSTRAINT test_fail",
];

const COMMITTED: &str = "SELECT record_id::text FROM auth_code_change_records WHERE kind = 'issuance' \
    UNION ALL SELECT record_id::text FROM refresh_change_records WHERE kind = 'issuance'";

impl Env {
    fn new(pool: &PgPool, sink: &MemorySink, serial: &Arc<Mutex<u64>>) -> Self {
        sink.set_available(true);
        sink.set_delay(Duration::ZERO);
        Self {
            store: PgTransferredIssuance::new(
                pool.clone(),
                sink.clone(),
                &config(),
                tokio::time::sleep as Sleep,
            ),
            sink: sink.clone(),
            pool: pool.clone(),
            prepared: Arc::default(),
            serial: serial.clone(),
        }
    }

    fn get(&self, prepared: u64) -> Result<Arc<Prepared>, StoreError> {
        let list = self.prepared.lock().expect("prepared");
        usize::try_from(prepared)
            .ok()
            .and_then(|i| list.get(i).cloned())
            .ok_or(StoreError::Unknown)
    }

    /// `wait` が偽なら、待ちを通らない参照実装で commit だけする（転送の前の停止の形）。
    async fn run(&self, prepared: u64, wait: bool) -> Result<(), StoreError> {
        let item = self.get(prepared)?;
        let n = next(&self.serial);
        match &*item {
            Prepared::Code { value, grant } => {
                let code = code_value(value);
                let set = token_set(n);
                let binding = binding_for(grant);
                if wait {
                    self.store
                        .exchange_auth_code(&code, &binding, NOW_MS, recorded_issued(&set))
                        .await?;
                } else {
                    PgAuthCodeStore::new(self.pool.clone())
                        .exchange_auth_code(&code, &binding, NOW_MS, recorded_issued(&set))
                        .await?;
                }
                Ok(())
            }
            Prepared::Refresh { value, client } => {
                let change = rotation(value, client, n);
                let outcome = if wait {
                    self.store.rotate_refresh(change).await?
                } else {
                    PgTokenStore::new(self.pool.clone())
                        .rotate_refresh(change)
                        .await?
                };
                match outcome {
                    RefreshRotationOutcome::Rotated => Ok(()),
                    // 再利用の検知は、成功の値を渡していない。
                    _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                }
            }
        }
    }

    async fn alter(&self, statements: [&'static str; 2]) -> Result<(), StoreError> {
        for sql in statements {
            sqlx::query(sql)
                .execute(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
        }
        Ok(())
    }

    async fn committed(&self) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar(COMMITTED)
            .fetch_all(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)
    }
}

impl IssuanceRecordTransfer for Env {
    fn transfer_pending_issuance_records(
        &self,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.store.transfer_pending_issuance_records()
    }
}

impl IssuanceTransferProbe for Env {
    async fn prepare_issuance(&self, route: TransferRoute) -> Result<u64, StoreError> {
        let n = next(&self.serial);
        let item = match route {
            TransferRoute::Exchange => {
                let session = SessionId::new(common::rand_secret()).expect("session");
                PgSessionStore::new(self.pool.clone())
                    .seed_standard_session(&session, NOW_MS - 1, NOW_MS - 1, NOW_MS + 3_600_000)
                    .await?;
                let value = SecretString::new(common::rand_secret());
                let grant = test_grant(
                    AuthCodeGrantId::new(bytes(0xC3, n)).expect("grant id"),
                    0x21,
                )
                .expect("grant");
                let new =
                    NewAuthCode::new(code_value(&value), grant.clone(), session, NOW_MS + 60_000);
                PgAuthCodeStore::new(self.pool.clone())
                    .issue_auth_code(&new)
                    .await?;
                Prepared::Code { value, grant }
            }
            TransferRoute::Rotate => {
                let value = SecretString::new(common::rand_secret());
                let client = vec![0x22; 8];
                let first = NewRefresh::new(
                    RefreshJti::new(bytes(0xD4, n)).expect("jti"),
                    SecretString::new(value.expose().to_owned()),
                    TOKEN_EXPIRES_MS,
                )
                .expect("refresh");
                PgTokenStore::new(self.pool.clone())
                    .seed_refresh(
                        &first,
                        &AuthCodeClientId::new(client.clone()).expect("client"),
                    )
                    .await?;
                Prepared::Refresh { value, client }
            }
        };
        let mut list = self.prepared.lock().expect("prepared");
        list.push(Arc::new(item));
        Ok(list.len() as u64 - 1)
    }

    async fn issue(&self, prepared: u64) -> Result<(), StoreError> {
        self.run(prepared, true).await
    }

    async fn issue_stopping_before_transfer(&self, prepared: u64) -> Result<(), StoreError> {
        self.run(prepared, false).await
    }

    async fn issue_with_record_failure(&self, prepared: u64) -> Result<(), StoreError> {
        self.alter(BREAK_RECORDS).await?;
        let result = self.run(prepared, true).await;
        self.alter(REPAIR_RECORDS).await?;
        result
    }

    fn set_sink_available(&self, available: bool) {
        self.sink.set_available(available);
    }

    async fn committed_records(&self) -> Result<Vec<String>, StoreError> {
        self.committed().await
    }

    async fn sink_records(&self) -> Result<Vec<String>, StoreError> {
        Ok(self.sink.ids())
    }
}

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
        .max_connections(16)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("session schema");
    install_auth_code_schema(&pool).await.expect("schema");
    (running, pool)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn issuance_transfer_suite_passes() {
    let (running, pool) = start().await;
    let serial = Arc::default();

    // 保存先はケースごとに空にする。DB の未送の記録は後送りが全件送るので、ケースをまたいでも照合できる。
    suite::issuance_transfer("adapter-pg", || {
        Env::new(&pool, &MemorySink::default(), &serial)
    })
    .await;

    pool.close().await;
    running.stop().expect("stops");
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn slow_sink_is_unknown_and_backfill_is_idempotent() {
    let (running, pool) = start().await;
    let (sink, serial) = (MemorySink::default(), Arc::default());
    let env = Env::new(&pool, &sink, &serial);

    for route in [TransferRoute::Exchange, TransferRoute::Rotate] {
        // 届いた後の後送りは、同じ ID・同じ中身なので食い違いにも増加にもならない。
        let ok = env.prepare_issuance(route).await.expect("prepare");
        assert_eq!(env.issue(ok).await, Ok(()));
        let before = sink.ids().len();
        assert_eq!(env.transfer_pending_issuance_records().await, Ok(()));
        assert_eq!(sink.ids().len(), before);

        // 上限（1 秒）を超える遅れは、成功を返さない。
        let slow = env.prepare_issuance(route).await.expect("prepare");
        sink.set_delay(Duration::from_secs(3));
        assert_eq!(env.issue(slow).await, Err(StoreError::Unknown));
        assert_eq!(sink.ids().len(), before);
        sink.set_delay(Duration::ZERO);
        assert_eq!(env.transfer_pending_issuance_records().await, Ok(()));
        assert_eq!(sink.ids().len(), before + 1);
    }

    // 応答しない保存先でも、後送りは上限で打ち切って返る。
    sink.set_delay(Duration::from_secs(3600));
    let cut = tokio::time::timeout(
        Duration::from_secs(30),
        env.transfer_pending_issuance_records(),
    )
    .await;
    assert_eq!(cut.expect("back-fill returns"), Err(StoreError::Retryable));

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn backfill_without_a_free_connection_is_retryable() {
    let (running, pool) = start().await;
    let (sink, serial) = (MemorySink::default(), Arc::default());
    let env = Env::new(&pool, &sink, &serial);
    let item = env
        .prepare_issuance(TransferRoute::Exchange)
        .await
        .expect("prepare");
    assert_eq!(env.issue_stopping_before_transfer(item).await, Ok(()));

    // 接続の枠が 1 つの pool で、その 1 本を握っている間は記録を読めない。
    let narrow = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(500))
        .connect_with((*pool.connect_options()).clone())
        .await
        .expect("connect");
    let blocked = Env::new(&narrow, &sink, &serial);
    let held = narrow.acquire().await.expect("acquire");
    assert_eq!(
        blocked.transfer_pending_issuance_records().await,
        Err(StoreError::Retryable)
    );
    assert!(sink.ids().is_empty());
    drop(held);
    assert_eq!(blocked.transfer_pending_issuance_records().await, Ok(()));
    assert_eq!(sink.ids().len(), 1);

    narrow.close().await;
    pool.close().await;
    running.stop().expect("stops");
}

/// 1 つの経路の commit 済みの発行の記録の ID。
async fn committed_of(pool: &PgPool, route: TransferRoute) -> Vec<String> {
    let sql = match route {
        TransferRoute::Exchange => {
            "SELECT record_id::text FROM auth_code_change_records WHERE kind = 'issuance'"
        }
        TransferRoute::Rotate => {
            "SELECT record_id::text FROM refresh_change_records WHERE kind = 'issuance'"
        }
    };
    sqlx::query_scalar(sql)
        .fetch_all(pool)
        .await
        .expect("records")
}

// 後送りは交換の表、回転の表の順に読む。表の中の順は乱数の ID で決まるので、経路をまたぐ順だけを使う。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn backfill_failures_are_unknown_and_a_conflict_is_not_overwritten() {
    let (running, pool) = start().await;
    let (sink, serial) = (MemorySink::default(), Arc::default());
    let env = Env::new(&pool, &sink, &serial);
    for route in [TransferRoute::Exchange, TransferRoute::Rotate] {
        for _ in 0..2 {
            let item = env.prepare_issuance(route).await.expect("prepare");
            assert_eq!(env.issue_stopping_before_transfer(item).await, Ok(()));
        }
    }
    let exchange = committed_of(&pool, TransferRoute::Exchange).await;
    let rotate = committed_of(&pool, TransferRoute::Rotate).await;
    let all = sorted(env.committed().await.expect("committed"));
    // 保存先にだけある、同じ ID で中身の違う記録。
    let planted = (IssuanceRoute::Exchange, -1);

    // 食い違いは飛ばして残りを全部送り、最後に Unknown。
    let sink = MemorySink::default();
    sink.plant(&exchange[0], planted.0, planted.1);
    let env = Env::new(&pool, &sink, &serial);
    assert_eq!(
        env.transfer_pending_issuance_records().await,
        Err(StoreError::Unknown)
    );
    assert_eq!(sorted(sink.ids()), all);
    assert_eq!(sink.content(&exchange[0]), Some(planted));

    // 保存先に届かないだけなら Retryable、食い違いの後なら Unknown。
    let sink = MemorySink::default();
    sink.fail(&rotate[0], IssuanceSinkError::Unavailable);
    let env = Env::new(&pool, &sink, &serial);
    assert_eq!(
        env.transfer_pending_issuance_records().await,
        Err(StoreError::Retryable)
    );
    // 上の後送りで交換の記録は届いているので、仕込みは空の保存先にする。
    let sink = MemorySink::default();
    sink.plant(&exchange[0], planted.0, planted.1);
    sink.fail(&rotate[0], IssuanceSinkError::Unavailable);
    let env = Env::new(&pool, &sink, &serial);
    assert_eq!(
        env.transfer_pending_issuance_records().await,
        Err(StoreError::Unknown)
    );

    // 分類できない失敗は飛ばして後ろ（次の経路の表も）を全部送り、最後に Unknown。
    let first = sorted(exchange.clone()).remove(0);
    let sink = MemorySink::default();
    sink.fail(&first, IssuanceSinkError::Internal);
    let env = Env::new(&pool, &sink, &serial);
    assert_eq!(
        env.transfer_pending_issuance_records().await,
        Err(StoreError::Unknown)
    );
    let mut others = all.clone();
    others.retain(|id| *id != first);
    assert_eq!(sorted(sink.ids()), others);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rolled_back_issuance_leaves_nothing_to_send() {
    let (running, pool) = start().await;
    let (sink, serial) = (MemorySink::default(), Arc::<Mutex<u64>>::default());
    let env = Env::new(&pool, &sink, &serial);

    let code = env
        .prepare_issuance(TransferRoute::Exchange)
        .await
        .expect("prepare");
    let Prepared::Code { value, grant } = &*env.get(code).expect("item") else {
        panic!("code");
    };
    let failed = PgAuthCodeStore::new(pool.clone())
        .exchange_auth_code_interrupted(
            &code_value(value),
            &binding_for(grant),
            NOW_MS,
            recorded_issued(&token_set(next(&serial))),
            AuthCodeFault::AfterIssueRecord,
        )
        .await;
    assert_eq!(failed.map(|_| ()), Err(StoreError::Unknown));

    let refresh = env
        .prepare_issuance(TransferRoute::Rotate)
        .await
        .expect("prepare");
    let Prepared::Refresh { value, client } = &*env.get(refresh).expect("item") else {
        panic!("refresh");
    };
    let failed = PgTokenStore::new(pool.clone())
        .rotate_refresh_interrupted(
            rotation(value, client, next(&serial)),
            RefreshFault::BeforeCommit,
        )
        .await;
    assert_eq!(failed, Err(StoreError::Unknown));

    assert_eq!(env.transfer_pending_issuance_records().await, Ok(()));
    assert!(sink.ids().is_empty());

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_issuances_all_reach_the_sink() {
    let (running, pool) = start().await;
    let (sink, serial) = (MemorySink::default(), Arc::default());
    let env = Arc::new(Env::new(&pool, &sink, &serial));

    let mut items = Vec::new();
    for _ in 0..8 {
        for route in [TransferRoute::Exchange, TransferRoute::Rotate] {
            items.push(env.prepare_issuance(route).await.expect("prepare"));
        }
    }
    let tasks: Vec<_> = items
        .into_iter()
        .map(|item| {
            let env = env.clone();
            tokio::spawn(async move { env.issue(item).await })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.expect("join"), Ok(()));
    }
    let committed = sorted(env.committed().await.expect("committed"));
    assert_eq!(committed.len(), 16);
    assert_eq!(sorted(sink.ids()), committed);

    pool.close().await;
    running.stop().expect("stops");
}
