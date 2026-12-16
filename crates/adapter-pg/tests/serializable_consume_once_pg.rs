//! SERIALIZABLE の構成で、一度だけの消費・回転の契約一式を流し、再試行の回数の分布を記録する（TASK-605 4/8。AUDB-29・AUDB-15・ADB-7）。
//!
//! 接続の既定の分離レベルを SERIALIZABLE にしたプールで、6 対象（state・認可コード・復旧コード・デバイスコード・招待・refresh）を
//! 2 プール × 32 呼び出しから同時に消費し、成功がちょうど 1 件・失敗 0 件を確かめる。各操作は試験側の包みで
//! `run_from_start` に通す（ストアの中は未結線。包みが見えるのは `StoreError` だけで、`PoolTimedOut` も `Retryable` に写る）。
//! 上限・間隔は試験の値で要件の値ではない（AUDB-23。値の決定は 7/8）。出力は件数と対象名だけ（SECR-23〜27）。
//! Docker が要る試験は `#[ignore]`。参照実装での合格は `AUDB-29` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_adapter_pg::{
    AttemptError, PgAuthCodeStore, PgDeviceRequestStore, PgInvitationStore, PgRecoveryCodeStore,
    PgSessionStore, PgTokenStore, PgWebauthnStateStore, RetryClass, RetryPolicy,
    install_auth_code_schema, install_device_request_schema, install_invitation_schema,
    install_recovery_code_schema, install_session_schema, install_token_schema,
    install_webauthn_state_schema, run_from_start,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrant, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind,
    CredentialId, DeviceRequestId, DeviceRequestState, DeviceRequestStore, InvitationRedemption,
    InvitationStore, IssuedTokenSet, NewAuthCode, NewDeviceRequest, NewRecoveryCode, NewRefresh,
    PresentedInvitation, PresentedRecoveryCode, PresentedRefresh, PrincipalId, Recorded,
    RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, RegistrationBinding,
    SessionId, StoreError, TokenStore, WebauthnState, WebauthnStateId, WebauthnStatePayload,
    WebauthnStateStore,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_db_tests::contract::consume_once::{
    AttemptOp, CONNECTIONS_PER_PROCESS, ConsumeAttempt, ConsumeOnceTarget, PROCESSES,
    classify_auth_code, classify_refresh, classify_state, judge_exactly_one, race_consume_attempts,
};
use fandhe_auth_db_tests::contract::{self, token::RefreshSeed};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

// ---------------------------------------------------------------- 試験の値（要件の値ではない。AUDB-23）

/// 1 回の呼び出しの試行の上限。同時の呼び出しの数（64）を上回らせ、同じ行への衝突が続いても尽きないようにする。
const MAX_ATTEMPTS: u32 = 128;
/// 試行の間隔。
const INTERVAL: Duration = Duration::from_millis(1);
/// 対象ごとに流す回数。
const ROUNDS: usize = 3;
const NOW: i64 = 1_700_000_000_000;
const EXPIRES: i64 = NOW + 3_600_000;
const SESSION_EXPIRES: i64 = NOW + 7_200_000;
const TOKEN_EXPIRES: i64 = NOW + 86_400_000;

// ---------------------------------------------------------------- 分布の集計

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct TargetDist {
    /// 試行の回数ごとの呼び出しの件数。
    attempts: BTreeMap<u32, usize>,
    /// 上限に達して `Retryable` で終わった呼び出しの件数。
    exhausted: usize,
}

/// 対象ごとの再試行の回数の分布。件数だけを持つ（ID・値・SQLSTATE を持たない。SECR-23〜27）。
#[derive(Debug, Default)]
struct RetryDistribution(Mutex<BTreeMap<&'static str, TargetDist>>);

impl RetryDistribution {
    fn record(&self, target: &'static str, attempts: u32, exhausted: bool) {
        let mut m = self.0.lock().expect("dist");
        let d = m.entry(target).or_default();
        *d.attempts.entry(attempts).or_default() += 1;
        d.exhausted += usize::from(exhausted);
    }

    /// 試行が 2 回以上だった呼び出しの件数。
    fn restarted(&self) -> usize {
        let m = self.0.lock().expect("dist");
        m.values()
            .flat_map(|d| d.attempts.iter())
            .filter(|(n, _)| **n >= 2)
            .map(|(_, c)| *c)
            .sum()
    }

    fn exhausted(&self) -> usize {
        self.0
            .lock()
            .expect("dist")
            .values()
            .map(|d| d.exhausted)
            .sum()
    }

    /// 記録の行。対象ごとに、試行の回数ごとの件数と上限超過の件数を出す。
    fn lines(&self) -> Vec<String> {
        let m = self.0.lock().expect("dist");
        let mut out = Vec::new();
        for (target, d) in m.iter() {
            for (n, c) in &d.attempts {
                let mut s = String::new();
                let _ = write!(s, "retry-dist target={target} attempts={n} count={c}");
                out.push(s);
            }
            out.push(format!(
                "retry-dist target={target} exhausted={}",
                d.exhausted
            ));
        }
        out
    }
}

// ---------------------------------------------------------------- 再試行の包み

/// 包みが見る失敗の分類。`Retryable` だけを最初から繰り返し、`Unknown`・`Rejected` は 1 回で止めて誤りを変えない（AUDB-28・AUDB-30）。
fn to_attempt(e: StoreError) -> AttemptError {
    match e {
        StoreError::Retryable => AttemptError::new(RetryClass::RestartTransaction, e),
        other => AttemptError::not_retried(other),
    }
}

/// `$e`（`Result<_, StoreError>` を返す future の式）を `run_from_start` に通し、回数を分布へ記録する。
/// 式は試行ごとに評価し直す（入力を作り直す）。呼び出し側は専用のスレッドの `block_on` の中で使い、future に `Send` を求めない。
macro_rules! retry {
    ($d:expr, $t:expr, $e:expr) => {
        async {
            let max = NonZeroU32::new(MAX_ATTEMPTS).expect("non-zero");
            let policy = RetryPolicy::new(max, INTERVAL);
            let run = run_from_start(
                &policy,
                || {
                    let f = $e;
                    async move { f.await.map_err(to_attempt) }
                },
                |d| tokio::time::sleep(d),
            )
            .await;
            let attempts = run.attempts().get();
            let result = run.into_result();
            $d.record($t, attempts, matches!(result, Err(StoreError::Retryable)));
            result
        }
    };
}

// ---------------------------------------------------------------- SERIALIZABLE のプール

async fn serializable_pool(ep: &DatabaseEndpoint, max: u32) -> PgPool {
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
        .options([("default_transaction_isolation", "serializable")]);
    let pool = PgPoolOptions::new()
        .max_connections(max)
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts)
        .await
        .expect("connect");
    // 構成が効いていること: 単文の接続と、`begin` したトランザクションの両方が SERIALIZABLE（0 件の確認を合格と読まない。AUDB-6）。
    let plain: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&pool)
        .await
        .expect("show");
    let mut tx = pool.begin().await.expect("begin");
    let in_tx: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&mut *tx)
        .await
        .expect("show");
    tx.rollback().await.expect("rollback");
    assert_eq!(plain, "serializable", "pool isolation");
    assert_eq!(in_tx, "serializable", "tx isolation");
    pool
}

// ---------------------------------------------------------------- 入力の導き方

/// seed・ラベル・番号から決まる 32 バイト（`ring` の SHA-256。DPOL-47）。
fn d32(seed: &str, label: &str, n: usize) -> Vec<u8> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(seed.as_bytes());
    ctx.update(b"|");
    ctx.update(label.as_bytes());
    ctx.update(b"|");
    ctx.update(&(n as u64).to_be_bytes());
    ctx.finish().as_ref().to_vec()
}

fn d16(seed: &str, label: &str, n: usize) -> Vec<u8> {
    d32(seed, label, n)[..16].to_vec()
}

fn dstring(seed: &str, label: &str, n: usize) -> String {
    let mut s = String::with_capacity(64);
    for b in d32(seed, label, n) {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn dsecret(seed: &str, label: &str, n: usize) -> SecretString {
    SecretString::new(dstring(seed, label, n))
}

fn session_id(sd: &str) -> Option<SessionId> {
    SessionId::new(dstring(sd, "session", 0))
}
fn auth_code_value(sd: &str) -> Option<AuthCodeValue> {
    AuthCodeValue::new(dsecret(sd, "code", 0))
}
fn grant(sd: &str) -> Option<AuthCodeGrant> {
    test_grant(AuthCodeGrantId::new(d32(sd, "grant", 0))?, 7)
}
fn issued_set(sd: &str, g: usize) -> Option<IssuedTokenSet> {
    IssuedTokenSet::new(
        dsecret(sd, "set-refresh", g),
        AccessTokenJti::new(d32(sd, "set-jti", g)[..24].to_vec())?,
        TOKEN_EXPIRES,
        TOKEN_EXPIRES,
    )
}
fn recovery_code(sd: &str) -> Option<PresentedRecoveryCode> {
    PresentedRecoveryCode::new(
        PrincipalId::new(d16(sd, "rc-principal", 0))?,
        RecoveryCodeId::new(d32(sd, "rc-id", 0))?,
        dsecret(sd, "rc-secret", 0),
    )
}
fn device_id(sd: &str) -> Option<DeviceRequestId> {
    DeviceRequestId::new(d32(sd, "device", 0))
}
fn invitation(sd: &str) -> Option<PresentedInvitation> {
    PresentedInvitation::new(dsecret(sd, "invitation", 0))
}
fn new_refresh(sd: &str, label: &str, n: usize) -> Option<NewRefresh> {
    NewRefresh::new(
        RefreshJti::new(d16(sd, &format!("{label}-jti"), n))?,
        dsecret(sd, label, n),
        TOKEN_EXPIRES,
    )
}
fn redemption(sd: &str, g: usize) -> Option<Recorded<InvitationRedemption>> {
    Some(Recorded::new(
        InvitationRedemption::new(
            invitation(sd)?,
            PrincipalId::new(d16(sd, "principal", g))?,
            CredentialId::new(d16(sd, "credential", g))?,
            WebauthnStateId::new(d16(sd, "state", g))?,
            RegistrationBinding::new(dsecret(sd, "binding", g))?,
        ),
        ChangeKind::PrincipalCreation,
    ))
}
fn rotation(sd: &str, g: usize) -> Option<Recorded<RefreshRotation>> {
    let rot = RefreshRotation::new(
        PresentedRefresh::new(dsecret(sd, "first", 0))?,
        new_refresh(sd, "next", g)?,
        NOW,
    )?;
    Some(Recorded::new(rot, ChangeKind::Issuance).with_kind(ChangeKind::Revocation))
}

// ---------------------------------------------------------------- 6 対象の準備と消費

/// 対象を 1 件置く（準備の失敗は呼び出し側が不合格にする）。準備の回数は分布に入れない。
async fn prepare(pool: &PgPool, target: ConsumeOnceTarget, sd: &str) -> Result<(), String> {
    let scratch = RetryDistribution::default();
    let fail = |_| "prepare failed".to_owned();
    match target {
        ConsumeOnceTarget::State => {
            let id = WebauthnStateId::new(d32(sd, "sid", 0)).ok_or("id")?;
            let payload = WebauthnStatePayload::new(d32(sd, "pl", 0)).ok_or("payload")?;
            let st = WebauthnState::new(id, EXPIRES, payload);
            let store = PgWebauthnStateStore::new(pool.clone());
            retry!(&scratch, "prepare", store.issue_webauthn_state(&st))
                .await
                .map_err(fail)
        }
        ConsumeOnceTarget::AuthCode => {
            let sid = session_id(sd).ok_or("session")?;
            PgSessionStore::new(pool.clone())
                .seed_session(&sid, NOW - 1_000, NOW - 1_000, SESSION_EXPIRES)
                .await
                .map_err(fail)?;
            let new = NewAuthCode::new(
                auth_code_value(sd).ok_or("code")?,
                grant(sd).ok_or("grant")?,
                sid,
                NOW + 60_000,
            );
            let store = PgAuthCodeStore::new(pool.clone());
            retry!(&scratch, "prepare", store.issue_auth_code(&new))
                .await
                .map_err(fail)
        }
        ConsumeOnceTarget::RecoveryCode => {
            let code = recovery_code(sd).ok_or("code")?;
            let store = PgRecoveryCodeStore::new(pool.clone());
            retry!(&scratch, "prepare", store.seed_recovery_code(&code))
                .await
                .map_err(fail)
        }
        ConsumeOnceTarget::DeviceCode => {
            let id = device_id(sd).ok_or("id")?;
            let store = PgDeviceRequestStore::new(pool.clone());
            let new = NewDeviceRequest::new(id.clone(), EXPIRES);
            retry!(&scratch, "prepare", store.start_device_request(&new))
                .await
                .map_err(fail)?;
            retry!(&scratch, "prepare", {
                store.approve_device_request(&id, NOW)
            })
            .await
            .map_err(fail)
        }
        ConsumeOnceTarget::Invitation => {
            let inv = invitation(sd).ok_or("inv")?;
            let store = PgInvitationStore::new(pool.clone());
            retry!(&scratch, "prepare", store.seed_invitation(&inv, EXPIRES))
                .await
                .map_err(fail)
        }
        ConsumeOnceTarget::Refresh => {
            let first = new_refresh(sd, "first", 0).ok_or("refresh")?;
            let store = PgTokenStore::new(pool.clone());
            retry!(&scratch, "prepare", store.seed_refresh(&first))
                .await
                .map_err(fail)
        }
    }
}

/// 接続 `g` の 1 回の消費。専用のスレッドの `block_on` で流す（`retry!` の future に `Send` を求めないため）。
fn attempt(
    pool: &PgPool,
    target: ConsumeOnceTarget,
    seed: &Arc<SecretString>,
    g: usize,
    dist: &Arc<RetryDistribution>,
) -> AttemptOp<'static> {
    let (pool, seed, dist) = (pool.clone(), Arc::clone(seed), Arc::clone(dist));
    let handle = tokio::runtime::Handle::current();
    Box::pin(async move {
        let job = move || handle.block_on(run_attempt(pool, target, seed.expose(), g, &dist));
        tokio::task::spawn_blocking(job)
            .await
            .unwrap_or(ConsumeAttempt::Failed)
    })
}

/// 1 回の消費を再試行の包みに通し、分類まで済ませて返す。入力が作れないときは失敗に数える。
async fn run_attempt(
    pool: PgPool,
    target: ConsumeOnceTarget,
    sd: &str,
    g: usize,
    dist: &RetryDistribution,
) -> ConsumeAttempt {
    let label = target.label();
    match target {
        ConsumeOnceTarget::State => {
            let Some(id) = WebauthnStateId::new(d32(sd, "sid", 0)) else {
                return ConsumeAttempt::Failed;
            };
            let store = PgWebauthnStateStore::new(pool);
            let r = retry!(dist, label, store.consume_webauthn_state(&id, NOW)).await;
            classify_state(&r)
        }
        ConsumeOnceTarget::AuthCode => {
            let (Some(v), Some(want), Some(set)) =
                (auth_code_value(sd), grant(sd), issued_set(sd, g))
            else {
                return ConsumeAttempt::Failed;
            };
            let binding = binding_for(&want);
            let store = PgAuthCodeStore::new(pool);
            let r = retry!(
                dist,
                label,
                store.exchange_auth_code(&v, &binding, NOW, recorded_issued(&set))
            )
            .await;
            classify_auth_code(&r, &want)
        }
        ConsumeOnceTarget::RecoveryCode => {
            let Some(code) = recovery_code(sd) else {
                return ConsumeAttempt::Failed;
            };
            let store = PgRecoveryCodeStore::new(pool);
            let r = retry!(dist, label, store.consume_recovery_code(&code)).await;
            ConsumeAttempt::classify(&r)
        }
        ConsumeOnceTarget::DeviceCode => {
            let Some(id) = device_id(sd) else {
                return ConsumeAttempt::Failed;
            };
            let store = PgDeviceRequestStore::new(pool);
            let r = retry!(dist, label, store.exchange_device_request(&id, NOW)).await;
            ConsumeAttempt::classify(&r)
        }
        ConsumeOnceTarget::Invitation => {
            let store = PgInvitationStore::new(pool);
            let store = &store;
            let r = retry!(dist, label, async move {
                let Some(rec) = redemption(sd, g) else {
                    return Err(StoreError::Unknown);
                };
                store.redeem_invitation(rec, NOW).await
            })
            .await;
            ConsumeAttempt::classify(&r)
        }
        ConsumeOnceTarget::Refresh => {
            let store = PgTokenStore::new(pool);
            let store = &store;
            let r = retry!(dist, label, async move {
                let Some(rec) = rotation(sd, g) else {
                    return Err(StoreError::Unknown);
                };
                store.rotate_refresh(rec).await
            })
            .await;
            classify_refresh(&r)
        }
    }
}

const COUNT_PRINCIPALS: &str = "SELECT count(*) FROM principals WHERE principal_id = ANY($1)";
const COUNT_CREDENTIALS: &str = "SELECT count(*) FROM credentials WHERE principal_id = ANY($1)";
const COUNT_RECORDS: &str = "SELECT count(*) FROM change_records WHERE principal_id = ANY($1)";

/// 招待で作られた本人・credential・記録が、全部ちょうど 1 件であること（AUDB-15）。件数だけを見る。
async fn invitation_effects_are_one(pool: &PgPool, seed: &str) -> Result<(), String> {
    let ids: Vec<Vec<u8>> = (0..PROCESSES * CONNECTIONS_PER_PROCESS)
        .map(|g| d16(seed, "principal", g))
        .collect();
    let mut n = [0i64; 3];
    for (slot, sql) in n
        .iter_mut()
        .zip([COUNT_PRINCIPALS, COUNT_CREDENTIALS, COUNT_RECORDS])
    {
        *slot = sqlx::query_scalar(sql)
            .bind(&ids)
            .fetch_one(pool)
            .await
            .map_err(|_| "read back failed".to_owned())?;
    }
    if n == [1, 1, 1] {
        Ok(())
    } else {
        Err(format!(
            "principals={} credentials={} records={}",
            n[0], n[1], n[2]
        ))
    }
}

async fn install_all(pool: &PgPool) {
    install_webauthn_state_schema(pool).await.expect("schema");
    install_session_schema(pool).await.expect("schema");
    install_auth_code_schema(pool).await.expect("schema");
    install_recovery_code_schema(pool).await.expect("schema");
    install_device_request_schema(pool).await.expect("schema");
    install_invitation_schema(pool).await.expect("schema");
    install_token_schema(pool).await.expect("schema");
}

// ---------------------------------------------------------------- 契約のケース表用の包み

/// refresh の準備（`RefreshSeed`）を参照実装の固有の登録へ、回転を契約の操作へ委譲する。
struct RefreshStore {
    inner: PgTokenStore,
}

impl TokenStore for RefreshStore {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        self.inner.rotate_refresh(rotation).await
    }

    async fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        self.inner.revoke_refresh_lineage(revocation).await
    }
}

impl RefreshSeed for RefreshStore {
    async fn seed_refresh(&self, first: &NewRefresh) -> Result<(), StoreError> {
        self.inner.seed_refresh(first).await
    }
}

/// `Retryable` の間、操作を最初から繰り返す。`retry!` と同じく `run_from_start` を通す（再試行の規則を試験側で持たない）。
async fn restart<T, Fut>(
    dist: &RetryDistribution,
    target: &'static str,
    mut op: impl FnMut() -> Fut,
) -> Result<T, StoreError>
where
    Fut: std::future::Future<Output = Result<T, StoreError>>,
{
    let max = NonZeroU32::new(MAX_ATTEMPTS).expect("non-zero");
    let policy = RetryPolicy::new(max, INTERVAL);
    let run = run_from_start(
        &policy,
        || {
            let f = op();
            async move { f.await.map_err(to_attempt) }
        },
        |d| tokio::time::sleep(d),
    )
    .await;
    let attempts = run.attempts().get();
    let result = run.into_result();
    dist.record(
        target,
        attempts,
        matches!(result, Err(StoreError::Retryable)),
    );
    result
}

struct StateStore {
    inner: PgWebauthnStateStore,
    dist: Arc<RetryDistribution>,
}

impl WebauthnStateStore for StateStore {
    async fn issue_webauthn_state(&self, state: &WebauthnState) -> Result<(), StoreError> {
        restart(&self.dist, "case-state", || {
            self.inner.issue_webauthn_state(state)
        })
        .await
    }

    async fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        restart(&self.dist, "case-state", || {
            self.inner.consume_webauthn_state(id, now_ms)
        })
        .await
    }
}

struct DeviceStore {
    inner: PgDeviceRequestStore,
    dist: Arc<RetryDistribution>,
}

impl DeviceRequestStore for DeviceStore {
    async fn start_device_request(&self, request: &NewDeviceRequest) -> Result<(), StoreError> {
        restart(&self.dist, "case-device", || {
            self.inner.start_device_request(request)
        })
        .await
    }

    async fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        restart(&self.dist, "case-device", || {
            self.inner.approve_device_request(id, now_ms)
        })
        .await
    }

    async fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        restart(&self.dist, "case-device", || {
            self.inner.deny_device_request(id, now_ms)
        })
        .await
    }

    async fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        restart(&self.dist, "case-device", || {
            self.inner.exchange_device_request(id, now_ms)
        })
        .await
    }

    async fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<Option<DeviceRequestState>, StoreError> {
        restart(&self.dist, "case-device", || {
            self.inner.device_request_state(id, now_ms)
        })
        .await
    }
}

/// 再発行は部品から試行ごとに作り直して再試行の包みを通す。取り消しは同時のケースが無いので通さない。
struct RecoveryStore {
    inner: PgRecoveryCodeStore,
    dist: Arc<RetryDistribution>,
}

impl RecoveryCodeStore for RecoveryStore {
    async fn consume_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        restart(&self.dist, "case-recovery", || {
            self.inner.consume_recovery_code(code)
        })
        .await
    }

    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        restart(&self.dist, "case-recovery", || {
            self.inner.find_recovery_code_owner(id, secret)
        })
        .await
    }

    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        self.inner.revoke_unused_recovery_codes(revocation).await
    }

    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        let (change, records) = reissue.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        let principal = change.principal().clone();
        let at_ms = change.at_ms();
        let codes: Vec<(RecoveryCodeId, SecretString)> = change
            .codes()
            .iter()
            .map(|c| (c.id().clone(), c.secret().clone()))
            .collect();
        restart(&self.dist, "case-recovery", || {
            let rebuilt = rebuild_reissue(&principal, &codes, at_ms, &kinds);
            async move {
                self.inner
                    .reissue_recovery_codes(rebuilt.ok_or(StoreError::Unknown)?)
                    .await
            }
        })
        .await
    }
}

/// 部品から `Recorded<RecoveryCodeReissue>` を作り直す。作れなければ `None`（成功に倒さない）。
fn rebuild_reissue(
    principal: &PrincipalId,
    codes: &[(RecoveryCodeId, SecretString)],
    at_ms: i64,
    kinds: &[ChangeKind],
) -> Option<Recorded<RecoveryCodeReissue>> {
    let new_codes = codes
        .iter()
        .map(|(id, secret)| NewRecoveryCode::new(id.clone(), secret.clone()))
        .collect::<Option<Vec<_>>>()?;
    let change = RecoveryCodeReissue::new(principal.clone(), new_codes, at_ms)?;
    let (first, rest) = kinds.split_first()?;
    let rebuilt = rest
        .iter()
        .fold(Recorded::new(change, *first), |r, k| r.with_kind(*k));
    // 再構築後に id・秘密値・種類が元と一致することを確かめる。ずれたら `None`（成功に倒さない）。
    let (re_change, re_records) = rebuilt.into_parts();
    let same_codes = re_change.codes().len() == codes.len()
        && re_change
            .codes()
            .iter()
            .zip(codes)
            .all(|(c, (id, secret))| c.id() == id && c.secret().expose() == secret.expose());
    let same_kinds = re_records.len() == kinds.len()
        && re_records.iter().zip(kinds).all(|(r, k)| r.kind() == *k);
    if !(same_codes && same_kinds) {
        return None;
    }
    let (first, rest) = kinds.split_first()?;
    Some(
        rest.iter()
            .fold(Recorded::new(re_change, *first), |r, k| r.with_kind(*k)),
    )
}

// ---------------------------------------------------------------- 試験

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb29_serializable_consume_once_exactly_one() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    // プールの接続数は同時の呼び出しの数以上にし、枯渇を `Retryable` に混ぜない。
    let conns = u32::try_from(CONNECTIONS_PER_PROCESS).expect("u32");
    let pools = [
        serializable_pool(&ep, conns).await,
        serializable_pool(&ep, conns).await,
    ];
    install_all(&pools[0]).await;

    let dist = Arc::new(RetryDistribution::default());
    let mut failures: Vec<String> = Vec::new();
    for target in ConsumeOnceTarget::ALL {
        for round in 0..ROUNDS {
            let seed = Arc::new(SecretString::new(common::rand_secret()));
            if let Err(e) = prepare(&pools[0], target, seed.expose()).await {
                failures.push(format!("{} round {round}: {e}", target.label()));
                continue;
            }
            let refs: Vec<&PgPool> = pools.iter().collect();
            let tally = race_consume_attempts(&refs, CONNECTIONS_PER_PROCESS, |p, proc_no, c| {
                attempt(
                    p,
                    target,
                    &seed,
                    proc_no * CONNECTIONS_PER_PROCESS + c,
                    &dist,
                )
            })
            .await;
            if let Err(e) = judge_exactly_one(target, &tally) {
                failures.push(format!("round {round}: {e}"));
            }
            if target == ConsumeOnceTarget::Invitation
                && let Err(e) = invitation_effects_are_one(&pools[0], seed.expose()).await
            {
                failures.push(format!("round {round}: {e}"));
            }
        }
    }

    for line in dist.lines() {
        println!("{line}");
    }
    println!(
        "retry-dist total restarted={} exhausted={}",
        dist.restarted(),
        dist.exhausted()
    );
    // 衝突が 1 件も起きていないなら、SERIALIZABLE の構成が効いていない疑い。0 件を合格と読まない（AUDB-6）。
    if dist.restarted() == 0 {
        failures.push("no restarted call in any target".to_owned());
    }
    // 上限超過があれば `judge_exactly_one` が `failed` で落とす。最終の件数の記録は 8/8。

    for p in &pools {
        p.close().await;
    }
    running.stop().expect("stops");
    assert!(
        failures.is_empty(),
        "{} failure(s): {}",
        failures.len(),
        failures
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ")
    );
}

/// 契約のケース表を SERIALIZABLE のプールで流す。再発行は部品から作り直して再試行の包みを通す。
/// 読み返し・注入の trait が要る表は 8/8 で扱う。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb29_serializable_contract_cases_pass() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    // ケースは最大 64 本を同時に出す。接続数を並列数に合わせる。
    let pool = serializable_pool(&ep, 64).await;
    install_all(&pool).await;

    let dist = Arc::new(RetryDistribution::default());
    let mut summary: Vec<(&str, usize, usize)> = Vec::new();

    let r = run_cases(
        "adapter-pg-serializable",
        || StateStore {
            inner: PgWebauthnStateStore::new(pool.clone()),
            dist: Arc::clone(&dist),
        },
        &contract::webauthn_state::cases(),
    )
    .await;
    for o in r.outcomes.iter().filter(|o| o.failure.is_some()) {
        println!("case-failure {} {:?}", o.id, o.failure);
    }
    summary.push(("webauthn_state", r.executed(), r.failed()));

    let r = run_cases(
        "adapter-pg-serializable",
        || DeviceStore {
            inner: PgDeviceRequestStore::new(pool.clone()),
            dist: Arc::clone(&dist),
        },
        &contract::device_request::cases(),
    )
    .await;
    for o in r.outcomes.iter().filter(|o| o.failure.is_some()) {
        println!("case-failure {} {:?}", o.id, o.failure);
    }
    summary.push(("device_request", r.executed(), r.failed()));

    let r = run_cases(
        "adapter-pg-serializable",
        || RefreshStore {
            inner: PgTokenStore::new(pool.clone()),
        },
        &contract::token::rotation_cases(),
    )
    .await;
    for o in r.outcomes.iter().filter(|o| o.failure.is_some()) {
        println!("case-failure {} {:?}", o.id, o.failure);
    }
    summary.push(("token_rotation", r.executed(), r.failed()));

    let r = run_cases(
        "adapter-pg-serializable",
        || RecoveryStore {
            inner: PgRecoveryCodeStore::new(pool.clone()),
            dist: Arc::clone(&dist),
        },
        &contract::recovery_code::reissue_cases(),
    )
    .await;
    for o in r.outcomes.iter().filter(|o| o.failure.is_some()) {
        println!("case-failure {} {:?}", o.id, o.failure);
    }
    summary.push(("recovery_reissue", r.executed(), r.failed()));

    for line in dist.lines() {
        println!("{line}");
    }
    for (name, executed, failed) in &summary {
        println!("cases table={name} executed={executed} failed={failed}");
    }
    pool.close().await;
    running.stop().expect("stops");
    // 0 件を合格と読まない（AUDB-6）。
    for (name, executed, failed) in summary {
        assert!(executed > 0, "{name}: no case executed");
        assert_eq!(failed, 0, "{name}: failed cases");
    }
}

// ---------------------------------------------------------------- Docker 不要の単体試験

#[test]
fn distribution_counts_attempts_and_exhaustion_separately() {
    let d = RetryDistribution::default();
    d.record("state", 1, false);
    d.record("state", 3, false);
    d.record("state", 3, false);
    d.record("refresh", 128, true);
    assert_eq!(d.restarted(), 3);
    assert_eq!(d.exhausted(), 1);
    let lines = d.lines();
    assert!(lines.contains(&"retry-dist target=state attempts=3 count=2".to_owned()));
    assert!(lines.contains(&"retry-dist target=state exhausted=0".to_owned()));
    assert!(lines.contains(&"retry-dist target=refresh exhausted=1".to_owned()));
}

#[test]
fn empty_distribution_reports_nothing_restarted() {
    let d = RetryDistribution::default();
    assert_eq!((d.restarted(), d.exhausted()), (0, 0));
    assert!(d.lines().is_empty());
}

#[test]
fn distribution_lines_hold_only_counts_and_target_names() {
    let d = RetryDistribution::default();
    d.record("state", 2, false);
    for l in d.lines() {
        assert!(l.starts_with("retry-dist target=state "));
        assert!(
            l.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || " =-".contains(c)),
            "only names and counts"
        );
    }
}

#[tokio::test]
async fn wrapper_restarts_only_retryable_and_keeps_other_errors() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let d = RetryDistribution::default();
    let n = AtomicU32::new(0);
    let r = retry!(&d, "t", {
        let v = n.fetch_add(1, Ordering::SeqCst) + 1;
        async move {
            if v < 3 {
                Err(StoreError::Retryable)
            } else {
                Ok(v)
            }
        }
    })
    .await;
    assert_eq!(r, Ok(3));
    assert_eq!(d.restarted(), 1);

    for e in [
        StoreError::Unknown,
        StoreError::Rejected(fandhe_auth_core::db_contract::Rejection::AlreadyConsumed),
    ] {
        let n = AtomicU32::new(0);
        let r: Result<(), StoreError> = retry!(&d, "t", {
            n.fetch_add(1, Ordering::SeqCst);
            async move { Err(e) }
        })
        .await;
        assert_eq!(r, Err(e));
        assert_eq!(n.load(Ordering::SeqCst), 1, "not restarted");
    }
}

#[tokio::test]
async fn wrapper_counts_exhaustion_when_retryable_persists() {
    let d = RetryDistribution::default();
    let r: Result<(), StoreError> = retry!(&d, "t", async { Err(StoreError::Retryable) }).await;
    assert_eq!(r, Err(StoreError::Retryable));
    assert_eq!(d.exhausted(), 1);
}
