//! DB 版の最小の組込み先の組み立て（TASK-716・#7888。試験専用）。
//!
//! 役割: 1 つのプールから作った参照実装の store を束ね、`MinimalHost::with_store` へ渡す。trait の委譲は書かず、
//! 使う側が欄を選ぶ。欄は契約の trait を持つ参照実装だけで、足りない保存先は `docs/records/task-716-harness-wiring.md`。
//! 安全: 接続は `sslmode=require` 固定で接続文字列を作らない。失敗は `None` にし、sqlx の誤りと接続先を運ばない
//! （`SECR-6`・`SECR-11`・`SECR-23`）。結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。

use std::future::Future;
use std::time::Duration;

use fandhe_auth_adapter_pg::{
    PgAuditStore, PgAuthCodeStore, PgCredentialStore, PgDeviceRequestStore, PgEnrollmentStore,
    PgInvitationStore, PgIssuanceStore, PgLedgerApplicationStore, PgPairwiseIdStore,
    PgPendingAuthzStore, PgPrincipalStore, PgRecoveryCodeStore, PgRecoveryFlowStore,
    PgRevocationStore, PgSessionStore, PgSigningKeyStore, PgTokenStore, PgTombstoneLedger,
    PgWebauthnStateStore, install_audit_schema, install_auth_code_schema,
    install_device_request_schema, install_invitation_schema, install_issuance_schema,
    install_ledger_application_schema, install_pairwise_id_schema, install_pending_authz_schema,
    install_principal_schema, install_recovery_code_schema, install_recovery_flow_schema,
    install_revocation_schema, install_schema, install_session_schema, install_signing_key_schema,
    install_token_schema, install_tombstone_ledger_schema, install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::{AuthCodeStore, PendingAuthzStore, SessionStore, TokenStore};
use fandhe_auth_it_harness::{DatabaseEndpoint, HostComponent};
use fandhe_auth_minimal_host::{
    AuthConfig, Decision, FixedAuthorizer, FixedClock, FixedHttp, FixedRng, HostError, HostPorts,
    MemorySink, MemoryStore, MinimalHost, StubSecrets,
};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use tokio::runtime::{Handle, Runtime};

/// 1 つのプールを共有する参照実装の store の束。`Debug` は実装しない。
pub struct PgHostStores {
    pool: PgPool,
    pub audit: PgAuditStore,
    pub auth_code: PgAuthCodeStore,
    pub credential: PgCredentialStore,
    pub device_request: PgDeviceRequestStore,
    pub enrollment: PgEnrollmentStore,
    pub invitation: PgInvitationStore,
    pub issuance: PgIssuanceStore,
    pub ledger_application: PgLedgerApplicationStore,
    pub pairwise_id: PgPairwiseIdStore,
    pub pending_authz: PgPendingAuthzStore,
    pub principal: PgPrincipalStore,
    pub recovery_code: PgRecoveryCodeStore,
    pub recovery_flow: PgRecoveryFlowStore,
    pub revocation: PgRevocationStore,
    pub session: PgSessionStore,
    pub signing_key: PgSigningKeyStore,
    pub token: PgTokenStore,
    pub tombstone_ledger: PgTombstoneLedger,
    pub webauthn_state: PgWebauthnStateStore,
}

impl PgHostStores {
    fn new(pool: PgPool) -> Self {
        let p = || pool.clone();
        Self {
            audit: PgAuditStore::new(p()),
            auth_code: PgAuthCodeStore::new(p()),
            credential: PgCredentialStore::new(p()),
            device_request: PgDeviceRequestStore::new(p()),
            enrollment: PgEnrollmentStore::new(p()),
            invitation: PgInvitationStore::new(p()),
            issuance: PgIssuanceStore::new(p()),
            ledger_application: PgLedgerApplicationStore::new(p()),
            pairwise_id: PgPairwiseIdStore::new(p()),
            pending_authz: PgPendingAuthzStore::new(p()),
            principal: PgPrincipalStore::new(p()),
            recovery_code: PgRecoveryCodeStore::new(p()),
            recovery_flow: PgRecoveryFlowStore::new(p()),
            revocation: PgRevocationStore::new(p()),
            session: PgSessionStore::new(p()),
            signing_key: PgSigningKeyStore::new(p()),
            token: PgTokenStore::new(p()),
            tombstone_ledger: PgTombstoneLedger::new(p()),
            webauthn_state: PgWebauthnStateStore::new(p()),
            pool,
        }
    }

    /// プールを閉じる。DB の停止の前に呼ぶ。
    ///
    /// - 前提: 停止（`stop_and_wait`）が `Ok` を返した後に呼ぶ。先に閉じると、進行中の操作の次の接続の取得が失敗する。
    /// - 停止を打ち切ったときは呼ばない。
    /// - 停止を呼ばない試験の後片付けでは、自分の流れのほかに進行中が無いことを確かめて呼ぶ。
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// 子プロセスの組込み先が使う保存先。
pub trait ChildStores: Send + Sync + 'static {
    type Session: SessionStore;
    type Pending: PendingAuthzStore;
    type Code: AuthCodeStore;
    type Token: TokenStore;

    fn sessions(&self) -> &Self::Session;
    fn pending(&self) -> &Self::Pending;
    fn codes(&self) -> &Self::Code;
    fn tokens(&self) -> &Self::Token;
    /// 接続を閉じる。前提は [`PgHostStores::close`] と同じ。
    fn close_stores(&self) -> impl Future<Output = ()>;
}

impl ChildStores for PgHostStores {
    type Session = PgSessionStore;
    type Pending = PgPendingAuthzStore;
    type Code = PgAuthCodeStore;
    type Token = PgTokenStore;

    fn sessions(&self) -> &PgSessionStore {
        &self.session
    }
    fn pending(&self) -> &PgPendingAuthzStore {
        &self.pending_authz
    }
    fn codes(&self) -> &PgAuthCodeStore {
        &self.auth_code
    }
    fn tokens(&self) -> &PgTokenStore {
        &self.token
    }
    fn close_stores(&self) -> impl Future<Output = ()> {
        self.close()
    }
}

impl ChildStores for MemoryStore {
    type Session = Self;
    type Pending = Self;
    type Code = Self;
    type Token = Self;

    fn sessions(&self) -> &Self {
        self
    }
    fn pending(&self) -> &Self {
        self
    }
    fn codes(&self) -> &Self {
        self
    }
    fn tokens(&self) -> &Self {
        self
    }
    fn close_stores(&self) -> impl Future<Output = ()> {
        std::future::ready(())
    }
}

/// 進行中を `limit` まで待ってから保存先を閉じる。
///
/// - 前提: runtime の外のスレッドで、流れの外から呼ぶ。
/// - エラー: 停止の失敗。待ち切れないときは閉じない。
pub fn drain_then_close<S: ChildStores>(
    host: &MinimalHost<S>,
    rt: &Runtime,
    limit: Duration,
) -> Result<(), HostError> {
    host.stop_and_wait(limit)?;
    rt.block_on(host.store().close_stores());
    Ok(())
}

/// 接続して参照実装の表を作り、束を返す。同じ DB に繰り返し呼べる。
pub async fn connect(ep: &DatabaseEndpoint) -> Option<PgHostStores> {
    open(connect_options(ep)).await
}

/// [`connect`] と同じで、接続に `application_name` を付ける（親の試験が子の接続を数える）。
pub async fn connect_as(ep: &DatabaseEndpoint, app_name: &str) -> Option<PgHostStores> {
    open(connect_options(ep).application_name(app_name)).await
}

fn connect_options(ep: &DatabaseEndpoint) -> PgConnectOptions {
    PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
}

async fn open(options: PgConnectOptions) -> Option<PgHostStores> {
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(30))
        .connect_with(options)
        .await
        .ok()?;
    install_schemas(&pool).await.ok()?;
    Some(PgHostStores::new(pool))
}

async fn install_schemas(pool: &PgPool) -> Result<(), sqlx::Error> {
    install_session_schema(pool).await?;
    install_revocation_schema(pool).await?;
    install_schema(pool).await?;
    install_invitation_schema(pool).await?;
    install_principal_schema(pool).await?;
    install_token_schema(pool).await?;
    install_audit_schema(pool).await?;
    install_auth_code_schema(pool).await?;
    install_device_request_schema(pool).await?;
    install_issuance_schema(pool).await?;
    install_ledger_application_schema(pool).await?;
    install_pairwise_id_schema(pool).await?;
    install_pending_authz_schema(pool).await?;
    install_recovery_code_schema(pool).await?;
    install_recovery_flow_schema(pool).await?;
    install_signing_key_schema(pool).await?;
    install_tombstone_ledger_schema(pool).await?;
    install_webauthn_state_schema(pool).await
}

/// DB 版の組込み先を作る。[`host_on`] と同じ設定。
pub fn pg_host(stores: PgHostStores) -> Option<MinimalHost<PgHostStores>> {
    host_on(stores)
}

/// 渡した保存先で組込み先を作る（未起動）。設定の値は試験の仮の値で、認可は拒否に固定する。
pub fn host_on<S>(store: S) -> Option<MinimalHost<S>> {
    const MINUTE: Duration = Duration::from_secs(60);
    let config = AuthConfig::new()
        .with_max_partition(MINUTE)
        .with_first_passkey_grant_ttl(MINUTE * 10)
        .with_status_probe_interval(MINUTE)
        .with_status_snapshot_max_age(MINUTE * 2)
        .with_external_login_flow_ttl(MINUTE * 5)
        .with_outbox_lease(MINUTE)
        .with_rp_iat_future_tolerance(MINUTE)
        .with_client_assertion_max_lifetime(MINUTE)
        .with_provider_issuer("https://issuer.example.test");
    let ports = HostPorts::new(
        FixedClock::new(1_000),
        FixedRng::seeded(1),
        FixedHttp::new(Ok(200)),
        StubSecrets::new(Vec::new()),
        MemorySink::new(Ok(())),
        FixedAuthorizer::new(Ok(Decision::Deny)),
    );
    MinimalHost::with_store(&config, ports, store).ok()
}

/// 試験の runtime。`build` と呼び出しで `block_on` するので、`#[tokio::test]` の代わりに使う。
pub fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// 起動時に `endpoint` の接続情報を読んで組み立てる Host の構成要素。`None` は起動の失敗になる。
pub fn pg_component(
    endpoint: impl FnOnce() -> Option<DatabaseEndpoint> + 'static,
    rt: Handle,
) -> HostComponent<PgHostStores> {
    HostComponent::deferred(move || {
        let ep = endpoint()?;
        pg_host(rt.block_on(connect(&ep))?)
    })
}
