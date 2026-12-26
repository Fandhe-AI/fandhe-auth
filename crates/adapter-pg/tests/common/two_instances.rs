//! 同じ DB を共有する 2 つのインスタンスを起動・作り直し・停止する補助（試験専用。TASK-241。`SESS-9`・`D-2026-12-19-2`）。
//! インスタンスは 1 つの DB の呼び出し元で、接続プールと、プールだけを持つ保存先の組。
//! A と B に同じ `PgPool` を clone して渡すと 1 つのインスタンスになり、試験の意味が無くなる。
//! 型はパスワードを含む接続情報に届くので `Debug` を実装しない（`SECR-11`）。

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, install_revocation_schema, install_session_schema,
};
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, EndpointHandle, Harness, HarnessConfig, HarnessError, RunningHarness,
};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 1 プールの接続の本数。試験の値で、要件の値ではない。
const CONNECTIONS: u32 = 4;
const ADMIN_NAME: &str = "it-two-instances-admin";
const NAME_A: &str = "it-two-instances-a";
const NAME_B: &str = "it-two-instances-b";

/// 接続の起動時に渡す文のログの設定。2 つは組で渡す（束縛値をログに残さない。SECR-23・SECR-24）。
const STATEMENT_LOG: [(&str, &str); 2] =
    [("log_parameter_max_length", "0"), ("log_statement", "all")];

/// 1 つのインスタンス。
pub struct Instance {
    name: &'static str,
    pool: PgPool,
    pub sessions: PgSessionStore,
    pub revocations: PgRevocationStore,
}

impl Instance {
    /// このインスタンスの接続の `application_name`。
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// このインスタンス専用のプール。
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

/// 操作する側と確かめる側の向き。
#[derive(Clone, Copy, Debug)]
pub enum Direction {
    AToB,
    BToA,
}

impl Direction {
    pub const ALL: [Self; 2] = [Self::AToB, Self::BToA];
}

/// 1 つの DB と、それを共有する A・B。
pub struct TwoInstances {
    running: RunningHarness,
    endpoint: EndpointHandle,
    admin: PgPool,
    a: Instance,
    b: Instance,
    container: String,
    logged: bool,
}

impl TwoInstances {
    /// DB の起動、表の作成、A、B の順に立ち上げる。失敗は panic し、`RunningHarness` の Drop が DB を止める。
    pub async fn start() -> Self {
        Self::start_with(false).await
    }

    /// `start` と同じ。A・B の接続だけ文のログ（`STATEMENT_LOG`）を有効にする。
    pub async fn start_logged() -> Self {
        Self::start_with(true).await
    }

    async fn start_with(logged: bool) -> Self {
        let db = Database::new(DatabaseConfig::new());
        let container = format!("{}-postgres-1", db.project());
        let endpoint = db.endpoint_handle();
        let running =
            Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
        let admin = connect(&endpoint, ADMIN_NAME).await;
        install_revocation_schema(&admin).await.expect("schema");
        install_session_schema(&admin).await.expect("schema");
        let a = launch(&endpoint, NAME_A, logged).await;
        let b = launch(&endpoint, NAME_B, logged).await;
        Self {
            running,
            endpoint,
            admin,
            a,
            b,
            container,
            logged,
        }
    }

    /// DB のコンテナ名（ログを読むときに使う）。
    pub fn container(&self) -> &str {
        &self.container
    }

    /// （操作する側, 確かめる側）。
    pub fn pair(&self, direction: Direction) -> (&Instance, &Instance) {
        match direction {
            Direction::AToB => (&self.a, &self.b),
            Direction::BToA => (&self.b, &self.a),
        }
    }

    /// 準備と読み返し専用のプール。
    pub fn admin(&self) -> &PgPool {
        &self.admin
    }

    /// `direction` の操作する側を、新しいプールと保存先に作り直す。もう一方は動かし続ける。
    /// 新しい接続を開いてから旧いプールを閉じるので、バックエンドの PID は旧いものと重ならない。
    pub async fn replace(&mut self, direction: Direction) {
        let slot = match direction {
            Direction::AToB => &mut self.a,
            Direction::BToA => &mut self.b,
        };
        let new = launch(&self.endpoint, slot.name, self.logged).await;
        std::mem::replace(slot, new).pool.close().await;
    }

    /// A・B・準備用のプールを閉じてから DB を止める。
    pub async fn stop(self) -> Result<(), HarnessError> {
        self.a.pool.close().await;
        self.b.pool.close().await;
        self.admin.close().await;
        self.running.stop()
    }
}

/// 呼ぶたびに新しいプールを開き、そのプールから保存先を作る。
pub async fn launch_instance(endpoint: &EndpointHandle, name: &'static str) -> Instance {
    instance(name, connect(endpoint, name).await)
}

/// `logged` なら接続の起動時に文のログ（`STATEMENT_LOG`）を有効にする。
async fn launch(endpoint: &EndpointHandle, name: &'static str, logged: bool) -> Instance {
    if !logged {
        return launch_instance(endpoint, name).await;
    }
    let opts = options(endpoint, name).options(STATEMENT_LOG);
    instance(name, open(opts).await)
}

fn instance(name: &'static str, pool: PgPool) -> Instance {
    Instance {
        name,
        sessions: PgSessionStore::new(pool.clone()),
        revocations: PgRevocationStore::new(pool.clone()),
        pool,
    }
}

async fn connect(endpoint: &EndpointHandle, name: &str) -> PgPool {
    open(options(endpoint, name)).await
}

fn options(endpoint: &EndpointHandle, name: &str) -> PgConnectOptions {
    let ep = endpoint.get().expect("endpoint");
    PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
        .application_name(name)
}

async fn open(opts: PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(CONNECTIONS)
        .connect_with(opts)
        .await
        .expect("connect")
}
