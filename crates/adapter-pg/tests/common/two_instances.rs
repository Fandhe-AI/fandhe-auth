//! 同じ DB を共有する 2 つのインスタンスを起動・停止する補助（試験専用。TASK-241。`SESS-9`・`D-2026-12-19-2`）。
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
}

impl TwoInstances {
    /// DB の起動、表の作成、A、B の順に立ち上げる。失敗は panic し、`RunningHarness` の Drop が DB を止める。
    pub async fn start() -> Self {
        let db = Database::new(DatabaseConfig::new());
        let endpoint = db.endpoint_handle();
        let running =
            Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
        let admin = connect(&endpoint, ADMIN_NAME).await;
        install_revocation_schema(&admin).await.expect("schema");
        install_session_schema(&admin).await.expect("schema");
        let a = launch_instance(&endpoint, NAME_A).await;
        let b = launch_instance(&endpoint, NAME_B).await;
        Self {
            running,
            endpoint,
            admin,
            a,
            b,
        }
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

    /// インスタンスを作り直すときの接続先。
    pub fn endpoint(&self) -> &EndpointHandle {
        &self.endpoint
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
    let pool = connect(endpoint, name).await;
    Instance {
        name,
        sessions: PgSessionStore::new(pool.clone()),
        revocations: PgRevocationStore::new(pool.clone()),
        pool,
    }
}

async fn connect(endpoint: &EndpointHandle, name: &str) -> PgPool {
    let ep = endpoint.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
        .application_name(name);
    PgPoolOptions::new()
        .max_connections(CONNECTIONS)
        .connect_with(opts)
        .await
        .expect("connect")
}
