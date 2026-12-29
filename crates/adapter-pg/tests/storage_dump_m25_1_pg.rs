//! TASK-504 (8/8): refresh を平文で保存する変異 M25-1 を、全表のダンプの走査が検知する（SECR-1・SECR-34・AAUD-30・AAUD-31）。
//! 変異の store は試験の中だけに置く（DPOL-30〜32）。Docker が要る本体は `#[ignore]`（`make it-db`）。
//! 参照実装・〔仮想〕での検知で、確定に数えない（ACPT-7・CG-2）。出力は件数と固定の語だけ（SECR-23）。
//! refresh の発行の実装はまだ無く、不透明さの確かめは参照実装の保存の形と試験の駆動の値までに限る（D-2026-10-17-80）。

mod common;

use std::future::Future;

use common::refresh::Store;
use common::storage_dump::{
    GROUP, Outcomes, PER_KIND, STAGE, install_schemas, read_m25_1, run_with, scan_dump,
};
use common::{rand_secret, sha256};
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome,
    StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const PLAIN_COLUMN: &str = "ALTER TABLE refresh_tokens ADD COLUMN m25_refresh_plain text";
const PLAIN_SET: &str =
    "UPDATE refresh_tokens SET m25_refresh_plain = $1 WHERE refresh_sha256 = $2";
const TEXT_COLUMNS: &str = "SELECT count(*) FROM information_schema.columns \
    WHERE table_schema = 'public' AND table_name = 'refresh_tokens' \
    AND data_type IN ('text', 'character varying', 'json', 'jsonb')";

/// 変異 M25-1: 保存した行に refresh の平文を書く列を足す。専用の DB にだけ列を作る。
/// 平文の保存は SECR-1 に反する。変異の目的であり、ここだけで `expose()` を使う（SECR-16）。
struct M25PlainRefreshStore {
    inner: Store,
    pool: PgPool,
}

impl M25PlainRefreshStore {
    async fn install(pool: &PgPool) -> Self {
        sqlx::query(PLAIN_COLUMN)
            .execute(pool)
            .await
            .expect("plain column");
        Self {
            inner: Store::new(pool),
            pool: pool.clone(),
        }
    }

    async fn write_plain(&self, plain: &SecretString) -> Result<(), StoreError> {
        // expose() は SQL バインド直前だけに局所化する（SECR-10・SECR-16）
        let done = sqlx::query(PLAIN_SET)
            .bind(plain.expose())
            .bind(sha256(plain.expose()))
            .execute(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
        (done.rows_affected() == 1)
            .then_some(())
            .ok_or(StoreError::Unknown)
    }
}

impl TokenStore for M25PlainRefreshStore {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let (change, records) = rotation.into_parts();
        let plain = change.next().secret().clone();
        let mut kinds = records.iter().map(|r| r.kind());
        let mut rebuilt = Recorded::new(change, kinds.next().expect("record"));
        for k in kinds {
            rebuilt = rebuilt.with_kind(k);
        }
        let out = self.inner.rotate_refresh(rebuilt).await?;
        if out == RefreshRotationOutcome::Rotated {
            self.write_plain(&plain).await?;
        }
        Ok(out)
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for M25PlainRefreshStore {
    async fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> Result<(), StoreError> {
        self.inner.seed_refresh(first, client).await?;
        self.write_plain(first.secret()).await
    }
}

async fn scalar(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn m25_1_plain_refresh_is_detected() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let dump = db.dump_handle();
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
        .max_connections(8)
        .connect_with(opts)
        .await
        .expect("connect");

    install_schemas(&pool).await;
    let m25 = M25PlainRefreshStore::install(&pool).await;
    let run = run_with(&pool, &m25).await;

    // 駆動が流れた: どの種類も登録が PER_KIND 以上で、refresh の操作の数が対照と同じ。
    for kind in [
        RegistryKind::SessionValue,
        RegistryKind::RefreshToken,
        RegistryKind::AuthorizationCode,
        RegistryKind::InvitationToken,
        RegistryKind::UserCode,
    ] {
        let n = run
            .registry
            .entries()
            .iter()
            .filter(|e| e.kind() == kind)
            .count();
        assert!(n >= PER_KIND, "registered count below {PER_KIND}");
    }
    assert_eq!(
        run.outcomes["refresh"],
        Outcomes {
            used: 2 * GROUP,
            consumed: 0,
            revoked: 2 * GROUP,
            expired: GROUP,
            replay_rejected: 0,
        }
    );

    let stored = scalar(
        &pool,
        "SELECT count(*) FROM refresh_tokens WHERE m25_refresh_plain IS NOT NULL",
    )
    .await;
    assert!(stored >= PER_KIND as i64, "plain rows below {PER_KIND}");
    // 列の形の陽性対照: 変異の DB では文字列の列が増える（対照は storage_dump_pg.rs で 0 件）。
    assert_eq!(scalar(&pool, TEXT_COLUMNS).await, 1);

    let bytes = dump.plain_dump().expect("dump");
    let checked = scan_dump(&run.registry, bytes.clone());
    println!("{}", checked.summary());
    let reading = read_m25_1(&checked);
    assert!(checked.controls.passed(), "{}", checked.summary());
    assert!(checked.main.needle_count > 0, "{}", checked.summary());
    assert!(
        checked.main.bytes_scanned == bytes.len(),
        "{}",
        checked.summary()
    );
    assert!(reading.detected(), "{}", checked.summary());
    assert!(
        reading.refresh_matches as i64 >= stored,
        "{}",
        checked.summary()
    );
    assert!(checked.exit_code() == 1, "{}", checked.summary());
    // 駆動が作る refresh は不透明な値で、平文が見えても JWT の形は 0 件。
    let jwt_any: usize = checked.main.jwt.iter().map(|j| j.matches).sum();
    assert!(reading.jwt == 0 && jwt_any == 0, "{}", checked.summary());

    // JWT の検出の陽性対照: 実行時に組んだ JWT の形を 1 件入れると数えられる。
    let seg = rand_secret();
    sqlx::query("CREATE TABLE m25_jwt_probe (v text)")
        .execute(&pool)
        .await
        .expect("probe table");
    sqlx::query("INSERT INTO m25_jwt_probe (v) VALUES ($1)")
        .bind(format!("eyJ{seg}.eyJ{seg}.{seg}"))
        .execute(&pool)
        .await
        .expect("probe row");
    let probed = scan_dump(&run.registry, dump.plain_dump().expect("dump 2"));
    assert!(read_m25_1(&probed).jwt >= 1, "{}", probed.summary());

    pool.close().await;
    running.stop().expect("stops");
}

fn registry_with(values: &[(RegistryKind, &str)]) -> ValueRegistry {
    let stage = StageLabel::new(STAGE).expect("stage");
    let mut reg = ValueRegistry::new();
    for (kind, v) in values {
        reg.record_value(*kind, &stage, &SecretString::new((*v).to_owned()))
            .expect("record");
    }
    reg
}

#[test]
fn reading_detects_only_plain_refresh() {
    let (refresh, session) = (rand_secret(), rand_secret());
    let reg = registry_with(&[
        (RegistryKind::RefreshToken, &refresh),
        (RegistryKind::SessionValue, &session),
    ]);
    let filler = rand_secret();

    let with_refresh = format!("COPY t\n{filler}\t{refresh}\n").into_bytes();
    assert!(read_m25_1(&scan_dump(&reg, with_refresh)).detected());

    let clean = format!("COPY t\n{filler}\n").into_bytes();
    assert!(!read_m25_1(&scan_dump(&reg, clean)).detected());

    let with_session = format!("COPY t\n{filler}\t{session}\n").into_bytes();
    assert!(!read_m25_1(&scan_dump(&reg, with_session)).detected());
}
