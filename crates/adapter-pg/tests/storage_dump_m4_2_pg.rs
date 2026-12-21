//! TASK-505 (5/6): 復旧コードの秘密部を平文で保存する変異 M4-2 を、全表のダンプの走査が検知する（SECR-2・SECR-4）。
//! 変異の store は試験の中だけに置く（DPOL-30〜32）。Docker が要る本体は `#[ignore]`（`make it-db`）。
//! 参照実装・〔仮想〕での検知で、確定に数えない（ACPT-7・CG-2）。出力は件数と固定の語だけ（SECR-23）。

mod common;

use std::future::Future;

use common::refresh::Store;
use common::storage_dump::{STAGE, install_schemas, read_only_kind, run_with_stores, scan_dump};
use common::storage_dump_recovery::TOTAL_CODES;
use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::PgRecoveryCodeStore;
use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeReissue, RecoveryCodeRevocation,
    RecoveryCodeStore, StoreError,
};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const PLAIN_COLUMN: &str = "ALTER TABLE recovery_codes ADD COLUMN m4_secret_plain text";
const PLAIN_SET: &str = "UPDATE recovery_codes SET m4_secret_plain = $1 WHERE code_id = $2";
const TEXT_COLUMNS: &str = "SELECT count(*) FROM information_schema.columns \
    WHERE table_schema = 'public' AND table_name = 'recovery_codes' \
    AND data_type IN ('text', 'character varying', 'json', 'jsonb')";

/// 変異 M4-2: 保存した行に秘密部の平文を書く列を足す。専用の DB にだけ列を作る。
/// 平文の保存は SECR-2・SECR-4 に反する。変異の目的であり、ここだけで `expose()` を使う（SECR-16）。
/// `secret_sha256` は 32 バイトの CHECK があるので、平文は別の `text` 列に書く。
struct M42PlainRecoveryStore {
    inner: PgRecoveryCodeStore,
    pool: PgPool,
}

impl M42PlainRecoveryStore {
    async fn install(pool: &PgPool) -> Self {
        sqlx::query(PLAIN_COLUMN)
            .execute(pool)
            .await
            .expect("plain column");
        Self {
            inner: PgRecoveryCodeStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }

    async fn write_plain(&self, id: &[u8], plain: &SecretString) -> Result<(), StoreError> {
        // expose() は SQL バインド直前だけに局所化する（SECR-10・SECR-16）
        let done = sqlx::query(PLAIN_SET)
            .bind(plain.expose())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
        (done.rows_affected() == 1)
            .then_some(())
            .ok_or(StoreError::Unknown)
    }
}

impl RecoveryCodeStore for M42PlainRecoveryStore {
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.consume_recovery_code(code)
    }

    fn find_recovery_code_owner(
        &self,
        id: &fandhe_auth_core::db_contract::RecoveryCodeId,
        secret: &SecretString,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.inner.find_recovery_code_owner(id, secret)
    }

    fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_unused_recovery_codes(revocation)
    }

    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        let (change, records) = reissue.into_parts();
        let plains: Vec<(Vec<u8>, SecretString)> = change
            .codes()
            .iter()
            .map(|c| (c.id().as_bytes().to_vec(), c.secret().clone()))
            .collect();
        let mut kinds = records.iter().map(|r| r.kind());
        let mut rebuilt = Recorded::new(change, kinds.next().expect("record"));
        for k in kinds {
            rebuilt = rebuilt.with_kind(k);
        }
        self.inner.reissue_recovery_codes(rebuilt).await?;
        for (id, plain) in &plains {
            self.write_plain(id, plain).await?;
        }
        Ok(())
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
async fn m4_2_plain_recovery_secret_is_detected() {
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
    let m42 = M42PlainRecoveryStore::install(&pool).await;
    let run = run_with_stores(&pool, &Store::new(&pool), &m42).await;

    // 駆動が流れた: 針は 1 本 2 件で、操作の数が対照（storage_dump_pg.rs の (f)）と同じ。
    let needles = run
        .registry
        .entries()
        .iter()
        .filter(|e| e.kind() == RegistryKind::RecoveryCode)
        .count();
    assert_eq!(needles, TOTAL_CODES * 2, "recovery needle count");
    let rv = run.recovery;
    assert_eq!(rv.issued, TOTAL_CODES, "recovery issued count");
    assert!(
        rv.owner_found > 0
            && rv.consumed > 0
            && rv.replay_rejected > 0
            && rv.revoked > 0
            && rv.reissued > 0,
        "recovery state coverage missing"
    );

    // 消費済み・失効済みの行にも平文が残る。
    let stored = scalar(
        &pool,
        "SELECT count(*) FROM recovery_codes WHERE m4_secret_plain IS NOT NULL",
    )
    .await;
    assert_eq!(stored, TOTAL_CODES as i64, "plain rows");
    // 列の形の陽性対照: 変異の DB では文字列の列が増える（対照は storage_dump_pg.rs で 0 件）。
    assert_eq!(scalar(&pool, TEXT_COLUMNS).await, 1);

    let bytes = dump.plain_dump().expect("dump");
    let checked = scan_dump(&run.registry, bytes.clone());
    println!("{}", checked.summary());
    let reading = read_only_kind(&checked, RegistryKind::RecoveryCode);
    assert!(checked.controls.passed(), "{}", checked.summary());
    assert!(checked.main.needle_count > 0, "{}", checked.summary());
    assert!(
        checked.main.bytes_scanned == bytes.len(),
        "{}",
        checked.summary()
    );
    assert!(reading.detected(), "{}", checked.summary());
    assert!(
        reading.kind_matches as i64 >= stored,
        "{}",
        checked.summary()
    );
    assert!(reading.other_matches == 0, "{}", checked.summary());
    // 終了コード 1 が「試験が不合格になる＝検知」の証拠。
    assert!(checked.exit_code() == 1, "{}", checked.summary());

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

/// Docker なしで、読みが復旧コードの平文だけを検知とみなすことを確かめる。
#[test]
fn reading_detects_only_plain_recovery() {
    let (secret, session, id) = (rand_secret(), rand_secret(), rand_secret());
    let reg = registry_with(&[
        (RegistryKind::RecoveryCode, &secret),
        (RegistryKind::SessionValue, &session),
    ]);
    let filler = rand_secret();
    let read = |dump: String| {
        read_only_kind(
            &scan_dump(&reg, dump.into_bytes()),
            RegistryKind::RecoveryCode,
        )
    };

    assert!(read(format!("COPY t\n{filler}\t{secret}\n")).detected());
    assert!(!read(format!("COPY t\n{filler}\n")).detected());
    assert!(!read(format!("COPY t\n{filler}\t{session}\n")).detected());
    let hex: String = sha256(&secret).iter().map(|b| format!("{b:02x}")).collect();
    assert!(!read(format!("COPY t\n{id}\t\\x{hex}\n")).detected());
}
