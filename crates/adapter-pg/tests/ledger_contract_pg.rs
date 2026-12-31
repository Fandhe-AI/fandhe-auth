//! 台帳の契約テスト（`crates/db-tests` の `tombstone_ledger`・`ledger_application`）を PostgreSQL 参照実装に流す
//! （TASK-616 7/8・TASK-617 1/8。AUDB-68）。Docker が要るので `#[ignore]`。
//! 台帳の保存先の候補は、同じインスタンスの別のデータベースと、別のインスタンスの 2 つ。
//! 別のインスタンスも同じホストのコンテナで、`ORST-2` の確かめや保存先の分離の証明にならない。
//! 合格は組込み先の合格に数えず、AUDB-68 の確定にならない（ACPT-7）。出力は件数・SQLSTATE と固定の名前だけ（SECR-23）。
//! 状態を読む表（`ledger_effects`）は候補の後に流す。
//! 追記の操作を通さない記録の表（`ledger_raw_records`。TASK-617 7/8）は、番号が止まった状態で終わるので候補に最後に流す。

mod raw_ledger;

use fandhe_auth_adapter_pg::{
    PgLedgerApplicationStore, PgTombstoneLedger, install_ledger_application_schema,
    install_revocation_schema, install_signing_key_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerApplicationStore, LedgerApplyError, LedgerChange,
    LedgerGapSettlement, LedgerHead, LedgerId, LedgerIdRegistration, LedgerOperatorId, LedgerPage,
    LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, LedgerTip, LedgerWriterId, NewLedgerEntry, PrincipalId, SigningKeyId,
    StoreError, TombstoneLedger,
};
use fandhe_auth_db_tests::contract::ledger_effects::{
    LedgerEffectReadBack, LedgerEffectSeed, LedgerPrincipalEffects, LedgerPrincipalState,
};
use fandhe_auth_db_tests::contract::ledger_pair::LedgerPair;
use fandhe_auth_db_tests::contract::ledger_raw_records::LedgerRawAppend;
use fandhe_auth_db_tests::contract::ledger_settlement::{
    LedgerSettlementEntry, LedgerSettlementReadBack, LedgerSettlementRecordFailure,
};
use fandhe_auth_db_tests::contract::tombstone_ledger::distinct::DistinctLedgers;
use fandhe_auth_db_tests::suite;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::num::NonZeroU32;

/// 参照実装の台帳に、試験専用の口を足した包み。契約の操作は参照実装へそのまま渡す。
struct RawAppendLedger {
    inner: PgTombstoneLedger,
    pool: PgPool,
}

impl TombstoneLedger for RawAppendLedger {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        self.inner.append_ledger_entry(entry).await
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        self.inner.ledger_head().await
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        self.inner.read_ledger_records_after(after, limit).await
    }
}

impl LedgerRawAppend for RawAppendLedger {
    async fn append_raw_ledger_record(
        &self,
        change: &LedgerChange,
        actor: Option<&LedgerActor>,
        at_ms: i64,
        writer: Option<LedgerWriterId>,
    ) -> Result<LedgerSeq, StoreError> {
        raw_ledger::append_raw(&self.pool, change, actor, at_ms, writer).await
    }
}

/// 参照実装の業務の側に、状態を置いて読む試験専用の口を足した包み。
struct EffectsStore {
    inner: PgLedgerApplicationStore,
    pool: PgPool,
}

impl LedgerApplicationStore for EffectsStore {
    async fn register_ledger_id(&self, id: LedgerId) -> Result<LedgerIdRegistration, StoreError> {
        self.inner.register_ledger_id(id).await
    }

    async fn registered_ledger_id(&self) -> Result<Option<LedgerId>, StoreError> {
        self.inner.registered_ledger_id().await
    }

    async fn applied_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        self.inner.applied_ledger_seq().await
    }

    async fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> Result<LedgerReapplyReport, LedgerApplyError> {
        self.inner.reapply_ledger_records(batch).await
    }

    async fn apply_ledger_mark(&self, mark: &LedgerRecord) -> Result<(), LedgerApplyError> {
        self.inner.apply_ledger_mark(mark).await
    }

    async fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> Result<(), LedgerApplyError> {
        self.inner.settle_ledger_gaps(settlement).await
    }

    async fn confirmed_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        self.inner.confirmed_ledger_seq().await
    }

    async fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> Result<LedgerSeqMatch, StoreError> {
        self.inner.advance_confirmed_ledger_seq(tip).await
    }
}

// 参照実装は本人と credential の行が無くても再適用の状態を残すので、本人と credential は置く行が無い。
impl LedgerEffectSeed for EffectsStore {
    async fn seed_active_principal(&self, _: &PrincipalId) -> Result<(), StoreError> {
        Ok(())
    }

    async fn seed_active_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    // 方式ごとの有効な鍵は 1 つの制約があるので、待機の鍵で置く。
    async fn seed_unretired_signing_key(&self, kid: &SigningKeyId) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO signing_keys (kid, alg, state) VALUES ($1, 'ES256', 'standby')")
            .bind(kid.as_str())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|_| StoreError::Unknown)
    }
}

type PrincipalRow = (Option<String>, Option<i64>, bool);

impl LedgerEffectReadBack for EffectsStore {
    async fn read_ledger_principal_effects(
        &self,
        principal: &PrincipalId,
    ) -> Result<LedgerPrincipalEffects, StoreError> {
        let row: Option<PrincipalRow> = sqlx::query_as(
            "SELECT state, api_keys_revoked_seq, contact_reconfirm_seq IS NOT NULL FROM principal_ledger_states WHERE principal_id = $1",
        )
        .bind(principal.as_bytes())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        let (state, api_keys, contact) = row.unwrap_or((None, None, false));
        let state = match state.as_deref() {
            None | Some("active") => LedgerPrincipalState::Active,
            Some("suspended") => LedgerPrincipalState::Suspended,
            Some("deleted") => LedgerPrincipalState::Deleted,
            Some(_) => return Err(StoreError::Unknown),
        };
        Ok(LedgerPrincipalEffects {
            state,
            api_keys_revoked_through: api_keys.and_then(LedgerSeq::new),
            contact_needs_reconfirmation: contact,
        })
    }

    async fn read_ledger_credential_revoked_at(
        &self,
        credential: &CredentialId,
    ) -> Result<Option<i64>, StoreError> {
        sqlx::query_scalar(
            "SELECT revoked_at_ms FROM credential_revocations WHERE credential_id = $1",
        )
        .bind(credential.as_bytes())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)
    }

    // 行が無ければ `Err`（退役していないと読まない）。
    async fn read_ledger_signing_key_retired_at(
        &self,
        kid: &SigningKeyId,
    ) -> Result<Option<i64>, StoreError> {
        sqlx::query_scalar("SELECT retired_at FROM signing_keys WHERE kid = $1")
            .bind(kid.as_str())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)
    }
}

// 監査の記録の挿入だけを拒む罠。順序は巻き戻らないので、働いた回数を数えられる。文は固定の文字列だけ。
const FAIL_SETUP: [&str; 3] = [
    "CREATE SEQUENCE IF NOT EXISTS fail_settlement_hits",
    "CREATE OR REPLACE FUNCTION fail_settlement() RETURNS trigger LANGUAGE plpgsql \
        AS $$ BEGIN PERFORM nextval('fail_settlement_hits'); RAISE EXCEPTION 'blocked'; END $$",
    "CREATE TRIGGER fail_settlement BEFORE INSERT ON ledger_gap_settlements \
        FOR EACH ROW EXECUTE FUNCTION fail_settlement()",
];
const FAIL_HITS: &str =
    "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM fail_settlement_hits";
const FAIL_DROP: &str = "DROP TRIGGER fail_settlement ON ledger_gap_settlements";

type SettlementRow = (Vec<u8>, i64, Vec<u8>, Vec<i64>);

impl LedgerSettlementReadBack for EffectsStore {
    async fn read_ledger_settlements(&self) -> Result<Vec<LedgerSettlementEntry>, StoreError> {
        let rows: Vec<SettlementRow> = sqlx::query_as(
            "SELECT operator_id, at_ms, ledger_id, seqs FROM ledger_gap_settlements ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        rows.into_iter()
            .map(|(operator, at_ms, ledger, seqs)| {
                Ok(LedgerSettlementEntry {
                    operator: LedgerOperatorId::new(operator).ok_or(StoreError::Unknown)?,
                    at_ms,
                    ledger: LedgerId::new(ledger.try_into().map_err(|_| StoreError::Unknown)?),
                    numbers: seqs
                        .into_iter()
                        .map(|n| LedgerSeq::new(n).ok_or(StoreError::Unknown))
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect()
    }
}

impl LedgerSettlementRecordFailure for EffectsStore {
    // 罠を置けない・外せない・届かないときは、何も確かめていないので試験を止める。
    async fn settle_ledger_gaps_failing_record(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> Result<(), LedgerApplyError> {
        for sql in FAIL_SETUP {
            exec(&self.pool, sql).await;
        }
        let hits = || async {
            let hits: i64 = sql_ok(
                "trap hits",
                sqlx::query_scalar(FAIL_HITS).fetch_one(&self.pool).await,
            );
            hits
        };
        let before = hits().await;
        let out = self.inner.settle_ledger_gaps(settlement).await;
        exec(&self.pool, FAIL_DROP).await;
        assert!(hits().await > before, "trap not reached");
        out
    }
}

/// 失敗は SQLSTATE だけを出す（DB の誤りの文は値を含みうる）。
fn sql_ok<T>(what: &str, result: Result<T, sqlx::Error>) -> T {
    match result {
        Ok(value) => value,
        Err(e) => {
            let code = e.as_database_error().and_then(|db| db.code());
            panic!("{what}: sqlstate={code:?}")
        }
    }
}

async fn pool(opts: &PgConnectOptions, max: u32) -> PgPool {
    sql_ok(
        "connect",
        PgPoolOptions::new()
            .max_connections(max)
            .connect_with(opts.clone())
            .await,
    )
}

async fn exec(pool: &PgPool, sql: &'static str) {
    sql_ok("statement", sqlx::query(sql).execute(pool).await);
}

/// ハーネスを 1 つ起動し、その接続の設定を返す。戻り値の 1 つ目を落とすと停止する。
fn start_instance() -> (impl Sized, PgConnectOptions) {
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
    (running, opts)
}

/// 作ってある 2 つのデータベースに表を置き、候補 1 つ分の契約テストを流す。
async fn run_candidate(
    candidate: &'static str,
    ledger: PgConnectOptions,
    business: PgConnectOptions,
) {
    // 同時の追記が複数の接続から出るように、台帳側の接続を増やす。
    let ledger = pool(&ledger, 64).await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger).await);
    let business = pool(&business, 4).await;
    sql_ok("revocation", install_revocation_schema(&business).await);
    sql_ok("signing_key", install_signing_key_schema(&business).await);
    sql_ok(
        "ledger_application",
        install_ledger_application_schema(&business).await,
    );

    let report = suite::ledger_candidate_report(candidate, || {
        LedgerPair::new(
            PgTombstoneLedger::new(ledger.clone()),
            PgLedgerApplicationStore::new(business.clone()),
        )
    })
    .await;
    report.assert_clean();
    assert_eq!(report.ledger().executed(), 5);
    assert_eq!(report.application().executed(), 21);
    let effects = suite::ledger_effects_report(candidate, || {
        LedgerPair::new(
            PgTombstoneLedger::new(ledger.clone()),
            EffectsStore {
                inner: PgLedgerApplicationStore::new(business.clone()),
                pool: business.clone(),
            },
        )
    })
    .await;
    effects.assert_clean();
    assert_eq!((effects.executed(), effects.failed()), (6, 0));
    let settlements = suite::ledger_settlement_report(candidate, || {
        LedgerPair::new(
            PgTombstoneLedger::new(ledger.clone()),
            EffectsStore {
                inner: PgLedgerApplicationStore::new(business.clone()),
                pool: business.clone(),
            },
        )
    })
    .await;
    settlements.assert_clean();
    assert_eq!((settlements.executed(), settlements.failed()), (3, 0));
    let raw = suite::ledger_raw_records_report(candidate, || {
        LedgerPair::new(
            RawAppendLedger {
                inner: PgTombstoneLedger::new(ledger.clone()),
                pool: ledger.clone(),
            },
            PgLedgerApplicationStore::new(business.clone()),
        )
    })
    .await;
    raw.assert_clean();
    assert_eq!((raw.executed(), raw.failed()), (3, 0));
    ledger.close().await;
    business.close().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn ledger_contract_tables_run_against_each_ledger_candidate() {
    let (_running, opts) = start_instance();
    let (_other_running, other) = start_instance();
    let admin = pool(&opts, 2).await;
    exec(&admin, "CREATE DATABASE ledger_contract_ledger").await;
    // 業務の DB は候補ごとに分ける（適用済みの番号は台帳ごとの値）。
    exec(&admin, "CREATE DATABASE ledger_contract_business").await;
    exec(&admin, "CREATE DATABASE ledger_contract_business_2").await;
    let other_admin = pool(&other, 2).await;
    exec(&other_admin, "CREATE DATABASE ledger_contract_ledger").await;

    run_candidate(
        "adapter-pg/same-instance",
        opts.clone().database("ledger_contract_ledger"),
        opts.clone().database("ledger_contract_business"),
    )
    .await;
    run_candidate(
        "adapter-pg/separate-instance",
        other.clone().database("ledger_contract_ledger"),
        opts.clone().database("ledger_contract_business_2"),
    )
    .await;
    // 別々に作った 2 つの台帳は別の ID を持ち、開き直した台帳（同じ DB への別の接続）は同じ ID を持つ。
    let first_db = opts.database("ledger_contract_ledger");
    let first = pool(&first_db, 2).await;
    let reopened = pool(&first_db, 2).await;
    let second = pool(&other.database("ledger_contract_ledger"), 2).await;
    suite::distinct_ledgers("adapter-pg", || DistinctLedgers {
        first: PgTombstoneLedger::new(first.clone()),
        second: PgTombstoneLedger::new(second.clone()),
        reopened: PgTombstoneLedger::new(reopened.clone()),
    })
    .await;
    first.close().await;
    second.close().await;
    reopened.close().await;
}

const IDENTITY_DATABASES: [(&str, &str, &str, &str); 5] = [
    (
        "CREATE DATABASE identity_ledger_0",
        "identity_ledger_0",
        "CREATE DATABASE identity_business_0",
        "identity_business_0",
    ),
    (
        "CREATE DATABASE identity_ledger_1",
        "identity_ledger_1",
        "CREATE DATABASE identity_business_1",
        "identity_business_1",
    ),
    (
        "CREATE DATABASE identity_ledger_2",
        "identity_ledger_2",
        "CREATE DATABASE identity_business_2",
        "identity_business_2",
    ),
    (
        "CREATE DATABASE identity_ledger_3",
        "identity_ledger_3",
        "CREATE DATABASE identity_business_3",
        "identity_business_3",
    ),
    (
        "CREATE DATABASE identity_ledger_4",
        "identity_ledger_4",
        "CREATE DATABASE identity_business_4",
        "identity_business_4",
    ),
];

/// 台帳の ID の照合の表（#8234）。ケースごとに、未登録の新しい台帳と業務の DB の組を渡す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn ledger_identity_table_runs_on_fresh_databases() {
    let (_running, opts) = start_instance();
    let admin = pool(&opts, 2).await;
    let mut pairs = Vec::new();
    // 表の件数だけ作る。足りなければ factory が失敗する。
    for (create_ledger, ledger_name, create_business, business_name) in IDENTITY_DATABASES {
        exec(&admin, create_ledger).await;
        exec(&admin, create_business).await;
        let ledger = pool(&opts.clone().database(ledger_name), 2).await;
        sql_ok("ledger", install_tombstone_ledger_schema(&ledger).await);
        let business = pool(&opts.clone().database(business_name), 4).await;
        sql_ok("revocation", install_revocation_schema(&business).await);
        sql_ok("signing_key", install_signing_key_schema(&business).await);
        sql_ok(
            "ledger_application",
            install_ledger_application_schema(&business).await,
        );
        pairs.push((ledger, business));
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let report = suite::ledger_identity_report("adapter-pg", || {
        let (ledger, business) = &pairs[next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)];
        LedgerPair::new(
            PgTombstoneLedger::new(ledger.clone()),
            EffectsStore {
                inner: PgLedgerApplicationStore::new(business.clone()),
                pool: business.clone(),
            },
        )
    })
    .await;
    report.assert_clean();
    assert_eq!((report.executed(), report.failed()), (5, 0));
    for (ledger, business) in pairs {
        ledger.close().await;
        business.close().await;
    }
}
