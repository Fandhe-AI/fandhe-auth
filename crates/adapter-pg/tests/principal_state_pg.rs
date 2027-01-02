//! 本人の停止・再開・削除（`PrincipalStateStore`）の PostgreSQL 参照実装の試験（`LIFE-49`・`AUDB-68`・`HOST-11`）。
//!
//! Docker が要るので `#[ignore]`。合格はどの行の確定にも組込み先の合格にも数えない（`ACPT-7`）。

mod common;
#[path = "common/ledger_wrapper.rs"]
mod ledger_wrapper;

use fandhe_auth_adapter_pg::{
    PgInvitationStore, PgLedgerApplicationStore, PgPrincipalStateStore, PgSessionStore,
    PgTombstoneLedger, install_invitation_schema, install_ledger_application_schema,
    install_session_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId, InvitationStore,
    LedgerActor, LedgerApplicationStore, LedgerChange, LedgerIdRegistration, LedgerReceipt,
    LedgerRecord, LedgerSeq, LedgerWriterId, NewLedgerEntry, PresentedReinvitation,
    PrincipalDeletion, PrincipalId, PrincipalResumption, PrincipalStateSnapshot,
    PrincipalStateStore, PrincipalSuspension, Recorded, ReinvitationIssuance,
    ReinvitationRedemption, Rejection, SessionId, StoreError, TombstoneLedger,
};
use fandhe_auth_db_tests::contract::principal_state::PrincipalStateSeed;
use fandhe_auth_db_tests::suite;
use fandhe_auth_secret::SecretString;
use ledger_wrapper::{LedgerInvitations, sha256, start};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;

fn wrap(pool: PgPool) -> LedgerInvitations {
    LedgerInvitations {
        ledger: PgTombstoneLedger::new(pool.clone()),
        application: PgLedgerApplicationStore::new(pool.clone()),
        invitations: PgInvitationStore::new(pool.clone()),
        pool,
    }
}

impl PrincipalStateStore for LedgerInvitations {
    async fn principal_state(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<PrincipalStateSnapshot>, StoreError> {
        PgPrincipalStateStore::new(self.pool.clone())
            .principal_state(principal)
            .await
    }

    async fn suspend_principal(
        &self,
        change: Recorded<PrincipalSuspension>,
    ) -> Result<(), StoreError> {
        PgPrincipalStateStore::new(self.pool.clone())
            .suspend_principal(change)
            .await
    }

    async fn resume_principal(
        &self,
        change: Recorded<PrincipalResumption>,
    ) -> Result<(), StoreError> {
        PgPrincipalStateStore::new(self.pool.clone())
            .resume_principal(change)
            .await
    }
    async fn delete_principal(
        &self,
        change: Recorded<PrincipalDeletion>,
    ) -> Result<(), StoreError> {
        PgPrincipalStateStore::new(self.pool.clone())
            .delete_principal(change)
            .await
    }
}

impl PrincipalStateSeed for LedgerInvitations {
    async fn seed_state_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO principals (principal_id) VALUES ($1)")
            .bind(principal.as_bytes())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|_| StoreError::Unknown)
    }

    async fn seed_state_suspension(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        let changed = sqlx::query(concat!(
            "INSERT INTO public.principal_ledger_states (principal_id, state) ",
            "VALUES ($1, 'suspended') ON CONFLICT ((sha256(principal_id))) ",
            "DO UPDATE SET state = 'suspended', state_seq = NULL"
        ))
        .bind(principal.as_bytes())
        .execute(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        match changed.rows_affected() {
            1 => Ok(()),
            _ => Err(StoreError::Unknown),
        }
    }

    async fn seed_state_session(
        &self,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<AuthenticatedSession, StoreError> {
        let value = common::rand_secret();
        let id = SessionId::new(value.clone()).ok_or(StoreError::Unknown)?;
        PgSessionStore::new(self.pool.clone())
            .seed_standard_session(&id, NOW, NOW, expires_at_ms)
            .await?;
        sqlx::query(concat!(
            "INSERT INTO session_principals (session_row_id, principal_id) ",
            "SELECT row_id, $2 FROM auth_sessions WHERE session_id_sha256 = $1"
        ))
        .bind(sha256(&SecretString::new(value)))
        .bind(principal.as_bytes())
        .execute(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        Ok(AuthenticatedSession::new(id, principal.clone()))
    }

    async fn read_state_key_revocation(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<LedgerSeq>, StoreError> {
        let seq: Option<Option<i64>> = sqlx::query_scalar(concat!(
            "SELECT api_keys_revoked_seq FROM public.principal_ledger_states ",
            "WHERE principal_id = $1"
        ))
        .bind(principal.as_bytes())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        seq.flatten()
            .map(|seq| LedgerSeq::new(seq).ok_or(StoreError::Unknown))
            .transpose()
    }

    async fn read_state_records(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<ChangeKind>, StoreError> {
        let kinds: Vec<String> =
            sqlx::query_scalar("SELECT kind FROM change_records WHERE principal_id = $1")
                .bind(principal.as_bytes())
                .fetch_all(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
        kinds
            .iter()
            .map(|kind| match kind.as_str() {
                "suspension" => Ok(ChangeKind::Suspension),
                "resumption" => Ok(ChangeKind::Resumption),
                "deletion" => Ok(ChangeKind::Deletion),
                "revocation" => Ok(ChangeKind::Revocation),
                _ => Err(StoreError::Unknown),
            })
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_state_contract_table_passes() {
    let (running, pool) = start().await;
    install_ledger_application_schema(&pool)
        .await
        .expect("ledger schema");
    install_tombstone_ledger_schema(&pool)
        .await
        .expect("tombstone ledger schema");
    // 台帳の ID の登録はケースごとに新しい保存先が要るので、ケースごとにデータベースを作り直す。
    let mut pools = Vec::new();
    for (name, create) in STATE_DATABASES {
        pools.push(fresh_database(&pool, name, create).await);
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let report = suite::principal_state_report("adapter-pg", || {
        let pool = pools[next.fetch_add(1, std::sync::atomic::Ordering::SeqCst)].clone();
        wrap(pool)
    })
    .await;
    report.assert_clean();
    assert_eq!((report.executed(), report.failed()), (47, 0));
    for pool in pools {
        pool.close().await;
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// ケース 1 件ずつのデータベース名と作成の文（文は固定の文字列。AUDB-44）。
macro_rules! state_databases {
    ($($n:literal)*) => {
        [$((
            concat!("principal_state_", $n),
            concat!("CREATE DATABASE principal_state_", $n),
        )),*]
    };
}
const STATE_DATABASES: [(&str, &str); 47] = state_databases!(
    0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35
    36 37 38 39 40 41 42 43 44 45 46
);

/// 同じインスタンスに、表を置いた空のデータベースを作る。
async fn fresh_database(admin: &PgPool, name: &str, create: &'static str) -> PgPool {
    sqlx::query(create)
        .execute(admin)
        .await
        .expect("create database");
    let opts = (*admin.connect_options()).clone().database(name);
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("session schema");
    install_invitation_schema(&pool).await.expect("schema");
    install_ledger_application_schema(&pool)
        .await
        .expect("ledger schema");
    install_tombstone_ledger_schema(&pool)
        .await
        .expect("tombstone ledger schema");
    pool
}

/// 停止・再開・削除の書き込みが全て終わった後、確定の時点で失敗させる試験用の trigger（変更の記録の追加が引き金）。
const FAIL_AT_COMMIT: &str = "CREATE FUNCTION fail_at_commit() RETURNS trigger LANGUAGE plpgsql \
    AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$; \
    CREATE CONSTRAINT TRIGGER fail_at_commit AFTER INSERT ON public.change_records \
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_at_commit();";
const RESTORE: &str = "DROP TRIGGER fail_at_commit ON public.change_records; \
    DROP FUNCTION fail_at_commit();";
/// 停止・再開・削除が書く表の写し。
const IMAGE: &str = "SELECT concat_ws('|', \
    (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.principal_ledger_states AS t), \
    (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.change_records AS t), \
    (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.invitations AS t), \
    (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.reinvitations AS t), \
    (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.ledger_applied_records AS t), \
    (SELECT string_agg(t::text, ',' ORDER BY t::text) FROM public.ledger_application_state AS t))";

async fn image(pool: &PgPool) -> String {
    sqlx::query_scalar(IMAGE)
        .fetch_one(pool)
        .await
        .expect("image")
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Suspend,
    Resume,
    Delete,
}

/// 台帳に追記して、操作を 1 回呼ぶ。
async fn call(
    store: &LedgerInvitations,
    session: &AuthenticatedSession,
    admin: &PrincipalId,
    target: &PrincipalId,
    op: Op,
) -> Result<(), StoreError> {
    let change = match op {
        Op::Suspend => LedgerChange::principal_suspension(target.clone()),
        Op::Resume => LedgerChange::principal_reactivation(target.clone()),
        Op::Delete => LedgerChange::principal_deletion(target.clone()),
    };
    let actor = LedgerActor::Principal(admin.clone());
    let writer = LedgerWriterId::new([7; 16]);
    let entry = NewLedgerEntry::new(change, actor, NOW, writer).expect("entry");
    let seq = store
        .append_ledger_entry(&entry)
        .await
        .expect("append")
        .seq();
    let head = store.ledger_head().await.expect("head").ledger();
    let record = LedgerRecord::from_entry(LedgerReceipt::new(head, seq), &entry);
    let version = store
        .principal_state(target)
        .await?
        .expect("principal")
        .version();
    let acting = ActingSessionCondition::new(session.clone(), NOW);
    match op {
        Op::Resume => {
            let input = PrincipalResumption::new(target.clone(), version, acting)
                .with_ledger_entry(record)
                .expect("record");
            store
                .resume_principal(Recorded::new(input, ChangeKind::Resumption))
                .await
        }
        Op::Suspend => {
            let input = PrincipalSuspension::new(target.clone(), version, acting)
                .with_ledger_entry(record)
                .expect("record");
            let recorded =
                Recorded::new(input, ChangeKind::Suspension).with_kind(ChangeKind::Revocation);
            store.suspend_principal(recorded).await
        }
        Op::Delete => {
            let input = PrincipalDeletion::new(target.clone(), version, acting)
                .with_ledger_entry(record)
                .expect("record");
            let recorded =
                Recorded::new(input, ChangeKind::Deletion).with_kind(ChangeKind::Revocation);
            store.delete_principal(recorded).await
        }
    }
}

/// 発行者の再招待の行（1 件）の失効の印。
async fn issued_row_revoked(pool: &PgPool, issuer: &PrincipalId) -> bool {
    sqlx::query_scalar("SELECT revoked FROM reinvitations WHERE issuer_principal_id = $1")
        .bind(issuer.as_bytes())
        .fetch_one(pool)
        .await
        .expect("reinvitation row")
}

/// 停止・削除の操作は、本人が発行した未消費の再招待を使えなくし、再開しても戻さない（`LIFE-40`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn suspension_and_deletion_revoke_the_reinvitations_of_the_issuer() {
    let (running, pool) = start().await;
    install_ledger_application_schema(&pool)
        .await
        .expect("ledger schema");
    install_tombstone_ledger_schema(&pool)
        .await
        .expect("tombstone ledger schema");
    let store = wrap(pool.clone());
    let id = store.ledger_head().await.expect("head").ledger();
    let registered = store.register_ledger_id(id).await.expect("register");
    assert_eq!(registered, LedgerIdRegistration::Registered);
    let admin = PrincipalId::new(vec![0xA1]).expect("principal");
    store.invitations.seed_issuer(&admin).await.expect("issuer");
    let session = store
        .seed_state_session(&admin, EXPIRES)
        .await
        .expect("session");

    // 発行者と対象は組ごとに分ける（同じ対象への発行は旧い行を使えなくするため）。
    let cases: [(u8, u8, &[Op]); 2] = [
        (0xC3, 0xB2, &[Op::Suspend, Op::Resume]),
        (0xC4, 0xB3, &[Op::Delete]),
    ];
    for (issuer_byte, owner_byte, ops) in cases {
        let issuer = PrincipalId::new(vec![issuer_byte]).expect("principal");
        let owner = PrincipalId::new(vec![owner_byte]).expect("principal");
        store.seed_state_principal(&owner).await.expect("seed");
        store
            .invitations
            .seed_issuer(&issuer)
            .await
            .expect("issuer");
        let acting = store
            .seed_state_session(&issuer, EXPIRES)
            .await
            .expect("session");

        let value = common::rand_reinvitation();
        let presented =
            || PresentedReinvitation::new(SecretString::new(value.clone())).expect("reinvitation");
        let issuance =
            ReinvitationIssuance::new(ActingSessionCondition::new(acting, NOW), owner, presented())
                .expect("issuance");
        let issued = store
            .invitations
            .issue_reinvitation(Recorded::new(
                issuance,
                ChangeKind::AdministratorReinvitationIssuance,
            ))
            .await;
        assert_eq!(issued, Ok(()));
        assert!(!issued_row_revoked(&pool, &issuer).await, "before {ops:?}");

        for &op in ops {
            let done = call(&store, &session, &admin, &issuer, op).await;
            assert_eq!(done, Ok(()), "{op:?}");
            // 消費の拒否は発行者の確認でも起きるので、行の印を直接見る。
            assert!(issued_row_revoked(&pool, &issuer).await, "{op:?}");
            let redemption = ReinvitationRedemption::new(
                presented(),
                CredentialId::new(vec![0xD4]).expect("credential"),
            );
            let got = store
                .invitations
                .redeem_reinvitation(Recorded::new(redemption, ChangeKind::Link), NOW)
                .await;
            assert!(
                got == Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                "{op:?}"
            );
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// `HOST-11`: 途中で失敗した停止・再開・削除は何も残さない。失敗した呼び出しの記録は台帳に残る。
/// 陽性対照は、同じ準備で成功し、表が変わることだけを見る（版の値は契約の表で見る）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_failure_at_commit_leaves_nothing_of_a_state_change() {
    let (running, pool) = start().await;
    install_ledger_application_schema(&pool)
        .await
        .expect("ledger schema");
    install_tombstone_ledger_schema(&pool)
        .await
        .expect("tombstone ledger schema");
    let store = wrap(pool.clone());
    let id = store.ledger_head().await.expect("head").ledger();
    let registered = store.register_ledger_id(id).await.expect("register");
    assert_eq!(registered, LedgerIdRegistration::Registered);
    let admin = PrincipalId::new(vec![0xA1]).expect("principal");
    let target = PrincipalId::new(vec![0xB2]).expect("principal");
    for principal in [&admin, &target] {
        store.seed_state_principal(principal).await.expect("seed");
    }
    let session = store
        .seed_state_session(&admin, EXPIRES)
        .await
        .expect("session");

    // 拒否・失敗の記録は未適用のまま残るので、適用済みの番号は動かない。
    for op in [Op::Suspend, Op::Resume, Op::Delete] {
        sqlx::raw_sql(FAIL_AT_COMMIT)
            .execute(&pool)
            .await
            .expect("trigger");
        let before = image(&pool).await;
        let failed = call(&store, &session, &admin, &target, op).await;
        assert!(failed.is_err(), "{op:?}");
        assert!(image(&pool).await == before, "{op:?}: changed");
        sqlx::raw_sql(RESTORE)
            .execute(&pool)
            .await
            .expect("restore");
        let done = call(&store, &session, &admin, &target, op).await;
        assert_eq!(done, Ok(()), "{op:?}");
        assert!(image(&pool).await != before, "{op:?}: unchanged");
    }
    pool.close().await;
    running.stop().expect("stops");
}
