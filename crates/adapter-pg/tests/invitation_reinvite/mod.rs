//! 管理者の再招待の発行（`LIFE-40`・`SESS-38`・`AUDB-2`）を PostgreSQL 参照実装に流す。Docker が要るので `#[ignore]`。
//!
//! 契約テストの表のほかに、行を直接読む試験と、実際に並行させる試験を持つ（#8334）。
//! 合格はどの行の確定にも組込み先の合格にも数えない（`ACPT-7`）。失敗の文に ID と値を出さない（`SECR-23`）。

use super::*;
use crate::common::acting_change::{drive, drive_write_first, install_gate, install_issuer_gate};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, InvitationStore, PresentedReinvitation, ReinvitationIssuance,
    ReinvitationRedemption,
};
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::invitation::reinvite::{
    ReinvitationInterleaved, ReinvitationInterruptedIssue, ReinvitationIssueReadBack,
    ReinvitationWithoutIssuerSeed, reinvite_cases,
};

const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;
/// 発行が全部書いた後、確定の前で止める門（記録の追加が最後の書き込み）。
const RECORD_GATE: &str = "LOCK TABLE change_records IN EXCLUSIVE MODE";
const OPEN_ROWS: &str = "SELECT count(*) FROM reinvitations \
    WHERE principal_id = $1 AND NOT consumed AND NOT revoked";
const REVOKED_OF: &str = "SELECT revoked FROM reinvitations WHERE secret_sha256 = $1";
/// 既にある状態の行を直接書き換える（挿入の前の関数は動かない）。
const UPDATE_STATE: &str = "UPDATE principal_ledger_states SET state = $2, state_seq = 1 \
    WHERE principal_id = $1";

impl ReinvitationIssueReadBack for Store {
    async fn count_reinvitation_rows(
        &self,
        reinvitation: &PresentedReinvitation,
    ) -> Result<usize, StoreError> {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM reinvitations WHERE secret_sha256 = $1")
                .bind(sha256(reinvitation.secret()))
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
        usize::try_from(n).map_err(|_| StoreError::Unknown)
    }
}

impl ReinvitationInterruptedIssue for Store {
    async fn issue_reinvitation_interrupted(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> Result<(), StoreError> {
        // 準備と片付けの失敗は `Ok` にして、注入が効かないとして不合格にする。
        let installed = sqlx::raw_sql(concat!(
            "CREATE OR REPLACE FUNCTION fail_change_record() RETURNS trigger LANGUAGE plpgsql ",
            "AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$; ",
            "CREATE TRIGGER fail_change_record BEFORE INSERT ON change_records ",
            "FOR EACH ROW EXECUTE FUNCTION fail_change_record()"
        ))
        .execute(&self.pool)
        .await;
        if installed.is_err() {
            return Ok(());
        }
        let got = self.inner.issue_reinvitation(issuance).await;
        let removed = sqlx::raw_sql("DROP TRIGGER fail_change_record ON change_records")
            .execute(&self.pool)
            .await;
        if removed.is_err() {
            return Ok(());
        }
        got
    }
}

impl ReinvitationInterleaved for Store {
    async fn issue_reinvitation_with_interleaved_change<'a>(
        &'a self,
        issuance: Recorded<ReinvitationIssuance>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        drive(&self.pool, change, self.inner.issue_reinvitation(issuance)).await
    }

    async fn redeem_reinvitation_with_interleaved_change<'a>(
        &'a self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<PrincipalId>, StoreError> {
        let write = self.inner.redeem_reinvitation(redemption, now_ms);
        drive(&self.pool, change, write).await
    }
}

impl ReinvitationWithoutIssuerSeed for Store {
    async fn seed_reinvitation_without_issuer(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO reinvitations (secret_sha256, principal_id, expires_at_ms) \
            VALUES ($1, $2, $3)",
        )
        .bind(sha256(reinvitation.secret()))
        .bind(principal.as_bytes())
        .bind(expires_at_ms)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|_| StoreError::Unknown)
    }
}

fn id(tag: u8, n: u8) -> PrincipalId {
    PrincipalId::new(vec![0x8E, tag, n]).expect("principal")
}

/// 有効な管理者と、その通常のセッション。
async fn admin(pool: &PgPool, who: PrincipalId) -> AuthenticatedSession {
    PgInvitationStore::new(pool.clone())
        .seed_issuer(&who)
        .await
        .expect("issuer");
    let value = common::rand_secret();
    let session = SessionId::new(value.clone()).expect("session");
    PgSessionStore::new(pool.clone())
        .seed_standard_session(&session, NOW, NOW, EXPIRES)
        .await
        .expect("session");
    sqlx::query(
        "INSERT INTO session_principals (session_row_id, principal_id) \
        SELECT row_id, $2 FROM auth_sessions WHERE session_id_sha256 = $1",
    )
    .bind(sha256(&SecretString::new(value)))
    .bind(who.as_bytes())
    .execute(pool)
    .await
    .expect("session principal");
    AuthenticatedSession::new(session, who)
}

async fn target(pool: &PgPool, who: PrincipalId) -> PrincipalId {
    sqlx::query("INSERT INTO principals (principal_id) VALUES ($1)")
        .bind(who.as_bytes())
        .execute(pool)
        .await
        .expect("target");
    who
}

/// 状態の行を先に置く。無いと、待ちは行のロックではなく一意索引で起きる。
async fn with_state_row(pool: &PgPool, who: &PrincipalId) {
    sqlx::query(
        "INSERT INTO principal_ledger_states (principal_id) VALUES ($1) \
        ON CONFLICT ((sha256(principal_id))) DO NOTHING",
    )
    .bind(who.as_bytes())
    .execute(pool)
    .await
    .expect("state row");
}

fn presented(value: &str) -> PresentedReinvitation {
    PresentedReinvitation::new(SecretString::new(value.to_owned())).expect("reinvitation")
}

async fn issue(
    pool: &PgPool,
    acting: &AuthenticatedSession,
    target: &PrincipalId,
    value: &str,
) -> Result<(), StoreError> {
    let acting = ActingSessionCondition::new(acting.clone(), NOW);
    let issuance =
        ReinvitationIssuance::new(acting, target.clone(), presented(value)).expect("issuance");
    PgInvitationStore::new(pool.clone())
        .issue_reinvitation(Recorded::new(
            issuance,
            ChangeKind::AdministratorReinvitationIssuance,
        ))
        .await
}

async fn issued(pool: &PgPool, acting: &AuthenticatedSession, target: &PrincipalId) -> String {
    let value = common::rand_reinvitation();
    assert_eq!(issue(pool, acting, target, &value).await, Ok(()));
    value
}

async fn redeem(pool: &PgPool, value: &str, n: u8) -> Result<PrincipalId, StoreError> {
    let redemption = ReinvitationRedemption::new(
        presented(value),
        CredentialId::new(vec![0x8F, n]).expect("credential"),
    );
    PgInvitationStore::new(pool.clone())
        .redeem_reinvitation(Recorded::new(redemption, ChangeKind::Link), NOW)
        .await
}

fn refused<T>() -> Result<T, StoreError> {
    Err(StoreError::Rejected(Rejection::AlreadyConsumed))
}

async fn open_rows(pool: &PgPool, who: &PrincipalId) -> i64 {
    sqlx::query_scalar(OPEN_ROWS)
        .bind(who.as_bytes())
        .fetch_one(pool)
        .await
        .expect("open rows")
}

async fn revoked(pool: &PgPool, value: &str) -> bool {
    sqlx::query_scalar(REVOKED_OF)
        .bind(sha256(&SecretString::new(value.to_owned())))
        .fetch_one(pool)
        .await
        .expect("revoked")
}

async fn apply(pool: &PgPool, who: &PrincipalId, change: IssuerChange) -> Result<(), StoreError> {
    let failed = |_: sqlx::Error| StoreError::Unknown;
    let mut tx = pool.begin().await.map_err(failed)?;
    write_issuer_change(&mut tx, who.as_bytes(), change)
        .await
        .map_err(failed)?;
    tx.commit().await.map_err(failed)
}

fn changing<'a>(
    pool: &'a PgPool,
    who: &'a PrincipalId,
    change: IssuerChange,
) -> InterleavedOperation<'a> {
    Box::pin(apply(pool, who, change))
}

/// 失格にする変化と、戻す変化（削除は戻さない）。
const DISQUALIFICATIONS: [(IssuerChange, Option<IssuerChange>); 4] = [
    (IssuerChange::Suspend, Some(IssuerChange::Resume)),
    (IssuerChange::Delete, None),
    (IssuerChange::Demote, Some(IssuerChange::Promote)),
    (IssuerChange::RemoveRole, Some(IssuerChange::Promote)),
];

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reinvite_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;
    install_gate(&pool).await;
    install_issuer_gate(&pool).await;

    let report = run_cases("adapter-pg", || Store::new(&pool), &reinvite_cases()).await;
    let failed: Vec<_> = report
        .outcomes()
        .iter()
        .filter_map(|o| Some((o.id(), o.failure()?)))
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!(report.executed(), 12);

    pool.close().await;
    running.stop().expect("stops");
}

/// 発行が全部書いた後・確定の前に発行者の失格を並べる。後の失格が、並行して書かれた行も使えなくする（`LIFE-40`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_disqualification_after_a_pending_issue_revokes_its_row() {
    let (running, pool) = start().await;
    for existing in [false, true] {
        for (n, (change, restore)) in (0u8..).zip(DISQUALIFICATIONS) {
            let n = n + 20 * u8::from(existing);
            let acting = admin(&pool, id(1, n)).await;
            let owner = target(&pool, id(2, n)).await;
            if existing {
                with_state_row(&pool, acting.principal()).await;
                with_state_row(&pool, &owner).await;
            }
            let value = common::rand_reinvitation();
            let write = issue(&pool, &acting, &owner, &value);
            let operation = changing(&pool, acting.principal(), change);
            let (written, changed) = drive_write_first(&pool, RECORD_GATE, write, operation).await;
            assert_eq!(
                (written, changed),
                (Ok(()), Ok(())),
                "{change:?} {existing}"
            );
            assert!(revoked(&pool, &value).await, "{change:?} {existing}");
            assert_eq!(redeem(&pool, &value, n).await, refused(), "{change:?}");
            if let Some(restore) = restore {
                assert_eq!(apply(&pool, acting.principal(), restore).await, Ok(()));
                assert_eq!(redeem(&pool, &value, n).await, refused(), "{change:?}");
            }
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 失格の書き込みは READ COMMITTED 以外では確定しない（古いスナップショットで再招待を見落とさない）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_disqualification_outside_read_committed_is_refused() {
    let (running, pool) = start().await;
    let isolations = [
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
        "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
    ];
    for (n, (change, _)) in (0u8..).zip(DISQUALIFICATIONS) {
        let acting = admin(&pool, id(16, n)).await;
        for isolation in isolations {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query(isolation)
                .execute(&mut *tx)
                .await
                .expect("isolation");
            let who = acting.principal().as_bytes();
            let got = write_issuer_change(&mut tx, who, change).await;
            assert!(got.is_err(), "{change:?} {isolation}");
        }
        // 陽性対照: 同じ変化は READ COMMITTED では書ける（上の失敗は分離レベルによる）。
        assert_eq!(apply(&pool, acting.principal(), change).await, Ok(()));
    }
    // 行がある本人の UPDATE では行の前の関数は動かず、行の後の関数だけが拒む。
    let acting = admin(&pool, id(17, 0)).await;
    with_state_row(&pool, acting.principal()).await;
    let who = acting.principal().as_bytes();
    for isolation in isolations {
        for state in ["suspended", "deleted"] {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query(isolation)
                .execute(&mut *tx)
                .await
                .expect("isolation");
            let got = sqlx::query(UPDATE_STATE)
                .bind(who)
                .bind(state)
                .execute(&mut *tx)
                .await;
            assert!(got.is_err(), "{state} {isolation}");
        }
    }
    // 陽性対照: 同じ UPDATE は READ COMMITTED では書ける。
    for state in ["suspended", "deleted"] {
        let done = sqlx::query(UPDATE_STATE)
            .bind(who)
            .bind(state)
            .execute(&pool)
            .await
            .expect("read committed");
        assert_eq!(done.rows_affected(), 1, "{state}");
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 陰性対照: 状態の失効の trigger を外すと、同じ重ね方で行が残る（上の試験が trigger を見ていることの確認）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn without_the_stop_trigger_the_pending_row_stays_open() {
    let (running, pool) = start().await;
    sqlx::query("DROP TRIGGER invitations_issuer_stopped ON public.principal_ledger_states")
        .execute(&pool)
        .await
        .expect("drop trigger");
    let acting = admin(&pool, id(3, 0)).await;
    let owner = target(&pool, id(3, 1)).await;
    let value = common::rand_reinvitation();
    let write = issue(&pool, &acting, &owner, &value);
    let operation = changing(&pool, acting.principal(), IssuerChange::Suspend);
    let (written, changed) = drive_write_first(&pool, RECORD_GATE, write, operation).await;
    assert_eq!((written, changed), (Ok(()), Ok(())));
    assert!(!revoked(&pool, &value).await);
    pool.close().await;
    running.stop().expect("stops");
}

/// 発行の確認（セッション・対象の状態）のロックは確定まで続く。逆順の試験（`AUDB-2`・`SESS-38`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_revocation_and_target_stop_wait_for_a_pending_issue() {
    let (running, pool) = start().await;

    let acting = admin(&pool, id(4, 0)).await;
    let owner = target(&pool, id(4, 1)).await;
    let value = common::rand_reinvitation();
    let sessions = PgSessionStore::new(pool.clone());
    let revocation = Recorded::new(
        SessionRevocation::new(acting.session().clone(), NOW),
        ChangeKind::Revocation,
    );
    let (written, changed) = drive_write_first(
        &pool,
        RECORD_GATE,
        issue(&pool, &acting, &owner, &value),
        Box::pin(sessions.revoke_session(revocation)),
    )
    .await;
    assert_eq!((written, changed), (Ok(()), Ok(())));

    for existing in [false, true] {
        for (n, change) in (1u8..).zip([IssuerChange::Suspend, IssuerChange::Delete]) {
            let n = n + 20 * u8::from(existing);
            let acting = admin(&pool, id(5, n)).await;
            let owner = target(&pool, id(6, n)).await;
            if existing {
                with_state_row(&pool, acting.principal()).await;
                with_state_row(&pool, &owner).await;
            }
            let value = common::rand_reinvitation();
            let write = issue(&pool, &acting, &owner, &value);
            let operation = changing(&pool, &owner, change);
            let (written, changed) = drive_write_first(&pool, RECORD_GATE, write, operation).await;
            assert_eq!(
                (written, changed),
                (Ok(()), Ok(())),
                "{change:?} {existing}"
            );
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 消費の確認のロックは確定まで続く。発行者の変化は消費を待ち、消費だけが成立する。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn issuer_changes_wait_for_a_pending_redemption() {
    let (running, pool) = start().await;
    for (n, (change, _)) in (0u8..).zip(DISQUALIFICATIONS) {
        let acting = admin(&pool, id(7, n)).await;
        let owner = target(&pool, id(8, n)).await;
        let value = issued(&pool, &acting, &owner).await;
        let write = redeem(&pool, &value, n);
        let operation = changing(&pool, acting.principal(), change);
        let (written, changed) = drive_write_first(&pool, RECORD_GATE, write, operation).await;
        assert_eq!(changed, Ok(()), "{change:?}");
        assert!(written == Ok(owner), "{change:?}");
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 2 人の管理者が同じ対象へ重ねて発行する。両方成功し、受諾できるのは後の 1 件だけ。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn overlapping_issues_for_one_target_leave_the_later_one() {
    let (running, pool) = start().await;
    for existing in [false, true] {
        let base = 20 * u8::from(existing);
        let first = admin(&pool, id(9, base)).await;
        let second = admin(&pool, id(9, base + 1)).await;
        let owner = target(&pool, id(9, base + 2)).await;
        if existing {
            for who in [first.principal(), second.principal(), &owner] {
                with_state_row(&pool, who).await;
            }
        }
        let (a, b) = (common::rand_reinvitation(), common::rand_reinvitation());
        let (written, later) = drive_write_first(
            &pool,
            RECORD_GATE,
            issue(&pool, &first, &owner, &a),
            Box::pin(issue(&pool, &second, &owner, &b)),
        )
        .await;
        assert_eq!((written, later), (Ok(()), Ok(())), "{existing}");
        assert_eq!(open_rows(&pool, &owner).await, 1, "{existing}");
        assert_eq!(redeem(&pool, &a, base + 1).await, refused(), "{existing}");
        assert!(redeem(&pool, &b, base + 2).await == Ok(owner), "{existing}");
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 同じ対象への 16 件の同時の発行と、2 人が互いを対象にする同時の発行。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_issues_keep_one_open_row_and_do_not_deadlock() {
    let (running, pool) = start().await;
    let acting = admin(&pool, id(10, 0)).await;
    let owner = target(&pool, id(10, 1)).await;
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let (pool, acting, owner) = (pool.clone(), acting.clone(), owner.clone());
            tokio::spawn(async move {
                issue(&pool, &acting, &owner, &common::rand_reinvitation()).await
            })
        })
        .collect();
    let mut succeeded = 0;
    for task in tasks {
        let got = task.await.expect("join");
        assert_eq!(got, Ok(()));
        succeeded += 1;
    }
    assert_eq!(succeeded, 16);
    assert_eq!(open_rows(&pool, &owner).await, 1);

    let a = admin(&pool, id(11, 0)).await;
    let b = admin(&pool, id(11, 1)).await;
    for _ in 0..50 {
        let (va, vb) = (common::rand_reinvitation(), common::rand_reinvitation());
        let (x, y) = tokio::join!(
            issue(&pool, &a, b.principal(), &va),
            issue(&pool, &b, a.principal(), &vb)
        );
        assert_eq!((x, y), (Ok(()), Ok(())));
    }
    assert_eq!(open_rows(&pool, a.principal()).await, 1);
    assert_eq!(open_rows(&pool, b.principal()).await, 1);
    pool.close().await;
    running.stop().expect("stops");
}

/// 発行は接続の既定の分離レベルによらず READ COMMITTED で動く（`AUDB-2`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn issues_do_not_depend_on_the_default_isolation() {
    let (running, pool) = start().await;
    let options = (*pool.connect_options())
        .clone()
        .options([("default_transaction_isolation", "serializable")]);
    let strict = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await
        .expect("connect");
    let shown: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&strict)
        .await
        .expect("show");
    assert_eq!(shown, "serializable");
    let first = admin(&pool, id(18, 0)).await;
    let second = admin(&pool, id(18, 1)).await;
    let owner = target(&pool, id(18, 2)).await;
    for who in [first.principal(), second.principal(), &owner] {
        with_state_row(&pool, who).await;
    }
    let (a, b) = (common::rand_reinvitation(), common::rand_reinvitation());
    let (written, later) = drive_write_first(
        &pool,
        RECORD_GATE,
        issue(&strict, &first, &owner, &a),
        Box::pin(issue(&strict, &second, &owner, &b)),
    )
    .await;
    assert_eq!((written, later), (Ok(()), Ok(())));
    assert_eq!(open_rows(&pool, &owner).await, 1);
    strict.close().await;
    pool.close().await;
    running.stop().expect("stops");
}

const ROWS: &str = "SELECT coalesce(string_agg(t::text, ',' ORDER BY t::text), '') \
    FROM reinvitations AS t";

async fn rows(pool: &PgPool) -> String {
    sqlx::query_scalar(ROWS)
        .fetch_one(pool)
        .await
        .expect("rows")
}

/// 停止中・削除済み・居ない対象への発行の拒否は、旧い行を変えず、状態の行も残さない（`THRT-25`・`HOST-11`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn refused_issues_change_nothing() {
    let (running, pool) = start().await;
    let acting = admin(&pool, id(12, 0)).await;
    let value = common::rand_reinvitation();
    assert_eq!(
        issue(&pool, &acting, &id(12, 9), &value).await,
        refused::<()>()
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_ledger_states").await,
        0
    );

    for (n, change) in (1u8..).zip([IssuerChange::Suspend, IssuerChange::Delete]) {
        let owner = target(&pool, id(12, n)).await;
        let old = issued(&pool, &acting, &owner).await;
        assert_eq!(apply(&pool, &owner, change).await, Ok(()));
        let before = rows(&pool).await;
        let value = common::rand_reinvitation();
        assert_eq!(issue(&pool, &acting, &owner, &value).await, refused::<()>());
        assert!(rows(&pool).await == before, "{change:?}: rows changed");
        if change == IssuerChange::Suspend {
            assert_eq!(apply(&pool, &owner, IssuerChange::Resume).await, Ok(()));
            assert!(redeem(&pool, &old, n).await == Ok(owner));
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}

/// 保存するのは値の SHA-256 だけで、文字列・JSON の列は無い（`SECR-1`・`SECR-34`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn only_the_hash_of_the_value_is_stored() {
    let (running, pool) = start().await;
    let acting = admin(&pool, id(13, 0)).await;
    let owner = target(&pool, id(13, 1)).await;
    let value = issued(&pool, &acting, &owner).await;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT secret_sha256 FROM reinvitations")
        .fetch_one(&pool)
        .await
        .expect("hash");
    assert!(stored == sha256(&SecretString::new(value)));
    let text_columns: i64 = count(
        &pool,
        "SELECT count(*) FROM information_schema.columns \
        WHERE table_schema = 'public' AND table_name = 'reinvitations' \
        AND data_type IN ('text', 'character varying', 'json', 'jsonb')",
    )
    .await;
    assert_eq!(text_columns, 0);
    pool.close().await;
    running.stop().expect("stops");
}

/// 消費の時点の発行者の確認は、失格の時点の失効とは別に効く。印を戻した行でも失格の間は受諾できない
/// （`D-2026-12-31-3` の (3)(l)）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn redemption_checks_the_issuer_even_without_the_revocation_mark() {
    let (running, pool) = start().await;
    for (n, (change, restore)) in (0u8..).zip(DISQUALIFICATIONS) {
        let acting = admin(&pool, id(14, n)).await;
        let owner = target(&pool, id(15, n)).await;
        let value = issued(&pool, &acting, &owner).await;
        assert_eq!(apply(&pool, acting.principal(), change).await, Ok(()));
        sqlx::query("UPDATE reinvitations SET revoked = FALSE")
            .execute(&pool)
            .await
            .expect("unmark");
        assert_eq!(redeem(&pool, &value, n).await, refused(), "{change:?}");
        // 陽性対照: 発行者を戻せば、印の無い同じ行は受諾できる。
        if let Some(restore) = restore {
            assert_eq!(apply(&pool, acting.principal(), restore).await, Ok(()));
            assert!(redeem(&pool, &value, n).await == Ok(owner), "{change:?}");
        }
    }
    pool.close().await;
    running.stop().expect("stops");
}
