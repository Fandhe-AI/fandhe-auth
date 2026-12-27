//! セッションの保存（`insert_session`・`assign_session_scope`）の記録の契約テストの本体（TASK-718。HOST-11・HOST-12・AUDB-52）。
//!
//! 成功で発行の記録がちょうど 1 件、拒否で 0 件、記録の書き込みだけが失敗するときは状態も残らないことを読み返しで見る。
//! `HOST-12/insert-bad-kinds` が見ないもの: `Link` の記録だけが残る形（読み返しの口が無い）と、0 件の記録（型で作れない）・
//! 未知の種別（この表から作れない）。重複より先に種別で失敗する期待は、招待の表に合わせた読み。
//! 失敗の理由は段の名前と件数だけで、提示値・ハッシュ・ID を出さない（SECR-23〜27）。
//! 名前・ケース id は仮称で人の確認待ち。合格は行の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::authenticate::presented;
use super::{SessionIssuanceReadBack, SessionRevocationReadBack, SessionValueHashSource};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionId, SessionLineageId,
    SessionRecord, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    StoreError,
};
use std::future::Future;

// 回数・時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
// 記録は時刻で数えるので、ほかの表と重ならない帯を使い、操作ごと・試行ごとに違う値にする。
const ATTEMPTS: u8 = 5;
const TAG: u8 = 0x6B;
const INSERT_BASE: i64 = 2_200_000_000;
const SCOPE_BASE: i64 = 2_300_000_000;
const FAILURE_BASE: i64 = 2_400_000_000;
const BAD_KIND_BASE: i64 = 2_500_000_000;
/// 試行どうしの間隔。行の寿命より大きい。
const ATTEMPT_STEP: i64 = 10_000_000;
const STEP: i64 = 1_000;
/// 行の寿命。24 時間の上限より短く（SESS-18）、無操作の期限より短い。期限切れのケースが無操作の期限と重ならないようにする。
const LIFETIME: i64 = 1_800_000;

/// 記録の書き込みだけを失敗させる試験専用の口（仮称・人の確認待ち）。既定の実装は置かない（HOST-23）。
/// 本番の構成に入れない。
///
/// - 業務の書き込みは契約の操作と同じ順・同じ単位で流し、失敗させるのは記録の保存だけにする。
///   別の経路に写したり、状態を書く前に打ち切ったりすると、この表は何も確かめない。
/// - 失敗の状態は呼び出しの中で解除する（誤りで抜けるときも）。
/// - 成功も拒否も返さない（誤りは `Unknown` か `Retryable`）。
pub trait SessionRecordFailure: Send + Sync {
    /// 記録の保存が失敗する `insert_session`。
    fn insert_session_failing_record(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 記録の保存が失敗する `assign_session_scope`。
    fn assign_session_scope_failing_record(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 保存の記録の契約のケース表（仮称）。[0] 行の保存、[1] スコープの保存、[2] 記録の書き込みの失敗、[3] 発行の種別が無い記録。
pub fn session_write_record_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + SessionIssuanceReadBack
        + SessionRevocationReadBack
        + SessionRecordFailure,
{
    vec![
        Case {
            id: "HOST-11/insert-leaves-one-record",
            run: insert_one_record::<S>,
        },
        Case {
            id: "HOST-11/assign-scope-leaves-one-record",
            run: scope_one_record::<S>,
        },
        Case {
            id: "HOST-12/record-failure-rolls-back",
            run: failure_rolls_back::<S>,
        },
        Case {
            id: "HOST-12/insert-bad-kinds",
            run: bad_kinds_leave_nothing::<S>,
        },
    ]
}

fn value(case: u8, attempt: u8, n: u8) -> Result<PresentedSession, String> {
    presented(TAG ^ (case << 4), usize::from(attempt), n).ok_or_else(|| "presented".to_owned())
}

fn mark(case: u8, attempt: u8, n: u8) -> Vec<u8> {
    vec![TAG, case, attempt, n]
}

/// `n` 番の本人・系譜を持つ、`at_ms` に作る行。
fn row<S: SessionValueHashSource>(
    store: &S,
    presented: &PresentedSession,
    mark: Vec<u8>,
    at_ms: i64,
) -> Result<Recorded<SessionRecord>, String> {
    row_of_kind(store, presented, mark, at_ms, ChangeKind::Issuance)
}

fn row_of_kind<S: SessionValueHashSource>(
    store: &S,
    presented: &PresentedSession,
    mark: Vec<u8>,
    at_ms: i64,
    kind: ChangeKind,
) -> Result<Recorded<SessionRecord>, String> {
    let record = SessionRecord::at_login(
        SessionLineageId::new(mark.clone()).ok_or("lineage")?,
        PrincipalId::new(mark).ok_or("principal")?,
        store.session_value_hash(presented),
        at_ms,
        at_ms + LIFETIME,
        crate::contract::SEED_IDLE_TIMEOUT,
        at_ms,
    )
    .map_err(|_| "record".to_owned())?;
    Ok(Recorded::new(record, kind))
}

fn assignment(id: &SessionId, at_ms: i64) -> Recorded<SessionScopeAssignment> {
    Recorded::new(
        SessionScopeAssignment::new(id.clone(), SessionScope::Standard, at_ms),
        ChangeKind::Issuance,
    )
}

async fn expect_records<S: SessionIssuanceReadBack>(
    store: &S,
    stage: &str,
    at_ms: i64,
    want: usize,
) -> Result<(), String> {
    let got = store
        .issuance_records(at_ms)
        .await
        .map_err(|_| format!("{stage}: read back indeterminate"))?;
    if got != want {
        return Err(format!("{stage}: issuance={got} want={want}"));
    }
    Ok(())
}

/// 発行と失効の記録がどちらも 0 件。
async fn expect_no_records<S>(store: &S, stage: &str, at_ms: i64) -> Result<(), String>
where
    S: SessionIssuanceReadBack + SessionRevocationReadBack,
{
    expect_records(store, stage, at_ms, 0).await?;
    let got = store
        .revocation_effects(&[], at_ms)
        .await
        .map_err(|_| format!("{stage}: read back indeterminate"))?;
    if got.records != 0 {
        return Err(format!("{stage}: revocation={} want=0", got.records));
    }
    Ok(())
}

fn expect_rejected(stage: &str, got: Result<(), StoreError>) -> Result<(), String> {
    match got {
        Err(StoreError::Rejected(_)) => Ok(()),
        _ => Err(format!("{stage}: not rejected")),
    }
}

/// 失敗は拒否でなく、成功でもないこと。
fn expect_failed(stage: &str, got: Result<(), StoreError>) -> Result<(), String> {
    match got {
        Ok(()) => Err(format!("{stage}: reported success")),
        Err(StoreError::Rejected(_)) => Err(format!("{stage}: reported rejection")),
        Err(_) => Ok(()),
    }
}

async fn id_of<S: SessionStore>(
    store: &S,
    stage: &str,
    presented: &PresentedSession,
    now_ms: i64,
) -> Result<SessionId, String> {
    match store.authenticate_session(presented, now_ms).await {
        Ok(Some(found)) => Ok(found.session().clone()),
        _ => Err(format!("{stage}: value not accepted")),
    }
}

async fn insert<S: SessionStore + SessionValueHashSource>(
    store: &S,
    presented: &PresentedSession,
    mark: Vec<u8>,
    at_ms: i64,
) -> Result<SessionId, String> {
    store
        .insert_session(row(store, presented, mark, at_ms)?)
        .await
        .map_err(|_| "setup: insert not ok".to_owned())?;
    id_of(store, "setup", presented, at_ms).await
}

/// HOST-11: 保存の成功で記録がちょうど 1 件。値・系譜の重複の拒否は記録を残さず、先の行と記録は残る。
fn insert_one_record<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionIssuanceReadBack,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let base = INSERT_BASE + i64::from(attempt) * ATTEMPT_STEP;
            let first = value(1, attempt, 1)?;
            insert(store, &first, mark(1, attempt, 1), base).await?;
            expect_records(store, "insert", base, 1).await?;

            let same_value = row(store, &first, mark(1, attempt, 2), base + STEP)?;
            expect_rejected("same value", store.insert_session(same_value).await)?;
            expect_records(store, "same value", base + STEP, 0).await?;

            let other = value(1, attempt, 2)?;
            let same_lineage = row(store, &other, mark(1, attempt, 1), base + 2 * STEP)?;
            expect_rejected("same lineage", store.insert_session(same_lineage).await)?;
            expect_records(store, "same lineage", base + 2 * STEP, 0).await?;

            expect_records(store, "after rejections", base, 1).await?;
            id_of(store, "after rejections", &first, base + 3 * STEP).await?;
        }
        Ok(())
    })
}

/// HOST-11: スコープの保存の成功で記録がちょうど 1 件。保存済み・未知・失効済み・期限切れの拒否では 0 件。
fn scope_one_record<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionIssuanceReadBack,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let base = SCOPE_BASE + i64::from(attempt) * ATTEMPT_STEP;
            let id = insert(store, &value(2, attempt, 1)?, mark(2, attempt, 1), base).await?;
            let at = base + STEP;
            store
                .assign_session_scope(assignment(&id, at))
                .await
                .map_err(|_| "scope: not ok".to_owned())?;
            expect_records(store, "scope", at, 1).await?;

            let at = base + 2 * STEP;
            expect_rejected(
                "stored",
                store.assign_session_scope(assignment(&id, at)).await,
            )?;
            expect_records(store, "stored", at, 0).await?;

            let at = base + 3 * STEP;
            let unknown = SessionId::new(format!("unsaved-{attempt}")).ok_or("session id")?;
            expect_rejected(
                "unknown",
                store.assign_session_scope(assignment(&unknown, at)).await,
            )?;
            expect_records(store, "unknown", at, 0).await?;

            let revoked = insert(
                store,
                &value(2, attempt, 2)?,
                mark(2, attempt, 2),
                base + 4 * STEP,
            )
            .await?;
            let revocation = Recorded::new(
                SessionRevocation::new(revoked.clone(), base + 5 * STEP),
                ChangeKind::Revocation,
            );
            store
                .revoke_session(revocation)
                .await
                .map_err(|_| "setup: revoke not ok".to_owned())?;
            let at = base + 6 * STEP;
            expect_rejected(
                "revoked",
                store.assign_session_scope(assignment(&revoked, at)).await,
            )?;
            expect_records(store, "revoked", at, 0).await?;

            let created = base + 7 * STEP;
            let expired =
                insert(store, &value(2, attempt, 3)?, mark(2, attempt, 3), created).await?;
            let at = created + LIFETIME;
            expect_rejected(
                "expired",
                store.assign_session_scope(assignment(&expired, at)).await,
            )?;
            expect_records(store, "expired", at, 0).await?;
        }
        Ok(())
    })
}

/// HOST-12: 記録の書き込みだけが失敗するとき、行・スコープ・記録のどれも残らず、解いた後の同じ操作は成功する。
fn failure_rolls_back<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionIssuanceReadBack + SessionRecordFailure,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let base = FAILURE_BASE + i64::from(attempt) * ATTEMPT_STEP;
            let p = value(3, attempt, 1)?;
            let owner = PrincipalId::new(mark(3, attempt, 1)).ok_or("principal")?;
            let failing = row(store, &p, mark(3, attempt, 1), base)?;
            expect_failed("insert", store.insert_session_failing_record(failing).await)?;
            if !matches!(store.authenticate_session(&p, base + 1).await, Ok(None)) {
                return Err("insert: row left".to_owned());
            }
            match store.list_principal_sessions(&owner, None, base + 1).await {
                Ok(rows) if rows.is_empty() => {}
                _ => return Err("insert: row listed".to_owned()),
            }
            expect_records(store, "insert failed", base, 0).await?;
            insert(store, &p, mark(3, attempt, 1), base).await?;
            expect_records(store, "insert retried", base, 1).await?;

            let q = value(3, attempt, 2)?;
            let id = insert(store, &q, mark(3, attempt, 2), base + STEP).await?;
            let at = base + 2 * STEP;
            expect_failed(
                "scope",
                store
                    .assign_session_scope_failing_record(assignment(&id, at))
                    .await,
            )?;
            match store.session_authentication(&id, at).await {
                Ok(Some(found)) if found.scope().is_none() => {}
                _ => return Err("scope: scope left".to_owned()),
            }
            expect_records(store, "scope failed", at, 0).await?;
            store
                .assign_session_scope(assignment(&id, at))
                .await
                .map_err(|_| "scope: retry not ok".to_owned())?;
            expect_records(store, "scope retried", at, 1).await?;
        }
        Ok(())
    })
}

/// HOST-11・HOST-12: `Issuance` の無い記録は、重複より先に失敗（成否不明）し、行も記録も残さない。
fn bad_kinds_leave_nothing<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionIssuanceReadBack + SessionRevocationReadBack,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let base = BAD_KIND_BASE + i64::from(attempt) * ATTEMPT_STEP;
            let p = value(4, attempt, 1)?;
            let owner = PrincipalId::new(mark(4, attempt, 1)).ok_or("principal")?;
            for (stage, kind, at) in [
                ("revocation only", ChangeKind::Revocation, base),
                ("link only", ChangeKind::Link, base + STEP),
            ] {
                let bad = row_of_kind(store, &p, mark(4, attempt, 1), at, kind)?;
                if store.insert_session(bad).await != Err(StoreError::Unknown) {
                    return Err(format!("{stage}: not unknown"));
                }
                if !matches!(store.authenticate_session(&p, at + 1).await, Ok(None)) {
                    return Err(format!("{stage}: row left"));
                }
                match store.list_principal_sessions(&owner, None, at + 1).await {
                    Ok(rows) if rows.is_empty() => {}
                    _ => return Err(format!("{stage}: row listed")),
                }
                expect_no_records(store, stage, at).await?;
            }

            // 陽性対照: 同じ値と系譜を `Issuance` で保存できる。
            let saved = base + 2 * STEP;
            insert(store, &p, mark(4, attempt, 1), saved).await?;
            expect_records(store, "control", saved, 1).await?;

            let at = base + 3 * STEP;
            let bad = row_of_kind(store, &p, mark(4, attempt, 1), at, ChangeKind::Revocation)?;
            if store.insert_session(bad).await != Err(StoreError::Unknown) {
                return Err("before the duplicate: not unknown".to_owned());
            }
            expect_no_records(store, "before the duplicate", at).await?;
            expect_records(store, "after the duplicate", saved, 1).await?;
            id_of(store, "after the duplicate", &p, at).await?;
        }
        Ok(())
    })
}
