//! セッションのある本人の credential の追加の契約テストの本体（TASK-236。SESS-38・AUDB-2）。
//!
//! 有効の条件は [`ActingSessionCondition`] の定義に従う。条件を作った後に失効させる形を含め、拒否が一様で
//! credential も登録状態も変えないことを、戻り値と一覧・登録状態の読み取りで確かめる。
//! 「追加が先に成立してから失効」と「確認と書き込みを分けた実装」は戻り値で見分けられないので、並行は実装の試験が持つ。
//! 失敗の理由は段の名前だけで、提示値・セッション ID・本人・credential ID を出さない（SECR-23〜27）。
//! 名前は仮称で人の確認待ち。合格は組込み先の合格にも `SESS-38` の確定にも数えない（ACPT-7）。

use crate::contract::enrollment::EnrollmentSeed;
use crate::contract::session::{SessionValueHashSource, assign_standard_scope, presented};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialAddition,
    CredentialEnrollment, CredentialId, CredentialStore, EnrollmentStore, PresentedSession,
    PrincipalId, Recorded, Rejection, SessionId, SessionLineageId, SessionRecord,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, StoreError,
};

// 時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = 1_000;
const AT: i64 = 6_000;
/// 期限切れにする行の絶対期限。追加の時刻をここに置く。
const SHORT_EXPIRES: i64 = AT;
const EXPIRES: i64 = 3_600_000;
const TAG: u8 = 0xEB;
const P: u8 = 1;
const Q: u8 = 2;

/// セッションのある追加の契約のケース表（SESS-38）。
/// [0] 有効なセッションで 1 回だけ成立し登録状態が進む、[1] 条件を満たさないセッションは同じ拒否で何も変えない、
/// [2] 拒否は credential ID が登録済みかどうかで変わらない、
/// [3] credential ID は全ての本人をまたいで一意（AUDB-8）。
pub fn additional_cases<S>() -> Vec<Case<S>>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    vec![
        Case {
            id: "SESS-38/valid-session-adds-once",
            run: valid_session_adds::<S>,
        },
        Case {
            id: "SESS-38/invalid-session-is-refused",
            run: invalid_session_refused::<S>,
        },
        Case {
            id: "SESS-38/refusal-does-not-depend-on-the-id",
            run: refusal_hides_the_id::<S>,
        },
        Case {
            id: "AUDB-8/id-of-other-principal-is-refused",
            run: other_principals_id_refused::<S>,
        },
    ]
}

fn principal(case: u8, who: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, who]).ok_or_else(|| "principal".to_owned())
}

fn credential(case: u8, n: u8) -> Result<CredentialId, String> {
    CredentialId::new(vec![TAG, case, n]).ok_or_else(|| "credential id".to_owned())
}

/// 未登録の本人を作る。
async fn not_enrolled<S: EnrollmentSeed>(store: &S, case: u8, who: u8) -> Result<(), String> {
    store
        .seed_not_enrolled(&principal(case, who)?)
        .await
        .map_err(|_| "seed not ok".to_owned())
}

/// スコープを保存しないセッションを作り、認証で得た組を返す。
async fn insert<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    n: u8,
    expires_at_ms: i64,
) -> Result<(PresentedSession, AuthenticatedSession), String> {
    let value = presented(TAG, usize::from(case), n).ok_or("presented")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![TAG, case, n]).ok_or("lineage")?,
        principal(case, who)?,
        store.session_value_hash(&value),
        CREATED,
        expires_at_ms,
    );
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "session not stored".to_owned())?;
    match store.authenticate_session(&value, CREATED).await {
        Ok(Some(found)) => Ok((value, found)),
        _ => Err("authenticate not ok".to_owned()),
    }
}

/// 通常のスコープのセッションを作る。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    n: u8,
    expires_at_ms: i64,
) -> Result<AuthenticatedSession, String> {
    let (value, found) = insert(store, case, who, n, expires_at_ms).await?;
    assign_standard_scope(store, &value, CREATED).await?;
    Ok(found)
}

/// 本人 `who` を名乗る条件で追加する。セッションは `current` のもの。
async fn add<S: CredentialStore>(
    store: &S,
    case: u8,
    who: u8,
    current: &SessionId,
    id: &CredentialId,
) -> Result<Result<(), StoreError>, String> {
    let current = AuthenticatedSession::new(current.clone(), principal(case, who)?);
    let acting = ActingSessionCondition::new(current, AT);
    let addition = CredentialAddition::new(acting, id.clone());
    Ok(store.register_additional_credential(&addition).await)
}

/// 本人の一覧が `want` と同じことを確かめる。
async fn expect_listed<S: CredentialStore>(
    store: &S,
    case: u8,
    who: u8,
    want: &[&CredentialId],
    stage: &str,
) -> Result<(), String> {
    let listed = store
        .list_credentials(&principal(case, who)?)
        .await
        .map_err(|_| format!("{stage}: list not ok"))?;
    let same = listed.len() == want.len()
        && want
            .iter()
            .all(|id| listed.iter().any(|c| c.credential_id() == *id));
    if same {
        Ok(())
    } else {
        Err(format!("{stage}: unexpected credentials"))
    }
}

async fn expect_enrollment<S: EnrollmentStore>(
    store: &S,
    case: u8,
    who: u8,
    want: CredentialEnrollment,
    stage: &str,
) -> Result<(), String> {
    match store.credential_enrollment(&principal(case, who)?).await {
        Ok(Some(got)) if got == want => Ok(()),
        _ => Err(format!("{stage}: unexpected enrollment")),
    }
}

fn expect_refused(got: Result<(), StoreError>, stage: &str) -> Result<(), String> {
    match got {
        Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => Ok(()),
        Ok(()) => Err(format!("{stage}: added")),
        Err(_) => Err(format!("{stage}: not the uniform refusal")),
    }
}

fn valid_session_adds<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    Box::pin(async move {
        not_enrolled(store, 0, P).await?;
        not_enrolled(store, 0, Q).await?;
        let current = login(store, 0, P, 1, EXPIRES).await?;
        let id = credential(0, 1)?;
        if add(store, 0, P, current.session(), &id).await?.is_err() {
            return Err("valid: not added".to_owned());
        }
        expect_listed(store, 0, P, &[&id], "valid").await?;
        expect_enrollment(store, 0, P, CredentialEnrollment::Enrolled, "valid").await?;
        expect_listed(store, 0, Q, &[], "other principal").await?;
        let other = CredentialEnrollment::NotEnrolled;
        expect_enrollment(store, 0, Q, other, "other principal").await?;
        let again = add(store, 0, P, current.session(), &id).await?;
        if again != Err(StoreError::Rejected(Rejection::AlreadyRegistered)) {
            return Err("duplicate: not already registered".to_owned());
        }
        expect_listed(store, 0, P, &[&id], "duplicate").await
    })
}

fn invalid_session_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    Box::pin(async move {
        not_enrolled(store, 1, P).await?;
        not_enrolled(store, 1, Q).await?;
        let good = login(store, 1, P, 1, EXPIRES).await?;
        // 有効なうちに認証し、その後に失効させる。
        let revoked = login(store, 1, P, 2, EXPIRES).await?;
        let revocation = SessionRevocation::new(revoked.session().clone(), CREATED);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "revoke not ok".to_owned())?;
        let expired = login(store, 1, P, 3, SHORT_EXPIRES).await?;
        let other = login(store, 1, Q, 4, EXPIRES).await?;
        let (_, recovery) = insert(store, 1, P, 5, EXPIRES).await?;
        let scope = SessionScopeAssignment::new(
            recovery.session().clone(),
            SessionScope::RecoveryPasskeyRegistration,
            CREATED,
        );
        store
            .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
            .await
            .map_err(|_| "scope not ok".to_owned())?;
        let (_, unassigned) = insert(store, 1, P, 6, EXPIRES).await?;
        let unknown = SessionId::new("unknown-session").ok_or("session id")?;

        let id = credential(1, 1)?;
        for (current, stage) in [
            (revoked.session(), "revoked"),
            (expired.session(), "expired"),
            (other.session(), "session of other principal"),
            (recovery.session(), "recovery scope"),
            (unassigned.session(), "without scope"),
            (&unknown, "unknown session"),
        ] {
            expect_refused(add(store, 1, P, current, &id).await?, stage)?;
            expect_listed(store, 1, P, &[], stage).await?;
            expect_listed(store, 1, Q, &[], stage).await?;
            expect_enrollment(store, 1, P, CredentialEnrollment::NotEnrolled, stage).await?;
        }
        // 陽性対照: 同じ ID は、条件を満たすセッションからは追加できる。
        if add(store, 1, P, good.session(), &id).await?.is_err() {
            return Err("control: not added".to_owned());
        }
        expect_listed(store, 1, P, &[&id], "control").await
    })
}

fn refusal_hides_the_id<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    Box::pin(async move {
        not_enrolled(store, 2, P).await?;
        let good = login(store, 2, P, 1, EXPIRES).await?;
        let registered = credential(2, 1)?;
        if add(store, 2, P, good.session(), &registered)
            .await?
            .is_err()
        {
            return Err("setup: not added".to_owned());
        }
        let unknown = SessionId::new("unknown-session").ok_or("session id")?;
        for (id, stage) in [
            (&registered, "registered id"),
            (&credential(2, 2)?, "unregistered id"),
        ] {
            expect_refused(add(store, 2, P, &unknown, id).await?, stage)?;
            expect_listed(store, 2, P, &[&registered], stage).await?;
        }
        Ok(())
    })
}

fn other_principals_id_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    Box::pin(async move {
        not_enrolled(store, 3, P).await?;
        not_enrolled(store, 3, Q).await?;
        let owner = login(store, 3, P, 1, EXPIRES).await?;
        let other = login(store, 3, Q, 2, EXPIRES).await?;
        let id = credential(3, 1)?;
        if add(store, 3, P, owner.session(), &id).await?.is_err() {
            return Err("setup: not added".to_owned());
        }
        let got = add(store, 3, Q, other.session(), &id).await?;
        if got != Err(StoreError::Rejected(Rejection::AlreadyRegistered)) {
            return Err("other principal: not already registered".to_owned());
        }
        expect_listed(store, 3, Q, &[], "other principal").await?;
        let want = CredentialEnrollment::NotEnrolled;
        expect_enrollment(store, 3, Q, want, "other principal").await?;
        expect_listed(store, 3, P, &[&id], "owner").await
    })
}
