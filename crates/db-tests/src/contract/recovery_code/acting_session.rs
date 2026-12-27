//! 再発行の書き込みの条件（操作中のセッション）のケース（`SESS-38`・`LIFE-29`・`AUDB-49`・`AUDB-2`。名前は仮称）。
//!
//! 条件の定義は `ActingSessionCondition` の doc。準備は本物の契約の操作で行う。
//! 失敗の理由は段の名前だけで、本人・セッション ID・秘密部を出さない（SECR-23〜27）。

use super::{NOW, is_dead, new_code, owner_id, reissue_of, set_code_id, set_secret, whole_set};
use crate::contract::session::{SessionValueHashSource, assign_standard_scope};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, NewRecoveryCode, PresentedSession,
    PrincipalId, Recorded, RecoveryCodeStore, Rejection, SessionId, SessionLineageId,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::sync::OnceLock;

/// セッションの作成と絶対期限（試験の値）。再発行の時刻は `NOW`。
const CREATED: i64 = 1_000;
const EXPIRES: i64 = 3_600_000;
/// 1 組の本数。
const CODES: u8 = 3;
const TAG_COND: u8 = 0xAC;
const TAG_COND_COLLISION: u8 = 0xAD;
const TAG_COND_REPLACED: u8 = 0xAE;
const REFUSED: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);

/// 本人の復旧コードの記録の件数（仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryCodeRecordCounts {
    /// 発行の記録。
    pub issuance: usize,
    /// 失効の記録。
    pub revocation: usize,
}

/// 試験の読み返し専用の口（仮称・人の確認待ち。契約の操作ではない）。既定の実装は置かない（HOST-23）。
pub trait RecoveryCodeRecordReadBack: Send + Sync {
    /// 本人の復旧コードの記録の件数を読む。
    fn recovery_code_record_counts(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<RecoveryCodeRecordCounts, StoreError>> + Send;
}

/// 再発行の条件のケース表。[0] 条件を満たさなければ何も変えない、[1] 条件を識別部の衝突より先に判定する、
/// [2] 値の入れ替えの前の操作中では取り違えない（どれも `AUDB-49`）。
pub fn reissue_condition_cases<S>() -> Vec<Case<S>>
where
    S: RecoveryCodeStore + SessionStore + SessionValueHashSource + RecoveryCodeRecordReadBack,
{
    vec![
        Case {
            id: "AUDB-49/reissue-acting-session-must-hold",
            run: acting_must_hold::<S>,
        },
        Case {
            id: "AUDB-49/reissue-condition-precedes-collision",
            run: condition_precedes_collision::<S>,
        },
        Case {
            id: "AUDB-49/reissue-replaced-session-value",
            run: replaced_session_value::<S>,
        },
    ]
}

/// 実行時に決まる値（SECR-26・SECR-27）。同じ引数なら同じ値で、値は保持しない。
fn runtime_value(tag: u8, who: u8, attempt: usize, n: u8) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static KEYS: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    let (k1, k2) = KEYS.get_or_init(|| (RandomState::new(), RandomState::new()));
    let part = |k: &RandomState| {
        let mut h = k.build_hasher();
        h.write(&[tag, who, n]);
        h.write_usize(attempt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(k1), part(k2))
}

fn session_value(tag: u8, who: u8, attempt: usize, n: u8) -> Result<PresentedSession, String> {
    let value = SecretString::new(runtime_value(tag, who, attempt, n));
    PresentedSession::new(value).ok_or_else(|| "session value".to_owned())
}

async fn authenticate<S: SessionStore>(
    store: &S,
    value: &PresentedSession,
) -> Result<AuthenticatedSession, String> {
    match store.authenticate_session(value, CREATED).await {
        Ok(Some(found)) => Ok(found),
        _ => Err("setup: session not accepted".to_owned()),
    }
}

/// スコープを保存しないセッションを作る。
async fn insert<S: SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    n: u8,
    expires_at_ms: i64,
) -> Result<AuthenticatedSession, String> {
    let value = session_value(tag, who, attempt, n)?;
    let mut lineage = vec![0xD2, tag, who, n];
    lineage.extend_from_slice(&(attempt as u32).to_be_bytes());
    let record = SessionRecord::at_login(
        SessionLineageId::new(lineage).ok_or("setup: lineage")?,
        owner_id(tag, who, attempt).ok_or("setup: principal")?,
        store.session_value_hash(&value),
        CREATED,
        expires_at_ms,
        crate::contract::SEED_IDLE_TIMEOUT,
        CREATED,
    )
    .map_err(|_| "setup: record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup: insert not ok".to_owned())?;
    authenticate(store, &value).await
}

/// 通常のスコープのセッションを作る。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    n: u8,
    expires_at_ms: i64,
) -> Result<AuthenticatedSession, String> {
    let found = insert(store, tag, who, attempt, n, expires_at_ms).await?;
    assign_standard_scope(store, &session_value(tag, who, attempt, n)?, CREATED).await?;
    Ok(found)
}

/// 本人と試行ごとの有効なセッションの条件。セッションは無いときだけ作る。
pub(super) async fn acting_of<S: SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
) -> Result<ActingSessionCondition, String> {
    let value = session_value(tag, who, attempt, 0)?;
    let found = match store.authenticate_session(&value, CREATED).await {
        Ok(Some(found)) => found,
        Ok(None) => login(store, tag, who, attempt, 0, EXPIRES).await?,
        Err(_) => return Err("setup: authenticate not ok".to_owned()),
    };
    Ok(ActingSessionCondition::new(found, NOW))
}

fn codes(tag: u8, set: u8) -> Result<Vec<NewRecoveryCode>, String> {
    (0..CODES)
        .map(|i| new_code(tag, 1, 0, set, i).ok_or_else(|| "code".to_owned()))
        .collect()
}

/// `current` を操作中として、本人 1 の組 `set` を発行する。
async fn reissue_as<S: RecoveryCodeStore>(
    store: &S,
    current: AuthenticatedSession,
    codes: Vec<NewRecoveryCode>,
) -> Result<Result<(), StoreError>, String> {
    let acting = ActingSessionCondition::new(current, NOW);
    Ok(store
        .reissue_recovery_codes(reissue_of(acting, codes)?)
        .await)
}

async fn counts<S: RecoveryCodeRecordReadBack>(
    store: &S,
    tag: u8,
) -> Result<RecoveryCodeRecordCounts, String> {
    let principal = owner_id(tag, 1, 0).ok_or("principal")?;
    store
        .recovery_code_record_counts(&principal)
        .await
        .map_err(|_| "read back failed".to_owned())
}

/// 拒否された発行が、旧い組（組 0）・新しい組 `set`・記録の件数を変えていないこと。
async fn expect_unchanged<S: RecoveryCodeStore + RecoveryCodeRecordReadBack>(
    store: &S,
    tag: u8,
    set: u8,
    before: RecoveryCodeRecordCounts,
    stage: &str,
) -> Result<(), String> {
    if !whole_set(store, tag, 1, 0, 0, CODES, true).await? {
        return Err(format!("{stage}: old set revoked"));
    }
    for i in 0..CODES {
        if !is_dead(store, tag, 1, 0, set, i).await? {
            return Err(format!("{stage}: new code saved"));
        }
    }
    if counts(store, tag).await? != before {
        return Err(format!("{stage}: records changed"));
    }
    Ok(())
}

/// 陽性対照: 同じ組の発行が通り、旧い組が使えなくなり、記録が増える。
async fn expect_issued<S: RecoveryCodeStore + RecoveryCodeRecordReadBack>(
    store: &S,
    tag: u8,
    current: AuthenticatedSession,
    set: u8,
    before: RecoveryCodeRecordCounts,
) -> Result<(), String> {
    if reissue_as(store, current, codes(tag, set)?).await? != Ok(()) {
        return Err("control: reissue not ok".to_owned());
    }
    if !whole_set(store, tag, 1, 0, 0, CODES, false).await?
        || !whole_set(store, tag, 1, 0, set, CODES, true).await?
    {
        return Err("control: old or new set state wrong".to_owned());
    }
    let after = counts(store, tag).await?;
    if after.issuance <= before.issuance || after.revocation <= before.revocation {
        return Err("control: no records".to_owned());
    }
    Ok(())
}

/// 有効なセッションで組 0 を発行して返す。
async fn issue_first<S>(store: &S, tag: u8) -> Result<AuthenticatedSession, String>
where
    S: RecoveryCodeStore + SessionStore + SessionValueHashSource,
{
    let good = login(store, tag, 1, 0, 1, EXPIRES).await?;
    if reissue_as(store, good.clone(), codes(tag, 0)?).await? != Ok(()) {
        return Err("setup: first issue not ok".to_owned());
    }
    Ok(good)
}

fn acting_must_hold<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryCodeStore + SessionStore + SessionValueHashSource + RecoveryCodeRecordReadBack,
{
    Box::pin(async move {
        let t = TAG_COND;
        let good = issue_first(store, t).await?;
        let principal = good.principal().clone();

        let revoked = login(store, t, 1, 0, 2, EXPIRES).await?;
        let revocation = SessionRevocation::new(revoked.session().clone(), CREATED);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "setup: revoke not ok".to_owned())?;
        // 絶対期限が再発行の時刻と同じ行は、期限切れ。
        let expired = login(store, t, 1, 0, 3, NOW).await?;
        let recovery = insert(store, t, 1, 0, 4, EXPIRES).await?;
        let scope = SessionScopeAssignment::new(
            recovery.session().clone(),
            SessionScope::RecoveryPasskeyRegistration,
            CREATED,
        );
        store
            .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
            .await
            .map_err(|_| "setup: scope not ok".to_owned())?;
        let unassigned = insert(store, t, 1, 0, 5, EXPIRES).await?;
        let other = login(store, t, 2, 0, 6, EXPIRES).await?;
        let other = AuthenticatedSession::new(other.session().clone(), principal.clone());
        // どの行にも登録していない生成値。
        let unknown = SessionId::new(runtime_value(t, 1, 0, 7)).ok_or("session")?;
        let unknown = AuthenticatedSession::new(unknown, principal);

        let before = counts(store, t).await?;
        for (set, current, stage) in [
            (1, revoked, "revoked"),
            (2, expired, "expired"),
            (3, recovery, "recovery scope"),
            (4, unassigned, "without scope"),
            (5, other, "other principal"),
            (6, unknown, "unknown"),
        ] {
            if reissue_as(store, current, codes(t, set)?).await? != Err(REFUSED) {
                return Err(format!("{stage}: not refused"));
            }
            expect_unchanged(store, t, set, before, stage).await?;
        }
        expect_issued(store, t, good, 1, before).await
    })
}

fn condition_precedes_collision<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryCodeStore + SessionStore + SessionValueHashSource + RecoveryCodeRecordReadBack,
{
    Box::pin(async move {
        let t = TAG_COND_COLLISION;
        let good = issue_first(store, t).await?;
        let revocation = SessionRevocation::new(good.session().clone(), CREATED);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "setup: revoke not ok".to_owned())?;
        let before = counts(store, t).await?;
        let mut clashing = codes(t, 1)?;
        let clash = set_code_id(t, 1, 0, 0, 0).ok_or("id")?;
        clashing.push(NewRecoveryCode::new(clash, set_secret(t, 1, 0, 1, CODES)).ok_or("code")?);
        if reissue_as(store, good, clashing).await? != Err(REFUSED) {
            return Err("collision: not refused by the condition".to_owned());
        }
        expect_unchanged(store, t, 1, before, "collision").await
    })
}

/// 値の入れ替えの前に得た `SessionId` は、行を指さなくなれば拒否する。
/// 入れ替えをまたいで同じ行を指し続ける実装だけは成功を許す。
fn replaced_session_value<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryCodeStore + SessionStore + SessionValueHashSource + RecoveryCodeRecordReadBack,
{
    Box::pin(async move {
        let t = TAG_COND_REPLACED;
        let before_renewal = issue_first(store, t).await?;
        let next = session_value(t, 1, 0, 2)?;
        let renewal = SessionRenewal::new(store.session_value_hash(&next), CREATED + 1);
        store
            .renew_session_value(
                &session_value(t, 1, 0, 1)?,
                Recorded::new(renewal, ChangeKind::Reauthentication),
            )
            .await
            .map_err(|_| "setup: renew not ok".to_owned())?;
        let after = authenticate(store, &next).await?;
        let before = counts(store, t).await?;
        let old_id = before_renewal.session().clone();
        match reissue_as(store, before_renewal, codes(t, 1)?).await? {
            Ok(()) => {
                let revocation = SessionRevocation::new(old_id, CREATED + 1);
                store
                    .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                    .await
                    .map_err(|_| "stable id: revoke not ok".to_owned())?;
                match store.authenticate_session(&next, NOW).await {
                    Ok(None) => Ok(()),
                    _ => Err("replaced id: issued".to_owned()),
                }
            }
            Err(REFUSED) => {
                expect_unchanged(store, t, 1, before, "replaced id").await?;
                expect_issued(store, t, after, 1, before).await
            }
            Err(_) => Err("replaced id: unexpected result".to_owned()),
        }
    })
}
