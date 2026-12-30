//! 再発行の書き込みの条件（操作中のセッション）のケース（`SESS-38`・`LIFE-29`・`AUDB-49`・`AUDB-2`。名前は仮称）。
//!
//! 条件の定義は `ActingSessionCondition` の doc。準備は本物の契約の操作で行う。
//! 確認の後に失効・値の入れ替えを挟むケースは、口（[`RecoveryCodeInterleavedReissue`]）で確認と書き込みを分けた実装を
//! 落とす（`AUDB-2`）。残る限界: 口を正しい位置に挟まない実装（契約の操作を呼ばずに拒否を返す形を含む）は検知しない。
//! `SessionId` が入れ替えで変わらない実装の分割は、値の入れ替えのケースでは検知しない（失効のケースが見る）。
//! 複数接続・複数プロセスの並行（`AUDB-15`）の代わりではなく、実装の試験が持つ。
//! 合格は組込み先の合格にも、行の確定にも数えない（`ACPT-7`）。
//! 失敗の理由は段の名前だけで、本人・セッション ID・秘密部を出さない（SECR-23〜27）。

use super::{NOW, is_dead, new_code, owner_id, reissue_of, set_code_id, set_secret, whole_set};
use crate::contract::acting_change::{
    InterleavedOperation, InterleavedOutcome, expect_not_accepted,
};
use crate::contract::acting_idle::{IdleScene, acting_in_scene, idle_scenes};
use crate::contract::save_retrying;
use crate::contract::session::{
    SessionRecoveryScopeSeed, SessionValueHashSource, assign_standard_scope, seed_recovery_scope,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, NewRecoveryCode, PresentedSession,
    PrincipalId, Recorded, RecoveryCodeReissue, RecoveryCodeStore, Rejection, SessionId,
    SessionLineageId, SessionRecord, SessionRenewal, SessionRevocation, SessionStore, StoreError,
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
const TAG_COND_CUT_REVOKE: u8 = 0xAF;
const TAG_COND_CUT_RENEW: u8 = 0xB0;
const TAG_COND_IDLE: u8 = 0x2F;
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

/// 再発行の途中に別の契約の操作を挟む口（試験専用。仮称・人の確認待ち）。実装の義務は
/// [`crate::contract::acting_change`]。既定の実装は置かない（HOST-23）。
pub trait RecoveryCodeInterleavedReissue: Send + Sync {
    /// `reissue_recovery_codes` を呼び、条件の確認の後・書き込みの前に `change` を進める。
    fn reissue_recovery_codes_with_interleaved_change<'a>(
        &'a self,
        reissue: Recorded<RecoveryCodeReissue>,
        change: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send;
}

/// 再発行の条件のケース表。[0] 条件を満たさなければ何も変えない、[1] 条件を識別部の衝突より先に判定する、
/// [2] 値の入れ替えの前の操作中では取り違えない、[3] 確認の後の失効を挟んでも書かない、
/// [4] 確認の後の値の入れ替えを挟んでも取り違えない（どれも `AUDB-49`）、
/// [5] 無操作の期限が切れた操作中のセッションでは何も変えない（`SESS-19`。ちょうどは期限切れ）。
pub fn reissue_condition_cases<S>() -> Vec<Case<S>>
where
    S: RecoveryCodeStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + RecoveryCodeRecordReadBack
        + RecoveryCodeInterleavedReissue,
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
        Case {
            id: "AUDB-49/reissue-interleaved-revocation",
            run: interleaved_revocation::<S>,
        },
        Case {
            id: "AUDB-49/reissue-interleaved-renewal",
            run: interleaved_renewal::<S>,
        },
        Case {
            id: "SESS-19/reissue-acting-idle",
            run: acting_idle::<S>,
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
    expect_reflected(store, tag, set, before, "control").await
}

/// 組 `set` の発行が反映されたこと: 旧い組（組 0）が使えず、組 `set` が使え、記録が増える。
async fn expect_reflected<S: RecoveryCodeStore + RecoveryCodeRecordReadBack>(
    store: &S,
    tag: u8,
    set: u8,
    before: RecoveryCodeRecordCounts,
    stage: &str,
) -> Result<(), String> {
    if !whole_set(store, tag, 1, 0, 0, CODES, false).await?
        || !whole_set(store, tag, 1, 0, set, CODES, true).await?
    {
        return Err(format!("{stage}: old or new set state wrong"));
    }
    let after = counts(store, tag).await?;
    if after.issuance <= before.issuance || after.revocation <= before.revocation {
        return Err(format!("{stage}: no records"));
    }
    Ok(())
}

/// 挟んだ発行が `Retryable` を返した後の、同じ条件の普通の発行（組 1）。上限まで `Retryable` なら、そのまま返す。
async fn reissue_retrying<S: RecoveryCodeStore>(
    store: &S,
    tag: u8,
    current: &AuthenticatedSession,
) -> Result<(), StoreError> {
    save_retrying(|| {
        let current = current.clone();
        async move {
            let Ok(codes) = codes(tag, 1) else {
                return Err(StoreError::Unknown);
            };
            reissue_as(store, current, codes)
                .await
                .unwrap_or(Err(StoreError::Unknown))
        }
    })
    .await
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
    S: RecoveryCodeStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + RecoveryCodeRecordReadBack,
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
        seed_recovery_scope(store, recovery.session(), CREATED).await?;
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
                expect_reflected(store, t, 1, before, "stable id").await?;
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

/// 本人 1 の組 1 の発行に `change` を挟む。注入が効かなければ不合格。
async fn reissue_interleaved<S: RecoveryCodeInterleavedReissue>(
    store: &S,
    tag: u8,
    current: AuthenticatedSession,
    change: InterleavedOperation<'_>,
) -> Result<Result<(), StoreError>, String> {
    let acting = ActingSessionCondition::new(current, NOW);
    let reissue = reissue_of(acting, codes(tag, 1)?)?;
    let got = store
        .reissue_recovery_codes_with_interleaved_change(reissue, change)
        .await
        .map_err(|_| "setup: interleave failed".to_owned())?;
    if !got.change_committed_first {
        return Err("injection not effective".to_owned());
    }
    Ok(got.outcome)
}

/// 確認と書き込みを分けた実装は、確認の後に確定した失効を見落として書く（`AUDB-2`）。
fn interleaved_revocation<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryCodeStore
        + SessionStore
        + SessionValueHashSource
        + RecoveryCodeRecordReadBack
        + RecoveryCodeInterleavedReissue,
{
    Box::pin(async move {
        let t = TAG_COND_CUT_REVOKE;
        let good = issue_first(store, t).await?;
        let control = login(store, t, 1, 0, 2, EXPIRES).await?;
        let before = counts(store, t).await?;
        let revocation = SessionRevocation::new(good.session().clone(), CREATED);
        let change: InterleavedOperation<'_> = Box::pin(async move {
            store
                .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                .await
        });
        let mut got = reissue_interleaved(store, t, good.clone(), change).await?;
        expect_unchanged(store, t, 1, before, "interleaved revocation").await?;
        if got == Err(StoreError::Retryable) {
            got = reissue_retrying(store, t, &good).await;
            expect_unchanged(store, t, 1, before, "interleaved revocation retry").await?;
        }
        if got != Err(REFUSED) {
            return Err("interleaved revocation: not refused".to_owned());
        }
        expect_not_accepted(store, &session_value(t, 1, 0, 1)?, NOW, "revoked session").await?;
        expect_issued(store, t, control, 1, before).await
    })
}

/// 確認の後に値の入れ替えが確定しても、行を指さなくなった `SessionId` では書かない。
/// 入れ替えをまたいで同じ行を指し続ける実装だけは成功を許す。
fn interleaved_renewal<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryCodeStore
        + SessionStore
        + SessionValueHashSource
        + RecoveryCodeRecordReadBack
        + RecoveryCodeInterleavedReissue,
{
    Box::pin(async move {
        let t = TAG_COND_CUT_RENEW;
        let good = issue_first(store, t).await?;
        let old_id = good.session().clone();
        let old = session_value(t, 1, 0, 1)?;
        let next = session_value(t, 1, 0, 2)?;
        let renewal = SessionRenewal::new(store.session_value_hash(&next), CREATED + 1);
        let before = counts(store, t).await?;
        let presented = session_value(t, 1, 0, 1)?;
        let change: InterleavedOperation<'_> = Box::pin(async move {
            store
                .renew_session_value(
                    &presented,
                    Recorded::new(renewal, ChangeKind::Reauthentication),
                )
                .await
        });
        let mut got = reissue_interleaved(store, t, good.clone(), change).await?;
        expect_not_accepted(store, &old, NOW, "renewed value").await?;
        if got == Err(StoreError::Retryable) {
            expect_unchanged(store, t, 1, before, "interleaved renewal retryable").await?;
            got = reissue_retrying(store, t, &good).await;
        }
        match got {
            Ok(()) => {
                expect_reflected(store, t, 1, before, "interleaved stable id").await?;
                let revocation = SessionRevocation::new(old_id, CREATED + 1);
                store
                    .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                    .await
                    .map_err(|_| "stable id: revoke not ok".to_owned())?;
                expect_not_accepted(store, &next, NOW, "interleaved replaced id: issued").await
            }
            Err(REFUSED) => {
                expect_unchanged(store, t, 1, before, "interleaved renewal").await?;
                let after = authenticate(store, &next).await?;
                expect_issued(store, t, after, 1, before).await
            }
            Err(_) => Err("interleaved renewal: unexpected result".to_owned()),
        }
    })
}

/// 無操作の期限の場面の本人（番号は場面ごと）の、組 `set`。
fn scene_codes(who: u8, set: u8) -> Result<Vec<NewRecoveryCode>, String> {
    (0..CODES)
        .map(|i| new_code(TAG_COND_IDLE, who, 0, set, i).ok_or_else(|| "code".to_owned()))
        .collect()
}

async fn scene_reissue<S: RecoveryCodeStore>(
    store: &S,
    current: &AuthenticatedSession,
    at_ms: i64,
    who: u8,
    set: u8,
) -> Result<Result<(), StoreError>, String> {
    let acting = ActingSessionCondition::new(current.clone(), at_ms);
    let reissue = reissue_of(acting, scene_codes(who, set)?)?;
    Ok(store.reissue_recovery_codes(reissue).await)
}

/// 組 0 が使えて組 1 が保存されていない。
async fn scene_unchanged<S: RecoveryCodeStore>(store: &S, who: u8) -> Result<bool, String> {
    let mut unchanged = whole_set(store, TAG_COND_IDLE, who, 0, 0, CODES, true).await?;
    for i in 0..CODES {
        unchanged &= is_dead(store, TAG_COND_IDLE, who, 0, 1, i).await?;
    }
    Ok(unchanged)
}

async fn scene_run<S>(store: &S, scene: &IdleScene) -> Result<(), String>
where
    S: RecoveryCodeStore + SessionStore + SessionValueHashSource + RecoveryCodeRecordReadBack,
{
    let (n, stage) = (scene.n, scene.name);
    let owner = owner_id(TAG_COND_IDLE, n, 0).ok_or("principal")?;
    let value = session_value(TAG_COND_IDLE, n, 0, 0)?;
    let lineage = vec![0xD2, TAG_COND_IDLE, n];
    let current = acting_in_scene(store, &value, lineage, owner.clone(), scene).await?;
    // 期限の和を表せない行は準備の発行にも使えないので、組 0 は別の有効なセッションで置く。
    let seeder = login(store, TAG_COND_IDLE, n, 0, 1, EXPIRES).await?;
    if scene_reissue(store, &seeder, NOW, n, 0).await? != Ok(()) {
        return Err(format!("{stage}: setup reissue not ok"));
    }
    let read = || async {
        let got = store.recovery_code_record_counts(&owner).await;
        got.map_err(|_| "read back failed".to_owned())
    };
    let before = read().await?;
    for at in scene.refused_at {
        if scene_reissue(store, &current, at, n, 1).await? != Err(REFUSED) {
            return Err(format!("{stage}: not refused"));
        }
        // 保存済みのコードと重複しても、条件の不成立が先（`THRT-25`）。
        if scene_reissue(store, &current, at, n, 0).await? != Err(REFUSED) {
            return Err(format!("{stage}: duplicate seen before the condition"));
        }
        if !scene_unchanged(store, n).await? {
            return Err(format!("{stage}: refusal changed codes"));
        }
        if read().await? != before {
            return Err(format!("{stage}: refusal wrote records"));
        }
    }
    if let Some(at) = scene.accepted_at {
        if scene_reissue(store, &current, at, n, 1).await? != Ok(()) {
            return Err(format!("{stage}: not ok before the deadline"));
        }
        if !whole_set(store, TAG_COND_IDLE, n, 0, 1, CODES, true).await? {
            return Err(format!("{stage}: success without a write"));
        }
    }
    Ok(())
}

fn acting_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryCodeStore + SessionStore + SessionValueHashSource + RecoveryCodeRecordReadBack,
{
    Box::pin(async move {
        // 別の本人の組は、拒否でも成立でも変わらない。
        const BYSTANDER: u8 = 0x80;
        let other = login(store, TAG_COND_IDLE, BYSTANDER, 0, 2, EXPIRES).await?;
        if scene_reissue(store, &other, NOW, BYSTANDER, 0).await? != Ok(()) {
            return Err("setup bystander reissue not ok".to_owned());
        }
        for scene in idle_scenes() {
            scene_run(store, &scene).await?;
            if !scene_unchanged(store, BYSTANDER).await? {
                return Err(format!("{}: another principal changed", scene.name));
            }
        }
        Ok(())
    })
}
