//! セッションのある本人の credential の追加の契約テストの本体（TASK-236。SESS-38・AUDB-2）。
//!
//! 有効の条件は [`ActingSessionCondition`] の定義に従う。条件を作った後に失効させる形・値を入れ替える形を含め、
//! 拒否が一様で credential も登録状態も変えないことを、戻り値と一覧・登録状態の読み取りで確かめる。
//! 追加できるのは登録済みの本人だけで、成功側は最初の登録の経路（`register_credential`）で登録済みにした本人で行う
//! （`IDLK-17`・`IDLK-21`。この条件は、厳しくする向きの利用者の決定。2026-12-27。#7990）。
//! 確認の後に失効・値の入れ替えを挟むケースは、口（[`CredentialInterleavedAddition`]）で確認と書き込みを分けた実装を
//! 落とす（`AUDB-2`）。残る限界: 口を正しい位置に挟まない実装（契約の操作を呼ばずに拒否を返す形を含む）は検知しない。
//! `SessionId` が入れ替えで変わらない実装の分割は、値の入れ替えのケースでは検知しない（失効のケースが見る）。
//! 複数接続・複数プロセスの並行（`AUDB-15`）の代わりではなく、実装の試験が持つ。
//! 失敗の理由は段の名前だけで、提示値・セッション ID・本人・credential ID を出さない（SECR-23〜27）。
//! 名前は仮称で人の確認待ち。合格は組込み先の合格にも `SESS-38` の確定にも数えない（ACPT-7）。

use crate::contract::acting_change::{
    InterleavedOperation, InterleavedOutcome, expect_not_accepted,
};
use crate::contract::acting_idle::{acting_in_scene, idle_scenes};
use crate::contract::enrollment::EnrollmentSeed;
use crate::contract::save_retrying;
use crate::contract::session::{
    SessionRecoveryScopeSeed, SessionValueHashSource, assign_standard_scope, presented,
    seed_recovery_scope,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialAddition,
    CredentialEnrollment, CredentialId, CredentialStore, EnrollmentStore, NewCredential,
    PresentedSession, PrincipalId, Recorded, Rejection, SessionId, SessionLineageId, SessionRecord,
    SessionRenewal, SessionRevocation, SessionStore, StoreError,
};
use std::future::Future;

/// passkey の削除の条件の表。この module の補助関数を非公開のまま使うので子に置く。
pub mod delete_condition;

// 時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = 1_000;
const AT: i64 = 6_000;
/// 値の入れ替えの時刻。作成より後で、追加の時刻より前。
const ROTATED: i64 = 2_000;
/// 期限切れにする行の絶対期限。追加の時刻をここに置く。
const SHORT_EXPIRES: i64 = AT;
const EXPIRES: i64 = 3_600_000;
const TAG: u8 = 0xEB;
const P: u8 = 1;
const Q: u8 = 2;

/// 追加の途中に別の契約の操作を挟む口（試験専用。仮称・人の確認待ち）。実装の義務は
/// [`crate::contract::acting_change`]。既定の実装は置かない（HOST-23）。
pub trait CredentialInterleavedAddition: Send + Sync {
    /// `register_additional_credential` を呼び、条件の確認の後・書き込みの前に `change` を進める。
    fn register_additional_credential_with_interleaved_change<'a>(
        &'a self,
        addition: &'a CredentialAddition,
        change: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send;
}

/// セッションのある追加の契約のケース表（SESS-38）。
/// [0] 有効なセッションで登録済みの本人の追加が 1 回だけ成立する、[1] 条件を満たさないセッションは同じ拒否で何も変えない、
/// [2] 拒否は credential ID が登録済みかどうかで変わらない、
/// [3] credential ID は全ての本人をまたいで一意（AUDB-8）、
/// [4] 未登録の本人の追加は、有効なセッションでも同じ拒否で何も変えない（IDLK-17・IDLK-21）、
/// [5] 確認の後の失効を挟んでも追加しない、[6] 確認の後の値の入れ替えを挟んでも取り違えない（AUDB-2）、
/// [7] 無操作の期限が切れた操作中のセッションでは何も変えない（SESS-19。ちょうどは期限切れ）。
pub fn additional_cases<S>() -> Vec<Case<S>>
where
    S: CredentialStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + EnrollmentStore
        + EnrollmentSeed
        + CredentialInterleavedAddition,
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
        Case {
            id: "IDLK-17/not-enrolled-is-refused",
            run: not_enrolled_refused::<S>,
        },
        Case {
            id: "SESS-38/addition-interleaved-revocation",
            run: interleaved_revocation::<S>,
        },
        Case {
            id: "SESS-38/addition-interleaved-renewal",
            run: interleaved_renewal::<S>,
        },
        Case {
            id: "SESS-19/addition-acting-idle",
            run: acting_idle::<S>,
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

/// 最初の登録の経路で本人の 1 つ目の credential を保存する。
async fn register_first<S: CredentialStore>(
    store: &S,
    case: u8,
    who: u8,
) -> Result<CredentialId, String> {
    let id = CredentialId::new(vec![TAG, case, who, 0xF0]).ok_or("credential id")?;
    let new = NewCredential::new(principal(case, who)?, id.clone());
    store
        .register_credential(&new)
        .await
        .map_err(|_| "first registration not ok".to_owned())?;
    Ok(id)
}

/// 登録済みの本人を作る。戻り値は 1 つ目の credential の ID。
async fn enrolled<S: CredentialStore + EnrollmentSeed>(
    store: &S,
    case: u8,
    who: u8,
) -> Result<CredentialId, String> {
    not_enrolled(store, case, who).await?;
    register_first(store, case, who).await
}

/// 実行ごとに違う未知のセッション ID。固定の文字列をソースに置かない（SECR-26）。
fn unknown_session() -> Result<SessionId, String> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(salt);
        h.finish()
    };
    SessionId::new(format!("{:016x}{:016x}", part(1), part(2)))
        .ok_or_else(|| "session id".to_owned())
}

/// 通常のスコープのセッションを作り、値を入れ替える。戻り値は行を指さなくなった旧いセッション ID。
///
/// 限界: `rotate_session_with_notice` は旧い行を失効させるので、失効したセッションの確認とほぼ同じになる。
/// 同じ行の値を替える `renew_session_value` の形は、挟むケース（`interleaved_renewal`）が見る。
async fn rotated_out<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    n: u8,
) -> Result<SessionId, String> {
    let (old_value, old) = insert(store, case, who, n, EXPIRES).await?;
    assign_standard_scope(store, &old_value, CREATED).await?;
    let value = presented(TAG, usize::from(case), n.wrapping_add(100)).ok_or("presented")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![TAG, case, n, 1]).ok_or("lineage")?,
        principal(case, who)?,
        store.session_value_hash(&value),
        ROTATED,
        EXPIRES,
        crate::contract::SEED_IDLE_TIMEOUT,
        ROTATED,
    )
    .map_err(|e| format!("session record: {e:?}"))?;
    let record = Recorded::new(record, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    store
        .rotate_session_with_notice(&old_value, record)
        .await
        .map_err(|_| "rotate not ok".to_owned())?;
    match store.authenticate_session(&value, ROTATED).await {
        Ok(Some(_)) => Ok(old.session().clone()),
        _ => Err("rotated value not accepted".to_owned()),
    }
}

/// 通常のスコープのセッションを作り、有効なうちに認証してから失効させる。
async fn revoked_login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    n: u8,
) -> Result<AuthenticatedSession, String> {
    let found = login(store, case, who, n, EXPIRES).await?;
    let revocation = SessionRevocation::new(found.session().clone(), CREATED);
    store
        .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
        .await
        .map_err(|_| "revoke not ok".to_owned())?;
    Ok(found)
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
        crate::contract::SEED_IDLE_TIMEOUT,
        CREATED,
    )
    .map_err(|e| format!("session record: {e:?}"))?;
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
        let first = enrolled(store, 0, P).await?;
        not_enrolled(store, 0, Q).await?;
        let current = login(store, 0, P, 1, EXPIRES).await?;
        let id = credential(0, 1)?;
        if add(store, 0, P, current.session(), &id).await?.is_err() {
            return Err("valid: not added".to_owned());
        }
        expect_listed(store, 0, P, &[&first, &id], "valid").await?;
        expect_enrollment(store, 0, P, CredentialEnrollment::Enrolled, "valid").await?;
        expect_listed(store, 0, Q, &[], "other principal").await?;
        let other = CredentialEnrollment::NotEnrolled;
        expect_enrollment(store, 0, Q, other, "other principal").await?;
        let again = add(store, 0, P, current.session(), &id).await?;
        if again != Err(StoreError::Rejected(Rejection::AlreadyRegistered)) {
            return Err("duplicate: not already registered".to_owned());
        }
        expect_listed(store, 0, P, &[&first, &id], "duplicate").await
    })
}

fn invalid_session_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + EnrollmentStore
        + EnrollmentSeed,
{
    Box::pin(async move {
        let first = enrolled(store, 1, P).await?;
        not_enrolled(store, 1, Q).await?;
        let good = login(store, 1, P, 1, EXPIRES).await?;
        let revoked = revoked_login(store, 1, P, 2).await?;
        let expired = login(store, 1, P, 3, SHORT_EXPIRES).await?;
        let other = login(store, 1, Q, 4, EXPIRES).await?;
        let (_, recovery) = insert(store, 1, P, 5, EXPIRES).await?;
        seed_recovery_scope(store, recovery.session(), CREATED).await?;
        let (_, unassigned) = insert(store, 1, P, 6, EXPIRES).await?;
        let rotated = rotated_out(store, 1, P, 7).await?;
        let unknown = unknown_session()?;
        // 未登録の本人 Q 自身の、失効と期限切れのセッション。
        let q_revoked = revoked_login(store, 1, Q, 8).await?;
        let q_expired = login(store, 1, Q, 9, SHORT_EXPIRES).await?;

        let id = credential(1, 1)?;
        for (current, stage) in [
            (revoked.session(), "revoked"),
            (expired.session(), "expired"),
            (other.session(), "session of other principal"),
            (recovery.session(), "recovery scope"),
            (unassigned.session(), "without scope"),
            (&rotated, "rotated session"),
            (&unknown, "unknown session"),
        ] {
            expect_refused(add(store, 1, P, current, &id).await?, stage)?;
            expect_listed(store, 1, P, &[&first], stage).await?;
            expect_listed(store, 1, Q, &[], stage).await?;
            expect_enrollment(store, 1, P, CredentialEnrollment::Enrolled, stage).await?;
            // セッションの持ち主が Q の段でも、Q の登録状態は進まない。
            expect_enrollment(store, 1, Q, CredentialEnrollment::NotEnrolled, stage).await?;
        }
        for (current, stage) in [
            (q_revoked.session(), "not enrolled with a revoked session"),
            (q_expired.session(), "not enrolled with an expired session"),
        ] {
            expect_refused(add(store, 1, Q, current, &id).await?, stage)?;
            expect_listed(store, 1, Q, &[], stage).await?;
            expect_enrollment(store, 1, Q, CredentialEnrollment::NotEnrolled, stage).await?;
        }
        // 陽性対照: 同じ ID は、条件を満たすセッションからは追加できる。
        if add(store, 1, P, good.session(), &id).await?.is_err() {
            return Err("control: not added".to_owned());
        }
        expect_listed(store, 1, P, &[&first, &id], "control").await
    })
}

fn refusal_hides_the_id<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    Box::pin(async move {
        let first = enrolled(store, 2, P).await?;
        let good = login(store, 2, P, 1, EXPIRES).await?;
        let registered = credential(2, 1)?;
        if add(store, 2, P, good.session(), &registered)
            .await?
            .is_err()
        {
            return Err("setup: not added".to_owned());
        }
        let unknown = unknown_session()?;
        for (id, stage) in [
            (&registered, "registered id"),
            (&credential(2, 2)?, "unregistered id"),
        ] {
            expect_refused(add(store, 2, P, &unknown, id).await?, stage)?;
            expect_listed(store, 2, P, &[&first, &registered], stage).await?;
        }
        Ok(())
    })
}

fn other_principals_id_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    Box::pin(async move {
        let first_p = enrolled(store, 3, P).await?;
        let first_q = enrolled(store, 3, Q).await?;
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
        expect_listed(store, 3, Q, &[&first_q], "other principal").await?;
        expect_listed(store, 3, P, &[&first_p, &id], "owner").await
    })
}

fn not_enrolled_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    Box::pin(async move {
        not_enrolled(store, 4, P).await?;
        let taken = enrolled(store, 4, Q).await?;
        let good = login(store, 4, P, 1, EXPIRES).await?;
        let unknown = unknown_session()?;
        let revoked = revoked_login(store, 4, P, 2).await?;
        let expired = login(store, 4, P, 3, SHORT_EXPIRES).await?;
        let id = credential(4, 1)?;
        for (current, target, stage) in [
            (good.session(), &id, "not enrolled"),
            (good.session(), &taken, "not enrolled with a registered id"),
            (&unknown, &id, "not enrolled with an unknown session"),
            (
                revoked.session(),
                &id,
                "not enrolled with a revoked session",
            ),
            (
                expired.session(),
                &id,
                "not enrolled with an expired session",
            ),
        ] {
            expect_refused(add(store, 4, P, current, target).await?, stage)?;
            expect_listed(store, 4, P, &[], stage).await?;
            expect_enrollment(store, 4, P, CredentialEnrollment::NotEnrolled, stage).await?;
        }
        // 陽性対照: 同じ要求は、最初の登録の後には成立する。
        let first = register_first(store, 4, P).await?;
        if add(store, 4, P, good.session(), &id).await?.is_err() {
            return Err("control: not added".to_owned());
        }
        expect_listed(store, 4, P, &[&first, &id], "control").await
    })
}

/// 追加に `change` を挟む。注入が効かなければ不合格。
async fn add_interleaved<S: CredentialInterleavedAddition>(
    store: &S,
    current: AuthenticatedSession,
    id: &CredentialId,
    change: InterleavedOperation<'_>,
) -> Result<Result<(), StoreError>, String> {
    let addition = CredentialAddition::new(ActingSessionCondition::new(current, AT), id.clone());
    let got = store
        .register_additional_credential_with_interleaved_change(&addition, change)
        .await
        .map_err(|_| "setup: interleave failed".to_owned())?;
    if !got.change_committed_first {
        return Err("injection not effective".to_owned());
    }
    Ok(got.outcome)
}

/// 挟んだ追加が `Retryable` を返した後の、同じ条件の普通の追加。上限まで `Retryable` なら、そのまま返す。
async fn add_retrying<S: CredentialStore>(
    store: &S,
    case: u8,
    current: &SessionId,
    id: &CredentialId,
) -> Result<(), StoreError> {
    save_retrying(|| async move {
        add(store, case, P, current, id)
            .await
            .unwrap_or(Err(StoreError::Unknown))
    })
    .await
}

/// 確認と書き込みを分けた実装は、確認の後に確定した失効を見落として追加する（`AUDB-2`）。
fn interleaved_revocation<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore
        + SessionStore
        + SessionValueHashSource
        + EnrollmentStore
        + EnrollmentSeed
        + CredentialInterleavedAddition,
{
    Box::pin(async move {
        let first = enrolled(store, 5, P).await?;
        let (value, current) = insert(store, 5, P, 1, EXPIRES).await?;
        assign_standard_scope(store, &value, CREATED).await?;
        let control = login(store, 5, P, 2, EXPIRES).await?;
        let id = credential(5, 1)?;
        let revocation = SessionRevocation::new(current.session().clone(), CREATED);
        let change: InterleavedOperation<'_> = Box::pin(async move {
            store
                .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                .await
        });
        let session = current.session().clone();
        let mut got = add_interleaved(store, current, &id, change).await?;
        let stage = "interleaved revocation";
        expect_listed(store, 5, P, &[&first], stage).await?;
        expect_enrollment(store, 5, P, CredentialEnrollment::Enrolled, stage).await?;
        if got == Err(StoreError::Retryable) {
            got = add_retrying(store, 5, &session, &id).await;
            expect_listed(store, 5, P, &[&first], stage).await?;
            expect_enrollment(store, 5, P, CredentialEnrollment::Enrolled, stage).await?;
        }
        expect_refused(got, stage)?;
        expect_not_accepted(store, &value, AT, "revoked session").await?;
        if add(store, 5, P, control.session(), &id).await?.is_err() {
            return Err("control: not added".to_owned());
        }
        expect_listed(store, 5, P, &[&first, &id], "control").await
    })
}

/// 確認の後に値の入れ替えが確定しても、行を指さなくなった `SessionId` では追加しない。
/// 入れ替えをまたいで同じ行を指し続ける実装だけは成功を許す。
fn interleaved_renewal<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore
        + SessionStore
        + SessionValueHashSource
        + EnrollmentStore
        + EnrollmentSeed
        + CredentialInterleavedAddition,
{
    Box::pin(async move {
        let first = enrolled(store, 6, P).await?;
        let (value, current) = insert(store, 6, P, 1, EXPIRES).await?;
        assign_standard_scope(store, &value, CREATED).await?;
        let old_id = current.session().clone();
        let next = presented(TAG, 6, 2).ok_or("presented")?;
        let renewal = SessionRenewal::new(store.session_value_hash(&next), ROTATED);
        let id = credential(6, 1)?;
        let old = &value;
        let change: InterleavedOperation<'_> = Box::pin(async move {
            store
                .renew_session_value(old, Recorded::new(renewal, ChangeKind::Reauthentication))
                .await
        });
        let mut got = add_interleaved(store, current, &id, change).await?;
        expect_not_accepted(store, &value, AT, "renewed value").await?;
        if got == Err(StoreError::Retryable) {
            let stage = "interleaved renewal retryable";
            expect_listed(store, 6, P, &[&first], stage).await?;
            expect_enrollment(store, 6, P, CredentialEnrollment::Enrolled, stage).await?;
            got = add_retrying(store, 6, &old_id, &id).await;
        }
        if got.is_ok() {
            expect_listed(store, 6, P, &[&first, &id], "interleaved stable id").await?;
            let revocation = SessionRevocation::new(old_id, ROTATED);
            store
                .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                .await
                .map_err(|_| "stable id: revoke not ok".to_owned())?;
            return expect_not_accepted(store, &next, AT, "interleaved replaced id: added").await;
        }
        let stage = "interleaved renewal";
        expect_listed(store, 6, P, &[&first], stage).await?;
        expect_refused(got, stage)?;
        let after = match store.authenticate_session(&next, ROTATED).await {
            Ok(Some(found)) => found,
            _ => return Err("renewed value not accepted".to_owned()),
        };
        if add(store, 6, P, after.session(), &id).await?.is_err() {
            return Err("control: not added".to_owned());
        }
        expect_listed(store, 6, P, &[&first, &id], "control").await
    })
}

/// 本人の credential の件数。
async fn owned<S: CredentialStore>(store: &S, who: &PrincipalId) -> Result<usize, String> {
    let rows = store.list_credentials(who).await;
    Ok(rows.map_err(|_| "list not ok".to_owned())?.len())
}

fn acting_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentStore + EnrollmentSeed,
{
    const CASE: u8 = 0x2E;
    Box::pin(async move {
        let taken = enrolled(store, CASE, 0x80).await?;
        for scene in idle_scenes() {
            let n = scene.n;
            let stage = scene.name;
            enrolled(store, CASE, n).await?;
            let value = presented(TAG, usize::from(CASE), n).ok_or("presented")?;
            let who = principal(CASE, n)?;
            let lineage = vec![TAG, CASE, n];
            let current = acting_in_scene(store, &value, lineage, who.clone(), &scene).await?;
            let new = credential(CASE, n)?;
            let add = |at_ms| {
                let acting = ActingSessionCondition::new(current.clone(), at_ms);
                CredentialAddition::new(acting, new.clone())
            };
            let bystander = principal(CASE, 0x80)?;
            for at in scene.refused_at {
                if store.register_additional_credential(&add(at)).await
                    != Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                {
                    return Err(format!("{stage}: not refused"));
                }
                // 重複する ID でも、条件の不成立が先（`THRT-25`）。
                let acting = ActingSessionCondition::new(current.clone(), at);
                let duplicate = CredentialAddition::new(acting, taken.clone());
                if store.register_additional_credential(&duplicate).await
                    != Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                {
                    return Err(format!("{stage}: duplicate seen before the condition"));
                }
                if owned(store, &who).await? != 1 || owned(store, &bystander).await? != 1 {
                    return Err(format!("{stage}: refusal changed credentials"));
                }
            }
            if let Some(at) = scene.accepted_at {
                if store.register_additional_credential(&add(at)).await != Ok(()) {
                    return Err(format!("{stage}: not ok before the deadline"));
                }
                if owned(store, &who).await? != 2 {
                    return Err(format!("{stage}: success without a write"));
                }
            }
        }
        Ok(())
    })
}
