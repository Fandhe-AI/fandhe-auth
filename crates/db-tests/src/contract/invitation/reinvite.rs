//! 管理者の再招待の発行と、発行した本人の失格の後の消費の契約ケース（`LIFE-40`・`SESS-38`。`TASK-263`）。
//!
//! 発行は条件・発行者・対象・値の重複を書き込みと同じ操作で確かめ、拒否では何も変えない。発行者が停止・削除・降格・
//! 役割なしになった後の再招待は、元へ戻しても使えない（`D-2026-12-31-3` の (3)(l)）。
//! 見ないもの: 同じ対象の旧い再招待の失効（#2312）、台帳の再適用と再招待、口を正しい位置に挟まない実装、
//! 期限の和を表せない時刻の行（入力の型が作れない）、消費の時点で発行者の状態・役割を見ない実装（失格の時点の
//! 失効が正しければ、この表は落とさない）、発行者の状態が読めないときの `Unknown`、同じ対象への同時の発行で使える
//! 再招待が 1 件以下であること（#8334）、停止中の対象への発行の拒否がその対象の旧い再招待を変えないこと。
//! 参照実装・偽の実装の合格は、組込み先の合格にも行の確定にも数えない（`ACPT-7`）。
//! 失敗の理由は段の名前だけで、ID・再招待の値を出さない（`SECR-23`）。

use super::issue::{
    CREATED, InvitationIssueReadBack, IssuerSession, NOW, SESSION_EXPIRES, insert, login_until,
    prepare_admin, principal, random_hex, refused, secret,
};
use super::issuer::{InvitationIssuerChange, IssuerChange};
use super::{
    InvitationContactSeed, InvitationReadBack, ONE, REINVITED, create_principal, effects_of,
    rejected_with,
};
use crate::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use crate::contract::acting_idle::{acting_in_scene, idle_scenes};
use crate::contract::principal::profile::PrincipalProfileReadBack;
use crate::contract::save_retrying;
use crate::contract::session::{
    SessionRecoveryScopeSeed, SessionValueHashSource, seed_recovery_scope,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId, InvitationStore,
    PresentedReinvitation, PresentedSession, PrincipalId, Recorded, ReinvitationIssuance,
    ReinvitationRedemption, Rejection, SessionId, SessionRevocation, SessionStore, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 本人を作る準備のケースの番号（親の表の番号と重ねない）。
const TARGETS: u8 = 0xC0;
/// credential の番号の先頭の印。
const CREDENTIAL_TAG: u8 = 0xBF;
/// 発行の時刻からの再招待の期限（`LIFE-17`）。
const TTL_MS: i64 = 24 * 60 * 60 * 1_000;
/// 発行者の無い再招待の期限。
const SEEDED_EXPIRES: i64 = 1_000_000;
const MADE: ChangeKind = ChangeKind::AdministratorReinvitationIssuance;

/// 再招待の観測専用の読み返し（仮称）。既定の実装は置かない（`HOST-23`）。
pub trait ReinvitationIssueReadBack: Send + Sync {
    /// 指定した値の再招待の行の件数。消費済み・失効済みの行も数える。
    fn count_reinvitation_rows(
        &self,
        reinvitation: &PresentedReinvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 試験専用の、記録の書き込みで失敗させる再招待の発行（仮称）。既定の実装は置かない（`HOST-23`）。
pub trait ReinvitationInterruptedIssue: Send + Sync {
    /// 契約の操作と同じ原子的な単位で行を書き、記録の書き込みで失敗させる。成功を返さない。
    fn issue_reinvitation_interrupted(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の、発行と消費の途中に操作を割り込ませる口（仮称）。既定の実装は置かない（`HOST-23`）。
///
/// 割り込ませ方は [`crate::contract::acting_change`] の doc に従う。ただし発行への発行者の停止・削除・降格・役割なしは、
/// 変化が発行より後に並ぶ保存先が `change_committed_first = false` を返してよい。表は、発行が成功して 1 行と記録が残り、
/// その行が失格の間も元へ戻した後も使えないことを見る。
/// 申告の順は、割り込ませる操作の中で変化の確定の直後に行を読んで確かめる。ほかの割り込みと消費では `false` は不合格。
/// `false` を返してよいのは、発行者の変化を発行より先に確定させられない保存先だけ。確認でロックを取る保存先は、
/// 変化を先に始めて `true` の順を作る。発行を終えてから変化を走らせただけの口は、この表では見分けられない。
/// 渡す操作は 1 回しか進められない。変化の側を負かす保存先は、`change_issuer` の中で呼び直して確定させる。
pub trait ReinvitationInterleaved: Send + Sync {
    /// 発行を呼び、確認の後・書き込みの確定の前に `change` を確定させる。
    fn issue_reinvitation_with_interleaved_change<'a>(
        &'a self,
        issuance: Recorded<ReinvitationIssuance>,
        change: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send;

    /// 消費を呼び、確認の後・確定の前に `change` を確定させる。
    fn redeem_reinvitation_with_interleaved_change<'a>(
        &'a self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
        change: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<PrincipalId>, StoreError>> + Send;
}

/// 試験の準備専用の、発行した本人の無い再招待の保存（仮称）。既定の実装は置かない（`HOST-23`）。
pub trait ReinvitationWithoutIssuerSeed: Send + Sync {
    /// 未消費の再招待を、`principal` に結び付けて発行者なしで 1 件保存する。
    fn seed_reinvitation_without_issuer(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 管理者の再招待の発行と、発行者の失格の後の消費のケース表（ID は仮称）。
pub fn reinvite_cases<
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + PrincipalProfileReadBack
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + ReinvitationIssueReadBack
        + ReinvitationInterruptedIssue
        + ReinvitationInterleaved
        + ReinvitationWithoutIssuerSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-40/reinvite-issue-then-redeem",
            run: issue_then_redeem::<S>,
        },
        Case {
            id: "SESS-38/reinvite-issue-condition",
            run: condition_refused::<S>,
        },
        Case {
            id: "SESS-19/reinvite-issue-acting-idle",
            run: acting_idle::<S>,
        },
        Case {
            id: "THRT-25/reinvite-issue-target",
            run: target_refused::<S>,
        },
        Case {
            id: "LIFE-40/reinvite-issue-operator-disqualified",
            run: operator_disqualified::<S>,
        },
        Case {
            id: "AUDB-15/reinvite-issue-no-overwrite",
            run: no_overwrite::<S>,
        },
        Case {
            id: "HOST-12/reinvite-issue-bad-kinds",
            run: bad_kinds::<S>,
        },
        Case {
            id: "AUDB-2/reinvite-issue-injection",
            run: interrupted::<S>,
        },
        Case {
            id: "LIFE-40/reinvite-redeem-issuer-disqualified",
            run: redeem_disqualified::<S>,
        },
        Case {
            id: "LIFE-40/reinvite-redeem-without-issuer",
            run: redeem_without_issuer::<S>,
        },
        Case {
            id: "SESS-38/reinvite-issue-interleaved",
            run: interleaved_issue::<S>,
        },
        Case {
            id: "LIFE-40/reinvite-redeem-interleaved",
            run: interleaved_redeem::<S>,
        },
    ]
}

/// 失格にする変化と、戻す変化（削除は戻さない）。
const DISQUALIFICATIONS: [(IssuerChange, Option<IssuerChange>); 4] = [
    (IssuerChange::Suspend, Some(IssuerChange::Resume)),
    (IssuerChange::Delete, None),
    (IssuerChange::Demote, Some(IssuerChange::Promote)),
    (IssuerChange::RemoveRole, Some(IssuerChange::Promote)),
];

fn presented(value: &SecretString) -> Result<PresentedReinvitation, String> {
    PresentedReinvitation::new(value.clone()).ok_or_else(|| "reinvitation".to_owned())
}

fn credential(case: u8, n: u8) -> Result<CredentialId, String> {
    CredentialId::new(vec![CREDENTIAL_TAG, case, n]).ok_or_else(|| "credential".to_owned())
}

fn issuance(
    session: &SessionId,
    who: &PrincipalId,
    at_ms: i64,
    target: &PrincipalId,
    value: &SecretString,
) -> Result<ReinvitationIssuance, String> {
    let acting = ActingSessionCondition::new(
        AuthenticatedSession::new(session.clone(), who.clone()),
        at_ms,
    );
    ReinvitationIssuance::new(acting, target.clone(), presented(value)?)
        .ok_or_else(|| "issuance".to_owned())
}

/// `admin` が `target` へ `value` の再招待を発行する。外側の `Err` は準備の失敗。
async fn issue<S: InvitationStore>(
    store: &S,
    admin: &IssuerSession,
    target: &PrincipalId,
    value: &SecretString,
) -> Result<Result<(), StoreError>, String> {
    let one = issuance(&admin.id, &admin.who, NOW, target, value)?;
    Ok(store.issue_reinvitation(Recorded::new(one, MADE)).await)
}

/// 準備の発行。成立しなければ不合格。
async fn issued<S: InvitationStore>(
    store: &S,
    admin: &IssuerSession,
    target: &PrincipalId,
    stage: &str,
) -> Result<SecretString, String> {
    let value = secret();
    match issue(store, admin, target, &value).await? {
        Ok(()) => Ok(value),
        Err(_) => Err(format!("{stage}: issue not ok")),
    }
}

fn redemption(
    value: &SecretString,
    credential: CredentialId,
) -> Result<Recorded<ReinvitationRedemption>, String> {
    Ok(Recorded::new(
        ReinvitationRedemption::new(presented(value)?, credential),
        ChangeKind::Link,
    ))
}

async fn redeem<S: InvitationStore>(
    store: &S,
    value: &SecretString,
    case: u8,
    n: u8,
    now_ms: i64,
) -> Result<Result<PrincipalId, StoreError>, String> {
    let one = redemption(value, credential(case, n)?)?;
    Ok(store.redeem_reinvitation(one, now_ms).await)
}

/// 消費が成立し、対象の ID が返る。
async fn redeemable<S: InvitationStore>(
    store: &S,
    value: &SecretString,
    case: u8,
    n: u8,
    target: &PrincipalId,
    stage: &str,
) -> Result<(), String> {
    match redeem(store, value, case, n, NOW).await? {
        Ok(got) if got == *target => Ok(()),
        _ => Err(format!("{stage}: not redeemed for the target")),
    }
}

async fn counts<S: InvitationIssueReadBack + ReinvitationIssueReadBack>(
    store: &S,
    who: &PrincipalId,
    value: &SecretString,
) -> Result<(usize, usize), String> {
    let records = store
        .count_issuer_records(who)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    let rows = store
        .count_reinvitation_rows(&presented(value)?)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    Ok((records, rows))
}

async fn target_unchanged<S: InvitationReadBack>(
    store: &S,
    target: &PrincipalId,
    stage: &str,
) -> Result<(), String> {
    if effects_of(store, target).await? != ONE {
        return Err(format!("{stage}: target rows changed"));
    }
    Ok(())
}

async fn change<S: InvitationIssuerChange>(
    store: &S,
    who: &PrincipalId,
    to: IssuerChange,
    stage: &str,
) -> Result<(), String> {
    store
        .change_issuer(who, to)
        .await
        .map_err(|_| format!("{stage}: setup: change failed"))
}

async fn made_records<S: PrincipalProfileReadBack>(
    store: &S,
    who: &PrincipalId,
) -> Result<usize, String> {
    let rows = store
        .principal_profile(who)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    Ok(rows.records.iter().filter(|k| **k == MADE).count())
}

fn issue_then_redeem<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + PrincipalProfileReadBack
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack,
{
    Box::pin(async move {
        let case = TARGETS;
        let admin = prepare_admin(store, principal(80, 1)?).await?;
        let target = create_principal(store, case, 0, 0).await?;
        let value = secret();
        let before = counts(store, &admin.who, &value).await?;
        let made = made_records(store, &admin.who).await?;
        if issue(store, &admin, &target, &value).await? != Ok(()) {
            return Err("issue: not ok".to_owned());
        }
        if counts(store, &admin.who, &value).await? != (before.0 + 1, 1)
            || made_records(store, &admin.who).await? != made + 1
        {
            return Err("issue: row or record".to_owned());
        }
        redeemable(store, &value, case, 1, &target, "redeem").await?;
        if effects_of(store, &target).await? != REINVITED {
            return Err("redeem: target rows".to_owned());
        }
        if redeem(store, &value, case, 2, NOW).await? != refused_id(Rejection::AlreadyConsumed) {
            return Err("replay: not refused".to_owned());
        }
        // 期限の境界。同じ対象への再発行は旧い分を失効させるので、対象を分ける。
        let early = create_principal(store, case, 1, 0).await?;
        let value = issued(store, &admin, &early, "before expiry").await?;
        if redeem(store, &value, case, 3, NOW + TTL_MS - 1).await? != Ok(early) {
            return Err("before expiry: refused".to_owned());
        }
        let late = create_principal(store, case, 2, 0).await?;
        let value = issued(store, &admin, &late, "at expiry").await?;
        if !rejected_with(
            &redeem(store, &value, case, 4, NOW + TTL_MS).await?,
            Rejection::Expired,
        ) {
            return Err("at expiry: not expired".to_owned());
        }
        target_unchanged(store, &late, "at expiry").await
    })
}

fn refused_id(kind: Rejection) -> Result<PrincipalId, StoreError> {
    Err(StoreError::Rejected(kind))
}

fn condition_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + ReinvitationIssueReadBack,
{
    Box::pin(async move {
        let case = TARGETS + 1;
        let valid = prepare_admin(store, principal(81, 1)?).await?;
        let other = prepare_admin(store, principal(81, 2)?).await?.who;
        let target = create_principal(store, case, 0, 0).await?;
        let prior = issued(store, &valid, &target, "prior").await?;

        // 各本人は別の有効なセッションも持つ（本人と ID を別々に見る実装を落とす）。
        let revoked = prepare_admin(store, principal(81, 3)?).await?;
        prepare_admin(store, revoked.who.clone()).await?;
        store
            .revoke_session(Recorded::new(
                SessionRevocation::new(revoked.id.clone(), CREATED),
                ChangeKind::Revocation,
            ))
            .await
            .map_err(|_| "setup: revoke not ok".to_owned())?;
        // 絶対期限が発行の時刻と同じ行は、期限切れ。
        let expired = login_until(store, principal(81, 4)?, NOW).await?;
        prepare_admin(store, expired.who.clone()).await?;
        let recovery = insert(store, principal(81, 5)?, SESSION_EXPIRES).await?;
        prepare_admin(store, recovery.who.clone()).await?;
        seed_recovery_scope(store, &recovery.id, CREATED).await?;
        let unscoped = insert(store, principal(81, 6)?, SESSION_EXPIRES).await?;
        prepare_admin(store, unscoped.who.clone()).await?;
        let unknown = SessionId::new(random_hex()).ok_or("session")?;

        let cases = [
            ("revoked", &revoked.id, &revoked.who),
            ("expired", &expired.id, &expired.who),
            ("recovery scope", &recovery.id, &recovery.who),
            ("no scope", &unscoped.id, &unscoped.who),
            ("other principal", &valid.id, &other),
            ("unknown session", &unknown, &valid.who),
        ];
        for (stage, id, who) in cases {
            let value = secret();
            let before = counts(store, who, &value).await?;
            let one = issuance(id, who, NOW, &target, &value)?;
            let got = store.issue_reinvitation(Recorded::new(one, MADE)).await;
            if got != refused(Rejection::AlreadyConsumed) {
                return Err(format!("{stage}: not refused uniformly"));
            }
            if counts(store, who, &value).await? != (before.0, 0) {
                return Err(format!("{stage}: something changed"));
            }
        }
        target_unchanged(store, &target, "condition").await?;
        redeemable(store, &prior, case, 1, &target, "prior").await
    })
}

fn acting_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack,
{
    Box::pin(async move {
        let case = TARGETS + 2;
        // 期限の和を表せない場面は、入力の型が作れないので除く。
        for scene in idle_scenes()
            .into_iter()
            .filter(|s| s.accepted_at.is_some())
        {
            let stage = scene.name;
            let who = principal(82, scene.n)?;
            store
                .seed_issuer(&who)
                .await
                .map_err(|_| "setup: seed issuer".to_owned())?;
            let session = PresentedSession::new(secret()).ok_or("presented")?;
            let lineage = random_hex().into_bytes();
            let current = acting_in_scene(store, &session, lineage, who.clone(), &scene).await?;
            let target = create_principal(store, case, scene.n, 0).await?;
            let value = secret();
            let before = counts(store, &who, &value).await?;
            for at in scene.refused_at {
                let one = issuance(current.session(), &who, at, &target, &value)?;
                if store.issue_reinvitation(Recorded::new(one, MADE)).await
                    != refused(Rejection::AlreadyConsumed)
                {
                    return Err(format!("{stage}: not refused"));
                }
            }
            if counts(store, &who, &value).await? != (before.0, 0) {
                return Err(format!("{stage}: something changed"));
            }
            let Some(at) = scene.accepted_at else {
                continue;
            };
            let one = issuance(current.session(), &who, at, &target, &value)?;
            if store.issue_reinvitation(Recorded::new(one, MADE)).await != Ok(()) {
                return Err(format!("{stage}: control: not ok"));
            }
        }
        Ok(())
    })
}

fn target_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack,
{
    Box::pin(async move {
        let case = TARGETS + 3;
        let admin = prepare_admin(store, principal(83, 1)?).await?;
        let absent = principal(83, 2)?;
        let suspended = create_principal(store, case, 0, 0).await?;
        let deleted = create_principal(store, case, 1, 0).await?;
        change(store, &suspended, IssuerChange::Suspend, "suspend").await?;
        change(store, &deleted, IssuerChange::Delete, "delete").await?;
        for (stage, target) in [
            ("absent", &absent),
            ("suspended", &suspended),
            ("deleted", &deleted),
        ] {
            let value = secret();
            let before = counts(store, &admin.who, &value).await?;
            if issue(store, &admin, target, &value).await? != refused(Rejection::AlreadyConsumed) {
                return Err(format!("{stage}: not refused uniformly"));
            }
            if counts(store, &admin.who, &value).await? != (before.0, 0) {
                return Err(format!("{stage}: something changed"));
            }
        }
        change(store, &suspended, IssuerChange::Resume, "resume").await?;
        issued(store, &admin, &suspended, "after resume").await?;
        Ok(())
    })
}

fn operator_disqualified<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack,
{
    Box::pin(async move {
        let case = TARGETS + 4;
        let other = prepare_admin(store, principal(84, 1)?).await?;
        for (n, (to, _)) in (0u8..).zip(DISQUALIFICATIONS) {
            let stage = format!("{to:?}");
            let admin = prepare_admin(store, principal(84, 10 + n)?).await?;
            let target = create_principal(store, case, n, 0).await?;
            let prior = issued(store, &other, &target, &stage).await?;
            change(store, &admin.who, to, &stage).await?;
            let value = secret();
            let before = counts(store, &admin.who, &value).await?;
            if issue(store, &admin, &target, &value).await? != refused(Rejection::AlreadyConsumed) {
                return Err(format!("{stage}: not refused uniformly"));
            }
            if counts(store, &admin.who, &value).await? != (before.0, 0) {
                return Err(format!("{stage}: something changed"));
            }
            redeemable(store, &prior, case, n, &target, &stage).await?;
        }
        Ok(())
    })
}

fn no_overwrite<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack,
{
    Box::pin(async move {
        let case = TARGETS + 5;
        let admin = prepare_admin(store, principal(85, 1)?).await?;
        let first = create_principal(store, case, 0, 0).await?;
        let second = create_principal(store, case, 1, 0).await?;
        let value = issued(store, &admin, &first, "first").await?;
        // 別の対象の旧い再招待。値の重複の拒否で失効しないことを末尾で見る。
        let older = issued(store, &admin, &second, "older").await?;
        let before = counts(store, &admin.who, &value).await?;
        for (stage, target) in [("other target", &second), ("same target", &first)] {
            if issue(store, &admin, target, &value).await? != refused(Rejection::AlreadyRegistered)
            {
                return Err(format!("{stage}: not already_registered"));
            }
            if counts(store, &admin.who, &value).await? != before {
                return Err(format!("{stage}: something changed"));
            }
        }
        redeemable(store, &value, case, 1, &first, "original").await?;
        redeemable(store, &older, case, 2, &second, "older").await
    })
}

fn bad_kinds<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack,
{
    Box::pin(async move {
        let case = TARGETS + 6;
        let admin = prepare_admin(store, principal(86, 1)?).await?;
        let target = create_principal(store, case, 0, 0).await?;
        let prior = issued(store, &admin, &target, "prior").await?;
        let cases: [(&str, ChangeKind, Option<ChangeKind>); 4] = [
            ("plain issuance", ChangeKind::Issuance, None),
            (
                "invitation issuance",
                ChangeKind::AdministratorInvitationIssuance,
                None,
            ),
            ("extra kind", MADE, Some(ChangeKind::Issuance)),
            ("duplicate kind", MADE, Some(MADE)),
        ];
        for (stage, first, extra) in cases {
            let value = secret();
            let before = counts(store, &admin.who, &value).await?;
            let mut one = Recorded::new(
                issuance(&admin.id, &admin.who, NOW, &target, &value)?,
                first,
            );
            if let Some(extra) = extra {
                one = one.with_kind(extra);
            }
            if store.issue_reinvitation(one).await != Err(StoreError::Unknown) {
                return Err(format!("{stage}: not unknown"));
            }
            if counts(store, &admin.who, &value).await? != (before.0, 0) {
                return Err(format!("{stage}: something changed"));
            }
        }
        redeemable(store, &prior, case, 1, &target, "prior").await
    })
}

fn interrupted<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack
        + ReinvitationInterruptedIssue,
{
    Box::pin(async move {
        let case = TARGETS + 7;
        let admin = prepare_admin(store, principal(87, 1)?).await?;
        let target = create_principal(store, case, 0, 0).await?;
        let prior = issued(store, &admin, &target, "prior").await?;
        let value = secret();
        let before = counts(store, &admin.who, &value).await?;
        let one = issuance(&admin.id, &admin.who, NOW, &target, &value)?;
        if store
            .issue_reinvitation_interrupted(Recorded::new(one, MADE))
            .await
            .is_ok()
        {
            return Err("interrupted: ok".to_owned());
        }
        if counts(store, &admin.who, &value).await? != (before.0, 0) {
            return Err("interrupted: something remains".to_owned());
        }
        redeemable(store, &prior, case, 1, &target, "prior").await
    })
}

fn redeem_disqualified<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack,
{
    Box::pin(async move {
        let case = TARGETS + 8;
        let other = prepare_admin(store, principal(88, 1)?).await?;
        for (n, (to, restore)) in (0u8..).zip(DISQUALIFICATIONS) {
            let stage = format!("{to:?}");
            let admin = prepare_admin(store, principal(88, 10 + n)?).await?;
            let shown = create_principal(store, case, 3 * n, 0).await?;
            let unshown = create_principal(store, case, 3 * n + 1, 0).await?;
            let bystander = create_principal(store, case, 3 * n + 2, 0).await?;
            let value = issued(store, &admin, &shown, &stage).await?;
            // 失格の間に一度も提示しない再招待。消費の時点の状態だけを見る実装はここで落ちる。
            let untouched = issued(store, &admin, &unshown, &stage).await?;
            let others = issued(store, &other, &bystander, &stage).await?;
            change(store, &admin.who, to, &stage).await?;
            // 使えなくした再招待は、期限を過ぎても期限切れにしない。
            for now_ms in [NOW, NOW + TTL_MS] {
                if redeem(store, &value, case, 4 * n, now_ms).await?
                    != refused_id(Rejection::AlreadyConsumed)
                {
                    return Err(format!("{stage}: not refused uniformly"));
                }
            }
            target_unchanged(store, &shown, &stage).await?;
            redeemable(store, &others, case, 4 * n + 1, &bystander, &stage).await?;
            let Some(restore) = restore else {
                continue;
            };
            change(store, &admin.who, restore, &stage).await?;
            for (old, target) in [(&value, &shown), (&untouched, &unshown)] {
                if redeem(store, old, case, 4 * n + 2, NOW).await?
                    != refused_id(Rejection::AlreadyConsumed)
                {
                    return Err(format!("{stage}: redeemed after restore"));
                }
                target_unchanged(store, target, &stage).await?;
            }
            let fresh = issued(store, &admin, &shown, &stage).await?;
            redeemable(store, &fresh, case, 4 * n + 3, &shown, &stage).await?;
        }
        Ok(())
    })
}

fn redeem_without_issuer<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore + InvitationContactSeed + InvitationReadBack + ReinvitationWithoutIssuerSeed,
{
    Box::pin(async move {
        let case = TARGETS + 9;
        let target = create_principal(store, case, 0, 0).await?;
        let value = secret();
        store
            .seed_reinvitation_without_issuer(&presented(&value)?, &target, SEEDED_EXPIRES)
            .await
            .map_err(|_| "setup: seed failed".to_owned())?;
        if redeem(store, &value, case, 1, NOW).await? != refused_id(Rejection::AlreadyConsumed) {
            return Err("without issuer: not refused".to_owned());
        }
        // 拒否は行を変えないので、期限を過ぎれば期限切れになる。
        if redeem(store, &value, case, 1, SEEDED_EXPIRES).await? != refused_id(Rejection::Expired) {
            return Err("without issuer: not expired".to_owned());
        }
        target_unchanged(store, &target, "without issuer").await
    })
}

/// 割り込ませる変化。
#[derive(Clone, Copy, Debug)]
enum Cut {
    Session,
    Issuer(IssuerChange),
    Target(IssuerChange),
}

fn interleaved_issue<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationIssueReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationIssueReadBack
        + ReinvitationInterleaved,
{
    Box::pin(async move {
        use IssuerChange::{Delete, Demote, RemoveRole, Suspend};
        let case = TARGETS + 10;
        let cuts = [
            Cut::Session,
            Cut::Issuer(Suspend),
            Cut::Issuer(Delete),
            Cut::Issuer(Demote),
            Cut::Issuer(RemoveRole),
            Cut::Target(Suspend),
            Cut::Target(Delete),
        ];
        for (n, cut) in (0u8..).zip(cuts) {
            let stage = format!("interleaved {cut:?}");
            let admin = prepare_admin(store, principal(90, n)?).await?;
            let target = create_principal(store, case, n, 0).await?;
            let value = secret();
            let before = counts(store, &admin.who, &value).await?;
            // 口が待つまで変化が始まらない形にする（呼んだ時点で効果が出る実装でも順が崩れない）。
            let (admin_ref, target_ref) = (&admin, &target);
            let shown = presented(&value)?;
            // 変化の確定の直後の行数。順の自己申告を表の側で確かめる。
            let rows_at_change = AtomicUsize::new(usize::MAX);
            let (shown_ref, observed) = (&shown, &rows_at_change);
            let operation: InterleavedOperation<'_> = Box::pin(async move {
                let changed = match cut {
                    Cut::Session => {
                        let revocation = SessionRevocation::new(admin_ref.id.clone(), CREATED);
                        store
                            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                            .await
                    }
                    Cut::Issuer(to) => store.change_issuer(&admin_ref.who, to).await,
                    Cut::Target(to) => store.change_issuer(target_ref, to).await,
                };
                changed?;
                let rows = store.count_reinvitation_rows(shown_ref).await?;
                observed.store(rows, Ordering::SeqCst);
                Ok(())
            });
            let one = issuance(&admin.id, &admin.who, NOW, &target, &value)?;
            let got = store
                .issue_reinvitation_with_interleaved_change(Recorded::new(one, MADE), operation)
                .await
                .map_err(|_| format!("{stage}: setup: interleave failed"))?;
            if !got.change_committed_first {
                // 発行が先に並んだ形。書いた再招待は、失格の間も元へ戻した後も使えない。
                let Cut::Issuer(to) = cut else {
                    return Err(format!("{stage}: injection not effective"));
                };
                // 発行が先なら、変化が確定した時点で行がある。無ければ、申告の順が違うか変化が走っていない。
                if rows_at_change.load(Ordering::SeqCst) != 1 {
                    return Err(format!(
                        "{stage}: issue first: not written before the change"
                    ));
                }
                if got.outcome != Ok(())
                    || counts(store, &admin.who, &value).await? != (before.0 + 1, 1)
                {
                    return Err(format!("{stage}: issue first: not issued"));
                }
                let restore = DISQUALIFICATIONS
                    .iter()
                    .find(|(d, _)| *d == to)
                    .and_then(|(_, r)| *r);
                for back in std::iter::once(None).chain(restore.map(Some)) {
                    if let Some(back) = back {
                        change(store, &admin.who, back, &stage).await?;
                    }
                    if redeem(store, &value, case, n, NOW).await?
                        != refused_id(Rejection::AlreadyConsumed)
                    {
                        return Err(format!("{stage}: usable after the later change"));
                    }
                }
                // 対照。元へ戻した後の新しい発行は使える（削除は戻せない）。
                if restore.is_some() {
                    let fresh = issued(store, &admin, &target, &stage).await?;
                    redeemable(store, &fresh, case, 100 + n, &target, &stage).await?;
                }
                continue;
            }
            if counts(store, &admin.who, &value).await? != (before.0, 0) {
                return Err(format!("{stage}: written after the change"));
            }
            let mut outcome = got.outcome;
            if outcome == Err(StoreError::Retryable) {
                // 何も反映しない直列化の失敗。同じ条件の普通の発行を上限つきで呼び直す。
                outcome = save_retrying(|| {
                    let (admin, target, value) = (&admin, &target, &value);
                    async move {
                        issue(store, admin, target, value)
                            .await
                            .unwrap_or(Err(StoreError::Unknown))
                    }
                })
                .await;
                if counts(store, &admin.who, &value).await? != (before.0, 0) {
                    return Err(format!("{stage}: retry: written"));
                }
            }
            if outcome != refused(Rejection::AlreadyConsumed) {
                return Err(format!("{stage}: not refused"));
            }
        }
        Ok(())
    })
}

fn interleaved_redeem<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationContactSeed
        + InvitationReadBack
        + InvitationIssuerChange
        + SessionStore
        + SessionValueHashSource
        + ReinvitationInterleaved,
{
    Box::pin(async move {
        let case = TARGETS + 11;
        for (n, (to, _)) in (0u8..).zip(DISQUALIFICATIONS) {
            let stage = format!("interleaved {to:?}");
            let admin = prepare_admin(store, principal(91, n)?).await?;
            let target = create_principal(store, case, n, 0).await?;
            let value = issued(store, &admin, &target, &stage).await?;
            let who = &admin.who;
            let operation: InterleavedOperation<'_> =
                Box::pin(async move { store.change_issuer(who, to).await });
            let one = redemption(&value, credential(case, n)?)?;
            let got = store
                .redeem_reinvitation_with_interleaved_change(one, NOW, operation)
                .await
                .map_err(|_| format!("{stage}: setup: interleave failed"))?;
            if !got.change_committed_first {
                return Err(format!("{stage}: injection not effective"));
            }
            target_unchanged(store, &target, &stage).await?;
            let mut outcome = got.outcome.map(drop);
            if outcome == Err(StoreError::Retryable) {
                outcome = save_retrying(|| {
                    let value = &value;
                    async move {
                        redeem(store, value, case, n, NOW)
                            .await
                            .unwrap_or(Err(StoreError::Unknown))
                            .map(drop)
                    }
                })
                .await;
                target_unchanged(store, &target, &stage).await?;
            }
            if outcome != refused(Rejection::AlreadyConsumed) {
                return Err(format!("{stage}: not refused"));
            }
        }
        Ok(())
    })
}
