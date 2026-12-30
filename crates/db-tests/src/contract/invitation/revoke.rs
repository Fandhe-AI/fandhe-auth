//! 未使用の招待の取り消しと一覧の契約ケース（`HOST-11`・`HOST-12`・`HOST-14`。#8169）。
//!
//! 参照実装・偽の実装の合格は、組込み先の合格にも行の確定にも数えない（`ACPT-7`）。
//! 失敗の理由は段の名前だけで、ID・招待の値・連絡先・識別子を出さない（`SECR-23`）。
//!
//! 見ないもの: 口を正しい位置に挟まない実装は検知しない（取り消しの後に変化を起こして `revocation_committed_first` を
//! `false` にする形、契約の操作を呼ばずに拒否を返す形を含む）。

use super::InvitationReadBack;
use super::issue::{
    ATTEMPTS, CREATED, EXPIRES, InterleavedWrite, InvitationIssueReadBack, IssuerSession, NOW,
    SESSION_EXPIRES, contact, counts, effects_of, handle, insert, issuance, nothing_created,
    prepare_admin, principal, random_hex, redeem, redeemed_principal, redemption, refused, secret,
};
use super::issuer::{InvitationIssuerChange, IssuerChange, found_unused, issue_as};
use super::list_pages;
use crate::contract::acting_idle::{acting_in_scene, idle_scenes};
use crate::contract::session::{
    SessionRecoveryScopeSeed, SessionValueHashSource, seed_recovery_scope,
};
use crate::contract::{StoreFuture, join_all, save_retrying};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, InvitationHandle,
    InvitationListLimit, InvitationListPosition, InvitationRedemption, InvitationRevocation,
    InvitationStore, OpenInvitation, PresentedSession, PrincipalId, PrincipalRole, Recorded,
    Rejection, SecretString, SessionId, SessionRevocation, SessionStore, StoreError,
};
use std::future::Future;

/// 同じ招待に同時に出す、消費と取り消しそれぞれの本数。
const EACH: u8 = 32;

/// 割り込ませた側と消費・取り消しの結果（仮称）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterleavedRevocationRace {
    /// 割り込ませた側が、先に始めた側の確定より前に確定した。`false` はケースを不合格にする。
    pub injected_committed_first: bool,
    /// 消費の結果。
    pub redemption: Result<(), StoreError>,
    /// 取り消しの結果。
    pub revocation: Result<(), StoreError>,
}

/// 試験専用の、取り消しに消費・失効・失格を割り込ませる口（仮称）。既定の実装は置かない（`HOST-23`）。
///
/// どれも、確定の前の側が確認を終えた位置にもう一方を挟む。確認で行をロックする保存先では、割り込む側を先に始め、
/// もう一方が待ちに入ったことを確かめてから確定する。
pub trait InvitationInterleavedInvitationRevocation: Send + Sync {
    /// 消費の確定より前に、取り消しを確定させる。
    fn redeem_invitation_with_interleaved_invitation_revocation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        revocation: Recorded<InvitationRevocation>,
        now_ms: i64,
    ) -> impl Future<Output = Result<InterleavedRevocationRace, StoreError>> + Send;

    /// 取り消しの確定より前に、消費を確定させる。
    fn revoke_invitation_with_interleaved_redemption(
        &self,
        revocation: Recorded<InvitationRevocation>,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<InterleavedRevocationRace, StoreError>> + Send;

    /// 取り消しの確認の後・確定の前に、操作中のセッションの失効を確定させる。
    ///
    /// 確認で行をロックする保存先では、失効が待ちに入ったことを確かめてから取り消しを確定し、
    /// `revocation_committed_first` を `false` にする。戻る時点で取り消しと失効はどちらも終わっている。
    /// 準備の失敗は外側の `Err`。
    fn revoke_invitation_with_interleaved_session_revocation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send;

    /// 取り消しの確認の後・確定の前に、操作した本人の失格（`change`）を確定させる。待たせる保存先の扱いは上と同じ。
    fn revoke_invitation_with_interleaved_operator_change(
        &self,
        revocation: Recorded<InvitationRevocation>,
        operator: &PrincipalId,
        change: IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send;
}

/// 試験専用の、記録の書き込みで失敗させる取り消し（仮称）。既定の実装は置かない（`HOST-23`）。
pub trait InvitationInterruptedInvitationRevocation: Send + Sync {
    /// 契約の操作と同じ原子的な単位で招待を取り消し、記録の書き込みで失敗させる。成功を返さない。
    fn revoke_invitation_interrupted(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 取り消しと一覧のケース表。
pub fn revoke_cases<
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationInterleavedInvitationRevocation
        + InvitationInterruptedInvitationRevocation
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "HOST-11/revoke-then-redeem",
            run: revoke_then_redeem::<S>,
        },
        Case {
            id: "HOST-11/revoke-by-another-admin",
            run: by_another_admin::<S>,
        },
        Case {
            id: "HOST-11/revoke-consumed-or-unknown",
            run: consumed_or_unknown::<S>,
        },
        Case {
            id: "SESS-38/revoke-condition",
            run: condition::<S>,
        },
        Case {
            id: "SESS-19/revoke-acting-idle",
            run: acting_idle::<S>,
        },
        Case {
            id: "SESS-38/revoke-interleaved-session-revocation",
            run: interleaved_session_revocation::<S>,
        },
        Case {
            id: "HOST-11/revoke-interleaved-operator-change",
            run: interleaved_operator_change::<S>,
        },
        Case {
            id: "HOST-11/revoke-record-failure",
            run: record_failure::<S>,
        },
        Case {
            id: "HOST-12/revoke-bad-kinds",
            run: bad_kinds::<S>,
        },
        Case {
            id: "AUDB-15/revoke-or-redeem-concurrent",
            run: concurrent::<S>,
        },
        Case {
            id: "AUDB-15/revoke-or-redeem-interleaved",
            run: interleaved::<S>,
        },
        Case {
            id: "HOST-14/list-open-invitations",
            run: list::<S>,
        },
        Case {
            id: "HOST-14/list-open-invitations-pages",
            run: list_pages::pages::<S>,
        },
        Case {
            id: "HOST-14/list-open-invitations-changes",
            run: list_pages::changes::<S>,
        },
    ]
}

fn revocation(
    session: &SessionId,
    who: &PrincipalId,
    at_ms: i64,
    identifier: &InvitationHandle,
) -> InvitationRevocation {
    let acting = ActingSessionCondition::new(
        AuthenticatedSession::new(session.clone(), who.clone()),
        at_ms,
    );
    InvitationRevocation::new(acting, identifier.clone())
}

pub(super) fn recorded(
    admin: &IssuerSession,
    identifier: &InvitationHandle,
) -> Recorded<InvitationRevocation> {
    Recorded::new(
        revocation(&admin.id, &admin.who, NOW, identifier),
        ChangeKind::Revocation,
    )
}

async fn open_rows<S: InvitationStore>(
    store: &S,
    now_ms: i64,
    identifier: &InvitationHandle,
) -> Result<Vec<OpenInvitation>, String> {
    let first = InvitationListPosition::first();
    let rows = list_pages::walk(store, InvitationListLimit::MAX, first, now_ms).await?;
    Ok(rows
        .into_iter()
        .filter(|r| r.handle() == identifier)
        .collect())
}

fn revoke_then_redeem<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, principal(50, 1)?).await?;
        for (n, role) in (1u8..).zip([PrincipalRole::Member, PrincipalRole::Administrator]) {
            let (value, identifier) = issue_as(store, &admin, role).await?;
            let before = counts(store, &admin.who, &value).await?;
            if store.revoke_invitation(recorded(&admin, &identifier)).await != Ok(()) {
                return Err("revoke: not ok".to_owned());
            }
            if counts(store, &admin.who, &value).await? != (before.0 + 1, before.1) {
                return Err("revoke: not one record".to_owned());
            }
            for now_ms in [NOW, EXPIRES + 1] {
                if redeem(store, 50, n, &value, now_ms).await?
                    != refused(Rejection::AlreadyConsumed)
                {
                    return Err("revoked: not refused uniformly".to_owned());
                }
            }
            nothing_created(store, 50, n, "revoked").await?;
            if found_unused(store, &value).await? {
                return Err("revoked: still unused".to_owned());
            }
            if !open_rows(store, NOW, &identifier).await?.is_empty() {
                return Err("revoked: listed".to_owned());
            }
            if store.revoke_invitation(recorded(&admin, &identifier)).await
                != refused(Rejection::AlreadyConsumed)
            {
                return Err("revoke twice: not refused".to_owned());
            }
            if counts(store, &admin.who, &value).await? != (before.0 + 1, before.1) {
                return Err("revoke twice: something written".to_owned());
            }
        }
        Ok(())
    })
}

/// 別の有効な管理者が取り消せる。記録の対象は操作した本人。
fn by_another_admin<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let issuer = prepare_admin(store, principal(57, 1)?).await?;
        let other = prepare_admin(store, principal(57, 2)?).await?;
        let (value, identifier) = issue_as(store, &issuer, PrincipalRole::Member).await?;
        let issuer_before = counts(store, &issuer.who, &value).await?;
        let other_before = counts(store, &other.who, &value).await?;
        if store.revoke_invitation(recorded(&other, &identifier)).await != Ok(()) {
            return Err("revoke: not ok".to_owned());
        }
        if counts(store, &other.who, &value).await? != (other_before.0 + 1, other_before.1)
            || counts(store, &issuer.who, &value).await? != issuer_before
        {
            return Err("revoke: record not for the operator".to_owned());
        }
        if redeem(store, 57, 1, &value, NOW).await? != refused(Rejection::AlreadyConsumed) {
            return Err("revoked: not refused uniformly".to_owned());
        }
        nothing_created(store, 57, 1, "revoked").await
    })
}

fn consumed_or_unknown<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, principal(51, 1)?).await?;
        let (value, identifier) = issue_as(store, &admin, PrincipalRole::Member).await?;
        if redeem(store, 51, 1, &value, NOW).await? != Ok(()) {
            return Err("setup: redeem".to_owned());
        }
        let before = counts(store, &admin.who, &value).await?;
        for (stage, target) in [("consumed", identifier), ("unknown", handle()?)] {
            if store.revoke_invitation(recorded(&admin, &target)).await
                != refused(Rejection::AlreadyConsumed)
            {
                return Err(format!("{stage}: not refused uniformly"));
            }
            if counts(store, &admin.who, &value).await? != before {
                return Err(format!("{stage}: something changed"));
            }
        }
        Ok(())
    })
}

fn condition<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed,
{
    Box::pin(async move {
        let admin = prepare_admin(store, principal(52, 1)?).await?;
        let gone = prepare_admin(store, principal(52, 2)?).await?;
        let other = prepare_admin(store, principal(52, 3)?).await?.who;
        let (value, identifier) = issue_as(store, &admin, PrincipalRole::Member).await?;
        store
            .revoke_session(Recorded::new(
                SessionRevocation::new(gone.id.clone(), CREATED),
                ChangeKind::Revocation,
            ))
            .await
            .map_err(|_| "setup: revoke session".to_owned())?;
        let unknown = SessionId::new(random_hex()).ok_or("session")?;
        let scoped = prepare_admin(store, principal(52, 4)?).await?.who;
        let recovery = insert(store, scoped.clone(), SESSION_EXPIRES).await?;
        seed_recovery_scope(store, &recovery.id, CREATED).await?;
        let unscoped = insert(store, scoped, SESSION_EXPIRES).await?;
        let cases = [
            ("recovery scope", &recovery.id, &recovery.who, NOW),
            ("no scope", &unscoped.id, &unscoped.who, NOW),
            ("revoked session", &gone.id, &gone.who, NOW),
            ("expired", &admin.id, &admin.who, SESSION_EXPIRES),
            ("other principal", &admin.id, &other, NOW),
            ("unknown session", &unknown, &admin.who, NOW),
        ];
        for (stage, id, who, at_ms) in cases {
            let before = counts(store, who, &value).await?;
            let one = Recorded::new(
                revocation(id, who, at_ms, &identifier),
                ChangeKind::Revocation,
            );
            if store.revoke_invitation(one).await != refused(Rejection::AlreadyConsumed) {
                return Err(format!("{stage}: not refused uniformly"));
            }
            if counts(store, who, &value).await? != before {
                return Err(format!("{stage}: something changed"));
            }
            if open_rows(store, NOW, &identifier).await?.len() != 1 {
                return Err(format!("{stage}: invitation changed"));
            }
        }
        // 認可の後に失格した操作者。セッションは残っている。
        use IssuerChange::{Delete, Demote, RemoveRole, Suspend};
        for (n, change) in (10u8..).zip([Suspend, Delete, Demote, RemoveRole]) {
            let stage = format!("operator {change:?}");
            let lost = prepare_admin(store, principal(52, n)?).await?;
            store
                .change_issuer(&lost.who, change)
                .await
                .map_err(|_| format!("{stage}: setup"))?;
            let before = counts(store, &lost.who, &value).await?;
            if store.revoke_invitation(recorded(&lost, &identifier)).await
                != refused(Rejection::AlreadyConsumed)
            {
                return Err(format!("{stage}: not refused uniformly"));
            }
            if counts(store, &lost.who, &value).await? != before
                || open_rows(store, NOW, &identifier).await?.len() != 1
            {
                return Err(format!("{stage}: something changed"));
            }
        }
        // 陽性対照: 有効なセッションなら通る。
        if store.revoke_invitation(recorded(&admin, &identifier)).await != Ok(()) {
            return Err("control: not ok".to_owned());
        }
        Ok(())
    })
}

/// 取り消しの途中の失効・失格の結果を確かめる。
///
/// 変化が先に確定したときは何も書かない。取り消しが先に並んだとき（待たせる保存先）は、取り消しと記録が 1 件だけ残る。
async fn check_interrupted_revocation<S>(
    store: &S,
    operator: &IssuerSession,
    identifier: &InvitationHandle,
    value: &SecretString,
    records_before: usize,
    got: InterleavedWrite,
    stage: &str,
) -> Result<(), String>
where
    S: InvitationStore + InvitationIssueReadBack,
{
    let records = counts(store, &operator.who, value).await?.0;
    let open = open_rows(store, NOW, identifier).await?.len();
    if !got.revocation_committed_first && got.outcome == Ok(()) {
        return if (records, open) == (records_before + 1, 0) {
            Ok(())
        } else {
            Err(format!("{stage}: not revoked exactly once"))
        };
    }
    if (records, open) != (records_before, 1) {
        return Err(format!("{stage}: written after the change"));
    }
    let mut outcome = got.outcome;
    if outcome == Err(StoreError::Retryable) {
        // 何も反映しない直列化の失敗。普通の取り消しを上限つきで呼び直す。
        outcome = save_retrying(|| store.revoke_invitation(recorded(operator, identifier))).await;
    }
    if outcome != refused(Rejection::AlreadyConsumed) {
        return Err(format!("{stage}: not refused"));
    }
    Ok(())
}

/// 変化が効いていることを、別の招待の取り消しが拒否されることで確かめる。
async fn change_is_in_effect<S: InvitationStore>(
    store: &S,
    operator: &IssuerSession,
    other: &InvitationHandle,
    stage: &str,
) -> Result<(), String> {
    if store.revoke_invitation(recorded(operator, other)).await
        != refused(Rejection::AlreadyConsumed)
    {
        return Err(format!("{stage}: setup: the change is not in effect"));
    }
    Ok(())
}

fn interleaved_session_revocation<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationInterleavedInvitationRevocation
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let stage = "interleaved session revocation";
        let issuer = prepare_admin(store, principal(59, 1)?).await?;
        let operator = prepare_admin(store, principal(59, 2)?).await?;
        let (value, identifier) = issue_as(store, &issuer, PrincipalRole::Member).await?;
        let (_, other) = issue_as(store, &issuer, PrincipalRole::Member).await?;
        let before = counts(store, &operator.who, &value).await?.0;
        let got = store
            .revoke_invitation_with_interleaved_session_revocation(recorded(&operator, &identifier))
            .await
            .map_err(|_| format!("{stage}: setup: interleave failed"))?;
        check_interrupted_revocation(store, &operator, &identifier, &value, before, got, stage)
            .await?;
        change_is_in_effect(store, &operator, &other, stage).await
    })
}

fn interleaved_operator_change<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationInterleavedInvitationRevocation
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        use IssuerChange::{Delete, Demote, RemoveRole, Suspend};
        // 発行者と操作者は別の本人（同じだと、失格で招待そのものが取り消される）。
        let issuer = prepare_admin(store, principal(61, 1)?).await?;
        for (n, change) in (2u8..).zip([Suspend, Delete, Demote, RemoveRole]) {
            let stage = format!("interleaved operator {change:?}");
            let operator = prepare_admin(store, principal(61, n)?).await?;
            // 陽性対照。操作者の状態の行を置く保存先では、割り込みがその行の書き換えになる。
            let (_, control) = issue_as(store, &issuer, PrincipalRole::Member).await?;
            if store.revoke_invitation(recorded(&operator, &control)).await != Ok(()) {
                return Err(format!("{stage}: control: not ok"));
            }
            let (value, identifier) = issue_as(store, &issuer, PrincipalRole::Member).await?;
            let (_, other) = issue_as(store, &issuer, PrincipalRole::Member).await?;
            let before = counts(store, &operator.who, &value).await?.0;
            let got = store
                .revoke_invitation_with_interleaved_operator_change(
                    recorded(&operator, &identifier),
                    &operator.who,
                    change,
                )
                .await
                .map_err(|_| format!("{stage}: setup: interleave failed"))?;
            check_interrupted_revocation(
                store,
                &operator,
                &identifier,
                &value,
                before,
                got,
                &stage,
            )
            .await?;
            change_is_in_effect(store, &operator, &other, &stage).await?;
        }
        Ok(())
    })
}

/// 記録を書けない取り消しは、取り消しも残さない。
fn record_failure<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationInterruptedInvitationRevocation
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, principal(58, 1)?).await?;
        let (value, identifier) = issue_as(store, &admin, PrincipalRole::Member).await?;
        let before = counts(store, &admin.who, &value).await?;
        if store
            .revoke_invitation_interrupted(recorded(&admin, &identifier))
            .await
            .is_ok()
        {
            return Err("injection not effective".to_owned());
        }
        if counts(store, &admin.who, &value).await? != before {
            return Err("something written".to_owned());
        }
        if open_rows(store, NOW, &identifier).await?.len() != 1 {
            return Err("revoked without a record".to_owned());
        }
        if redeem(store, 58, 1, &value, NOW).await? != Ok(()) {
            return Err("invitation changed".to_owned());
        }
        Ok(())
    })
}

fn bad_kinds<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, principal(53, 1)?).await?;
        let (value, identifier) = issue_as(store, &admin, PrincipalRole::Member).await?;
        let base = || revocation(&admin.id, &admin.who, NOW, &identifier);
        let before = counts(store, &admin.who, &value).await?;
        let cases = [
            ("wrong kind", Recorded::new(base(), ChangeKind::Issuance)),
            (
                "extra kind",
                Recorded::new(base(), ChangeKind::Revocation).with_kind(ChangeKind::Issuance),
            ),
        ];
        for (stage, one) in cases {
            if store.revoke_invitation(one).await != Err(StoreError::Unknown) {
                return Err(format!("{stage}: not unknown"));
            }
            if counts(store, &admin.who, &value).await? != before {
                return Err(format!("{stage}: something written"));
            }
        }
        if redeem(store, 53, 1, &value, NOW).await? != Ok(()) {
            return Err("invitation changed".to_owned());
        }
        Ok(())
    })
}

fn concurrent<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, principal(54, 1)?).await?;
        for attempt in 0..ATTEMPTS {
            // 作る本人は試行ごとに分ける。
            let case = 60 + attempt as u8;
            let (value, identifier) = issue_as(store, &admin, PrincipalRole::Member).await?;
            let before = counts(store, &admin.who, &value).await?;
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(2 * usize::from(EACH));
            for n in 0..EACH {
                let one =
                    Recorded::new(redemption(case, n, &value)?, ChangeKind::PrincipalCreation);
                let revocation = recorded(&admin, &identifier);
                // 先に出る側を試行ごとに入れ替える（作る順も変える。作った時点で進む実装がある）。
                if attempt % 2 == 0 {
                    futs.push(Box::pin(store.redeem_invitation(one, NOW)));
                    futs.push(Box::pin(store.revoke_invitation(revocation)));
                } else {
                    futs.push(Box::pin(store.revoke_invitation(revocation)));
                    futs.push(Box::pin(store.redeem_invitation(one, NOW)));
                }
            }
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let lost = results
                .iter()
                .filter(|r| **r == refused(Rejection::AlreadyConsumed))
                .count();
            if (ok, lost) != (1, 2 * usize::from(EACH) - 1) {
                return Err(format!("attempt {attempt}: ok={ok} refused={lost}"));
            }
            let made: Vec<PrincipalId> = (0..EACH)
                .map(|n| redeemed_principal(case, n))
                .collect::<Result<_, _>>()?;
            let principals = effects_of(store, &made).await?.principals;
            let revoked = counts(store, &admin.who, &value).await?.0 - before.0;
            if principals + revoked != 1 {
                return Err(format!(
                    "attempt {attempt}: principals={principals} revocations={revoked}"
                ));
            }
        }
        Ok(())
    })
}

fn interleaved<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationInterleavedInvitationRevocation
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, principal(55, 1)?).await?;
        for (n, revoke_first) in [(1u8, true), (2, false)] {
            let stage = if revoke_first {
                "revocation first"
            } else {
                "redemption first"
            };
            let (value, identifier) = issue_as(store, &admin, PrincipalRole::Member).await?;
            let before = counts(store, &admin.who, &value).await?;
            let redeem = Recorded::new(redemption(55, n, &value)?, ChangeKind::PrincipalCreation);
            let revoke = recorded(&admin, &identifier);
            let got = if revoke_first {
                store
                    .redeem_invitation_with_interleaved_invitation_revocation(redeem, revoke, NOW)
                    .await
            } else {
                store
                    .revoke_invitation_with_interleaved_redemption(revoke, redeem, NOW)
                    .await
            }
            .map_err(|_| format!("{stage}: setup: interleave failed"))?;
            if !got.injected_committed_first {
                return Err(format!("{stage}: injection not effective"));
            }
            let (winner, loser) = if revoke_first {
                (got.revocation, got.redemption)
            } else {
                (got.redemption, got.revocation)
            };
            // 負けた側は、何も反映しない直列化の失敗でもよい。
            if winner != Ok(())
                || !(loser == refused(Rejection::AlreadyConsumed)
                    || loser == Err(StoreError::Retryable))
            {
                return Err(format!("{stage}: not exactly one"));
            }
            let principals = effects_of(store, &[redeemed_principal(55, n)?])
                .await?
                .principals;
            let revoked = counts(store, &admin.who, &value).await?.0 - before.0;
            if (principals, revoked) != (usize::from(!revoke_first), usize::from(revoke_first)) {
                return Err(format!(
                    "{stage}: principals={principals} revocations={revoked}"
                ));
            }
        }
        Ok(())
    })
}

fn list<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = prepare_admin(store, principal(56, 1)?).await?;
        let (_, open) = issue_as(store, &admin, PrincipalRole::Administrator).await?;
        let (used_value, used) = issue_as(store, &admin, PrincipalRole::Member).await?;
        let (_, revoked) = issue_as(store, &admin, PrincipalRole::Member).await?;
        if redeem(store, 56, 1, &used_value, NOW).await? != Ok(()) {
            return Err("setup: redeem".to_owned());
        }
        store
            .revoke_invitation(recorded(&admin, &revoked))
            .await
            .map_err(|_| "setup: revoke".to_owned())?;

        let rows = open_rows(store, NOW, &open).await?;
        let ok = matches!(rows.as_slice(), [r]
            if r.role() == PrincipalRole::Administrator && r.expires_at_ms() == EXPIRES);
        if !ok {
            return Err("open: row".to_owned());
        }
        for (stage, gone) in [("used", &used), ("revoked", &revoked)] {
            if !open_rows(store, NOW, gone).await?.is_empty() {
                return Err(format!("{stage}: listed"));
            }
        }
        if open_rows(store, EXPIRES - 1, &open).await?.len() != 1
            || !open_rows(store, EXPIRES, &open).await?.is_empty()
        {
            return Err("expiry: boundary".to_owned());
        }
        // 識別子の無い発行は何も書かない。
        let value = secret();
        let before = counts(store, &admin.who, &value).await?;
        let bare = fandhe_auth_core::db_contract::InvitationIssuance::new(
            ActingSessionCondition::new(
                AuthenticatedSession::new(admin.id.clone(), admin.who.clone()),
                NOW,
            ),
            super::issue::presented(&value)?,
            contact()?,
            EXPIRES,
        )
        .ok_or("issuance")?;
        if store
            .issue_invitation(Recorded::new(bare, ChangeKind::Issuance))
            .await
            != Err(StoreError::Unknown)
        {
            return Err("without handle: not unknown".to_owned());
        }
        if counts(store, &admin.who, &value).await? != (before.0, 0) {
            return Err("without handle: written".to_owned());
        }
        // 同じ識別子の発行は重複として拒否する。
        let duplicate =
            issuance(&admin.id, &admin.who, NOW, &value, &contact()?, EXPIRES)?.with_handle(open);
        if store
            .issue_invitation(Recorded::new(duplicate, ChangeKind::Issuance))
            .await
            != refused(Rejection::AlreadyRegistered)
        {
            return Err("duplicate handle: not refused".to_owned());
        }
        if counts(store, &admin.who, &value).await? != (before.0, 0) {
            return Err("duplicate handle: written".to_owned());
        }
        Ok(())
    })
}

/// 無操作の期限が切れた操作中のセッションでは、招待を取り消さず記録も書かない（`SESS-19`。ちょうどは期限切れ）。
fn acting_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        for scene in idle_scenes() {
            let stage = scene.name;
            let issuer = prepare_admin(store, principal(0xFD, 0x40 + scene.n)?).await?;
            let (value, identifier) = issue_as(store, &issuer, PrincipalRole::Member).await?;
            // 同じ発行者の別の招待は、拒否でも成立でも変わらない。
            let (_, untouched) = issue_as(store, &issuer, PrincipalRole::Member).await?;
            let who = principal(0xFD, 0x60 + scene.n)?;
            store
                .seed_issuer(&who)
                .await
                .map_err(|_| "setup: seed issuer".to_owned())?;
            let session = PresentedSession::new(secret()).ok_or("presented")?;
            let lineage = random_hex().into_bytes();
            let current = acting_in_scene(store, &session, lineage, who.clone(), &scene).await?;
            let revoke = |at_ms| {
                let one = revocation(current.session(), &who, at_ms, &identifier);
                Recorded::new(one, ChangeKind::Revocation)
            };
            let before = counts(store, &who, &value).await?;
            for at in scene.refused_at {
                if store.revoke_invitation(revoke(at)).await != refused(Rejection::AlreadyConsumed)
                {
                    return Err(format!("{stage}: not refused"));
                }
                if counts(store, &who, &value).await? != before {
                    return Err(format!("{stage}: refusal wrote something"));
                }
                if open_rows(store, NOW, &identifier).await?.len() != 1 {
                    return Err(format!("{stage}: refusal revoked the invitation"));
                }
            }
            if let Some(at) = scene.accepted_at {
                if store.revoke_invitation(revoke(at)).await != Ok(()) {
                    return Err(format!("{stage}: not ok before the deadline"));
                }
                if !open_rows(store, NOW, &identifier).await?.is_empty() {
                    return Err(format!("{stage}: success without a write"));
                }
            }
            if open_rows(store, NOW, &untouched).await?.len() != 1 {
                return Err(format!("{stage}: another invitation changed"));
            }
        }
        Ok(())
    })
}
