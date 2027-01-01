//! 発行した本人が停止・削除・降格した後の招待の消費の契約ケース（`LIFE-10`・`HOST-14`。#8169）。
//!
//! 期待は「拒否では本人・招待・記録を変えず、ほかの拒否と区別しない」「元へ戻しても以前の招待は使えない」。降格と停止は契約の操作に無いので、
//! 変化は試験専用の口で起こす。参照実装・偽の実装の合格は、組込み先の合格にも行の確定にも数えない（`ACPT-7`）。
//! 失敗の理由は段の名前だけで、ID・招待の値・連絡先を出さない（`SECR-23`）。
//!
//! 見ないもの: 口を正しい位置に挟まない実装（契約の操作を呼ばずに拒否を返す形を含む）は検知しない。

use super::InvitationReadBack;
use super::issue::{
    EXPIRES, InterleavedWrite, InvitationIssueReadBack, IssuerSession, NOW, contact, counts,
    handle, issuance, nothing_created, prepare_admin, presented, principal, redeem, redemption,
    refused, secret,
};
use crate::contract::save_retrying;
use crate::contract::session::SessionValueHashSource;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, InvitationIssuance, InvitationRedemption, InvitationStore,
    PresentedInvitation, PrincipalId, PrincipalRole, Recorded, Rejection, SecretString,
    SessionStore, StoreError,
};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};
use std::future::Future;

/// 発行した本人の状態・役割の変化（仮称）。実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerChange {
    /// 停止する。
    Suspend,
    /// 停止を解く。
    Resume,
    /// 削除する。
    Delete,
    /// 管理者から一般へ降格する。
    Demote,
    /// 役割の行を無くす。
    RemoveRole,
    /// 管理者へ戻す。
    Promote,
}

/// 試験の準備専用の、発行した本人の用意（仮称）。既定の実装は置かない（`HOST-23`）。
pub trait InvitationIssuerSeed: Send + Sync {
    /// 本人を、停止・削除されていない管理者にする。呼び直してよい。
    fn seed_issuer(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の、発行した本人の変化（仮称）。既定の実装は置かない（`HOST-23`）。
pub trait InvitationIssuerChange: InvitationIssuerSeed {
    /// 組込み先の停止・削除・降格（と解除）の操作と同じことをする。消費の確認が読む状態を変え、失格にする変化は
    /// 同じ単位でその本人の未消費の招待と再招待を使えなくする。
    fn change_issuer(
        &self,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の、発行と消費の途中に発行した本人の変化を割り込ませる口（仮称）。既定の実装は置かない（`HOST-23`）。
pub trait InvitationInterleavedIssuerChange: Send + Sync {
    /// 消費を呼び、確認の後・確定の前に `change` を確定させる。
    ///
    /// 確認で状態の行をロックする保存先では、変化を先に始め、消費が待ちに入ったことを確かめてから確定する
    /// （[`super::issue::InvitationInterleavedRevocation`] と同じ）。変化を先に始めれば、確認でロックする保存先でも
    /// 変化が先の順を作れる。変化が消費の後に並んだときは `revocation_committed_first` を `false` にし、ケースは
    /// 割り込みが効かなかったものとして不合格にする（空振りを合格にしない）。準備の失敗は外側の `Err`。
    fn redeem_invitation_with_interleaved_issuer_change(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send;

    /// 発行を呼び、確認の後・書き込みの確定の前に `change` を確定させる。割り込ませ方は消費と同じ。
    ///
    /// 戻る時点で `change` は確定していること（変化の側を負かす保存先では、呼び直して確定させる）。
    /// 変化を待たせる・負かす保存先で、変化が発行より後に並んだときは `revocation_committed_first` を
    /// `false` にする。ケースはその場合も、書いた招待が使えないことを見る。準備の失敗は外側の `Err`。
    fn issue_invitation_with_interleaved_issuer_change(
        &self,
        issuance: Recorded<InvitationIssuance>,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send;
}

/// 試験の準備専用の、発行した本人の無い招待の保存（仮称）。列ができる前の行に当たる。既定の実装は置かない（`HOST-23`）。
pub trait InvitationWithoutIssuerSeed: Send + Sync {
    /// 連絡先つきの未消費の招待を、発行者なしで 1 件保存する。
    fn seed_invitation_without_issuer(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 発行した本人のケース表。
pub fn issuer_cases<
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationInterleavedIssuerChange
        + InvitationWithoutIssuerSeed
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-10/redeem-issuer-disqualified",
            run: disqualified::<S>,
        },
        Case {
            id: "LIFE-10/redeem-without-issuer",
            run: without_issuer::<S>,
        },
        Case {
            id: "LIFE-10/redeem-interleaved-issuer-change",
            run: interleaved::<S>,
        },
        Case {
            id: "LIFE-10/issue-interleaved-issuer-change",
            run: interleaved_issue::<S>,
        },
    ]
}

/// `role` の招待を 1 件発行して、値を返す。
pub(super) async fn issue_as<S: InvitationStore>(
    store: &S,
    admin: &IssuerSession,
    role: PrincipalRole,
) -> Result<
    (
        SecretString,
        fandhe_auth_core::db_contract::InvitationHandle,
    ),
    String,
> {
    let value = secret();
    let identifier = handle()?;
    let one = issuance(&admin.id, &admin.who, NOW, &value, &contact()?, EXPIRES)?
        .with_handle(identifier.clone())
        .with_role(role);
    let kind = match role {
        PrincipalRole::Administrator => ChangeKind::AdministratorInvitationIssuance,
        _ => ChangeKind::Issuance,
    };
    store
        .issue_invitation(Recorded::new(one, kind))
        .await
        .map_err(|_| "setup: issue not ok".to_owned())?;
    Ok((value, identifier))
}

/// 照会が未使用と返すか。
pub(super) async fn found_unused<S: InvitationStore>(
    store: &S,
    value: &SecretString,
) -> Result<bool, String> {
    match store.find_invitation(&presented(value)?).await {
        Ok(InviteRecord::NotFound) => Ok(false),
        Ok(InviteRecord::Found(view)) => {
            let other = [InviteUseState::Revoked, InviteUseState::Consumed]
                .into_iter()
                .any(|state| view == InviteRecordView::new(EXPIRES, state));
            Ok(!other)
        }
        Err(_) => Err("find failed".to_owned()),
        // 知らない形は未使用と数える（ケースを通さない側）。
        Ok(_) => Ok(true),
    }
}

fn disqualified<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        use IssuerChange::{Delete, Demote, Promote, RemoveRole, Resume, Suspend};
        let other = prepare_admin(store, principal(40, 1)?).await?;
        let mut n = 0u8;
        for role in [PrincipalRole::Member, PrincipalRole::Administrator] {
            for (change, restore) in [
                (Suspend, Some(Resume)),
                (Delete, None),
                (Demote, Some(Promote)),
                (RemoveRole, Some(Promote)),
            ] {
                n += 1;
                let stage = format!("{change:?}");
                let admin = prepare_admin(store, principal(40, 10 + n)?).await?;
                let (value, _) = issue_as(store, &admin, role).await?;
                // 失格の間に一度も提示しない招待。消費の時点の状態だけを見る実装はここで落ちる。
                let (untouched, _) = issue_as(store, &admin, role).await?;
                let (other_value, _) = issue_as(store, &other, role).await?;
                if !found_unused(store, &value).await? {
                    return Err(format!("{stage}: control: not unused"));
                }
                store
                    .change_issuer(&admin.who, change)
                    .await
                    .map_err(|_| format!("{stage}: setup: change failed"))?;
                let before = counts(store, &admin.who, &value).await?;
                // 失格で使えなくした招待は取り消し済みと同じで、期限を過ぎても期限切れにしない。
                for now_ms in [NOW, NOW, EXPIRES] {
                    if redeem(store, 40, n, &value, now_ms).await?
                        != refused(Rejection::AlreadyConsumed)
                    {
                        return Err(format!("{stage}: not refused uniformly"));
                    }
                }
                nothing_created(store, 40, n, &stage).await?;
                if counts(store, &admin.who, &value).await? != before {
                    return Err(format!("{stage}: invitation or records changed"));
                }
                if found_unused(store, &value).await? {
                    return Err(format!("{stage}: still unused"));
                }
                if issue_as(store, &admin, role).await.is_ok() {
                    return Err(format!("{stage}: issued while disqualified"));
                }
                // 失格していない別の発行者の招待は使える。
                if redeem(store, 40, 100 + n, &other_value, NOW).await? != Ok(()) {
                    return Err(format!("{stage}: other issuer refused"));
                }
                let Some(restore) = restore else {
                    continue;
                };
                store
                    .change_issuer(&admin.who, restore)
                    .await
                    .map_err(|_| format!("{stage}: setup: restore failed"))?;
                for (who, old) in [(150 + n, &untouched), (n, &value)] {
                    if found_unused(store, old).await? {
                        return Err(format!("{stage}: unused again after restore"));
                    }
                    if redeem(store, 40, who, old, NOW).await?
                        != refused(Rejection::AlreadyConsumed)
                    {
                        return Err(format!("{stage}: redeemed after restore"));
                    }
                    nothing_created(store, 40, who, &stage).await?;
                }
                let (fresh, _) = issue_as(store, &admin, role).await?;
                if redeem(store, 40, 200 + n, &fresh, NOW).await? != Ok(()) {
                    return Err(format!("{stage}: new invitation refused after restore"));
                }
            }
        }
        Ok(())
    })
}

fn without_issuer<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore + InvitationWithoutIssuerSeed + InvitationReadBack,
{
    Box::pin(async move {
        let value = secret();
        store
            .seed_invitation_without_issuer(&presented(&value)?, &contact()?, EXPIRES)
            .await
            .map_err(|_| "setup: seed failed".to_owned())?;
        if found_unused(store, &value).await? {
            return Err("without issuer: unused".to_owned());
        }
        if redeem(store, 41, 1, &value, NOW).await? != refused(Rejection::AlreadyConsumed) {
            return Err("without issuer: not refused".to_owned());
        }
        // 拒否は招待を変えないので、期限を過ぎれば期限切れになる。
        if redeem(store, 41, 1, &value, EXPIRES).await? != refused(Rejection::Expired) {
            return Err("without issuer: not expired".to_owned());
        }
        nothing_created(store, 41, 1, "without issuer").await
    })
}

fn interleaved<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationInterleavedIssuerChange
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        use IssuerChange::{Delete, Demote, RemoveRole, Suspend};
        let pairs = [PrincipalRole::Member, PrincipalRole::Administrator]
            .into_iter()
            .flat_map(|role| [Suspend, Delete, Demote, RemoveRole].map(|change| (role, change)));
        for (n, (role, change)) in (1u8..).zip(pairs) {
            let stage = format!("interleaved {change:?}");
            let admin = prepare_admin(store, principal(42, n)?).await?;
            let (value, _) = issue_as(store, &admin, role).await?;
            let cut = Recorded::new(redemption(42, n, &value)?, ChangeKind::PrincipalCreation);
            let got = store
                .redeem_invitation_with_interleaved_issuer_change(cut, NOW, &admin.who, change)
                .await
                .map_err(|_| format!("{stage}: setup: interleave failed"))?;
            if !got.revocation_committed_first {
                return Err(format!("{stage}: injection not effective"));
            }
            nothing_created(store, 42, n, &stage).await?;
            let mut outcome = got.outcome;
            if outcome == Err(StoreError::Retryable) {
                // 何も反映しない直列化の失敗。普通の消費を上限つきで呼び直す。
                outcome = save_retrying(|| {
                    let value = &value;
                    async move {
                        redeem(store, 42, n, value, NOW)
                            .await
                            .unwrap_or(Err(StoreError::Unknown))
                    }
                })
                .await;
                nothing_created(store, 42, n, &stage).await?;
            }
            if outcome != refused(Rejection::AlreadyConsumed) {
                return Err(format!("{stage}: not refused"));
            }
        }
        Ok(())
    })
}

/// 発行の途中の停止・削除・降格。どちらの順に並んでも、書いた招待は失格の間も元へ戻した後も使えない。
/// 変化が先に確定したときは、何も書かない。実際の DB では割り込みの口が作る重なりだけを見る。
fn interleaved_issue<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssuerChange
        + InvitationInterleavedIssuerChange
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        use IssuerChange::{Delete, Demote, Promote, RemoveRole, Resume, Suspend};
        let mut n = 0u8;
        for role in [PrincipalRole::Member, PrincipalRole::Administrator] {
            for (change, restore) in [
                (Suspend, Some(Resume)),
                (Delete, None),
                (Demote, Some(Promote)),
                (RemoveRole, Some(Promote)),
            ] {
                n += 1;
                let stage = format!("interleaved issue {change:?}");
                let admin = prepare_admin(store, principal(43, n)?).await?;
                // 陽性対照。発行者の状態の行を置く保存先では、割り込みがその行の書き換えになる。
                issue_as(store, &admin, role).await?;
                let value = secret();
                let one = issuance(&admin.id, &admin.who, NOW, &value, &contact()?, EXPIRES)?
                    .with_handle(handle()?)
                    .with_role(role);
                let kind = match role {
                    PrincipalRole::Administrator => ChangeKind::AdministratorInvitationIssuance,
                    _ => ChangeKind::Issuance,
                };
                let before = counts(store, &admin.who, &value).await?;
                let got = store
                    .issue_invitation_with_interleaved_issuer_change(
                        Recorded::new(one, kind),
                        &admin.who,
                        change,
                    )
                    .await
                    .map_err(|_| format!("{stage}: setup: interleave failed"))?;
                if got.revocation_committed_first {
                    if got.outcome.is_ok() {
                        return Err(format!("{stage}: issued after the change"));
                    }
                    if counts(store, &admin.who, &value).await? != before {
                        return Err(format!("{stage}: written after the change"));
                    }
                }
                if issue_as(store, &admin, role).await.is_ok() {
                    return Err(format!("{stage}: setup: the change is not in effect"));
                }
                if found_unused(store, &value).await? {
                    return Err(format!("{stage}: unused"));
                }
                if redeem(store, 43, n, &value, NOW).await? != refused(Rejection::AlreadyConsumed) {
                    return Err(format!("{stage}: redeemed while disqualified"));
                }
                nothing_created(store, 43, n, &stage).await?;
                let Some(restore) = restore else {
                    continue;
                };
                store
                    .change_issuer(&admin.who, restore)
                    .await
                    .map_err(|_| format!("{stage}: setup: restore failed"))?;
                if found_unused(store, &value).await? {
                    return Err(format!("{stage}: unused again after restore"));
                }
                let who = 100 + n;
                if redeem(store, 43, who, &value, NOW).await? != refused(Rejection::AlreadyConsumed)
                {
                    return Err(format!("{stage}: redeemed after restore"));
                }
                nothing_created(store, 43, who, &stage).await?;
                let (fresh, _) = issue_as(store, &admin, role).await?;
                if redeem(store, 43, 200 + n, &fresh, NOW).await? != Ok(()) {
                    return Err(format!("{stage}: new invitation refused after restore"));
                }
            }
        }
        Ok(())
    })
}
