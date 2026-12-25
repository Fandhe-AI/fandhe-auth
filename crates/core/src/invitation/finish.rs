//! 招待からの登録の完了の確定の段（仮称。`TASK-247` の 1/8。`LIFE-10`・`LIFE-11`・`AUDB-14`・`AUDB-53`）。
//!
//! 役割: 結び付けの照合を通った値と、検証済みの credential の両方を要求し、招待の消費・本人の作成・最初の credential・
//! 記録を契約の 1 操作（[`InvitationStore::redeem_invitation`]）で確定する。
//!
//! 境界: HTTP・Cookie・状態コード・認証セッションの発行は持たない（`LIB-1`）。時刻と本人 ID は引数で受ける。
//! state の消費と WebAuthn の検証はここに無く、[`VerifiedRegistration`] の本番の生成箇所はまだ無い。
//!
//! 通知の記録: 渡すのは [`ChangeKind::PrincipalCreation`] の 1 件だけで、`LIFE-10` の `account_created` はまだ無い
//! （この 1 件をそれと読むのは Claude の読みで人の確認待ち。満たしたと読まない。通知の記録は `TASK-254`・#2498）。
//! 限界: state は呼び出し側の引数で照会に渡らない。[`RegistrationStateLookup`] がその state の行を引くこと
//! （state と結び付けの対応）は型で縛れない（配線は `TASK-247` の 2/8・#1621）。
//! `invitation` も `bound` とは独立の引数で、この state の開始に使った招待かは型でも本体の判定でも縛れない（配線は同じ 2/8）。
//! 名前・形は仮称で crate の外に出さない。この module があることは `LIFE-10` を満たしたことを意味しない（`ACPT-7`）。

use core::fmt;

use super::binding::{
    self, BindingRejectReason, RegistrationBindingFailure, RegistrationBindingVerified,
    RegistrationStateLookup,
};
use crate::db_contract::{
    ChangeKind, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, RegistrationBinding, Rejection, StoreError, WebauthnStateId,
};
use crate::uniform_failure::UniformFailure;

/// 結び付けの照合を通った値。照合した値そのものを持ち、消費の入力へ移す。作る道は [`bind_registration`] だけ。
#[must_use]
pub(crate) struct BoundRegistration {
    state: WebauthnStateId,
    binding: RegistrationBinding,
    _mark: RegistrationBindingVerified,
}

/// 登録の応答の検証を通った credential と、その検証に使った state。
///
/// 欄は非公開。未検証の credential から作る口を置かない（本番の生成は検証の配線と一緒に足す）。
#[must_use]
pub(crate) struct VerifiedRegistration {
    state: WebauthnStateId,
    credential: CredentialId,
}

/// 外へは 1 種類に畳む拒否の、内部の理由。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterFinishRejection {
    /// 結び付けの照合が通らない（`LIFE-9`）。
    Binding(BindingRejectReason),
    /// 招待が無い・使用済み（契約が区別しない）。
    InvitationConsumed,
    /// 招待の期限切れ。
    InvitationExpired,
}

impl RegisterFinishRejection {
    /// 理由を捨てて一様な失敗に畳む（`THRT-25`）。
    pub(crate) const fn fold(self) -> UniformFailure {
        match self {
            Self::Binding(reason) => reason.fold(),
            Self::InvitationConsumed | Self::InvitationExpired => UniformFailure::new(),
        }
    }
}

/// 登録の完了の失敗。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterFinishError {
    /// 拒否。外へは [`RegisterFinishRejection::fold`] の 1 種類だけを出す。
    Rejected(RegisterFinishRejection),
    /// 契約の `AlreadyRegistered`。連絡先の重なりの手掛かりになりうるので、そのまま外へ出さない（`THRT-25`）。
    Duplicate,
    /// store の失敗。拒否に畳まない。`Unknown` は成功と読まない（`AUDB-28`・`AVLB-22`）。
    Store(StoreError),
    /// 結び付けの照会の失敗（`AVLB-22`）。
    LookupFailed,
    /// 照合した state と検証した state が違う（呼び出し側の誤り）。
    Internal,
}

impl fmt::Debug for BoundRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoundRegistration")
    }
}

impl fmt::Debug for VerifiedRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedRegistration")
    }
}

impl fmt::Debug for RegisterFinishRejection {
    /// 列挙子名も出さない（`THRT-25`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegisterFinishRejection")
    }
}

impl fmt::Debug for RegisterFinishError {
    /// 列挙子名も出さない（`THRT-25`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegisterFinishError")
    }
}

/// 提示された結び付けの値を照合する（`LIFE-9`）。値が無ければ照会を呼ばない。
///
/// # Errors
/// 照合が通らなければ [`RegisterFinishError::Rejected`]、照会の失敗なら [`RegisterFinishError::LookupFailed`]。
pub(crate) fn bind_registration(
    state: WebauthnStateId,
    presented: Option<RegistrationBinding>,
    lookup: &impl RegistrationStateLookup,
    now_ms: i64,
) -> Result<BoundRegistration, RegisterFinishError> {
    let Some(binding) = presented else {
        return Err(RegisterFinishError::Rejected(
            RegisterFinishRejection::Binding(BindingRejectReason::Missing),
        ));
    };
    let mark = binding::RegistrationBinding::verify_reason(Some(binding.secret()), lookup, now_ms)
        .map_err(|e| match e {
            RegistrationBindingFailure::Rejected(reason) => {
                RegisterFinishError::Rejected(RegisterFinishRejection::Binding(reason))
            }
            RegistrationBindingFailure::LookupFailed => RegisterFinishError::LookupFailed,
        })?;
    Ok(BoundRegistration {
        state,
        binding,
        _mark: mark,
    })
}

/// 登録の完了を確定し、作った本人の ID を返す。セッションは発行しない（`LIFE-11`）。
///
/// - 前提: `new_principal` は呼び出し側が新しく作った ID で、クライアントの入力から取らない。
/// - 契約: store の操作は `redeem_invitation` の 1 回だけで、再試行しない。
///
/// # Errors
/// [`RegisterFinishError`]。state が食い違うときは store を呼ばず [`RegisterFinishError::Internal`]。
pub(crate) async fn complete_registration<S: InvitationStore + ?Sized>(
    store: &S,
    invitation: PresentedInvitation,
    bound: BoundRegistration,
    verified: VerifiedRegistration,
    new_principal: PrincipalId,
    now_ms: i64,
) -> Result<PrincipalId, RegisterFinishError> {
    if bound.state != verified.state {
        return Err(RegisterFinishError::Internal);
    }
    let redemption = InvitationRedemption::new(
        invitation,
        new_principal.clone(),
        verified.credential,
        bound.state,
        bound.binding,
    );
    // AUDB-53: 変更と記録を 1 操作で渡す。別の操作に分けない。
    store
        .redeem_invitation(
            Recorded::new(redemption, ChangeKind::PrincipalCreation),
            now_ms,
        )
        .await
        .map_err(finish_error)?;
    Ok(new_principal)
}

fn finish_error(error: StoreError) -> RegisterFinishError {
    let rejection = match error {
        StoreError::Rejected(rejection) => rejection,
        StoreError::Retryable | StoreError::Unknown => return RegisterFinishError::Store(error),
    };
    match rejection {
        Rejection::AlreadyConsumed => {
            RegisterFinishError::Rejected(RegisterFinishRejection::InvitationConsumed)
        }
        Rejection::Expired => {
            RegisterFinishError::Rejected(RegisterFinishRejection::InvitationExpired)
        }
        Rejection::AlreadyRegistered => RegisterFinishError::Duplicate,
        Rejection::Reused
        | Rejection::CapacityReached
        | Rejection::AlreadyLinked
        | Rejection::LastLoginMethod
        | Rejection::Collision => RegisterFinishError::Store(error),
    }
}

/// 試験だけが検証済みの値を作る口。本番のビルドには無い。
#[cfg(test)]
pub(crate) mod test_support {
    use super::{CredentialId, VerifiedRegistration, WebauthnStateId};

    pub(crate) fn verified(
        state: WebauthnStateId,
        credential: CredentialId,
    ) -> VerifiedRegistration {
        VerifiedRegistration { state, credential }
    }
}
