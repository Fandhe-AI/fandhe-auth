//! 招待からの登録の完了（仮称。`TASK-247`。`LIFE-9`〜`LIFE-11`・`PKEY-10`・`AUDB-14`・`AUDB-53`）。
//!
//! 役割: [`verify_registration_finish`] が確定済みの再送の照合・結び付けと招待の照合・state の一度だけの消費・応答の検証を通し、
//! [`complete_registration`] が招待の消費・本人の作成・最初の credential・記録を 1 操作で確定する。HTTP・Cookie・セッションは持たない（`LIB-1`）。
//! WebAuthn の検証の中身は持たず、[`RegistrationVerifyPort`] で受ける（`DPOL-47`・`LIB-21`。本番の実装は無い）。
//!
//! 期限: state の期限は照合・消費・確定で確かめる（`LIFE-8`・`PKEY-11`・`AUDB-16`。時刻は呼び出し側が渡す）。
//! 確定の時刻が照合より前に戻る場合の拒否は spec の要求ではなく選択で、外への応答は期限切れと同じになる。
//!
//! 限界: `account_created` の通知の記録は無い（`TASK-254`・#2498）。失敗の写し方などは `docs/records/task-247-register-finish.md`。
//! 名前・形は仮称で crate の外に出さない。この module があることは `LIFE-10`・`LIFE-11`・`PKEY-13` を満たしたことを意味しない（`ACPT-7`）。

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::binding::{
    self, BindingRejectReason, RegistrationBindingFailure, RegistrationBindingVerified,
    RegistrationStateLookup,
};
use crate::db_contract::{
    ChangeKind, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, RegistrationBinding, RegistrationReplay, Rejection, StoreError,
    WebauthnStateId, WebauthnStateStore,
};
use crate::passkey_state::{
    FinishExpectation, FinishStateError, FinishStateRejection, StateId, consume_finish_state_id,
    store_id_from_text,
};
use crate::uniform_failure::UniformFailure;

/// 結び付けの照合を通った値。照合した値そのものを持ち、消費の入力へ移す。作る道は [`bind_registration`] だけ。
#[must_use]
pub(crate) struct BoundRegistration {
    state: WebauthnStateId,
    /// 開始の招待との一致を照合した値。
    invitation: PresentedInvitation,
    binding: RegistrationBinding,
    /// 照会が返した state の期限（UTC のミリ秒）。
    expires_at_ms: i64,
    /// 照合を通したときの時刻（UTC のミリ秒）。
    bound_at_ms: i64,
    _mark: RegistrationBindingVerified,
}

/// 登録の応答の検証を通った credential と、その検証に使った state。
///
/// 欄は非公開。本番で作るのは、検証の口が通した後の [`verify_registration_finish`] だけ。
#[must_use]
pub(crate) struct VerifiedRegistration {
    state: WebauthnStateId,
    credential: CredentialId,
}

/// 完了の要求の値。秘密値を含むので `Debug` は固定の文字列。
pub(crate) struct RegisterFinishRequest {
    pub(crate) state_id: Option<StateId>,
    pub(crate) binding: Option<RegistrationBinding>,
    pub(crate) invitation: PresentedInvitation,
    /// 要求が名乗る未検証の ID。再送の照合の鍵だけに使い、保存しない。
    pub(crate) claimed_credential: CredentialId,
}

/// [`verify_registration_finish`] の結果。
#[must_use]
pub(crate) enum RegisterFinishProgress {
    /// 確定済みの要求の再送で、記録済みの本人（`LIFE-11`）。確定へ進まない。
    /// 認証はしていないので、ログイン済みの根拠に使わない。
    AlreadyCompleted(PrincipalId),
    /// 初回。[`complete_registration`] へ渡す。
    ReadyToComplete(BoundRegistration, VerifiedRegistration),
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
    /// 確定の時刻が照合の時刻より前。
    ClockWentBack,
    /// state が使えない（無い・形の不正・消費済み・期限切れ・種類の違い。`PKEY-10`・`PKEY-14`）。
    State(FinishStateRejection),
    /// 登録の応答の検証が通らない（`PKEY-13`）。
    ResponseInvalid,
}

impl RegisterFinishRejection {
    /// 理由を捨てて一様な失敗に畳む（`THRT-25`）。
    pub(crate) const fn fold(self) -> UniformFailure {
        match self {
            Self::Binding(reason) => reason.fold(),
            Self::InvitationConsumed
            | Self::InvitationExpired
            | Self::ClockWentBack
            | Self::State(_)
            | Self::ResponseInvalid => UniformFailure::new(),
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
    /// 照合した state と検証した state が違う（呼び出し側の誤り）、state の内部の不整合、契約が返さないはずの拒否。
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

impl fmt::Debug for RegisterFinishRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegisterFinishRequest")
    }
}

impl fmt::Debug for RegisterFinishProgress {
    /// 列挙子名も中身も出さない。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegisterFinishProgress")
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

/// 検証の口が拒否したこと。理由（検証の部品の誤り）は運ばない（`THRT-25`・`SECR-23`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegistrationResponseRejection;

impl fmt::Debug for RegistrationResponseRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationResponseRejection")
    }
}

/// 登録の応答の検証だけを受ける口。応答は実装が要求ごとに持ち、本体は受け取らず読まない。
/// 型では縛れない実装の義務:
/// - 形の不正は、この口を呼ぶ前に扱う。
/// - challenge・origin・RP ID・user verification・署名を検証し、1 つでも合わなければ拒否する（`PKEY-13`）。
/// - 許可する origin・RP ID は検査済みの設定から取り、要求からは取らない。
/// - 検証を省く実装・設定・feature を作らない（`DPOL-30`〜`DPOL-32`）。
pub(crate) trait RegistrationVerifyPort {
    /// 消費した state の本体に対してこの要求の応答を検証し、通った credential の ID を返す。
    ///
    /// # Errors
    /// 検証が通らなければ [`RegistrationResponseRejection`]。
    fn verify_registration(
        &self,
        state_body: &SecretString,
    ) -> Result<CredentialId, RegistrationResponseRejection>;
}

/// 完了の要求を検証し、再送なら記録済みの本人、初回なら [`complete_registration`] の入力を返す。
///
/// 順序は「再送の照合 → 結び付けの照合 → state の消費 → 応答の検証」で固定する。
/// - 再送の照合は 4 値の全一致だけを通し、state と招待の期限は見ない。
/// - 結び付けの照合は未使用を条件にし、結び付けの無い要求に他人の state を消費させない。
/// - 検証の失敗では state は消費済みになる（`PKEY-10`）。
///
/// # Errors
/// [`RegisterFinishError`]。`state_id` が `None` なら照会も store も呼ばない。store の失敗は再試行しない。
// TODO(TASK-815): `AttemptGate` は呼ばない。`HOST-26` の対象かは未決で、公開の口につなぐ前に伺う
// （`docs/records/task-815-attempt-gate.md` の 3/8 の節）。
pub(crate) async fn verify_registration_finish<C, S, V>(
    store: &C,
    states: &S,
    lookup: &impl RegistrationStateLookup,
    verifier: &V,
    request: RegisterFinishRequest,
    now_ms: i64,
) -> Result<RegisterFinishProgress, RegisterFinishError>
where
    C: InvitationStore + ?Sized,
    S: WebauthnStateStore + ?Sized,
    V: RegistrationVerifyPort + ?Sized,
{
    let Some(state_id) = request.state_id else {
        return Err(RegisterFinishError::Rejected(
            RegisterFinishRejection::State(FinishStateRejection::InvalidState),
        ));
    };
    let state = store_id_from_text(state_id.expose()).ok_or(RegisterFinishError::Internal)?;
    let (presented, invitation) = match request.binding {
        None => (None, request.invitation),
        Some(binding) => {
            let replay = RegistrationReplay::new(
                state.clone(),
                request.invitation,
                request.claimed_credential,
                binding,
            );
            // LIFE-11: 確定済みの再送は、照会が使用済みを返すので、その前に記録と照らす。
            if let Some(principal) = store
                .match_registration_attempt(&replay)
                .await
                .map_err(replay_error)?
            {
                return Ok(RegisterFinishProgress::AlreadyCompleted(principal));
            }
            let (invitation, binding) = replay.into_presented();
            (Some(binding), invitation)
        }
    };
    let bound = bind_registration(state, presented, invitation, lookup, now_ms)?;
    let consumed = consume_finish_state_id(states, &state_id, FinishExpectation::Register, now_ms)
        .await
        .map_err(state_error)?;
    let credential =
        verifier
            .verify_registration(consumed.body())
            .map_err(|RegistrationResponseRejection| {
                RegisterFinishError::Rejected(RegisterFinishRejection::ResponseInvalid)
            })?;
    let verified = VerifiedRegistration {
        state: bound.state.clone(),
        credential,
    };
    Ok(RegisterFinishProgress::ReadyToComplete(bound, verified))
}

/// 照合の失敗は「記録なし」に倒さない（`AVLB-22`・`AUDB-28`）。拒否は契約が返さないはずの値。
fn replay_error(error: StoreError) -> RegisterFinishError {
    match error {
        StoreError::Retryable | StoreError::Unknown => RegisterFinishError::Store(error),
        StoreError::Rejected(_) => RegisterFinishError::Internal,
    }
}

fn state_error(error: FinishStateError) -> RegisterFinishError {
    match error {
        FinishStateError::Rejected(rejection) => {
            RegisterFinishError::Rejected(RegisterFinishRejection::State(rejection))
        }
        FinishStateError::Store(e) => RegisterFinishError::Store(e),
        FinishStateError::Internal => RegisterFinishError::Internal,
    }
}

/// 提示された結び付けの値と招待を照合する（`LIFE-9`）。結び付けが無ければ照会を呼ばない。
///
/// # Errors
/// 照合が通らなければ [`RegisterFinishError::Rejected`]、照会の失敗なら [`RegisterFinishError::LookupFailed`]。
pub(crate) fn bind_registration(
    state: WebauthnStateId,
    presented: Option<RegistrationBinding>,
    invitation: PresentedInvitation,
    lookup: &impl RegistrationStateLookup,
    now_ms: i64,
) -> Result<BoundRegistration, RegisterFinishError> {
    let Some(binding) = presented else {
        return Err(RegisterFinishError::Rejected(
            RegisterFinishRejection::Binding(BindingRejectReason::Missing),
        ));
    };
    let (mark, expires_at_ms) = binding::RegistrationBinding::verify_reason(
        &state,
        Some(binding.secret()),
        &invitation,
        lookup,
        now_ms,
    )
    .map_err(|e| match e {
        RegistrationBindingFailure::Rejected(reason) => {
            RegisterFinishError::Rejected(RegisterFinishRejection::Binding(reason))
        }
        RegistrationBindingFailure::LookupFailed => RegisterFinishError::LookupFailed,
    })?;
    Ok(BoundRegistration {
        state,
        invitation,
        binding,
        expires_at_ms,
        bound_at_ms: now_ms,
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
/// `now_ms` が state の期限以後（ちょうども）か、照合の時刻より前なら、store を呼ばず
/// [`RegisterFinishError::Rejected`]。
pub(crate) async fn complete_registration<S: InvitationStore + ?Sized>(
    store: &S,
    bound: BoundRegistration,
    verified: VerifiedRegistration,
    new_principal: PrincipalId,
    now_ms: i64,
) -> Result<PrincipalId, RegisterFinishError> {
    if bound.state != verified.state {
        return Err(RegisterFinishError::Internal);
    }
    // 照合の時刻より戻った時刻は、厳しい側に倒して受けない。
    if now_ms < bound.bound_at_ms {
        return Err(RegisterFinishError::Rejected(
            RegisterFinishRejection::ClockWentBack,
        ));
    }
    // AUDB-16: now < expires_at のときだけ有効。
    if now_ms >= bound.expires_at_ms {
        return Err(RegisterFinishError::Rejected(
            RegisterFinishRejection::Binding(BindingRejectReason::Expired),
        ));
    }
    let redemption = InvitationRedemption::new(
        bound.invitation,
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
        | Rejection::Collision
        | Rejection::ActorNotAccepted
        | Rejection::DifferentLedger
        | Rejection::UnregisteredLedger
        | Rejection::LedgerRecordRequired
        | Rejection::StateMismatch => RegisterFinishError::Internal,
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
