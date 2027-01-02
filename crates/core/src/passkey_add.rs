//! 本人が passkey を追加する操作の start・finish の入口（`SESS-38`・`PKEY-14`。`TASK-236` 4/8）。
//!
//! 両方の入口で再認証の鮮度の共通の関門を通す。credential が増えるのは finish なので、start だけにしない。
//! 関門は state の発行・消費より前に置き、拒否では保存先・乱数・検証の口に触れない。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`）。
//! 名前の保存と応答は `TASK-195`、state の有効期間の値は `TASK-192`。
//! 追加の通知の記録（`LIFE-21`）と追加の記録（`AAUD-15`）を残さないので、`TASK-254`・`TASK-484` の前に本番の経路へつながない。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use std::time::Duration;

use fandhe_auth_secret::SecretString;

use crate::authenticated_principal::AuthenticatedPrincipal;
use crate::db_contract::{
    CredentialAddition, CredentialStore, SessionStore, StoreError, WebauthnStateStore,
};
use crate::invitation::{RegistrationResponseRejection, RegistrationVerifyPort};
use crate::passkey_state::{
    FinishExpectation, FinishStateError, IssueStateError, StateBinding, StateId,
    consume_finish_state_id, issue_state,
};
use crate::ports::Rng;
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::reauth_gate::{ReauthGateRefusal, require_fresh};

#[cfg(test)]
mod tests;

/// start の要求。本人は受けず、主体のセッションを関門が引いた結果からだけ取る（`PKEY-41`）。
pub(crate) struct PasskeyAddStartRequest<'a> {
    pub(crate) principal: AuthenticatedPrincipal<'a>,
    /// state に保存する不透明な本体。
    pub(crate) body: &'a SecretString,
    /// 判定と書き込みに使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// state の有効期間（ミリ秒）。
    pub(crate) ttl_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
}

/// finish の要求。応答の中身は検証の口の実装が持ち、本体は受け取らない。
pub(crate) struct PasskeyAddFinishRequest<'a> {
    pub(crate) principal: AuthenticatedPrincipal<'a>,
    pub(crate) state_id: &'a StateId,
    pub(crate) now_ms: i64,
    pub(crate) window: Option<Duration>,
}

/// start の拒否の内部の分類。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasskeyAddStartError {
    /// 関門の拒否。専用のエラーは [`ReauthGateRefusal::fold`] で得る（`SESS-45`）。
    Gate(ReauthGateRefusal),
    /// state の発行の失敗。
    State(IssueStateError),
}

/// finish の拒否の内部の分類。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasskeyAddFinishError {
    /// 関門の拒否。state は消費していない。
    Gate(ReauthGateRefusal),
    /// state が使えない（未知・消費済み・期限切れ・種類や本人の違い）。
    State(FinishStateError),
    /// 登録の応答の検証が通らない（`PKEY-13`）。state は消費済み。
    ResponseInvalid,
    /// 登録の失敗。`Unknown` は反映済みかもしれず、成功と読まない（`AUDB-28`）。
    Register(StoreError),
}

impl PasskeyAddFinishError {
    /// 関門と条件つきの登録の拒否の外向きの種類。state の拒否などは `None`（`THRT-25`）。
    pub(crate) fn session_rejection(self) -> Option<ReauthGateRejection> {
        match self {
            Self::Gate(refusal) => Some(refusal.fold()),
            Self::Register(error) => ReauthGateRejection::of_acting_write(error),
            Self::State(_) | Self::ResponseInvalid => None,
        }
    }
}

/// 再認証を確かめてから、本人の追加登録の state を発行する。
///
/// - 戻り値: `StateId` だけ。
/// - エラー: `Err` では state を使えない。再試行しない。拒否でセッションは失効させない（`SESS-45`）。
pub(crate) async fn start_passkey_add<S, W>(
    sessions: &S,
    states: &W,
    rng: &dyn Rng,
    request: PasskeyAddStartRequest<'_>,
) -> Result<StateId, PasskeyAddStartError>
where
    S: SessionStore,
    W: WebauthnStateStore + ?Sized,
{
    let holder = require_fresh(
        sessions,
        request.principal.presented(),
        request.now_ms,
        request.window,
    )
    .await
    .map_err(PasskeyAddStartError::Gate)?;
    let binding = StateBinding::AddPasskey(holder.into_principal());
    issue_state(
        states,
        rng,
        &binding,
        request.body,
        request.now_ms,
        request.ttl_ms,
    )
    .await
    .map_err(PasskeyAddStartError::State)
}

/// 再認証を確かめ、state の消費と応答の検証を通ってから、本人に credential を登録する。
///
/// - 前提: 本人は state からではなくセッションから取り、state の本人と一致しなければ拒否する。
/// - 書き込みは操作中のセッションの有効性と本人が登録済みであることを条件にする 1 操作（`SESS-38`・`IDLK-17`・`AUDB-2`）。
/// - エラー: `Err` は登録済みと扱わない。再試行しない（`AUDB-30`）。拒否でセッションは失効させない（`SESS-45`）。
pub(crate) async fn finish_passkey_add<S, W, C, V>(
    sessions: &S,
    states: &W,
    credentials: &C,
    verifier: &V,
    request: PasskeyAddFinishRequest<'_>,
) -> Result<(), PasskeyAddFinishError>
where
    S: SessionStore,
    W: WebauthnStateStore + ?Sized,
    C: CredentialStore,
    V: RegistrationVerifyPort + ?Sized,
{
    let holder = require_fresh(
        sessions,
        request.principal.presented(),
        request.now_ms,
        request.window,
    )
    .await
    .map_err(PasskeyAddFinishError::Gate)?;
    let state = consume_finish_state_id(
        states,
        request.state_id,
        FinishExpectation::AddPasskey(holder.principal()),
        request.now_ms,
    )
    .await
    .map_err(PasskeyAddFinishError::State)?;
    let credential_id = verifier
        .verify_registration(state.body())
        .map_err(|_: RegistrationResponseRejection| PasskeyAddFinishError::ResponseInvalid)?;
    // TODO(TASK-254): 追加の通知の記録を登録と合わせて残す（`LIFE-21`）。
    // TODO(TASK-484): 追加の監査の記録を残す（`AAUD-15`）。
    let addition = CredentialAddition::new(holder.into_acting_session(), credential_id);
    credentials
        .register_additional_credential(&addition)
        .await
        .map_err(PasskeyAddFinishError::Register)
}
