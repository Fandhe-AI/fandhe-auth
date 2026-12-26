//! 復旧コードの検証と消費（`LIFE-24`・`LIFE-25`・`LIFE-62`・`THRT-25`・`HOST-26`・`AUDB-12`）。
//!
//! 2 段に分ける。段 1 [`verify_recovery_code`] は状態を変えない。段 2 [`start_recovery_with_verified_codes`] だけが、
//! 復旧コードと確認コードの両方の印を受けて、消費と復旧セッションの発行を 1 操作で行う（`D-2026-12-12-14` の (3)(a)）。
//! 消費だけの契約の操作は呼ばない。確認コードの印の本番の作り方は無く、本番から段 2 へ届く道はまだ無い。
//! 試行の制限の口は段 1 でだけ呼ぶ（要求ごとの 2 回目の `admit` は拒否されうる）。
//! HTTP は受けない。名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use crate::db_contract::{
    ChangeKind, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeStore, RecoveryFlowStore,
    RecoveryStart, SessionId, StoreError,
};
use crate::recovery_code_issue::parse_recovery_code;
use crate::uniform_failure::RecoveryFailureReason;

#[cfg(test)]
mod tests;

/// 段 1 を通った復旧コード。受理ではなく、確認コードの段へ進んでよいことだけを表す。
/// `Clone`・`PartialEq`・`Display` を持たず、`Debug` は固定の文字列（`SECR-11`・`SECR-23`）。
pub(crate) struct VerifiedRecoveryCode {
    code: PresentedRecoveryCode,
}

impl fmt::Debug for VerifiedRecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedRecoveryCode(..)")
    }
}

/// 本人の確認コードの検証が通った印。本番で作る関数は、確認コードの検証と一緒に足す。
pub(crate) struct RecoveryConfirmationAccepted {
    principal: PrincipalId,
}

impl fmt::Debug for RecoveryConfirmationAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryConfirmationAccepted(..)")
    }
}

/// 段 1 の拒否。値を持たない（`SECR-23`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryCodeVerifyError {
    /// 前段の試行の制限が許可しなかった。一様な表示に畳むかは未決（`UISF-33`）。
    NotAdmitted,
    /// 提示を受け付けない。画面には [`RecoveryFailureReason::fold`] の結果だけを出す。
    Refused(RecoveryFailureReason),
    /// 照会の失敗。成功と読まない（`AUDB-28`）。
    Lookup(StoreError),
}

impl fmt::Debug for RecoveryCodeVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodeVerifyError(..)")
    }
}

/// 段 2 の拒否。値を持たない（`SECR-23`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryRedeemError {
    /// 印の本人の不一致か、保存先の拒否（使用済みを含む）。
    Refused(RecoveryFailureReason),
    /// 期限が時刻以前。保存先は呼んでいない。
    InvalidExpiry,
    /// 開始の操作の失敗。`Unknown` は反映済みかもしれず、成功と読まない（`AUDB-28`）。
    Start(StoreError),
}

impl fmt::Debug for RecoveryRedeemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryRedeemError(..)")
    }
}

/// 段 1: 提示されたコードが、本人の未使用のコードかを確かめる。状態は変えない。
///
/// - 前提: `principal` はハンドルから引いた本人。引けなければ `None`（照会の回数は変えない。`THRT-25`）。
/// - 戻り値: 通ったときだけ [`VerifiedRecoveryCode`]。
/// - エラー: 値を見る前に `gate` を 1 回だけ問い、拒否なら保存先に触れない。再試行しない（`AUDB-30`）。
pub(crate) async fn verify_recovery_code<G, R>(
    gate: &G,
    store: &R,
    principal: Option<&PrincipalId>,
    presented: &SecretString,
) -> Result<VerifiedRecoveryCode, RecoveryCodeVerifyError>
where
    G: AttemptGate + ?Sized,
    R: RecoveryCodeStore,
{
    use RecoveryCodeVerifyError::{Lookup, NotAdmitted, Refused};

    match gate.admit(AttemptKind::RecoveryCode, principal).await {
        AttemptDecision::Allow => {}
        AttemptDecision::Deny => return Err(NotAdmitted),
    }
    let (id, secret) =
        parse_recovery_code(presented).ok_or(Refused(RecoveryFailureReason::CodeMalformed))?;
    let owner = store
        .find_recovery_code_owner(&id, &secret)
        .await
        .map_err(Lookup)?;
    let principal = principal.ok_or(Refused(RecoveryFailureReason::UnknownHandle))?;
    if owner.as_ref() != Some(principal) {
        return Err(Refused(RecoveryFailureReason::CodeRejected));
    }
    let code = PresentedRecoveryCode::new(principal.clone(), id, secret)
        .ok_or(Refused(RecoveryFailureReason::CodeMalformed))?;
    Ok(VerifiedRecoveryCode { code })
}

/// 段 2: 2 つの印を使い切り、コードの消費と復旧セッションの発行を 1 操作で行う（`LIFE-62`）。
///
/// - 前提: `session` と `expires_at_ms` は呼び出し側が決める。試行の制限はここでは問わない。
/// - 戻り値: 保存先が成功を返したときだけ `Ok`。
/// - エラー: 本人の不一致と期限の不正は保存先を呼ばない。再試行しない（`AUDB-30`）。
pub(crate) async fn start_recovery_with_verified_codes<F: RecoveryFlowStore>(
    flow: &F,
    code: VerifiedRecoveryCode,
    confirmation: RecoveryConfirmationAccepted,
    session: SessionId,
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<(), RecoveryRedeemError> {
    let refused = RecoveryRedeemError::Refused(RecoveryFailureReason::CodeRejected);
    if code.code.principal() != &confirmation.principal {
        return Err(refused);
    }
    let start = RecoveryStart::new(code.code, session, expires_at_ms, now_ms)
        .ok_or(RecoveryRedeemError::InvalidExpiry)?;
    // 消費（失効）と復旧セッションの発行を同じ単位で記録する（`HOST-11`）。消費の記録の種別は契約で未決。
    let recorded = Recorded::new(start, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    flow.start_recovery(recorded).await.map_err(|e| match e {
        StoreError::Rejected(_) => refused,
        StoreError::Retryable | StoreError::Unknown => RecoveryRedeemError::Start(e),
    })
}
