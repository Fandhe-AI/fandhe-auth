//! 外部 IdP の再認証の結果の検査（仮称。TASK-746 3/6。`PLG-39` の core の部分）。
//!
//! 役割: step-up の結果が「再認証して、窓の内の新しい時刻を返した」場合だけ満たしたと判定する。
//! 時刻なし・古い値・要求に非対応は「不明」とし、満たしたものとして扱う経路を置かない（`A-2026-10-30-7`・`PLG-16`）。
//!
//! 根拠: `PLG-39`・`HOST-17`・`DPOL-1`・`DPOL-3`・`SIGN-17` の向き（端は満たさない側）。窓の既定値は置かない。
//! 時刻は署名で守られた値（OIDC の `auth_time`・SAML の `AuthnInstant`）だけで、OAuth 型は常に不明。
//! 満たした結果はセッションの `auth_time` や重要な操作の再認証を満たしたことを表さない（`SESS-13`・`IDLK-5`・`IDLK-17`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。`PLG-39` は検討中のままで、この module があることは満たしたことを意味しない（`ACPT-7`）。
//! I/O・時刻・乱数・ログを持たない。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no completion entry calls this yet (TASK-724, TASK-752); only tests call these"
    )
)]

use std::time::Duration;

use super::FlowPurpose;
use crate::external_assertion::{EvidenceKind, VerificationScope};

// TODO(TASK-743): 方式ごとの検証済みの根拠にこの時刻を載せ、「不明」を表す欄を足す。
// TODO(TASK-752): 開始で受け付けた時刻を FlowState から渡す。
// TODO(TASK-724): 完了の処理から呼び、Err は CompleteError の 1 種類に畳む。

/// 署名で守られた値から取った認証の時刻（UTC のミリ秒）。`VerificationScope` を持つ検証の側だけが作れる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifiedAuthTime {
    at_ms: i64,
}

impl VerifiedAuthTime {
    pub(crate) fn new(_scope: &VerificationScope, at_ms: i64) -> Self {
        Self { at_ms }
    }
}

/// step-up を満たした結果。確かめた新しい時刻を運ぶ。作れるのは検査の関数だけ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StepUpSatisfied {
    auth_time_ms: i64,
}

impl StepUpSatisfied {
    pub(crate) fn auth_time_ms(&self) -> i64 {
        self.auth_time_ms
    }
}

/// 満たさない（不明）の内部の理由。外向きは 1 種類に畳む（`PLG-32`・`THRT-25`）。値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StepUpNotSatisfied {
    NotStepUp,
    MethodWithoutSignedTime,
    AuthTimeMissing,
    BeforeRequest,
    OutsideWindow,
    InFuture,
    WindowUnset,
    WindowInvalid,
    Overflow,
}

/// 再認証の結果を検査する。満たすのは全条件を通ったときだけ。
/// - 前提: `window` は組込み先が設定で渡す既存の再認証の窓。`requested_at_ms` は要求を出した時刻
/// - 戻り値: 満たしたときだけ `Ok`
/// - エラー: それ以外は全て「不明」
pub(crate) fn check_step_up_result(
    purpose: FlowPurpose,
    kind: EvidenceKind,
    auth_time: Option<VerifiedAuthTime>,
    requested_at_ms: i64,
    now_ms: i64,
    window: Option<Duration>,
) -> Result<StepUpSatisfied, StepUpNotSatisfied> {
    use StepUpNotSatisfied as N;
    if !purpose.reauth_requirement().is_required() {
        return Err(N::NotStepUp);
    }
    // 方式が足されたらここでコンパイルが止まる（fail-closed）。
    match kind {
        EvidenceKind::Oidc | EvidenceKind::Saml => {}
        EvidenceKind::OAuth => return Err(N::MethodWithoutSignedTime),
    }
    let window = window.ok_or(N::WindowUnset)?;
    // 切り捨ては窓が短くなる側。
    let window_ms = i64::try_from(window.as_millis()).map_err(|_| N::WindowInvalid)?;
    if window_ms == 0 {
        return Err(N::WindowInvalid);
    }
    let at = auth_time.ok_or(N::AuthTimeMissing)?.at_ms;
    if at > now_ms {
        return Err(N::InFuture);
    }
    // 要求より前の値は IdP が要求を無視して既存のセッションの時刻を返した形。
    if at < requested_at_ms {
        return Err(N::BeforeRequest);
    }
    let elapsed = now_ms.checked_sub(at).ok_or(N::Overflow)?;
    if elapsed >= window_ms {
        return Err(N::OutsideWindow);
    }
    Ok(StepUpSatisfied { auth_time_ms: at })
}
