//! トークン要求での `code_verifier` の利用（仮称。TASK-730 4/8。`PLG-6`・`AUDB-73`・`SECR-16`）。
//!
//! 役割: 結び付けの照合を通った流れ（[`BrowserBindingVerified`]）から、暗号化した `code_verifier` を復号する。
//! 復号の失敗・形の不正は拒否する（fail-closed）。復号した値は秘密値の型のまま、完了の入口が Plugin の完了の入力で渡す。
//! 成功の印 [`CodeExchangeAccepted`] は流れと Plugin の呼び出しを指し、完了の入口だけが作る。
//!
//! 境界: 照合するのは外部 IdP で、本体は `code_verifier` と `code_challenge` を自分で比べない。交換は Plugin が行い、
//! 本体が持つのは「Plugin が失敗を返した呼び出し・交換の成功の応答が無い呼び出し・別の呼び出しの結果を成功にしない」判定だけ（記録票 R6）。
//! 暗号化は組込み先の口（`DPOL-47`）。
//!
//! やらないこと: 交換の公開の型（`TASK-714`）／トークン応答の形（`TASK-731`）／S256 に対応しない IdP の登録拒否（`TASK-743`）。
//! この module があることは `PLG-6` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "used by `complete`, which has no production caller until #8217"
    )
)]

use core::fmt;

use super::binding::BrowserBindingVerified;
use super::complete_error::CompleteRejectReason;
use super::connection_validate::ValidConnection;
use super::flow_seal::{FlowCipherPort, SealContext};
use super::pkce::CodeVerifier;
use super::{CompleteError, RestoredFlow};
use crate::external_assertion::{CallMark, VerificationScope};

/// ある流れの交換が受け入れられた印。どの呼び出しの交換かも持ち、複製できない。
///
/// 作るのは完了の入口（`complete`）で、呼び出しの中で登録した `token_endpoint` への POST が成功の応答を得て、
/// 同じ呼び出しが結果を返したときだけ。本体は送った中身が正しいかは見ない（`PLG-22`）。
pub(crate) struct CodeExchangeAccepted<'a> {
    flow_state: &'a RestoredFlow,
    call: CallMark,
}

impl<'a> CodeExchangeAccepted<'a> {
    /// 結び付けを通った流れと、その呼び出しの検証の印から作る。結果からは作れない。
    pub(super) fn from_call(
        verified: &BrowserBindingVerified<'a>,
        scope: &VerificationScope,
    ) -> Self {
        Self {
            flow_state: verified.flow_state(),
            call: scope.call_mark().clone(),
        }
    }

    /// 交換した流れ。
    pub(crate) fn flow_state(&self) -> &'a RestoredFlow {
        self.flow_state
    }

    /// 交換した呼び出し。
    pub(crate) fn call_mark(&self) -> &CallMark {
        &self.call
    }
}

impl fmt::Debug for CodeExchangeAccepted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeExchangeAccepted")
    }
}

/// 結び付けの照合を通った流れの `code_verifier` を復号する。交換の直前にだけ呼び、交換の後は持たない（`PLG-6`）。
///
/// 関連データの接続と Plugin は検査済みの接続から取る。復号の失敗・形の不正は `DependencyUnavailable`。
pub(crate) fn open_code_verifier(
    verified: &BrowserBindingVerified<'_>,
    connection: &ValidConnection,
    cipher: &dyn FlowCipherPort,
) -> Result<CodeVerifier, CompleteError> {
    let state = verified.flow_state();
    let unavailable = || CompleteError::new(CompleteRejectReason::DependencyUnavailable);
    let context = SealContext::code_verifier(
        state.flow_id(),
        connection.connection_id(),
        connection.plugin_id(),
    );
    let opened = cipher
        .open(&context, state.sealed_code_verifier())
        .map_err(|_| unavailable())?;
    CodeVerifier::from_opened(opened).ok_or_else(unavailable)
}
