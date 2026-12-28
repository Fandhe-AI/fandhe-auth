//! トークン要求での `code_verifier` の利用（仮称。TASK-730 4/8。`PLG-6`・`AUDB-73`・`SECR-16`）。
//!
//! 役割: 結び付けの照合を通った流れ（[`BrowserBindingVerified`]）から、暗号化した `code_verifier` を交換のときだけ復号し、
//! 秘密値の型のまま交換の口へ渡す。`Ok` のときだけ成功にする。復号の失敗・形の不正では口を呼ばない（fail-closed）。
//! 成功の印 [`CodeExchangeAccepted`] は交換した流れを指し、この module だけが作る。口は受理だけを返すので流れを選べない。
//! 限界: Plugin が並行の処理やキャッシュの中で結果を取り違える場合は、この印では見分けられない。
//!
//! 境界: 照合するのは外部 IdP で、本体は `code_verifier` と `code_challenge` を自分で比べない。本体が持つのは
//! 「受け入れなかった交換を成功にしない」判定だけ（記録票 R6）。暗号化は組込み先の口（`DPOL-47`）。
//!
//! やらないこと: 交換の公開の型（`TASK-714`）／トークン応答の形（`TASK-731`）／S256 に対応しない IdP の登録拒否（`TASK-743`）。
//! この module があることは `PLG-6` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the entry in `complete` only reuses the decryption; the exchange port is not wired (#7788)"
    )
)]

use core::fmt;
use std::future::Future;

use super::binding::BrowserBindingVerified;
use super::complete_error::CompleteRejectReason;
use super::pkce::{CodeVerifier, CodeVerifierCipherPort};
use super::{CompleteError, FlowState, PluginError};

/// 交換の口が返す受理。どの流れの交換かは持たない。トークン応答の形は `TASK-731`・`TASK-714` が受ける。
pub(crate) struct ExchangeAcknowledged;

/// ある流れの交換が受け入れられた印。作る道は [`exchange_authorization_code`] の成功だけで、複製できない。
pub(crate) struct CodeExchangeAccepted<'a> {
    flow_state: &'a FlowState,
}

impl<'a> CodeExchangeAccepted<'a> {
    /// 交換した流れ。
    pub(crate) fn flow_state(&self) -> &'a FlowState {
        self.flow_state
    }
}

impl fmt::Debug for CodeExchangeAccepted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeExchangeAccepted")
    }
}

/// 交換を受け持つ口。外部 IdP へ `code_verifier` を送る側（Plugin）が実装する。
/// 外部 IdP が拒否したら `Err` で返す。値をログ・誤りに載せない（`SECR-23`）。
// TODO(TASK-714): Plugin の公開の型に置き換える。
pub(crate) trait CodeExchangePort {
    /// 認可コードを `code_verifier` つきでトークンに交換する。
    fn exchange(
        &self,
        verifier: &CodeVerifier,
    ) -> impl Future<Output = Result<ExchangeAcknowledged, PluginError>> + Send;
}

/// 結び付けの照合を通った流れの `code_verifier` を復号する。交換の直前にだけ呼び、交換の後は持たない（`PLG-6`）。
///
/// 復号の失敗・形の不正は `DependencyUnavailable`。
pub(crate) fn open_code_verifier(
    verified: &BrowserBindingVerified<'_>,
    cipher: &dyn CodeVerifierCipherPort,
) -> Result<CodeVerifier, CompleteError> {
    let state = verified.flow_state();
    let unavailable = || CompleteError::new(CompleteRejectReason::DependencyUnavailable);
    let opened = cipher
        .open(state.flow_id(), state.sealed_code_verifier())
        .map_err(|_| unavailable())?;
    CodeVerifier::from_opened(opened).ok_or_else(unavailable)
}

/// 交換のときだけ復号して交換の口へ渡す（`PLG-6`）。
///
/// 復号の失敗・形の不正は `DependencyUnavailable`、口の `Err` は種別によらず `PluginRejected` に畳む（`PLG-32`・`PLG-38`）。
pub(crate) async fn exchange_authorization_code<'a>(
    verified: &BrowserBindingVerified<'a>,
    cipher: &dyn CodeVerifierCipherPort,
    exchanger: &impl CodeExchangePort,
) -> Result<CodeExchangeAccepted<'a>, CompleteError> {
    let state = verified.flow_state();
    let verifier = open_code_verifier(verified, cipher)?;
    exchanger
        .exchange(&verifier)
        .await
        .map(|ExchangeAcknowledged| CodeExchangeAccepted { flow_state: state })
        .map_err(|_| CompleteError::new(CompleteRejectReason::PluginRejected))
}
