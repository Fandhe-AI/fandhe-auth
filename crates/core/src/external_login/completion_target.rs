//! 完了のときの接続・目的の照合（仮称。TASK-729 9/10。`PLG-1`・`PLG-2` の (3)(4)）。
//!
//! 役割: 消費した [`FlowState`] が固定した接続・目的と、組込み先が渡す期待値を照らす。接続・Plugin は常に
//! `FlowState` の値を使い、コールバックの入力から選び直さない（`PLG-1`）。接続 ID はバイト列の完全一致で比べる。
//!
//! 前提: `consume_flow_state` を通し、`verify_browser_binding` が返した証明型を渡す（型で強制）。I/O・時刻・乱数・ログを持たない（`DPOL-1`）。
//! 限界: 別の処理の `state`（`FlowMismatch`）は作らない（期待する処理 ID の口は未定。`PLG-2` の (2)）。
//! この module があることは `PLG-1`・`PLG-2` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called by the completion entry (`complete`), which has no production caller until #8217"
    )
)]

use super::binding::BrowserBindingVerified;
use super::complete_error::CompleteRejectReason;
use core::fmt;

use super::{CompleteError, ConnectionId, FlowPurpose, RestoredFlow};

/// 接続・目的の照合を通した印。作る道は [`verify_completion_target`] の成功だけで、複製できない。
/// 後続の検査（接続の状態など）はこの印を受け取り、照合の順序を型で強制する。
pub(crate) struct CompletionTargetVerified<'a> {
    flow_state: &'a RestoredFlow,
}

impl<'a> CompletionTargetVerified<'a> {
    /// 照合した流れ。
    pub(crate) fn flow_state(&self) -> &'a RestoredFlow {
        self.flow_state
    }
}

impl fmt::Debug for CompletionTargetVerified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompletionTargetVerified")
    }
}

/// 完了のコールバックの接続・目的を、固定した値と照らす。
/// 接続が違えば `ConnectionMismatch`、目的が違えば `PurposeMismatch`（外向きは `CompleteError` の 1 種類。`PLG-32`）。
pub(crate) fn verify_completion_target<'a>(
    verified: &BrowserBindingVerified<'a>,
    callback_connection: &ConnectionId,
    purpose: FlowPurpose,
) -> Result<CompletionTargetVerified<'a>, CompleteError> {
    let state = verified.flow_state();
    if state.connection_id().as_str().as_bytes() != callback_connection.as_str().as_bytes() {
        return Err(CompleteError::new(CompleteRejectReason::ConnectionMismatch));
    }
    if state.purpose() != purpose {
        return Err(CompleteError::new(CompleteRejectReason::PurposeMismatch));
    }
    Ok(CompletionTargetVerified { flow_state: state })
}
