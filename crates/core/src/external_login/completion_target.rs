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
        reason = "crate-private until the completion entry point lands (TASK-724); only tests call this yet"
    )
)]

use super::binding::BrowserBindingVerified;
use super::complete_error::CompleteRejectReason;
use super::{CompleteError, ConnectionId, FlowPurpose};

/// 完了のコールバックの接続・目的を、固定した値と照らす。
/// 接続が違えば `ConnectionMismatch`、目的が違えば `PurposeMismatch`（外向きは `CompleteError` の 1 種類。`PLG-32`）。
pub(crate) fn verify_completion_target(
    verified: &BrowserBindingVerified<'_>,
    callback_connection: &ConnectionId,
    purpose: FlowPurpose,
) -> Result<(), CompleteError> {
    let state = verified.flow_state();
    if state.connection_id().as_str().as_bytes() != callback_connection.as_str().as_bytes() {
        return Err(CompleteError::new(CompleteRejectReason::ConnectionMismatch));
    }
    if state.purpose() != purpose {
        return Err(CompleteError::new(CompleteRejectReason::PurposeMismatch));
    }
    Ok(())
}
