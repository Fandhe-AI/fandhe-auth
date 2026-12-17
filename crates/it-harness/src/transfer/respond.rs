//! 2 方式を 1 つの型付きの引数で切り替える入口（TASK-482 5/8。AAUD-11）。試験専用。
//!
//! 両方の腕を `_` なしで書く。方式の選びは `TASK-29`（既定の方式は持たない）。

use super::await_response::{AwaitError, AwaitStats, WaitClock, await_before_response};
use super::bounded_lag::{LagTicket, respond_before_transfer};
use super::mode::TransferMode;
use super::{AppendOnlySink, TransferSeq, TransferSource};

/// 応答の結果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Responded {
    /// (i) 保存先に届いてから返した。
    AfterTransfer(AwaitStats),
    /// (ii) 届く前に返した。
    BeforeTransfer(LagTicket),
}

/// 方式に従って `issued` を返す。(i) は届くまで返さず、(ii) は直ちに返す。
pub fn respond<T>(
    mode: &TransferMode,
    issued: T,
    target: TransferSeq,
    src: &mut dyn TransferSource,
    sink: &mut dyn AppendOnlySink,
    clock: &mut dyn WaitClock,
) -> Result<(T, Responded), AwaitError> {
    match mode {
        TransferMode::AwaitBeforeResponse(policy) => {
            let (v, stats) = await_before_response(policy, issued, target, src, sink, clock)?;
            Ok((v, Responded::AfterTransfer(stats)))
        }
        TransferMode::BoundedLag(policy) => {
            let (v, ticket) = respond_before_transfer(policy, issued, target);
            Ok((v, Responded::BeforeTransfer(ticket)))
        }
    }
}
