//! 遅れを許す方式 (ii)（TASK-482 5/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: commit 済みの発行の成功の値を、保存先の到達を待たず直ちに返す。転送は後の `transfer_pass` が
//! 保存先の位置から追いつく。転送元の記録は消さず印も付けない（AAUD-9）。
//! この段は上限の値を保つだけで、遅れの測定・上限の強制・超過の件数は 6/8。
//! 転送元・保存先・時計に触れない。環境変数・設定・feature を持たない（DPOL-30〜32）。

use std::fmt;

use super::TransferSeq;
use super::mode::{LagPolicy, MaxLag};

/// 返した時点で保存先へ未到達でありうる位置と、許す遅れの上限。位置の値は `Debug` に出さない（AAUD-30）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LagTicket {
    target: TransferSeq,
    max_lag: MaxLag,
}

impl LagTicket {
    /// 保存先に届くべき位置。
    pub fn target(&self) -> TransferSeq {
        self.target
    }

    /// 許す遅れの上限。
    pub fn max_lag(&self) -> MaxLag {
        self.max_lag
    }
}

impl fmt::Debug for LagTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LagTicket")
            .field("max_lag", &self.max_lag)
            .finish()
    }
}

/// 保存先の到達を待たず `issued` を返す。
pub fn respond_before_transfer<T>(
    policy: &LagPolicy,
    issued: T,
    target: TransferSeq,
) -> (T, LagTicket) {
    (
        issued,
        LagTicket {
            target,
            max_lag: policy.max_lag(),
        },
    )
}
