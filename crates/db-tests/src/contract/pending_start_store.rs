//! `client` の開始した値の保存の口（`PendingStartStore`）の契約ケース（`OCL-49`・#8097・`D-2026-12-30-11`）。
//! 流す入口は [`crate::suite::pending_start_store`]。組込み先は [`PendingStartStoreEnvironment`]・
//! future を進める関数・応答 1 回の上限の時間・期限の過ぎた行の消し方の宣言を渡す。名前は仮称。
//!
//! 保存の失敗を起こせる組込み先は、[`PendingStartFaultEnvironment`] も実装して任意の 5 件を流せる
//! （[`crate::suite::pending_start_store_unconfirmed_consume`]）。
//!
//! 合否は口の戻り値だけで決め、不合格の理由は固定の文にする。鍵と値は実行ごとに作る合成値で、
//! 実の資格情報を使わない（SECR-23〜SECR-27）。合格は確定の根拠にしない（ACPT-7）。

mod cases;
mod fault;
#[cfg(test)]
mod fault_mocks;
mod harness;
#[cfg(test)]
mod mocks;

use std::future::Future;
use std::num::NonZeroU32;

use fandhe_auth_client::pending_port::PendingStartStore;

pub(crate) use cases::{PASSED_TIME_ONLY, store_cases};
pub(crate) use fault::fault_cases;
pub use fault::{PendingFault, PendingStartFaultEnvironment};
pub(crate) use harness::{PendingCx, PendingDrive, run, synthetic_text};

pub use crate::contract::session_token_store::{EnvironmentFailed, LateCommit, Task};

/// 期限の過ぎた行を、保存先がどう消すかの宣言（`D-2026-12-30-12`）。既定の値は無く、報告に必ず出る。
/// non_exhaustive を付けない理由: 組込み先が必ずどちらかを選ぶ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiredRowDeletion {
    /// `purge_expired` だけが行を消す。
    PurgeOnly,
    /// 保存先が自動でも消す。
    Automatic {
        /// 期限に足して消す、時計のずれの見込みの秒数。実際の設定と同じ値を渡す（試験では確かめられない）。
        skew_margin_secs: NonZeroU32,
    },
}

impl ExpiredRowDeletion {
    /// 見込む分がこの秒数より短い宣言では、保存先の時計を見る 1 件を「確かめられない」にする。
    const SHORT_MARGIN_SECS: u32 = 10;

    pub(crate) fn margin_too_short(self) -> bool {
        matches!(self, ExpiredRowDeletion::Automatic { skew_margin_secs }
            if skew_margin_secs.get() < Self::SHORT_MARGIN_SECS)
    }
}

/// 保存の口を試験で組むための、組込み先の環境。試験の依存でだけ実装する。
///
/// 守る条件（型では保証できない）:
/// - [`new_records`](Self::new_records) は、呼ぶたびに空の新しい保存先を作る（消した件数を数えるので、
///   ほかの行があってはならない）。
/// - [`open`](Self::open) の 2 つの口は、接続の束・プロセス内の写し・lock の表を共有しない。`clone` を
///   返さない。共有するのは保存先だけ。
/// - 直列化の失敗などの一時的な競合は、本番と同じ口の中で送り直す。環境だけで送り直すと、本番の口を確かめたことに
///   ならない。同時の `put`・`consume_once` の `Err` は不合格。
pub trait PendingStartStoreEnvironment {
    /// 1 つの保存先を指すもの。
    type Records;
    /// 保存の口。
    type Store: PendingStartStore;

    /// 空の新しい保存先を作る。
    fn new_records(&self) -> impl Future<Output = Result<Self::Records, EnvironmentFailed>>;

    /// 同じ保存先を指す、別のインスタンスの口を開く。
    fn open(
        &self,
        records: &Self::Records,
    ) -> impl Future<Output = Result<Self::Store, EnvironmentFailed>>;

    /// 今の時刻（UNIX 秒）。ケースはこの値の近くに期限を置き、実時間の経過は待たない。
    /// 保存先が自動で消すなら、保存先の時計と合う実際の時刻を返す。
    fn now_unix_secs(&self) -> i64;
}
