//! 転送の方式の型（TASK-482 4/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 方式を試験のコードが型付きの引数として明示的に渡すための型。既定の方式・既定値・候補の値は持たない
//! （fail-closed）。環境変数・設定ファイル・feature で切り替える経路を作らない（DPOL-30〜32）。
//! 方式と上限の値は `TASK-29` で決める。名前・形は仮称で、人が確認する。

use std::fmt;
use std::num::NonZeroUsize;
use std::time::Duration;

/// 構築の誤り。固定の文言だけで、値を載せない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferModeError {
    /// 待ちの上限が 0。
    InvalidWaitLimit,
    /// 試行の間隔が 0。
    InvalidPollInterval,
}

impl fmt::Display for TransferModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidWaitLimit => "wait limit must be greater than zero",
            Self::InvalidPollInterval => "poll interval must be greater than zero",
        })
    }
}

impl std::error::Error for TransferModeError {}

/// 応答の前に待つ上限。0 は作れない。既定値は無い。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitLimit(Duration);

impl WaitLimit {
    /// 0 でない上限から作る。
    pub fn new(limit: Duration) -> Result<Self, TransferModeError> {
        if limit.is_zero() {
            return Err(TransferModeError::InvalidWaitLimit);
        }
        Ok(Self(limit))
    }

    /// 上限の時間。
    pub fn get(&self) -> Duration {
        self.0
    }
}

/// 方式 (i) の設定。既定値は無い。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwaitPolicy {
    wait_limit: WaitLimit,
    poll_interval: Duration,
    batch_limit: NonZeroUsize,
    max_batches_per_attempt: NonZeroUsize,
}

impl AwaitPolicy {
    /// 待ちの上限・試行の間隔・転送の 1 バッチの最大件数・1 回の試行の最大バッチ数から作る。間隔が 0 なら誤り。
    pub fn new(
        wait_limit: WaitLimit,
        poll_interval: Duration,
        batch_limit: NonZeroUsize,
        max_batches_per_attempt: NonZeroUsize,
    ) -> Result<Self, TransferModeError> {
        if poll_interval.is_zero() {
            return Err(TransferModeError::InvalidPollInterval);
        }
        Ok(Self {
            wait_limit,
            poll_interval,
            batch_limit,
            max_batches_per_attempt,
        })
    }

    /// 待ちの上限。
    pub fn wait_limit(&self) -> WaitLimit {
        self.wait_limit
    }

    /// 試行の間隔。
    pub fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    /// 転送の 1 バッチの最大件数。
    pub fn batch_limit(&self) -> NonZeroUsize {
        self.batch_limit
    }

    /// 1 回の試行の最大バッチ数。
    pub fn max_batches_per_attempt(&self) -> NonZeroUsize {
        self.max_batches_per_attempt
    }
}

/// 転送の方式。分岐する `match` に `_` の腕を書かない（5/8 で足す方式の扱いの漏れをコンパイルで出す）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferMode {
    /// (i) 発行の成功を返す前に、転送の完了を待つ。
    AwaitBeforeResponse(AwaitPolicy),
}
