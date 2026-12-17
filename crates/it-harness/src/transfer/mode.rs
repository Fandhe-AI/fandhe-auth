//! 転送の方式の型（TASK-482 4/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 方式を試験のコードが型付きの引数として明示的に渡すための型。既定の方式・既定値・候補の値は持たない
//! （fail-closed）。環境変数・設定ファイル・feature で切り替える経路を作らない（DPOL-30〜32）。
//! 方式と上限の値は `TASK-29` で決める。名前・形は仮称で、人が確認する。
//! 5/8 で (ii) の `BoundedLag`・`MaxLag`・`RpoExceptionRef` を足した。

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
    /// 遅れの上限が 0。
    InvalidMaxLag,
    /// RPO の例外の参照が空・長すぎ・可視の ASCII 以外を含む。
    InvalidRpoExceptionRef,
}

impl fmt::Display for TransferModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidWaitLimit => "wait limit must be greater than zero",
            Self::InvalidPollInterval => "poll interval must be greater than zero",
            Self::InvalidMaxLag => "max lag must be greater than zero",
            Self::InvalidRpoExceptionRef => "rpo exception reference is invalid",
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

/// 遅れの上限。0 は作れない。既定値は無く、呼び出し側が設定値として渡す（AAUD-11）。
/// この段では値を保つだけで、強制・測定は 6/8。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaxLag(Duration);

impl MaxLag {
    /// 0 でない上限から作る。
    pub fn new(limit: Duration) -> Result<Self, TransferModeError> {
        if limit.is_zero() {
            return Err(TransferModeError::InvalidMaxLag);
        }
        Ok(Self(limit))
    }

    /// 上限の時間。
    pub fn get(&self) -> Duration {
        self.0
    }
}

/// RPO の例外の記録への不透明な参照のラベル。
///
/// 記録の様式（`docs/records/task-482-audit-transfer.md`）への指し示しで、例外の承認ではない。
/// 承認した人・日付・決定 ID は人が記入する（ACPT-7）。記入済みの記録の置き場は未決。
/// 長さは 1〜128 バイトで、可視の ASCII だけ。`Debug` はラベルを出さない（SECR-23）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RpoExceptionRef(&'static str);

impl RpoExceptionRef {
    /// ラベルから作る。空・128 バイト超・可視の ASCII 以外を含むものは誤り。
    pub fn new(label: &'static str) -> Result<Self, TransferModeError> {
        if label.is_empty() || label.len() > 128 || !label.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(TransferModeError::InvalidRpoExceptionRef);
        }
        Ok(Self(label))
    }

    /// ラベル。
    pub fn as_str(&self) -> &'static str {
        self.0
    }
}

impl fmt::Debug for RpoExceptionRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RpoExceptionRef { .. }")
    }
}

/// 方式 (ii) の設定。RPO の例外の参照なしでは作れない。既定値は無い。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LagPolicy {
    max_lag: MaxLag,
    rpo_exception: RpoExceptionRef,
}

impl LagPolicy {
    /// 検証済みの部品から作る。
    pub fn new(max_lag: MaxLag, rpo_exception: RpoExceptionRef) -> Self {
        Self {
            max_lag,
            rpo_exception,
        }
    }

    /// 遅れの上限。
    pub fn max_lag(&self) -> MaxLag {
        self.max_lag
    }

    /// RPO の例外の参照。
    pub fn rpo_exception(&self) -> RpoExceptionRef {
        self.rpo_exception
    }
}

/// 転送の方式。分岐する `match` に `_` の腕を書かない（方式の扱いの漏れをコンパイルで出す）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferMode {
    /// (i) 発行の成功を返す前に、転送の完了を待つ。
    AwaitBeforeResponse(AwaitPolicy),
    /// (ii) 転送の完了を待たず返し、遅れの上限を RPO の例外として記録する。
    BoundedLag(LagPolicy),
}
