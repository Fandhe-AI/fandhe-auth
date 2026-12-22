//! 最小の組込み先の骨組み（起動と停止の流れだけ。`LIB-5`）。
//!
//! 役割: 組込み先を使わずに本体を試験で動かすための入れ物。呼び出し元は試験だけで、
//! 後で it-harness の `Component` が `start`/`stop` の語で包む。
//! 1 つの値は 1 回だけ起動する（試験ごとに作り直す）。
//!
//! 後続の受け口（本段では置かない）:
//! - TODO(#5204): ポートの代替実装を構築時に受ける（`new` の引数が変わる。口の形は core が持つ）
//! - TODO(#5205): メモリ実装を持たせる
//! - TODO(#5208): 模擬 Plugin を登録する
//! - TODO(#5209): 受け付け中だけ流れを通す
//!
//! 範囲外: 設定の検査による起動の拒否（`HOST-17`。core の検証の結線は後続）。
//! 〔仮想〕の合格を確定に数えない（`ACPT-7`）。

use std::fmt;

/// 組込み先の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostState {
    /// 構築済みで、まだ流れを受け付けない。
    Built,
    /// 起動済みで、流れを受け付ける。
    Accepting,
    /// 停止済み。再起動はできない。
    Stopped,
}

/// 起動・停止の誤り。種別だけを持ち、値・原因・文字列を載せない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostError {
    /// 起動済みの値をもう一度起動した。
    AlreadyStarted,
    /// 起動前に停止しようとした。
    NotStarted,
    /// 停止済みの値を起動しようとした。
    Stopped,
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyStarted => "host already started",
            Self::NotStarted => "host not started",
            Self::Stopped => "host stopped",
        })
    }
}

impl std::error::Error for HostError {}

/// 最小の組込み先（試験専用）。認証・承認の判定を持たない。
#[derive(Debug)]
pub struct MinimalHost {
    state: HostState,
}

impl MinimalHost {
    /// 構築済み（`Built`）の組込み先を作る。
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: HostState::Built,
        }
    }

    /// 今の状態。
    #[must_use]
    pub fn state(&self) -> HostState {
        self.state
    }

    /// 流れを受け付けるときだけ `true`。
    #[must_use]
    pub fn is_accepting(&self) -> bool {
        self.state == HostState::Accepting
    }

    /// `Built` から `Accepting` へ。失敗時は状態を変えない。
    pub fn start(&mut self) -> Result<(), HostError> {
        match self.state {
            HostState::Built => {
                self.state = HostState::Accepting;
                Ok(())
            }
            HostState::Accepting => Err(HostError::AlreadyStarted),
            HostState::Stopped => Err(HostError::Stopped),
        }
    }

    /// `Accepting` から `Stopped` へ。停止済みからは何もせず `Ok`（冪等）。
    /// `Built` からは `NotStarted` で、状態を変えない。
    pub fn stop(&mut self) -> Result<(), HostError> {
        match self.state {
            HostState::Accepting => {
                self.state = HostState::Stopped;
                Ok(())
            }
            HostState::Stopped => Ok(()),
            HostState::Built => Err(HostError::NotStarted),
        }
    }
}

impl Default for MinimalHost {
    fn default() -> Self {
        Self::new()
    }
}
