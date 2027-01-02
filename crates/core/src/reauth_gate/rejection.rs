//! 関門の拒否の外向きの種類（`SESS-45`。名前は仮称で、置き場は `LIB-15` が未判定）。
//!
//! 本体は種類と要求値だけを持ち、応答の出力と画面の誘導は組込み先が行う。
//! 専用のエラーを返しても認証セッションは失効させない。再認証は本人が行う（`HAPR-1`）。

use core::fmt;

use super::ReauthGateRefusal;
use crate::db_contract::{Rejection, StoreError};

// TODO(TASK-34): PoC の値を置いた仮の値。エラー形式の統一の後に最終にする。
const REAUTH_REQUIRED_STATUS: u16 = 403;
const REAUTH_REQUIRED_CODE: &str = "reauth_required";

/// 関門の外向きの拒否。`ReauthRequired` の中身を作る道は [`ReauthGateRefusal::fold`] だけ。
///
/// `ReauthRequired` 以外の拒否に、専用のコード（`reauth_required`）を使わない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReauthGateRejection {
    /// 本人の再認証で直る拒否。
    ReauthRequired(ReauthRequired),
    /// セッションが無効（復旧・スコープ未保存を含む）。新しいログインが要る。
    SessionInvalid,
    /// 保存先の失敗・窓の設定の不正。再認証では直らない。
    Unavailable,
}

/// 再認証を促す専用のエラー（`SESS-45`）。重要な操作・エージェントの承認（`SESS-47`）・管理者の操作（`IRUI-21`）で使う。
///
/// 本人の ID・時刻・窓を持たない。許可の証拠ではない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReauthRequired(());

impl ReauthRequired {
    /// 状態コード（仮の値）。
    pub(crate) fn status(self) -> u16 {
        REAUTH_REQUIRED_STATUS
    }

    /// エラーのコード（仮の値）。
    pub(crate) fn code(self) -> &'static str {
        REAUTH_REQUIRED_CODE
    }
}

impl fmt::Display for ReauthRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("reauthentication required")
    }
}

impl fmt::Debug for ReauthRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReauthRequired")
    }
}

impl std::error::Error for ReauthRequired {}

impl ReauthGateRefusal {
    /// 内部の理由を外向きの種類へ畳む。監査には畳む前の理由を使う（`THRT-25`）。
    pub(crate) fn fold(self) -> ReauthGateRejection {
        // ワイルドカードを置かない。理由が増えたら写し先を決めるまでコンパイルを止める。
        match self {
            Self::ReauthRequired => ReauthGateRejection::ReauthRequired(ReauthRequired(())),
            Self::SessionInvalid => ReauthGateRejection::SessionInvalid,
            // 再認証で直らないので、再認証を促さない。
            Self::SessionStore(_) | Self::WindowInvalid => ReauthGateRejection::Unavailable,
        }
    }
}

impl ReauthGateRejection {
    /// 操作中のセッションを条件にする書き込みの誤りを写す（`SESS-38`・`THRT-25`。名前は仮称）。
    ///
    /// - 前提: `ActingSessionCondition` を受ける書き込みの結果だけを渡す。コード・state・招待・refresh の消費の
    ///   結果は渡さない（同じ値が使用済みを表す）。再利用の検知（`ReuseDetected`）にも当てない。
    /// - 戻り値: `None` はセッションの無効ではないことで、成功ではない。
    pub(crate) fn of_acting_write(error: StoreError) -> Option<Self> {
        // ワイルドカードを置かない。種類が増えたら写し先を決めるまでコンパイルを止める。
        match error {
            StoreError::Rejected(rejection) => match rejection {
                // 再認証では直らないので `ReauthRequired` にしない（`SESS-45`）。
                Rejection::AlreadyConsumed => Some(Self::SessionInvalid),
                Rejection::AlreadyRegistered
                | Rejection::Expired
                | Rejection::Reused
                | Rejection::CapacityReached
                | Rejection::AlreadyLinked
                | Rejection::LastLoginMethod
                | Rejection::Collision
                | Rejection::ActorNotAccepted
                | Rejection::DifferentLedger
                | Rejection::UnregisteredLedger
                | Rejection::LedgerRecordRequired
                | Rejection::StateMismatch => None,
            },
            StoreError::Retryable | StoreError::Unknown => None,
        }
    }
}
