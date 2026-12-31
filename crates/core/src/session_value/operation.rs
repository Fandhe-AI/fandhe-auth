//! 無操作の期限で「最後の操作の時刻」を進める操作の定義（`SESS-19`）。
//!
//! - 操作は 2 つだけ。認証が通った Cookie の要求と、そのセッションに結び付いた refresh の使用。
//! - ここでの「操作」は時刻を進める出来事で、保存先の操作ではない。再認証や失効などは、運んできた Cookie の要求として 1 回数える。
//! - 判定は認可をしない。結果の `Some` を認証済み・認可済みの証拠に使わない。
//!
//! 時刻の更新・間引きはここに置かない（Cookie の要求の更新の入口は `authenticate_and_touch`）。名前と置き場は仮称で人の確認待ち（`LIB-15`）。
//! 定義を置いただけで `SESS-19`・`SESS-20` を満たしたことにはならない（`ACPT-7`）。

use super::SessionAuthError;
use crate::db_contract::{
    AuthenticatedSession, RefreshRotationOutcome, SidLineageKind, StoreError,
};

/// 最後の操作の時刻を進める操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionOperation {
    /// 認証が通った Cookie の要求。更新は `touch_session` で、間引きの対象（`SESS-20`）。
    CookieRequest,
    /// セッションに結び付いた refresh の使用。更新は回転と同じ書き込みで、別に `touch_session` を呼ばない。
    RefreshUse,
}

/// 認証セッションに関わりうる出来事。本人やセッションを持つ参照を含むため `Debug` を付けない（`AAUD-42`）。
pub(crate) enum SessionUse<'a> {
    /// Cookie を伴う要求。`authenticate_presented_session` の結果を渡す。
    CookieRequest(&'a Result<AuthenticatedSession, SessionAuthError>),
    /// refresh の提示。回転は持ち主を戻り値に出さない（`OPRV-53`）ので、持ち主を知る側が渡す。
    Refresh {
        owner: SidLineageKind,
        result: &'a Result<RefreshRotationOutcome, StoreError>,
    },
    /// 上の 2 つに当たらない全て。
    Other,
}

impl SessionUse<'_> {
    /// 操作に数えるならその種類。成功だけを数え、拒否・失敗・定義の外は `None`（fail-closed）。
    #[must_use]
    pub(crate) fn operation(&self) -> Option<SessionOperation> {
        // ワイルドカードを置かない。列挙子が増えたら扱いを決めるまでコンパイルを止める。
        match self {
            Self::CookieRequest(result) => match result {
                Ok(_) => Some(SessionOperation::CookieRequest),
                Err(
                    SessionAuthError::Missing
                    | SessionAuthError::Invalid
                    | SessionAuthError::Store(_),
                ) => None,
            },
            Self::Refresh { owner, result } => match (owner, result) {
                (SidLineageKind::Session, Ok(RefreshRotationOutcome::Rotated)) => {
                    Some(SessionOperation::RefreshUse)
                }
                (SidLineageKind::Session, Ok(RefreshRotationOutcome::ReuseDetected) | Err(_))
                | (
                    SidLineageKind::AgentRegistration,
                    Ok(RefreshRotationOutcome::Rotated | RefreshRotationOutcome::ReuseDetected)
                    | Err(_),
                ) => None,
            },
            Self::Other => None,
        }
    }
}
