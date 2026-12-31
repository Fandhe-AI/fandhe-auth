//! Cookie の要求の認証と、最後の操作の時刻の更新をまとめた入口（`SESS-19`・`SESS-20`。TASK-224 5/8）。
//!
//! crate の中だけに置き、公開の口は持たない（`D-2026-12-31-3` の (3)(v)(w)・(4)(q)）。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `SESS-19`・`SESS-20` を満たしたことにはならない（`ACPT-7`）。

use super::{SessionAuthError, authenticate_presented_session};
use crate::auth_config::ValidConfig;
use crate::db_contract::{
    AuthenticatedSession, PresentedSession, Rejection, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
};

/// 検査に通った設定だけから作る、更新の間引きの間隔 T_touch（`SESS-20`）。
///
/// 欄は非公開で、作る口は [`Self::from_valid`] だけ。呼ぶ側が別の間隔を渡し間違える道を作らない。
/// 文字列の欄を持たせない（判定の関数に自由文を運ぶ型を渡さない。`HAPR-9`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValidTouchInterval {
    interval: SessionTouchInterval,
}

impl ValidTouchInterval {
    /// 検査済みの設定の T_touch から作る。検査済みなら `None` にならず、なった場合も既定値で埋めない。
    pub(crate) fn from_valid(config: &ValidConfig) -> Option<Self> {
        SessionTouchInterval::from_config(config.config()).map(|interval| Self { interval })
    }
}

/// 提示された値で認証し、最後の操作の時刻を進める。両方が通ったときだけ認証済みを返す。
///
/// - 前提: Cookie の要求の入口で、要求ごとに 1 回呼び、結果をキャッシュしない（`SESS-9`）。refresh の使用には使わない
///   （回転と同じ書き込みで時刻が進む）。照会と更新は同じ `now_ms` で判定する（`AUDB-16`）。
/// - 戻り値: スコープは保証しない（復旧セッションも通る）。重要な操作は `session_authentication` で確かめる（`LIFE-29`）。
/// - 間引き: 間隔は [`ValidTouchInterval`] で受ける。判定は保存先が持ち、書かなかった結果（`Thinned`）も成功。
/// - 失敗: 確認で通らなければ更新を呼ばない。更新が通らなければ、確認の結果も返さない（fail-closed）。
///   自動でやり直さない（`AUDB-28`・`AUDB-30`）。
/// - 代償: 保存先に書けない間は、前の更新から T_touch を過ぎた要求が失敗する。
///
/// # Errors
///
/// - [`SessionAuthError::Missing`]・[`SessionAuthError::Invalid`]: ログインしていない扱い。
///   確認の後に失効・期限切れになり、更新が拒否された場合も `Invalid`（`SESS-21`・`THRT-25`）。
/// - [`SessionAuthError::Store`][]: 保存先の失敗（書けたか分からない場合を含む）。ログインしていない扱いと区別する。
pub(crate) async fn authenticate_and_touch_session<S: SessionStore>(
    store: &S,
    interval: ValidTouchInterval,
    presented: Option<&PresentedSession>,
    now_ms: i64,
) -> Result<AuthenticatedSession, SessionAuthError> {
    let session = authenticate_presented_session(store, presented, now_ms).await?;
    match store
        .touch_session(session.session(), now_ms, interval.interval)
        .await
    {
        Ok(SessionTouchOutcome::Recorded | SessionTouchOutcome::Thinned) => Ok(session),
        Err(StoreError::Rejected(Rejection::Expired)) => Err(SessionAuthError::Invalid),
        Err(e) => Err(SessionAuthError::Store(e)),
    }
}
