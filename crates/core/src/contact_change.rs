//! 本人が連絡先を変える操作の入口（`SESS-38`。`TASK-236` 4/8）。
//!
//! 再認証の鮮度の共通の関門を通してから、状態を変える側（[`ContactChangeEffect`]）を 1 回だけ呼ぶ。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`）。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::fmt;
use core::future::Future;
use std::time::Duration;

use crate::db_contract::{
    ActingSessionCondition, Contact, PresentedSession, PrincipalId, SessionStore,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::reauth_gate::{ReauthGateRefusal, require_fresh};

#[cfg(test)]
mod tests;

/// 関門を通った連絡先の変更 1 回分。作れるのは [`change_contact_with_session`] だけ。
pub(crate) struct ContactChange {
    acting: ActingSessionCondition,
    contact: Contact,
}

impl ContactChange {
    /// 対象の本人（提示されたセッションの本人）。
    pub(crate) fn principal(&self) -> &PrincipalId {
        self.acting.principal()
    }

    /// 書き込みの条件にする操作中のセッション。
    pub(crate) fn acting_session(&self) -> &ActingSessionCondition {
        &self.acting
    }

    /// 新しい連絡先。
    pub(crate) fn contact(&self) -> &Contact {
        &self.contact
    }

    /// 時刻（UTC ミリ秒）。
    pub(crate) fn at_ms(&self) -> i64 {
        self.acting.at_ms()
    }
}

// SECR-23: 本人の内部 ID と連絡先を出さない固定の文字列。
impl fmt::Debug for ContactChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContactChange(..)")
    }
}

/// 連絡先を変える側の口。関門を通ったときだけ 1 回呼ばれる。
///
/// 実装の義務: 台帳を先に書く順序と、本人をまたいだ一意（`LIFE-18`）。一意の判定は
/// [`Contact::comparison_key`]、保存と配送は [`Contact::as_str`]。失敗は `Output` で返し、成功と読ませない。
/// [`ContactChange::acting_session`] の条件（定義は [`ActingSessionCondition`]）を変更の書き込みと同じ 1 つの操作の中で
/// 確かめ、不成立なら何も変えず、理由を区別しない失敗を `Output` で返す。条件を読まずに書く実装は契約違反。
/// この書き込みの `StoreError` は `ReauthGateRejection::of_acting_write` に通して外向きの種類へ写す。
// TODO(TASK-253): 保存の契約と実装。順序（TASK-560・#1587）と拒否の記録の扱い（#7992・#2122）を待つ（#1734）。
pub(crate) trait ContactChangeEffect: Send {
    /// 変更の結果。
    type Output;

    /// 連絡先を変える。
    fn apply(self, change: ContactChange) -> impl Future<Output = Self::Output> + Send;
}

/// 変更の要求。本人は受けず、提示されたセッションからだけ取る。
pub(crate) struct ContactChangeRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    pub(crate) contact: Contact,
    /// 判定と書き込みに使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
}

/// 拒否の内部の分類。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContactChangeError {
    /// 関門の拒否。専用のエラーは [`ReauthGateRefusal::fold`] で得る（`SESS-45`）。
    Gate(ReauthGateRefusal),
}

impl ContactChangeError {
    /// 関門の拒否の外向きの種類（`THRT-25`）。書き込みの拒否は `Output` の側で写す。
    pub(crate) fn session_rejection(self) -> Option<ReauthGateRejection> {
        match self {
            Self::Gate(refusal) => Some(refusal.fold()),
        }
    }
}

/// 再認証を確かめてから、本人の連絡先の変更を `effect` に渡す。
///
/// - 戻り値: `effect` の結果そのまま。再試行しない。
/// - エラー: 関門の拒否では `effect` を呼ばず、セッションも失効させない（`SESS-45`）。
pub(crate) async fn change_contact_with_session<S, E>(
    sessions: &S,
    request: ContactChangeRequest<'_>,
    effect: E,
) -> Result<E::Output, ContactChangeError>
where
    S: SessionStore,
    E: ContactChangeEffect,
{
    let holder = require_fresh(sessions, request.presented, request.now_ms, request.window)
        .await
        .map_err(ContactChangeError::Gate)?;
    let change = ContactChange {
        acting: holder.into_acting_session(),
        contact: request.contact,
    };
    Ok(effect.apply(change).await)
}
