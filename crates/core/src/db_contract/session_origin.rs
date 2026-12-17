//! 認証セッションの確立の手段と接続 ID の有無（TASK-795 1/6。AUDB-78 の前提）。
//!
//! 外部ログインで確立したセッションは確立に使った接続 ID を持ち、passkey など他の手段は持たない。
//! 型を置いただけで AUDB-78 を満たしたことにはならない。接続 ID での失効の対象の型は #5350（3/6）で足し、契約テストは #5351（4/6）で足す。
//! 系譜の資格情報（refresh など）の失効の確かめは db-tests の `lineage_revocation_cases`（TASK-795 5/6）が持つ。契約の操作は TASK-594。失効の範囲は `Q-2026-10-30-11` で未決。
//! 名前・置き場・列挙子の集合は〔提案〕で人の確認待ち（ACPT-7）。

use super::PrincipalId;
use crate::external_login::ConnectionId;

/// セッションを確立した手段（仮称。人の確認待ち）。
///
/// 接続 ID は列挙子の中身としてだけ持つ。`Debug` は接続 ID の値を出さない（SECR-23。他の ID 型に揃える）。
///
/// ```
/// use fandhe_auth_core::db_contract::SessionOrigin;
/// use fandhe_auth_core::external_login::ConnectionId;
/// let ext = SessionOrigin::ExternalLogin(ConnectionId::new("c").unwrap());
/// for o in [ext, SessionOrigin::OtherMethod] {
///     match o {
///         SessionOrigin::ExternalLogin(id) => assert_eq!(id.as_str(), "c"),
///         SessionOrigin::OtherMethod => {}
///         _ => {}
///     }
/// }
/// ```
/// `#[non_exhaustive]` のため、ワイルドカードの腕の無い `match` は crate の外で通らない。
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SessionOrigin;
/// fn f(o: SessionOrigin) {
///     match o {
///         SessionOrigin::ExternalLogin(_) => {}
///         SessionOrigin::OtherMethod => {}
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum SessionOrigin {
    /// 外部ログインで確立した。確立に使った接続 ID を持つ。
    ExternalLogin(ConnectionId),
    /// 接続 ID を持たない手段（passkey など）。
    OtherMethod,
}

impl std::fmt::Debug for SessionOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExternalLogin(_) => f.write_str("SessionOrigin::ExternalLogin(..)"),
            Self::OtherMethod => f.write_str("SessionOrigin::OtherMethod"),
        }
    }
}

/// 接続 ID で確立したセッションの失効の対象と時刻（仮称。人の確認待ち。AUDB-78・IDLK-9・IDLK-10）。欄は private。
///
/// `origin` は必ず `ExternalLogin`。`OtherMethod`（passkey など）は作れず、接続 ID の無い対象で一括失効させない。
/// `principal` が `None` は接続の無効化（その接続のセッション全て）、`Some` は外部 Identity の解除（その本人の分だけ。`Q-2026-10-30-11`）。
/// 型名・アクセサに接続の型を出さない（R2 の走査のため）。取り出しは `origin()` を `match` する。
/// 失効の時刻は呼び出し側が渡す（AUDB-16）。`Debug` は接続 ID・本人の値を出さない（SECR-23）。
///
/// ```
/// use fandhe_auth_core::db_contract::{PrincipalId, SessionOrigin, SessionOriginRevocation};
/// use fandhe_auth_core::external_login::ConnectionId;
/// let o = SessionOrigin::ExternalLogin(ConnectionId::new("c").unwrap());
/// let r = SessionOriginRevocation::new(o, Some(PrincipalId::new(vec![1]).unwrap()), 10).unwrap();
/// match r.origin() {
///     SessionOrigin::ExternalLogin(id) => assert_eq!(id.as_str(), "c"),
///     _ => unreachable!(),
/// }
/// assert!(SessionOriginRevocation::new(SessionOrigin::OtherMethod, None, 10).is_none());
/// ```
#[derive(Debug, Clone)]
pub struct SessionOriginRevocation {
    origin: SessionOrigin,
    principal: Option<PrincipalId>,
    at_ms: i64,
}

impl SessionOriginRevocation {
    /// `ExternalLogin` 以外（`OtherMethod`・将来の列挙子）は `None`。
    pub fn new(origin: SessionOrigin, principal: Option<PrincipalId>, at_ms: i64) -> Option<Self> {
        match origin {
            SessionOrigin::ExternalLogin(_) => Some(Self {
                origin,
                principal,
                at_ms,
            }),
            _ => None,
        }
    }

    /// 失効の対象の確立の手段（必ず `ExternalLogin`）。
    pub fn origin(&self) -> &SessionOrigin {
        &self.origin
    }

    /// 本人で絞るとき `Some`。
    pub fn principal(&self) -> Option<&PrincipalId> {
        self.principal.as_ref()
    }

    /// 失効の時刻（UTC ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}
