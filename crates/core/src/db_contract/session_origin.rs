//! 認証セッションの確立の手段と接続 ID の有無（TASK-795 1/6。AUDB-78 の前提）。
//!
//! 外部ログインで確立したセッションは確立に使った接続 ID を持ち、passkey など他の手段は持たない。
//! 型を置いただけで AUDB-78 を満たしたことにはならない。接続 ID での失効の操作は #5350（3/6）、契約テストは #5351（4/6）で足す。
//! 系譜の資格情報（refresh など）の側への結線は TASK-795 の後続の段で扱う。失効の範囲は `Q-2026-10-30-11` で未決。
//! 名前・置き場・列挙子の集合は〔提案〕で人の確認待ち（ACPT-7）。

use crate::external_login::ConnectionId;

// TODO(#5350): 接続 ID で失効させる操作を足す。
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
