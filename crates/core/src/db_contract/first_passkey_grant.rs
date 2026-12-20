//! 領域「最初の passkey の登録の許可」の入力・出力の型（`TASK-796` 2/6。`AUDB-79`・`IDLK-22`・`IDLK-23`）。
//!
//! 操作は `EnrollmentStore` に置く。名前・型の形は全て仮称で人の確認待ち（`ACPT-7`）。
//! 型を置いただけで `AUDB-79` を満たしたことにはならず、満たすかは実装（組込み先）と契約テストで確かめる。
//! 許可の識別子は秘密値ではなく、防御は結び付きの判定で行う（`IDLK-22`）。`Debug` は衛生のため値を出さない。
//! 範囲外: 許可の規則（`TASK-759`）・受諾と JIT の発行の口（未決）・契約テスト（5/6）。

use std::fmt;

use super::{NewCredential, PrincipalId, SessionId};
use crate::external_assertion::ExternalIdentityKey;

/// 許可の識別子（不透明なバイト列。仮称）。比較はバイト列の完全一致。
///
/// 空は作れない。`Debug` は値・長さを出さない。URL・ログ・監査・イベントに出さない（`IDLK-22`）。
///
/// ```
/// use fandhe_auth_core::db_contract::FirstPasskeyGrantId;
/// assert!(FirstPasskeyGrantId::new(Vec::new()).is_none());
/// assert_eq!(FirstPasskeyGrantId::new(vec![1]).unwrap().as_bytes(), &[1]);
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FirstPasskeyGrantId(Vec<u8>);

impl FirstPasskeyGrantId {
    /// 空なら `None`。
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for FirstPasskeyGrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FirstPasskeyGrantId(..)")
    }
}

/// 許可が作られた経路（`IDLK-22`。仮称）。
///
/// 集合は後で増えうるため `non_exhaustive`（`LIB-22`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::FirstPasskeyGrantRoute;
/// fn f(r: FirstPasskeyGrantRoute) -> u8 {
///     match r {
///         FirstPasskeyGrantRoute::Acceptance => 0,
///         FirstPasskeyGrantRoute::Jit => 1,
///         FirstPasskeyGrantRoute::Reissue => 2,
///     }
/// }
/// ```
///
/// 陽性対照（`_` 付きは通る）。
///
/// ```
/// use fandhe_auth_core::db_contract::FirstPasskeyGrantRoute;
/// fn f(r: FirstPasskeyGrantRoute) -> u8 {
///     match r {
///         FirstPasskeyGrantRoute::Reissue => 2,
///         _ => 0,
///     }
/// }
/// assert_eq!(f(FirstPasskeyGrantRoute::Reissue), 2);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstPasskeyGrantRoute {
    /// 招待の受諾。
    Acceptance,
    /// 外部ログインでの本人の作成（JIT）。
    Jit,
    /// 再発行（`D-2026-10-31-1`）。
    Reissue,
}

/// 再発行で保存する許可（`IDLK-22` の (3)。仮称）。
///
/// 経路の欄は持たず、保存の経路は再発行に固定する。受諾・JIT の発行はこの型で行わない
/// （招待の消費・本人の作成・連結・セッションの確立と同じ単位に入れる必要があるため）。
/// 用途の欄も持たず、型と操作の名前が「最初の passkey の登録だけ」に固定する。
/// 期限は絶対の時刻（ミリ秒）。長さは `AuthConfig` の設定から呼び出し側が決める（`TASK-759`）。
/// `Debug` は値を出さない。crate の外から構造体リテラルで作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::NewFirstPasskeyGrant;
/// let _ = NewFirstPasskeyGrant { expires_at_ms: 0 };
/// ```
pub struct NewFirstPasskeyGrant {
    id: FirstPasskeyGrantId,
    principal: PrincipalId,
    identity: ExternalIdentityKey,
    sid: SessionId,
    expires_at_ms: i64,
}

impl NewFirstPasskeyGrant {
    /// 許可を作る。
    #[must_use]
    pub fn new(
        id: FirstPasskeyGrantId,
        principal: PrincipalId,
        identity: ExternalIdentityKey,
        sid: SessionId,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            id,
            principal,
            identity,
            sid,
            expires_at_ms,
        }
    }

    /// 許可の識別子。
    #[must_use]
    pub fn id(&self) -> &FirstPasskeyGrantId {
        &self.id
    }

    /// 結び付ける本人。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// 結び付ける外部 Identity の鍵（接続 ID を含む）。
    #[must_use]
    pub fn identity(&self) -> &ExternalIdentityKey {
        &self.identity
    }

    /// 発行が確立したセッションの `sid`。照合は DB の条件の中で行い、等値比較しない。
    #[must_use]
    pub fn sid(&self) -> &SessionId {
        &self.sid
    }

    /// 期限（絶対の時刻、ミリ秒）。`now < expires_at` のときだけ有効。
    #[must_use]
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for NewFirstPasskeyGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewFirstPasskeyGrant(<redacted>)")
    }
}

/// 許可の消費の入力（仮称）。
///
/// 本人は保存する credential の本人から取り、許可の本人と credential の本人を食い違わせて渡せない形にする。
/// `Debug` は値を出さない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::FirstPasskeyGrantRedemption;
/// let _ = FirstPasskeyGrantRedemption { id: 0 };
/// ```
pub struct FirstPasskeyGrantRedemption {
    id: FirstPasskeyGrantId,
    identity: ExternalIdentityKey,
    sid: SessionId,
    credential: NewCredential,
}

impl FirstPasskeyGrantRedemption {
    /// 消費の入力を作る。
    #[must_use]
    pub fn new(
        id: FirstPasskeyGrantId,
        identity: ExternalIdentityKey,
        sid: SessionId,
        credential: NewCredential,
    ) -> Self {
        Self {
            id,
            identity,
            sid,
            credential,
        }
    }

    /// 許可の識別子。
    #[must_use]
    pub fn id(&self) -> &FirstPasskeyGrantId {
        &self.id
    }

    /// 提示された外部 Identity の鍵。
    #[must_use]
    pub fn identity(&self) -> &ExternalIdentityKey {
        &self.identity
    }

    /// 提示された `sid`。
    #[must_use]
    pub fn sid(&self) -> &SessionId {
        &self.sid
    }

    /// 保存する credential。
    #[must_use]
    pub fn credential(&self) -> &NewCredential {
        &self.credential
    }

    /// 許可の本人（credential の本人）。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        self.credential.principal()
    }
}

impl fmt::Debug for FirstPasskeyGrantRedemption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FirstPasskeyGrantRedemption(<redacted>)")
    }
}

/// 読み取りの結果（`IDLK-22` の `PendingGrantView` の保存側。仮称）。
///
/// 持つのは識別子・期限・経路だけで、本人・外部 Identity・接続の内部の値を持たない。
/// `Debug` は識別子を出さない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::PendingFirstPasskeyGrant;
/// let _ = PendingFirstPasskeyGrant { expires_at_ms: 0 };
/// ```
pub struct PendingFirstPasskeyGrant {
    id: FirstPasskeyGrantId,
    expires_at_ms: i64,
    route: FirstPasskeyGrantRoute,
}

impl PendingFirstPasskeyGrant {
    /// 実装する側が作る。
    #[must_use]
    pub fn new(id: FirstPasskeyGrantId, expires_at_ms: i64, route: FirstPasskeyGrantRoute) -> Self {
        Self {
            id,
            expires_at_ms,
            route,
        }
    }

    /// 許可の識別子。
    #[must_use]
    pub fn id(&self) -> &FirstPasskeyGrantId {
        &self.id
    }

    /// 期限（絶対の時刻、ミリ秒）。
    #[must_use]
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// 許可が作られた経路。
    #[must_use]
    pub fn route(&self) -> FirstPasskeyGrantRoute {
        self.route
    }
}

impl fmt::Debug for PendingFirstPasskeyGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingFirstPasskeyGrant")
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_rejects_empty_and_hides_value() {
        assert!(FirstPasskeyGrantId::new(Vec::new()).is_none());
        let id = FirstPasskeyGrantId::new(b"marker-xyz".to_vec()).expect("id");
        assert_eq!(id.as_bytes(), b"marker-xyz");
        assert!(!format!("{id:?}{id:#?}").contains("marker"));
    }

    #[test]
    fn pending_roundtrip_and_debug_hides_id() {
        let id = FirstPasskeyGrantId::new(b"marker-xyz".to_vec()).expect("id");
        let p = PendingFirstPasskeyGrant::new(id.clone(), 42, FirstPasskeyGrantRoute::Reissue);
        assert_eq!(p.id(), &id);
        assert_eq!(p.expires_at_ms(), 42);
        assert_eq!(p.route(), FirstPasskeyGrantRoute::Reissue);
        assert!(!format!("{p:?}{p:#?}").contains("marker"));
    }
}
