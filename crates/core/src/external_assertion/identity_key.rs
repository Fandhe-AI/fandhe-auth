//! 外部 Identity の識別の組（仮称 `ExternalIdentityKey`）。
//!
//! 役割: 接続 ID・issuer・subject の 3 つ組だけで外部 Identity を識別する（`IDLK-1`）。メール・表示名・
//! ログイン名・認証根拠の欄は持たず、識別に使えない。subject は Plugin が返した安定した識別子（`PLG-15`）。
//! `Debug` は 3 要素とも伏せる（`IDLK-18`・`SECR-23`）。`Display`・serde・文字列からの変換は置かない。
//!
//! 状態: 名前・置き場は仮称・〔提案〕で、人の確認待ち（ACPT-7）。`IDLK-1` を満たしたことを意味しない。
//! やらないこと: 連結の一意性の契約は 4/8（`db_contract::IdentityLinkStore`）、メモリ実装は 5/8（#5515）、負の試験は 6/8（#5516）。

use core::fmt;
use core::hash::{Hash, Hasher};

use super::{AssertionIssuer, ConnectionId, ExternalAssertion, ExternalSubject};

/// 外部 Identity の識別の組（仮称）。接続 ID・issuer・subject の完全一致で等しい（正規化しない）。
///
/// 欄は非公開で、作った後に変えられない。ログインの経路では [`ExternalAssertion::identity_key`] を使う。
///
/// 外から作れないことは次で確かめる。陽性対照を先に置く。
/// ```
/// // 陽性対照: 型を名指しでき、new と getter が使える
/// use fandhe_auth_core::external_assertion::{
///     AssertionIssuer, ConnectionId, ExternalIdentityKey, ExternalSubject,
/// };
/// let key = ExternalIdentityKey::new(
///     ConnectionId::new("c").unwrap(),
///     AssertionIssuer::new("i").unwrap(),
///     ExternalSubject::new("s").unwrap(),
/// );
/// assert_eq!(key.connection_id().as_str(), "c");
/// ```
/// ```compile_fail
/// // IDLK-1: 構造体リテラルで作れない（欄が非公開）
/// use fandhe_auth_core::external_assertion::{
///     AssertionIssuer, ConnectionId, ExternalIdentityKey, ExternalSubject,
/// };
/// let _ = ExternalIdentityKey {
///     connection_id: ConnectionId::new("c").unwrap(),
///     issuer: AssertionIssuer::new("i").unwrap(),
///     subject: ExternalSubject::new("s").unwrap(),
/// };
/// ```
/// ```compile_fail
/// // IDLK-1: Default で作れない
/// use fandhe_auth_core::external_assertion::ExternalIdentityKey;
/// let _ = ExternalIdentityKey::default();
/// ```
/// ```compile_fail
/// // IDLK-1: 文字列から作れない
/// use fandhe_auth_core::external_assertion::ExternalIdentityKey;
/// let _ = "x".parse::<ExternalIdentityKey>();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalIdentityKey {
    connection_id: ConnectionId,
    issuer: AssertionIssuer,
    subject: ExternalSubject,
}

impl ExternalIdentityKey {
    /// 3 要素から作る。保存した行から鍵を戻すときと契約テスト用で、ログインの経路では
    /// [`ExternalAssertion::identity_key`] を使う。
    #[must_use]
    pub fn new(
        connection_id: ConnectionId,
        issuer: AssertionIssuer,
        subject: ExternalSubject,
    ) -> Self {
        Self {
            connection_id,
            issuer,
            subject,
        }
    }

    /// 接続 ID。
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// issuer または名前空間。
    #[must_use]
    pub fn issuer(&self) -> &AssertionIssuer {
        &self.issuer
    }

    /// 外部の subject。
    #[must_use]
    pub fn subject(&self) -> &ExternalSubject {
        &self.subject
    }
}

impl Hash for ExternalIdentityKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.connection_id.as_str().hash(state);
        self.issuer.as_str().hash(state);
        self.subject.as_str().hash(state);
    }
}

impl fmt::Debug for ExternalIdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalIdentityKey")
            .field("connection_id", &format_args!("<redacted>"))
            .field("issuer", &format_args!("<redacted>"))
            .field("subject", &format_args!("<redacted>"))
            .finish()
    }
}

impl ExternalAssertion {
    /// 検証済みの結果から識別の組を導く。認証根拠は含めない（`IDLK-1`）。
    #[must_use]
    pub fn identity_key(&self) -> ExternalIdentityKey {
        ExternalIdentityKey {
            connection_id: self.connection_id.clone(),
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::collections::hash_map::DefaultHasher;

    use super::super::{AuthEvidence, EvidenceKind, VerificationScope};
    use super::*;

    fn key(c: &str, i: &str, s: &str) -> ExternalIdentityKey {
        ExternalIdentityKey::new(
            ConnectionId::new(c).unwrap(),
            AssertionIssuer::new(i).unwrap(),
            ExternalSubject::new(s).unwrap(),
        )
    }

    fn hash_of(k: &ExternalIdentityKey) -> u64 {
        let mut h = DefaultHasher::new();
        k.hash(&mut h);
        h.finish()
    }

    #[test]
    fn idlk_1_same_triple_is_equal_and_hashes_equal() {
        let (a, b) = (key("c", "i", "s"), key("c", "i", "s"));
        assert_eq!(a, b);
        assert_eq!(hash_of(&a), hash_of(&b));
        let set: HashSet<_> = [a, b].into_iter().collect();
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn idlk_1_each_component_distinguishes() {
        let base = key("c", "i", "s");
        assert_ne!(base, key("c2", "i", "s"));
        assert_ne!(base, key("c", "i2", "s"));
        assert_ne!(base, key("c", "i", "s2"));
    }

    #[test]
    fn idlk_1_identity_key_ignores_evidence() {
        let scope = VerificationScope::new();
        let make = |kind| {
            ExternalAssertion::new(
                &scope,
                ConnectionId::new("c").unwrap(),
                AssertionIssuer::new("i").unwrap(),
                ExternalSubject::new("s").unwrap(),
                AuthEvidence::new(kind),
            )
        };
        let (a, b) = (make(EvidenceKind::Oidc), make(EvidenceKind::Saml));
        assert_eq!(a.identity_key(), b.identity_key());
        assert_eq!(a.identity_key(), key("c", "i", "s"));
    }

    #[test]
    fn idlk_1_key_has_exactly_three_components() {
        // 欄が増える（メール・表示名など）とここがコンパイルできなくなる
        let ExternalIdentityKey {
            connection_id: _,
            issuer: _,
            subject: _,
        } = key("c", "i", "s");
    }

    #[test]
    fn idlk_18_debug_hides_all_components() {
        let k = key("conn-marker-1c2d", "iss-marker-9b8e", "subj-marker-7f3a");
        for out in [format!("{k:?}"), format!("{k:#?}")] {
            assert!(!out.contains("conn-marker-1c2d"));
            assert!(!out.contains("iss-marker-9b8e"));
            assert!(!out.contains("subj-marker-7f3a"));
        }
    }
}
