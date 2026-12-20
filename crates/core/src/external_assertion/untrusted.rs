//! 外部 IdP の応答を検証前の入力として受ける型（仮称 `UntrustedExternalInput`）。
//!
//! 役割: ID トークン・アクセストークン・userinfo・SAML の応答を信頼しない入力として持ち、そのまま認証の成功にしない（`PLG-12`）。
//! 検証後の `ExternalAssertion` へ変換する口は置かず、作る道は検証済みの印を要る `ExternalAssertion::new` だけ（`PLG-11`）。
//! 値は `SecretString` で持ち、`Debug` は種別だけを出す（`SECR-11`・`SECR-15`）。
//!
//! 状態: 名前・種別の集合は仮称・〔提案〕で、人の確認待ち（ACPT-7）。この型があることは `PLG-12` を満たしたことを意味しない。
//!
//! TODO(TASK-743): 完了の入口がこの型を Plugin に渡し、`ExternalAssertion` だけを受ける形にする。
//! TODO(TASK-739): `plugin-oidc` の `IdToken` をこの型（`IdToken` の種別）から作る形に揃えるか検討する。
//! TODO(#5403): 秘密値の確認の走査（`SECR-23`）をこの型にも広げる。
//!
//! 判定に使えないことは次で確かめる。`compile_fail` は別の誤りでも合格になるため、同じ import の合格の例を先に置く（陽性対照）。
//! ```
//! // 陽性対照: 型を名指しでき、new・kind・expose_for_verification が使える
//! use fandhe_auth_core::external_assertion::{
//!     AssertionIssuer, ExternalAssertion, ExternalSubject, UntrustedExternalInput, UntrustedInputKind,
//! };
//! use fandhe_auth_secret::SecretString;
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! assert_eq!(u.kind(), UntrustedInputKind::IdToken);
//! assert_eq!(u.expose_for_verification(), "v");
//! let _ = AssertionIssuer::new("i").unwrap();
//! let _ = ExternalSubject::new("s").unwrap();
//! fn _names(_: Option<ExternalAssertion>) {}
//! ```
//! ```compile_fail
//! // PLG-12: 構造体リテラルで作れない（欄が非公開）
//! use fandhe_auth_core::external_assertion::{UntrustedExternalInput, UntrustedInputKind};
//! use fandhe_auth_secret::SecretString;
//! let _ = UntrustedExternalInput { kind: UntrustedInputKind::IdToken, value: SecretString::new("v") };
//! ```
//! ```compile_fail
//! // PLG-12: Default で作れない
//! use fandhe_auth_core::external_assertion::UntrustedExternalInput;
//! let _ = UntrustedExternalInput::default();
//! ```
//! ```compile_fail
//! // PLG-12: 文字列から作れない
//! use fandhe_auth_core::external_assertion::UntrustedExternalInput;
//! let _ = "x".parse::<UntrustedExternalInput>();
//! ```
//! ```compile_fail
//! // PLG-12: ExternalAssertion へ From で変換できない
//! use fandhe_auth_core::external_assertion::{
//!     ExternalAssertion, UntrustedExternalInput, UntrustedInputKind,
//! };
//! use fandhe_auth_secret::SecretString;
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let _ = ExternalAssertion::from(u);
//! ```
//! ```compile_fail
//! // PLG-12: ExternalAssertion へ TryFrom で変換できない
//! use fandhe_auth_core::external_assertion::{
//!     ExternalAssertion, UntrustedExternalInput, UntrustedInputKind,
//! };
//! use fandhe_auth_secret::SecretString;
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let _ = ExternalAssertion::try_from(u);
//! ```
//! ```compile_fail
//! // PLG-12: subject の組へ直接入らない（Into<String> が無い）
//! use fandhe_auth_core::external_assertion::{
//!     ExternalSubject, UntrustedExternalInput, UntrustedInputKind,
//! };
//! use fandhe_auth_secret::SecretString;
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let _ = ExternalSubject::new(u);
//! ```
//! ```compile_fail
//! // PLG-12: issuer の組へ直接入らない（Into<String> が無い）
//! use fandhe_auth_core::external_assertion::{
//!     AssertionIssuer, UntrustedExternalInput, UntrustedInputKind,
//! };
//! use fandhe_auth_secret::SecretString;
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let _ = AssertionIssuer::new(u);
//! ```
//! ```compile_fail
//! // PLG-12: 検証済みの結果を受ける関数に渡せない
//! use fandhe_auth_core::external_assertion::{
//!     ExternalAssertion, UntrustedExternalInput, UntrustedInputKind,
//! };
//! use fandhe_auth_secret::SecretString;
//! fn needs_verified(_: &ExternalAssertion) {}
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! needs_verified(&u);
//! ```
//! ```compile_fail
//! // PLG-12: 識別の組を作る口が無い
//! use fandhe_auth_core::external_assertion::{UntrustedExternalInput, UntrustedInputKind};
//! use fandhe_auth_secret::SecretString;
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let _ = u.identity_key();
//! ```
//! ```compile_fail
//! // PLG-12: == で比べられない（PartialEq が無い）
//! use fandhe_auth_core::external_assertion::{UntrustedExternalInput, UntrustedInputKind};
//! use fandhe_auth_secret::SecretString;
//! let a = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let b = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let _ = a == b;
//! ```
//! ```compile_fail
//! // SECR-12: Display が無い
//! use fandhe_auth_core::external_assertion::{UntrustedExternalInput, UntrustedInputKind};
//! use fandhe_auth_secret::SecretString;
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let _ = format!("{}", u);
//! ```
//! ```compile_fail
//! // SECR-16: Deref で &str にできない
//! use fandhe_auth_core::external_assertion::{UntrustedExternalInput, UntrustedInputKind};
//! use fandhe_auth_secret::SecretString;
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! let _: &str = &u;
//! ```
//! ```compile_fail
//! // SECR-16: AsRef<str> が無い
//! use fandhe_auth_core::external_assertion::{UntrustedExternalInput, UntrustedInputKind};
//! use fandhe_auth_secret::SecretString;
//! fn takes<T: AsRef<str>>(_: &T) {}
//! let u = UntrustedExternalInput::new(UntrustedInputKind::IdToken, SecretString::new("v"));
//! takes(&u);
//! ```
//! ```compile_fail
//! // PLG-12: Clone が無い（複製して持ち回れない）
//! use fandhe_auth_core::external_assertion::UntrustedExternalInput;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<UntrustedExternalInput>();
//! ```

use core::fmt;

use fandhe_auth_secret::SecretString;

/// 外部の応答の種別（`PLG-12` の前提が挙げる 4 種）。呼び出し元が付ける札で、外部の値ではない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UntrustedInputKind {
    /// OIDC の ID トークン。
    IdToken,
    /// OAuth・OIDC のアクセストークン。
    AccessToken,
    /// userinfo の応答（JSON）。
    UserInfo,
    /// SAML の応答。
    SamlResponse,
}

/// 検証前の外部 IdP の応答（仮称）。受けるときは何も確かめず、空の値も受ける。
///
/// - 役割: 検証前であることだけを表す。確かめるのは Plugin の検証の役目（`PLG-12`）。
/// - 持たないもの: `Clone`・比較・`Hash`・`Display`・`Default`・`FromStr`・`Deref`・`AsRef`・`Into<String>`・serde。
///   値を比べたり他の型へ流したりして判定に使えないようにする。
pub struct UntrustedExternalInput {
    kind: UntrustedInputKind,
    value: SecretString,
}

impl UntrustedExternalInput {
    /// 種別と値から作る。値は確かめない。
    #[must_use]
    pub fn new(kind: UntrustedInputKind, value: SecretString) -> Self {
        Self { kind, value }
    }

    /// 種別を返す。
    #[must_use]
    pub fn kind(&self) -> UntrustedInputKind {
        self.kind
    }

    /// 値を取り出す唯一の口（`SECR-16`）。Plugin が署名や形を検証するときだけ使い、
    /// 戻り値をログ・誤り・識別の組に渡さない。
    #[must_use]
    pub fn expose_for_verification(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for UntrustedExternalInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UntrustedExternalInput")
            .field("kind", &self.kind)
            .field("value", &format_args!("<redacted>"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [UntrustedInputKind; 4] = [
        UntrustedInputKind::IdToken,
        UntrustedInputKind::AccessToken,
        UntrustedInputKind::UserInfo,
        UntrustedInputKind::SamlResponse,
    ];

    #[test]
    fn plg_12_kind_and_value_are_kept() {
        for kind in KINDS {
            let u = UntrustedExternalInput::new(kind, SecretString::new("val-1"));
            assert_eq!(u.kind(), kind);
            assert_eq!(u.expose_for_verification(), "val-1");
        }
    }

    #[test]
    fn plg_12_accepts_any_value_without_validation() {
        for v in ["", "not.a.jws", "{\"sub\":1}", "<x/>"] {
            let u = UntrustedExternalInput::new(UntrustedInputKind::UserInfo, SecretString::new(v));
            assert_eq!(u.expose_for_verification(), v);
        }
    }

    #[test]
    fn secr_11_debug_hides_value() {
        for kind in KINDS {
            let u = UntrustedExternalInput::new(kind, SecretString::new("marker-5e1c"));
            for out in [format!("{u:?}"), format!("{u:#?}")] {
                assert!(!out.contains("marker-5e1c"));
                assert!(out.contains(&format!("{kind:?}")));
            }
        }
    }
}
