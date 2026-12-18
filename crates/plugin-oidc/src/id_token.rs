//! ID トークンの署名の検証の入力の型（`TASK-731` 1/10。名前・置き場は〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-8`・`PLG-28`・`PLG-30`・`SECR-11`・`SECR-12`。ID トークンは秘密値の型のまま持つ。
//! 検証する接続は登録簿から固定した接続の ID で渡し、トークンの中身から取らない（`PLG-1`・`PLG-8` の (6)）。
//! 型があることは `PLG-8` を満たしたことを意味しない（`ACPT-7`）。署名の検証は `signature`（2/10）、`alg` は #5467
//! （保留中）が受け持つ。自社の発行用の `SigningAlg` は使わない（`PLG-28`）。
//!
//! ```
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_plugin_oidc::id_token::{IdToken, SignatureInput};
//! use fandhe_auth_secret::SecretString;
//!
//! let id = ConnectionId::new("conn-a").unwrap();
//! let token = IdToken::new(SecretString::new("a.b.c")).unwrap();
//! let input = SignatureInput::new(&id, &token);
//! assert_eq!(input.connection_id(), &id);
//! assert_eq!(format!("{token:?}"), "IdToken(<redacted>)");
//! ```
//!
//! 構造体リテラルでは作れない（`PLG-8`）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::IdToken;
//! use fandhe_auth_secret::SecretString;
//! let _ = IdToken { value: SecretString::new("a.b.c") };
//! ```
//!
//! `Clone` を持たない（`SECR-11`）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::IdToken;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<IdToken>();
//! ```
//!
//! `Display` を持たない（`SECR-11`・`SECR-12`）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::IdToken;
//! use fandhe_auth_secret::SecretString;
//! let t = IdToken::new(SecretString::new("a.b.c")).unwrap();
//! let _ = format!("{t}");
//! ```
//!
//! `Default` を持たない。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::IdToken;
//! let _ = IdToken::default();
//! ```

use core::fmt;

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_secret::SecretString;

/// ID トークン（compact JWS）。`Clone`・`Display`・`Default`・`PartialEq`・`FromStr`・`serde` は実装しない。
pub struct IdToken {
    value: SecretString,
}

impl IdToken {
    /// 空なら `None`。
    pub fn new(value: SecretString) -> Option<Self> {
        if value.expose().is_empty() {
            return None;
        }
        Some(Self { value })
    }

    // 署名の検証（`signature`）が使う。結線は #5467・TASK-739。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the verifier is wired (#5467)")
    )]
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for IdToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdToken(<redacted>)")
    }
}

/// 署名の検証の入力。`connection_id` は登録簿から固定した接続の ID（トークンから取らない。`PLG-8` の (6)）。
// TODO(#5467): 許可する `alg` の欄（`D-2026-12-17-5` の (3)(a)）。
#[derive(Debug, Clone, Copy)]
pub struct SignatureInput<'a> {
    connection_id: &'a ConnectionId,
    token: &'a IdToken,
}

impl<'a> SignatureInput<'a> {
    /// 固定した接続の ID とトークンから作る。
    pub fn new(connection_id: &'a ConnectionId, token: &'a IdToken) -> Self {
        Self {
            connection_id,
            token,
        }
    }

    /// 固定した接続の ID。
    pub fn connection_id(&self) -> &'a ConnectionId {
        self.connection_id
    }

    // 署名の検証（`signature`）が使う。結線は #5467・TASK-739。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the verifier is wired (#5467)")
    )]
    pub(crate) fn token(&self) -> &'a IdToken {
        self.token
    }
}
