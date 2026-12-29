//! ID トークンの署名の検証の入力の型（`TASK-731` 1/10。名前・置き場は〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-8`・`PLG-28`・`PLG-30`・`SECR-11`・`SECR-12`。ID トークンは秘密値の型のまま持つ。
//! 検証する接続は登録簿から固定した接続の ID で渡し、トークンの中身から取らない（`PLG-1`・`PLG-8` の (6)）。
//! 型があることは `PLG-8` を満たしたことを意味しない（`ACPT-7`）。署名の検証は `signature`（2/10）、`alg` の照合は
//! `signature`（3/10）の接続の固定値との完全一致まで。本体の照合と候補の集合（G10）は `TASK-743`。自社の発行用の
//! `SigningAlg` は使わない（`PLG-28`）。
//!
//! ```
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_plugin_oidc::id_token::{ConnectionAlg, IdToken, SignatureInput};
//! use fandhe_auth_secret::SecretString;
//!
//! let id = ConnectionId::new("conn-a").unwrap();
//! let alg = ConnectionAlg::new("ES256").unwrap();
//! let token = IdToken::new(SecretString::new("a.b.c")).unwrap();
//! let input = SignatureInput::new(&id, &alg, &token);
//! assert_eq!(input.connection_id(), &id);
//! assert_eq!(input.alg().as_str(), "ES256");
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
//!
//! `ConnectionAlg` は文字列から暗黙に作れない（`FromStr`・`Default` が無い。`new` は合格の例を参照）。
//!
//! ```
//! use fandhe_auth_plugin_oidc::id_token::ConnectionAlg;
//! assert!(ConnectionAlg::new("ES256").is_some());
//! assert!(ConnectionAlg::new("none").is_none());
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionAlg;
//! let _: ConnectionAlg = "ES256".parse().unwrap();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionAlg;
//! let _ = ConnectionAlg::default();
//! ```
//!
//! `ConnectionIssuer` は接続 ID と組で作り、`FromStr`・`Default` が無い（`PLG-9`）。
//!
//! ```
//! use fandhe_auth_core::external_assertion::AssertionIssuer;
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_plugin_oidc::id_token::ConnectionIssuer;
//! let i = ConnectionIssuer::new(
//!     ConnectionId::new("conn-a").unwrap(),
//!     AssertionIssuer::new("https://idp.example").unwrap(),
//! );
//! assert_eq!(i.issuer().as_str(), "https://idp.example");
//! assert_eq!(format!("{i:?}"), "ConnectionIssuer { .. }");
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionIssuer;
//! let _ = ConnectionIssuer::default();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionIssuer;
//! let _: ConnectionIssuer = "https://idp.example".parse().unwrap();
//! ```
//!
//! `ConnectionClientId` は接続 ID と組で作り、空は作れない。`FromStr`・`Default` が無い（`PLG-9`・`TASK-731` 5/10）。
//!
//! ```
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_plugin_oidc::id_token::ConnectionClientId;
//! let c = ConnectionClientId::new(ConnectionId::new("conn-a").unwrap(), "client-a").unwrap();
//! assert_eq!(c.client_id(), "client-a");
//! assert_eq!(format!("{c:?}"), "ConnectionClientId { .. }");
//! assert!(ConnectionClientId::new(ConnectionId::new("conn-a").unwrap(), "").is_none());
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionClientId;
//! let _ = ConnectionClientId::default();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionClientId;
//! let _: ConnectionClientId = "client-a".parse().unwrap();
//! ```

use core::fmt;

use fandhe_auth_core::external_assertion::AssertionIssuer;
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

    // 署名の検証（`signature`）が使う。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the production port exists (#7561)")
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

/// 接続の設定で固定した署名方式の名前 1 つ（`SIGN-6`・`PLG-8` の (3)(4)）。
///
/// 値は接続の登録済みの設定からだけ渡す。トークンのヘッダ・discovery・JWKS から作らない。型だけでは出どころを
/// 保証しない。候補の集合（G10）は決めない。空・`none`・`HS` 始まり（対称鍵。JWKS の鍵は公開）の拒否は
/// 拒否を足す締めで、G10 の決定ではない〔提案〕。`FromStr`・`Default`・`Deserialize` は実装しない。
// TODO(TASK-743): #8202。検査済みの接続の型から作る形に置き換え、候補の集合（G10）で絞る。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionAlg(String);

impl ConnectionAlg {
    /// 空・`none`・`HS` で始まる値（大文字小文字を区別しない）は `None`。
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        let hs = value.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("HS"));
        if value.is_empty() || value.eq_ignore_ascii_case("none") || hs {
            return None;
        }
        Some(Self(value))
    }

    /// 方式の名前。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 接続の設定で固定した issuer（`PLG-9` の (1)）。接続 ID と組で持ち、別の接続の値の取り違えを照合側で拒否する。
///
/// 値は接続の登録済みの設定からだけ渡す。トークン・discovery・JWKS から作らない（型だけでは出どころを保証しない）。
/// 形（`https` 等）の検査・複数の許可・別表記の受け入れは持たない（登録時の検査は `TASK-743`、実物の表記は `PLG-45`）。
/// `FromStr`・`Default`・`Deserialize`・`Display` は実装せず、`Debug` は値を出さない。
// TODO(TASK-743): #8202。検査済みの接続の型から作る形に置き換える。
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionIssuer {
    connection_id: ConnectionId,
    issuer: AssertionIssuer,
}

impl ConnectionIssuer {
    /// 固定した接続の ID と、その接続の issuer から作る。
    pub fn new(connection_id: ConnectionId, issuer: AssertionIssuer) -> Self {
        Self {
            connection_id,
            issuer,
        }
    }

    /// 固定した接続の ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 接続の issuer。
    pub fn issuer(&self) -> &AssertionIssuer {
        &self.issuer
    }
}

impl fmt::Debug for ConnectionIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionIssuer").finish_non_exhaustive()
    }
}

/// 接続の設定で固定した `client_id`（`PLG-9` の (3)(4)。`aud` の期待値）。接続 ID と組で持つ。
///
/// 値は接続の登録済みの設定からだけ渡す。トークン・discovery・JWKS から作らない（型だけでは出どころを保証しない）。
/// 空は作れない。形の検査・別表記・複数の許可は持たない（登録時の検査は `TASK-743`）。
/// `FromStr`・`Default`・`Deserialize`・`Display` は実装せず、`Debug` は値を出さない。
// TODO(TASK-743): #8202。検査済みの接続の型から作る形に置き換える。
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionClientId {
    connection_id: ConnectionId,
    client_id: String,
}

impl ConnectionClientId {
    /// 固定した接続の ID と `client_id` から作る。`client_id` が空なら `None`。
    pub fn new(connection_id: ConnectionId, client_id: impl Into<String>) -> Option<Self> {
        let client_id = client_id.into();
        if client_id.is_empty() {
            return None;
        }
        Some(Self {
            connection_id,
            client_id,
        })
    }

    /// 固定した接続の ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 接続の `client_id`。
    pub fn client_id(&self) -> &str {
        &self.client_id
    }
}

impl fmt::Debug for ConnectionClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionClientId").finish_non_exhaustive()
    }
}

/// 署名の検証の入力。`connection_id` は登録簿から固定した接続の ID（トークンから取らない。`PLG-8` の (6)）。
/// `alg` は接続の設定で固定した方式で、ヘッダの `alg` と完全一致するものだけ受ける。
#[derive(Debug, Clone, Copy)]
pub struct SignatureInput<'a> {
    connection_id: &'a ConnectionId,
    alg: &'a ConnectionAlg,
    token: &'a IdToken,
}

impl<'a> SignatureInput<'a> {
    /// 固定した接続の ID・接続で固定した `alg`・トークンから作る。
    pub fn new(
        connection_id: &'a ConnectionId,
        alg: &'a ConnectionAlg,
        token: &'a IdToken,
    ) -> Self {
        Self {
            connection_id,
            alg,
            token,
        }
    }

    /// 接続の設定で固定した `alg`。
    pub fn alg(&self) -> &'a ConnectionAlg {
        self.alg
    }

    /// 固定した接続の ID。
    pub fn connection_id(&self) -> &'a ConnectionId {
        self.connection_id
    }

    // 署名の検証（`signature`）が使う。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the production port exists (#7561)")
    )]
    pub(crate) fn token(&self) -> &'a IdToken {
        self.token
    }
}

/// `iat`・`nbf` の時刻のずれの許容（`PLG-10`・`D-2026-12-19-13` の (3)(a)）。`exp` には当てない。
/// 既定は 60 秒で、0〜300 秒の範囲だけ作れる（範囲外は拒否し、丸めない）。値が決定済みなので既定を持つ
/// （値が未決の `JwksUriLimits` とは違う）。名前・置き場は〔提案〕。
// TODO(TASK-743): #8202。値は Plugin を作るときの設定で受ける（`D-2026-12-29-1` の (3)(h)）。環境変数・ファイルは読まない。
///
/// ```
/// use fandhe_auth_plugin_oidc::id_token::ClockSkewTolerance;
/// assert_eq!(ClockSkewTolerance::default().as_millis(), 60_000);
/// assert_eq!(ClockSkewTolerance::from_secs(0).unwrap().as_millis(), 0);
/// assert_eq!(ClockSkewTolerance::from_secs(300).unwrap().as_millis(), 300_000);
/// assert!(ClockSkewTolerance::from_secs(-1).is_none());
/// assert!(ClockSkewTolerance::from_secs(301).is_none());
/// ```
///
/// 文字列から作る道（`FromStr`）を持たない。
///
/// ```compile_fail
/// use fandhe_auth_plugin_oidc::id_token::ClockSkewTolerance;
/// let _: ClockSkewTolerance = "60".parse().unwrap();
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockSkewTolerance {
    millis: i64,
}

impl ClockSkewTolerance {
    /// 許容の上限（秒）。
    const MAX_SECS: i64 = 300;

    /// 秒で指定して作る。0〜300 の範囲外（負を含む）は `None`。
    pub const fn from_secs(secs: i64) -> Option<Self> {
        if secs < 0 || secs > Self::MAX_SECS {
            return None;
        }
        Some(Self {
            millis: secs * 1000,
        })
    }

    /// 許容（UTC ミリ秒。`Clock::now` と同じ単位）。
    pub const fn as_millis(&self) -> i64 {
        self.millis
    }
}

impl Default for ClockSkewTolerance {
    /// 60 秒（`D-2026-12-19-13` の (3)(a)）。
    fn default() -> Self {
        Self { millis: 60_000 }
    }
}
