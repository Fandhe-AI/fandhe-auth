//! ID トークンの署名の検証の入力の型（`TASK-731` 1/10。名前・置き場は〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-8`・`PLG-28`・`PLG-30`・`SECR-11`・`SECR-12`。ID トークンは秘密値の型のまま持つ。
//! 検証する接続は登録簿から固定した接続の ID で渡し、トークンの中身から取らない（`PLG-1`・`PLG-8` の (6)）。
//! 型があることは `PLG-8` を満たしたことを意味しない（`ACPT-7`）。署名の検証は `signature`（2/10）、`alg` の照合は
//! `signature`（3/10）の接続の固定値との完全一致まで。候補の集合（G10）は本体の接続の登録の検査が持つ（`PLG-42`）。
//! 本体の根拠の照合への結線は残り（`TASK-743`。#8217）。自社の発行用の `SigningAlg` は使わない（`PLG-28`）。
//!
//! 接続の固定値（`ConnectionAlg`・`ConnectionIssuer`・`ConnectionClientId`）は、登録の検査を通った接続
//! （[`ValidConnection`]）からだけ作る。
//!
//! ```
//! use fandhe_auth_core::external_login::ValidConnection;
//! use fandhe_auth_plugin_oidc::id_token::{
//!     ConnectionAlg, ConnectionClientId, ConnectionIssuer, IdToken, SignatureInput,
//! };
//! use fandhe_auth_secret::SecretString;
//!
//! fn _inputs(connection: &ValidConnection, token: &IdToken) {
//!     let _ = ConnectionIssuer::from_valid(connection);
//!     let _ = ConnectionClientId::from_valid(connection);
//!     if let Some(alg) = ConnectionAlg::from_valid(connection) {
//!         let _ = SignatureInput::new(&alg, token);
//!     }
//! }
//! let token = IdToken::new(SecretString::new("a.b.c")).unwrap();
//! assert_eq!(format!("{token:?}"), "IdToken(<redacted>)");
//! ```
//!
//! 文字列からは作れない（上が陽性対照。`PLG-8`・`PLG-9`）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionAlg;
//! let _ = ConnectionAlg::new("ES256");
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::external_assertion::AssertionIssuer;
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_plugin_oidc::id_token::ConnectionIssuer;
//! fn _f(id: ConnectionId, issuer: AssertionIssuer) {
//!     let _ = ConnectionIssuer::new(id, issuer);
//! }
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_plugin_oidc::id_token::ConnectionClientId;
//! fn _f(id: ConnectionId) {
//!     let _ = ConnectionClientId::new(id, "client-a");
//! }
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
//! 検査を通っていない設定から作る口も公開しない。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionAlg;
//! let _ = ConnectionAlg::from_oidc;
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionIssuer;
//! let _ = ConnectionIssuer::from_oidc;
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionClientId;
//! let _ = ConnectionClientId::from_oidc;
//! ```
//!
//! `ConnectionAlg`・`ConnectionIssuer`・`ConnectionClientId` は `FromStr`・`Default` を持たない
//! （型を名指しする合格の例は上）。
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
use fandhe_auth_core::external_login::{ConnectionId, OidcConnectionConfig, ValidConnection};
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

/// 接続の設定で固定した署名方式の名前 1 つ（`SIGN-6`・`PLG-8` の (3)(4)）。接続 ID と組で持ち、
/// 別の接続の値の取り違えを照合側で拒否する。
///
/// 作る公開の口は [`Self::from_valid`] だけ。候補の集合は登録の検査が持ち、接続に登録した 1 つに絞る。
/// 空・`none`・`HS` 始まり（対称鍵。JWKS の鍵は公開）は登録の検査が先に拒否する。ここは二重の締め。
/// `FromStr`・`Default`・`Deserialize` は実装しない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionAlg {
    connection_id: ConnectionId,
    name: String,
}

impl ConnectionAlg {
    /// 接続 ID と、接続に登録した署名方式。OIDC でなければ `None`。
    pub fn from_valid(connection: &ValidConnection) -> Option<Self> {
        Self::from_oidc(connection.connection_id(), connection.oidc_config()?)
    }

    // 未検査の設定を受けるので crate の外へ出さない。
    pub(crate) fn from_oidc(
        connection_id: &ConnectionId,
        config: &OidcConnectionConfig,
    ) -> Option<Self> {
        Self::new(connection_id.clone(), config.id_token_signing_alg()?)
    }

    /// 空・`none`・`HS` で始まる値（大文字小文字を区別しない）は `None`。
    pub(crate) fn new(connection_id: ConnectionId, value: impl Into<String>) -> Option<Self> {
        let name = value.into();
        let hs = name.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("HS"));
        if name.is_empty() || name.eq_ignore_ascii_case("none") || hs {
            return None;
        }
        Some(Self {
            connection_id,
            name,
        })
    }

    /// 固定した接続の ID。
    pub(crate) fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 方式の名前。
    pub fn as_str(&self) -> &str {
        &self.name
    }
}

/// 接続の設定で固定した issuer（`PLG-9` の (1)）。接続 ID と組で持ち、別の接続の値の取り違えを照合側で拒否する。
///
/// 作る公開の口は [`Self::from_valid`] だけ。トークン・discovery・JWKS から作らない。
/// 形と長さの検査は登録の検査が持つ。複数の許可・別表記の受け入れは持たない（実物の表記は `PLG-45`）。
/// `FromStr`・`Default`・`Deserialize`・`Display` は実装せず、`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionIssuer {
    connection_id: ConnectionId,
    issuer: AssertionIssuer,
}

impl ConnectionIssuer {
    /// 接続 ID と、接続に登録した issuer。OIDC でなければ `None`。
    /// issuer の型にできない値は登録の検査が先に拒否する。ここは二重の締め。
    pub fn from_valid(connection: &ValidConnection) -> Option<Self> {
        Self::from_oidc(connection.connection_id(), connection.oidc_config()?)
    }

    // 未検査の設定を受けるので crate の外へ出さない。
    pub(crate) fn from_oidc(
        connection_id: &ConnectionId,
        config: &OidcConnectionConfig,
    ) -> Option<Self> {
        let issuer = AssertionIssuer::new(config.issuer()?).ok()?;
        Some(Self::new(connection_id.clone(), issuer))
    }

    pub(crate) fn new(connection_id: ConnectionId, issuer: AssertionIssuer) -> Self {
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
/// 作る公開の口は [`Self::from_valid`] だけ。トークン・discovery・JWKS から作らない。
/// 空は作れない。長さの検査は登録の検査が持つ。別表記・複数の許可は持たない。
/// `FromStr`・`Default`・`Deserialize`・`Display` は実装せず、`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionClientId {
    connection_id: ConnectionId,
    client_id: String,
}

impl ConnectionClientId {
    /// 接続 ID と、接続に登録した `client_id`。OIDC でなければ `None`。
    pub fn from_valid(connection: &ValidConnection) -> Option<Self> {
        Self::from_oidc(connection.connection_id(), connection.oidc_config()?)
    }

    // 未検査の設定を受けるので crate の外へ出さない。
    pub(crate) fn from_oidc(
        connection_id: &ConnectionId,
        config: &OidcConnectionConfig,
    ) -> Option<Self> {
        Self::new(connection_id.clone(), config.client_id()?)
    }

    /// `client_id` が空なら `None`。空は登録の検査が先に拒否する。ここは二重の締め。
    pub(crate) fn new(connection_id: ConnectionId, client_id: impl Into<String>) -> Option<Self> {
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

/// 署名の検証の入力。`alg` は接続の設定で固定した方式で、ヘッダの `alg` と完全一致するものだけ受ける。
/// 接続の ID は `alg` が持つ値で、別に渡せない（トークンから取らない。`PLG-8` の (6)・`PLG-21`）。
#[derive(Debug, Clone, Copy)]
pub struct SignatureInput<'a> {
    alg: &'a ConnectionAlg,
    token: &'a IdToken,
}

impl<'a> SignatureInput<'a> {
    /// 接続で固定した `alg`・トークンから作る。
    pub fn new(alg: &'a ConnectionAlg, token: &'a IdToken) -> Self {
        Self { alg, token }
    }

    /// 接続の設定で固定した `alg`。
    pub fn alg(&self) -> &'a ConnectionAlg {
        self.alg
    }

    /// 固定した接続の ID（`alg` が持つ値）。
    pub fn connection_id(&self) -> &'a ConnectionId {
        &self.alg.connection_id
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
/// （値が未決の `JwksFetchLimits` とは違う）。名前・置き場は〔提案〕。
// TODO(TASK-743): #8216。`OidcPlugin::new` が受ける（`D-2026-12-29-1` の (3)(h)）。環境変数・ファイルは読まない。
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
