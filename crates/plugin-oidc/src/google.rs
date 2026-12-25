//! Google の接続を共通部品の設定だけで表すための定数（`PLG-27`。`TASK-739` 7/10。名前・置き場は〔提案〕）。
//!
//! - 値は Google が公開する文書のもの。[`verify_connection_discovery`](crate::discovery::verify_connection_discovery)
//!   が照合するのは discovery の `issuer` と `jwks_uri` だけで、変わった場合は拒否し、追随はしない。他の値は照合しない。
//! - `client_id`・接続 ID・長さと本文の上限は組込み先が渡す。client secret と、その送り方の既定は置かない。
//! - 実物の Google との確認は `PLG-45`（`TASK-747`）。定数を置いたことは `PLG-27` の充足を意味しない（`ACPT-7`）。
//!
//! ```
//! use fandhe_auth_core::external_assertion::AssertionIssuer;
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_core::outbound_http::OutboundAllowlist;
//! use fandhe_auth_plugin_oidc::google;
//! use fandhe_auth_plugin_oidc::id_token::{ConnectionAlg, ConnectionClientId, ConnectionIssuer};
//!
//! let id = ConnectionId::new("google").unwrap();
//! let issuer = AssertionIssuer::new(google::ISSUER).unwrap();
//! let _issuer = ConnectionIssuer::new(id.clone(), issuer);
//! let _client_id = ConnectionClientId::new(id.clone(), "client-id-from-the-host").unwrap();
//! let _alg = ConnectionAlg::new(google::SIGNING_ALG).unwrap();
//! let _scope = google::REQUIRED_SCOPE;
//! let _allowlist = OutboundAllowlist::new(id, google::OUTBOUND_DESTINATIONS).unwrap();
//! ```

/// issuer。discovery・ID トークンの `iss` とは完全一致で比べ、スキーム無しの別表記は受けない（`PLG-9`）。
pub const ISSUER: &str = "https://accounts.google.com";

/// JWKS の取得先。
pub const JWKS_URI: &str = "https://www.googleapis.com/oauth2/v3/certs";

/// ID トークンの署名方式。接続ごとに 1 つに固定する（`PLG-8`）。
pub const SIGNING_ALG: &str = "RS256";

/// 最小の scope。Google の文書は `profile`・`email` の一方か両方も求めるため、足すかは組込み先が決める。
pub const REQUIRED_SCOPE: &str = "openid";

/// 認可のエンドポイント（公開 discovery の値。2026-12-24 取得）。ブラウザの行き先で、外向き通信の宛先ではない。
pub const AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";

/// トークンエンドポイント（公開 discovery の値。2026-12-24 取得）。
///
/// [`OUTBOUND_DESTINATIONS`] には含めない。コード交換を使う組込み先は、これを自分で許可リストに足す
/// （版を上げただけで許可リストが広がらないようにするため）。
pub const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";

/// discovery と JWKS の取得の宛先。認可・コード交換の宛先は含まない（`HOST-8`）。
pub const OUTBOUND_DESTINATIONS: &[&str] = &[
    "https://accounts.google.com/.well-known/openid-configuration",
    JWKS_URI,
];
