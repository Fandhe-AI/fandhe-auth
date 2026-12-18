//! 接続の `jwks_uri` から署名の鍵を得る口の契約（`TASK-731` 1/10。名前・置き場は〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-8`・`PLG-22`・`PLG-28`・`PLG-30`・`PLG-31`・`PLG-38`・`HOST-7`〜`HOST-9`・`HOST-13`・
//! `HOST-23`・`DPOL-47`。鍵は接続に登録した `jwks_uri` からだけ得る。トークンのヘッダの `jku`・`jwk`・
//! `x5u`・`x5c` から取得先や鍵を作る口は、この crate のどこにも置かない。取得した鍵の集まりは取得元の接続に結ぶ。
//!
//! 満たさない部分: 取得先が許可リスト（`HOST-8`）の中にあることの検査は #5264（保留中）が受け持ち、
//! この段では満たさない。この口は本番の経路に結線されておらず、結線の前に #5264 の検査と `TASK-743` の
//! 検査済みの接続の型が要る（`RVPG-24`・`RVPG-26`・`RVPG-27`）。取得の実装は `TASK-739`、署名の検証と `kid` での選択は `signature`（2/10）。
//! 未知の `kid` は拒否する方針で、取り直すかは `TASK-739`・`TASK-740`（未決）。
//! 型があることは `PLG-8` を満たしたことを意味しない（`ACPT-7`）。
//!
//! ```
//! use fandhe_auth_plugin_oidc::jwks::{JwksUri, JwksUriLimits};
//! let l = JwksUriLimits::new(64);
//! assert!(JwksUri::new("https://idp.example/jwks", &l).is_some());
//! assert!(JwksUri::new("http://idp.example/jwks", &l).is_none());
//! assert!(JwksUri::new("https:///jwks", &l).is_none());
//! assert!(JwksUri::new("https://u@idp.example/jwks", &l).is_none());
//! assert!(JwksUri::new("https://idp.example/j wks", &l).is_none());
//! ```
//!
//! 取得の結果は構造体リテラルでは作れない（`PLG-8` の (6)）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::jwks::{ConnectionJwks, JwksDocument};
//! use fandhe_auth_core::external_login::ConnectionId;
//! let _ = ConnectionJwks {
//!     connection_id: ConnectionId::new("a").unwrap(),
//!     document: JwksDocument::new(String::new()),
//! };
//! ```
//!
//! `Clone` を持たない。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::jwks::ConnectionJwks;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ConnectionJwks>();
//! ```
//!
//! 文字列から `JwksUri` を作る道（`FromStr`）を持たない（トークンや応答から取得先を作らない）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::jwks::JwksUri;
//! let _ = "https://x.example/".parse::<JwksUri>();
//! ```
//!
//! `JwksDocument` は `Display` を持たない（`HOST-13`）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::jwks::JwksDocument;
//! let d = JwksDocument::new(String::new());
//! let _ = format!("{d}");
//! ```

use core::fmt;
use core::future::Future;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};

/// `JwksUri` の検査の設定。長さの上限（バイト）は未決の値で、本番のコードには置かず、
/// 組込み先（検査済みの接続の設定。`TASK-743`）が渡す（`DPOL-32`）。既定の値は持たない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JwksUriLimits {
    max_len: usize,
}

impl JwksUriLimits {
    /// 長さの上限（バイト）を指定して作る。
    pub const fn new(max_len: usize) -> Self {
        Self { max_len }
    }
}

/// 接続に登録した `jwks_uri`。空・`https://` で始まらない値・ホストが空の値・userinfo（`@`）・
/// クエリ（`?`）・フラグメント（`#`）・空白と制御文字を含む値・長すぎる値は作れない
/// （登録値に秘密値を載せる形を許さない）（`HOST-7` の TLS の前提と `SECR-25` に沿った、
/// この repo の〔提案〕の締め。spec の値ではない）。許可リストの検査（`HOST-8`）は含まない。
/// `FromStr`・`TryFrom<&str>`・`Deserialize` は実装しない。
// TODO(#5264): 許可リストの検査（HOST-8）。
// TODO(TASK-743): 検査を通した OIDC の接続の設定からだけ作る形にする。
#[derive(Clone, PartialEq, Eq)]
pub struct JwksUri(String);

impl JwksUri {
    /// 上の条件（長さは `limits` の上限）を満たさないなら `None`。
    pub fn new(value: impl Into<String>, limits: &JwksUriLimits) -> Option<Self> {
        let value = value.into();
        let rest = value.strip_prefix("https://")?;
        if value.len() > limits.max_len
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        if rest.contains(['?', '#']) {
            return None;
        }
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') || authority.starts_with(':') {
            return None;
        }
        Some(Self(value))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for JwksUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwksUri(<redacted>)")
    }
}

/// 接続と、その接続に登録した `jwks_uri` の組。
#[derive(Clone)]
pub struct ConnectionKeySource {
    connection_id: ConnectionId,
    jwks_uri: JwksUri,
}

impl ConnectionKeySource {
    /// 暫定のコンストラクタ。
    // TODO(TASK-743): 検査済みの接続の型から作る形に置き換える。
    pub fn new(connection_id: ConnectionId, jwks_uri: JwksUri) -> Self {
        Self {
            connection_id,
            jwks_uri,
        }
    }

    /// 接続 ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 登録した `jwks_uri`。
    pub fn jwks_uri(&self) -> &JwksUri {
        &self.jwks_uri
    }
}

impl fmt::Debug for ConnectionKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionKeySource")
            .field("connection_id", &self.connection_id)
            .finish_non_exhaustive()
    }
}

/// 取得した JWKS の本文。外部の応答で、信頼しない入力として扱う（`PLG-30`）。この段では解析しない。
/// `Display`・`Serialize` は実装せず、`Debug` は中身も長さも出さない（`HOST-13`）。
pub struct JwksDocument {
    body: String,
}

impl JwksDocument {
    /// 取得の口（[`JwksFetch`]）の実装だけが使う。ほかの箇所から作った値を検証に渡さない。
    ///
    /// 注意: 暫定のコンストラクタで、本文の検査も長さの上限も持たない（外部の応答をそのまま包む）。
    // TODO(TASK-743): 検査済み（長さの上限つき）の形から作る形に置き換える。
    pub fn new(body: String) -> Self {
        Self { body }
    }

    // 署名の検証（`signature`）が使う。結線は #5467・TASK-739。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the verifier is wired (#5467)")
    )]
    pub(crate) fn as_str(&self) -> &str {
        &self.body
    }
}

impl fmt::Debug for JwksDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwksDocument(<redacted>)")
    }
}

/// 取得元の接続に結んだ鍵の集まり。作る口は [`fetch_connection_jwks`] だけで、別の接続の ID を付けた
/// 集まりは作れない（`PLG-8` の (6)）。`Clone`・`Default` は実装しない。
///
/// 注意: 暫定のコンストラクタ（`ConnectionKeySource::new`・`JwksUri::new`）が公開である間（`TASK-743` の完了前）は、
/// 呼び出し元が登録済みの接続と `jwks_uri` の組を渡す前提で、型だけでは登録済みであることを保証しない。
pub struct ConnectionJwks {
    connection_id: ConnectionId,
    document: JwksDocument,
}

impl ConnectionJwks {
    /// 試験用。取得の口を通さずに作る。
    #[cfg(test)]
    pub(crate) fn for_test(connection_id: ConnectionId, body: &str) -> Self {
        Self {
            connection_id,
            document: JwksDocument::new(body.to_string()),
        }
    }

    /// 取得元の接続 ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    // 署名の検証（`signature`）が使う。結線は #5467・TASK-739。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the verifier is wired (#5467)")
    )]
    pub(crate) fn document(&self) -> &JwksDocument {
        &self.document
    }
}

impl fmt::Debug for ConnectionJwks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionJwks")
            .field("connection_id", &self.connection_id)
            .finish_non_exhaustive()
    }
}

/// 鍵の取得の口。既定の実装つきのメソッドは置かない（`HOST-23`）。
///
/// 実装する側の義務:
/// 1. 渡された `uri` からだけ取得し、ほかの宛先へ送らない。応答の中身から宛先を足さない（`HOST-8`）。
/// 2. 本体の外向き通信の口を通し、独自の HTTP クライアントを持たない（`HOST-9`・`PLG-22`。隔離の保証ではない）。
/// 3. リダイレクトを追わない（`HOST-7`）。
/// 4. 打ち切り時間と応答サイズの上限を持ち、超えたら `Err` にする（`HOST-7` の (3)）。
/// 5. 許可リスト内の宛先だけに接続する（`HOST-8`。検査は #5264 が受け持つまで実装側の義務）。
/// 6. 失敗は必ず `Err` で返し、空の集まりを成功として返さない。通信の失敗は
///    [`PluginError::IdpUnavailable`]、受けられない形の応答は [`PluginError::InvalidResponse`]（`PLG-31`・`PLG-38`）。
///
/// トークンのヘッダの `jku`・`jwk`・`x5u`・`x5c` を取得先や鍵に使う口は置かない。
// TODO(TASK-739): 外向き通信の口を使う実装。`dyn` での持ち方は `TASK-714` で未決。
pub trait JwksFetch: Send + Sync {
    /// `uri` から JWKS を取得する。
    fn fetch(
        &self,
        uri: &JwksUri,
    ) -> impl Future<Output = Result<JwksDocument, PluginError>> + Send;
}

/// 登録した `jwks_uri` から 1 回だけ取得し、結果を `source` の接続に結ぶ。`Err` はそのまま返す。
pub async fn fetch_connection_jwks<F: JwksFetch + ?Sized>(
    source: &ConnectionKeySource,
    fetcher: &F,
) -> Result<ConnectionJwks, PluginError> {
    let document = fetcher.fetch(source.jwks_uri()).await?;
    Ok(ConnectionJwks {
        connection_id: source.connection_id().clone(),
        document,
    })
}
