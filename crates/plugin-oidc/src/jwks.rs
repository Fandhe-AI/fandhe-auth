//! 接続の `jwks_uri` から署名の鍵を得る口の契約（`TASK-731` 1/10。名前・置き場は〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-8`・`PLG-22`・`PLG-28`・`PLG-30`・`PLG-31`・`PLG-38`・`HOST-7`〜`HOST-9`・`HOST-13`・
//! `HOST-23`・`DPOL-47`。鍵は接続に登録した `jwks_uri` からだけ得る。トークンのヘッダの `jku`・`jwk`・
//! `x5u`・`x5c` から取得先や鍵を作る口は、この crate のどこにも置かない。取得した鍵の集まりは取得元の接続に結ぶ。
//!
//! 外向き通信の口を使う取得は [`OutboundJwksFetch`]（接続に絞った口だけを受け、送信の前に許可リストを通す。
//! `HOST-8`）、署名の検証と `kid` での選択は `signature`。取得先は登録の検査を通った接続からだけ作る
//! （`jwks_uri` が許可リスト内。`PLG-42`）。この口は本番の経路に結線されていない。
//! 保持・期限・未知の `kid` の取り直し（`D-2026-12-23-3`）は子 module `cache`。検証へは `id_token_verify` がつなぐ。
//! 型があることは `PLG-8` を満たしたことを意味しない（`ACPT-7`）。
//!
//! ```
//! use fandhe_auth_core::external_login::ValidConnection;
//! use fandhe_auth_plugin_oidc::jwks::{ConnectionKeySource, JwksUri};
//! fn _source(connection: &ValidConnection) -> Option<JwksUri> {
//!     ConnectionKeySource::from_valid(connection).map(|s| s.jwks_uri().clone())
//! }
//! ```
//!
//! 文字列から取得先を作る道は無い（上が陽性対照）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::jwks::JwksUri;
//! let _ = JwksUri::new("https://idp.example/jwks");
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_plugin_oidc::jwks::{ConnectionKeySource, JwksUri};
//! fn _f(id: ConnectionId, uri: JwksUri) {
//!     let _ = ConnectionKeySource::new(id, uri);
//! }
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::jwks::ConnectionKeySource;
//! let _ = ConnectionKeySource::from_oidc;
//! ```
//!
//! 取得の結果は構造体リテラルでは作れない（`PLG-8` の (6)）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::jwks::{ConnectionJwks, JwksDocument};
//! use fandhe_auth_core::external_login::ConnectionId;
//! fn _f(connection_id: ConnectionId, document: JwksDocument) {
//!     let _ = ConnectionJwks {
//!         connection_id,
//!         document,
//!     };
//! }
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
//! `JwksDocument` は上限（バイト）を超える本文から作れない。
//!
//! ```
//! use fandhe_auth_plugin_oidc::jwks::{JwksDocument, JwksFetchLimits};
//! let limits = JwksFetchLimits::new(4);
//! assert!(JwksDocument::new("aaaa".to_owned(), &limits).is_some());
//! assert!(JwksDocument::new("aaaaa".to_owned(), &limits).is_none());
//! ```
//!
//! `JwksDocument` は `Display` を持たない（`HOST-13`）。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::jwks::{JwksDocument, JwksFetchLimits};
//! let d = JwksDocument::new(String::new(), &JwksFetchLimits::new(1)).unwrap();
//! let _ = format!("{d}");
//! ```

use core::fmt;
use core::future::Future;

use fandhe_auth_core::external_login::{
    ConnectionId, OidcConnectionConfig, PluginError, ValidConnection,
};
use fandhe_auth_core::outbound_http::{ConnectionOutbound, OutboundHttp};

use crate::https_url::is_plain_https_url;
use crate::outbound::get_once;
use crate::signature::ensure_key_set;

/// 接続に登録した `jwks_uri`。空・`https://` で始まらない値・ホストが空の値・userinfo（`@`）・
/// クエリ（`?`）・フラグメント（`#`）・空白と制御文字を含む値は作れない
/// （登録値に秘密値を載せる形を許さない）（`HOST-7` の TLS の前提と `SECR-25` に沿った、
/// この repo の〔提案〕の締め。spec の値ではない）。許可リストの検査（`HOST-8`）と長さの上限は登録の検査が持つ。
/// `FromStr`・`TryFrom<&str>`・`Deserialize` は実装しない。
#[derive(Clone, PartialEq, Eq)]
pub struct JwksUri(String);

impl JwksUri {
    /// 上の条件を満たさないなら `None`。
    pub(crate) fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        if !is_plain_https_url(&value) {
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
    /// 接続 ID と、接続に登録した `jwks_uri`。OIDC でなければ `None`。
    /// [`JwksUri`] の条件に当たる形は登録の検査が先に拒否する。ここは二重の締め。
    pub fn from_valid(connection: &ValidConnection) -> Option<Self> {
        Self::from_oidc(connection.connection_id(), connection.oidc_config()?)
    }

    // 未検査の設定を受けるので crate の外へ出さない。
    pub(crate) fn from_oidc(
        connection_id: &ConnectionId,
        config: &OidcConnectionConfig,
    ) -> Option<Self> {
        let jwks_uri = JwksUri::new(config.jwks_uri()?)?;
        Some(Self::new(connection_id.clone(), jwks_uri))
    }

    pub(crate) fn new(connection_id: ConnectionId, jwks_uri: JwksUri) -> Self {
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

/// 取得した JWKS の本文。外部の応答で、信頼しない入力として扱う（`PLG-30`）。この型は本文を解析しない。
/// `Display`・`Serialize` は実装せず、`Debug` は中身も長さも出さない（`HOST-13`）。
pub struct JwksDocument {
    body: String,
}

impl JwksDocument {
    /// 取得の口（[`JwksFetch`]）の実装だけが使う。ほかの箇所から作った値を検証に渡さない。
    ///
    /// 本文が `limits` の上限（バイト）を超えれば `None`。形と鍵の件数は検証の側で確かめる。
    pub fn new(body: String, limits: &JwksFetchLimits) -> Option<Self> {
        (body.len() <= limits.max_body_len).then_some(Self { body })
    }

    // 署名の検証（`signature`）が使う。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the production port exists (#7561)")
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
/// 接続と `jwks_uri` の組（[`ConnectionKeySource`]）は検査済みの接続からだけ作れる。本文の中身の出どころは
/// 取得の口（[`JwksFetch`]）の実装を信頼する。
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
            document: JwksDocument {
                body: body.to_string(),
            },
        }
    }

    /// 取得元の接続 ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    // 署名の検証（`signature`）が使う。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the production port exists (#7561)")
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
/// 1. 渡された `source` の `jwks_uri` からだけ取得し、ほかの宛先へ送らない。応答の中身から宛先を足さない（`HOST-8`）。
/// 2. 本体の外向き通信の口を通し、独自の HTTP クライアントを持たない（`HOST-9`・`PLG-22`。隔離の保証ではない）。
/// 3. リダイレクトを追わない（`HOST-7`）。
/// 4. 打ち切り時間と応答サイズの上限を持ち、超えたら `Err` にする（`HOST-7` の (3)）。打ち切り時間は
///    `outbound_http::NOTICE_AND_JWKS_TIMEOUT`（2 秒）で、設定の `outbound_timeout` を当てない。
/// 5. `source` の接続の許可リスト内の宛先だけに接続する（`HOST-8`。別の接続の口では送らない）。
/// 6. 失敗は必ず `Err` で返し、空の集まりを成功として返さない。通信の失敗は
///    [`PluginError::IdpUnavailable`]、受けられない形の応答は [`PluginError::InvalidResponse`]（`PLG-31`・`PLG-38`）。
///
/// トークンのヘッダの `jku`・`jwk`・`x5u`・`x5c` を取得先や鍵に使う口は置かない。
// `dyn` での持ち方は `TASK-714` で未決。
pub trait JwksFetch: Send + Sync {
    /// `source` の `jwks_uri` から JWKS を取得する。
    fn fetch(
        &self,
        source: &ConnectionKeySource,
    ) -> impl Future<Output = Result<JwksDocument, PluginError>> + Send;
}

/// JWKS の取得の設定。応答の本文の上限（バイト）は未決の値で、呼び出し元が渡す。既定値は無い。
///
/// ```
/// use fandhe_auth_plugin_oidc::jwks::JwksFetchLimits;
/// let _ = JwksFetchLimits::new(1024);
/// ```
///
/// ```compile_fail
/// use fandhe_auth_plugin_oidc::jwks::JwksFetchLimits;
/// let _ = JwksFetchLimits::default();
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JwksFetchLimits {
    max_body_len: usize,
}

impl JwksFetchLimits {
    /// 本文の上限（バイト）を指定して作る。
    pub const fn new(max_body_len: usize) -> Self {
        Self { max_body_len }
    }
}

/// 外向き通信の口で JWKS を取得する [`JwksFetch`] の実装。GET を 1 回だけ送り、再試行もキャッシュもしない。
///
/// - 前提: `http` は取得する接続に絞った口で、内側の実装が打ち切り時間と受信中の上限を持つ。
///   打ち切り時間は `outbound_http::NOTICE_AND_JWKS_TIMEOUT`。口を分けられないときは `OutboundHttp` の義務 3 による。
/// - 戻り値: 200 で上限内の、鍵が 1 件以上ある JWKS の形の本文。
/// - エラー: 通信の失敗と 5xx は `IdpUnavailable`。ほかの状態・大きさの超過・形の誤り・`kid` の重複・鍵が
///   100 件を超える一覧は `InvalidResponse`。
///   別の接続の口と許可リスト外の取得先は、送らずに `IdpUnavailable`。
pub struct OutboundJwksFetch<'a, H: ?Sized> {
    http: &'a ConnectionOutbound<'a, H>,
    limits: JwksFetchLimits,
}

impl<'a, H: OutboundHttp + ?Sized> OutboundJwksFetch<'a, H> {
    /// 外向き通信の口と上限を指定して作る。
    pub fn new(http: &'a ConnectionOutbound<'a, H>, limits: JwksFetchLimits) -> Self {
        Self { http, limits }
    }
}

impl<H: ?Sized> fmt::Debug for OutboundJwksFetch<'_, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundJwksFetch")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl<H: OutboundHttp + ?Sized> JwksFetch for OutboundJwksFetch<'_, H> {
    async fn fetch(&self, source: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        let url = source.jwks_uri().as_str().to_owned();
        let max = self.limits.max_body_len;
        let response = get_once(self.http, source.connection_id(), url, max).await?;
        let text = response.body().expose();
        // 壊れた応答や空の集まりを成功として返さない。
        ensure_key_set(text)?;
        JwksDocument::new(text.to_owned(), &self.limits).ok_or(PluginError::InvalidResponse)
    }
}

/// 登録した `jwks_uri` から 1 回だけ取得し、結果を `source` の接続に結ぶ。`Err` はそのまま返す。
pub async fn fetch_connection_jwks<F: JwksFetch + ?Sized>(
    source: &ConnectionKeySource,
    fetcher: &F,
) -> Result<ConnectionJwks, PluginError> {
    let document = fetcher.fetch(source).await?;
    Ok(ConnectionJwks {
        connection_id: source.connection_id().clone(),
        document,
    })
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "used once the production port exists (#7561)")
)]
pub(crate) mod cache;

#[cfg(test)]
mod tests;
