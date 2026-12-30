//! 接続ごとの宛先の許可リストの型と検査（`HOST-8`・`TASK-723`。名前・置き場・照合の粒度は〔提案〕で人の確認待ち。`ACPT-7`）。
//!
//! 接続の登録時に確定し、後から足す口を持たない（外部 IdP の応答で広がらない）。名前解決も接続もしない。
//! 照合は host・実効 port・path の完全一致で、前方一致・ワイルドカード・ホスト単位の許可は無い。
//! 正規化は scheme と host の大文字小文字、既定 port だけで、path は畳まない。
//! ドットセグメントを持つ path は、URL の実装が畳んで別の宛先へ送りうるため、登録でも要求でも認めない。
//! issuer は、実際に取得する discovery の URL（`/.well-known/openid-configuration` まで）で登録する。
//! 名前解決の結果が内部向けかはここでは確かめない（[`check_plugin_resolution`](super::check_plugin_resolution)）。`send` の前に検査を必ず通す口は [`ConnectionOutbound`](super::ConnectionOutbound)。

use std::fmt;

use super::{OutboundError, OutboundRequest};
use crate::external_login::ConnectionId;
use crate::provider_profile::is_localhost_host;
use crate::url_syntax;

const SCHEME_PREFIX: &str = "https://";
const DEFAULT_PORT: u16 = 443;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Destination {
    host: String,
    port: u16,
    path: String,
}

/// URL の実装が IPv4 と読みうる host か（最後のラベルが 10 進か `0x` の 16 進）。
fn is_ipv4_like(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    match last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// URL の実装が `.`・`..` と読んで畳む path の区切りか（`%2e` の形を含む。WHATWG URL）。
fn is_dot_segment(segment: &str) -> bool {
    [".", "..", "%2e", ".%2e", "%2e.", "%2e%2e"]
        .iter()
        .any(|dot| segment.eq_ignore_ascii_case(dot))
}

impl Destination {
    /// 登録値と要求の URL の共通の解釈。解釈できない値は `None`（fail closed）。
    ///
    /// IP リテラルと localhost の名前の拒否は、`HOST-8` の値ではなくこの repo の安全側の締め。
    fn parse(url: &str) -> Option<Self> {
        if !url.bytes().all(url_syntax::char_ok) || url.contains(['?', '#']) {
            return None;
        }
        let scheme = url.get(..SCHEME_PREFIX.len())?;
        if !scheme.eq_ignore_ascii_case(SCHEME_PREFIX) {
            return None;
        }
        let (authority, path) = url_syntax::split_authority(url.get(SCHEME_PREFIX.len()..)?);
        if url_syntax::has_userinfo(authority) {
            return None;
        }
        let (host, port) = url_syntax::split_host_port(authority)?;
        if !url_syntax::host_ok(host)
            || is_ipv4_like(host)
            || is_localhost_host(host)
            || !url_syntax::percent_encoding_ok(path)
            || path.split('/').any(is_dot_segment)
        {
            return None;
        }
        let port = match port {
            Some(p) if url_syntax::port_ok(p) => p.parse().ok()?,
            Some(_) => return None,
            None => DEFAULT_PORT,
        };
        Some(Self {
            host: host.to_ascii_lowercase(),
            port,
            path: path.to_owned(),
        })
    }
}

/// 1 つの接続の宛先の許可リスト（`HOST-8`）。作る道は [`new`](Self::new) だけで、後から変えられない。
///
/// 使う側の契約（照合の粒度と受け付ける形は〔提案〕で、人の確認待ち）:
/// - 照合の単位は URL ごとで、host・実効 port（既定 443）・path の完全一致。前方一致・ワイルドカード・
///   ホスト単位の許可は無い。大文字小文字を畳むのは scheme と host だけ。
/// - path は畳まない。空の path（`https://idp.example`）と `/`（`https://idp.example/`）は別の宛先になる。
/// - 受け付けない形: https でない scheme、userinfo、クエリ、fragment、IP リテラル（IPv4 と読みうる host を含む）、
///   localhost の名前、ドットセグメントを持つ path（`%2e` の形を含む）など。登録なら
///   [`OutboundAllowlistError::InvalidDestination`]、[`check`](Self::check) なら [`OutboundError::Denied`] になる。
///   クエリを持つ宛先は登録できない。
/// - 登録するのは実際に要求する URL。OIDC の issuer は、issuer の値そのものではなく discovery の取得 URL
///   （`/.well-known/openid-configuration` まで）で登録する。
///
/// 宛先は集合として持つ。順序と重複は照合にも `==` にも影響しない。
///
/// `Debug` は接続 ID だけを出し、URL を出さない（`SECR-23`）。
///
/// ```
/// use fandhe_auth_core::external_login::ConnectionId;
/// use fandhe_auth_core::outbound_http::OutboundAllowlist;
/// let id = ConnectionId::new("a").unwrap();
/// assert!(OutboundAllowlist::new(id, ["https://idp.example/token"]).is_ok());
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::external_login::ConnectionId;
/// use fandhe_auth_core::outbound_http::OutboundAllowlist;
/// let id = ConnectionId::new("a").unwrap();
/// let _ = OutboundAllowlist { connection_id: id, destinations: Vec::new() };
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::outbound_http::OutboundAllowlist;
/// let _ = OutboundAllowlist::default();
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::outbound_http::OutboundAllowlist;
/// let _ = "https://idp.example/token".parse::<OutboundAllowlist>();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundAllowlist {
    connection_id: ConnectionId,
    destinations: Vec<Destination>,
}

impl OutboundAllowlist {
    /// 接続の登録時の URL の並びから作る。
    ///
    /// # Errors
    /// 空なら [`OutboundAllowlistError::Empty`]。1 件でも解釈できなければ全体を
    /// [`OutboundAllowlistError::InvalidDestination`] にする（読み飛ばさない）。
    pub fn new<I, S>(connection_id: ConnectionId, urls: I) -> Result<Self, OutboundAllowlistError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut destinations = urls
            .into_iter()
            .map(|url| Destination::parse(url.as_ref()))
            .collect::<Option<Vec<_>>>()
            .ok_or(OutboundAllowlistError::InvalidDestination)?;
        if destinations.is_empty() {
            return Err(OutboundAllowlistError::Empty);
        }
        destinations.sort_unstable();
        destinations.dedup();
        Ok(Self {
            connection_id,
            destinations,
        })
    }

    /// 許可リストの宛先として解釈できる形の URL か（一覧との照合はしない）。
    pub(crate) fn destination_form_ok(url: &str) -> bool {
        Destination::parse(url).is_some()
    }

    /// この許可リストを持つ接続の ID。要求を出す接続との照合は、絞った口を受け取る側が行う。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 保存のための、宛先の URL の並び。[`new`](Self::new) に渡し直すと同じ許可リストになる。
    ///
    /// 返すのは照合の形（scheme は `https`、host は小文字、既定の port は省く）で、渡した文字列そのままではない。
    /// 並びは渡した順ではなく、重複はない。URL はログへ出さない（`SECR-23`）。
    #[must_use]
    pub fn destination_urls(&self) -> Vec<String> {
        self.destinations
            .iter()
            .map(|d| match d.port {
                DEFAULT_PORT => format!("{SCHEME_PREFIX}{}{}", d.host, d.path),
                port => format!("{SCHEME_PREFIX}{}:{port}{}", d.host, d.path),
            })
            .collect()
    }

    /// 要求の宛先が登録済みのいずれかと一致するかを確かめる。送る前に呼ぶ。
    ///
    /// # Errors
    /// 一致しない、または解釈できなければ [`OutboundError::Denied`]。
    pub fn check(&self, req: &OutboundRequest) -> Result<(), OutboundError> {
        match Destination::parse(req.url()) {
            Some(d) if self.destinations.contains(&d) => Ok(()),
            _ => Err(OutboundError::Denied),
        }
    }
}

impl fmt::Debug for OutboundAllowlist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundAllowlist")
            .field("connection_id", &self.connection_id)
            .finish_non_exhaustive()
    }
}

/// 許可リストを作れない理由。値（URL）は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundAllowlistError {
    /// 宛先が 1 件も無い（全て許可とは読まない）。
    Empty,
    /// 解釈できないか、認めない形の宛先がある。
    InvalidDestination,
}

impl fmt::Display for OutboundAllowlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "outbound allowlist is empty",
            Self::InvalidDestination => "outbound allowlist destination invalid",
        })
    }
}

impl std::error::Error for OutboundAllowlistError {}
