//! 外向き通信の口 `OutboundHttp` の契約と、通信の失敗を表す誤りの型（`HOST-7`・`TASK-723`）。
//!
//! 外部 IdP との通信（discovery・JWKS・コード交換・userinfo・SAML のメタデータ）は、本体が口と契約だけを持ち、
//! 実装は組込み先が持つ（`D-2026-11-20-4`）。本 crate は HTTP クライアントの具象 crate に依存しない。
//! 実クライアントの選定は組込み先で、ここでは値を写さない。
//!
//! 名前（`OutboundHttp`・`OutboundRequest`・`OutboundResponse`・`OutboundMethod`・`OutboundError`）・種別の集合・
//! 置き場は提案で、人の確認待ち（`D-2026-11-21-8` の D11・`ACPT-7`）。この module があることは `HOST-7` を満たしたことを意味しない。
//!
//! 接続ごとの宛先の許可リストの型と検査は [`OutboundAllowlist`]（`HOST-8`）。
//! Plugin に渡す、接続に絞った口は [`ConnectionOutbound`]（`HOST-9`・`PLG-22`）。
//! 名前解決の結果が内部向けでないかの判定は [`check_plugin_resolution`]（`HOST-8`）。
//! 契約テストと変異（`HOST-24`・`LIB-13`）は試験ビルドだけの `contract_tests`・`scope_contract_tests` に置く。
//!
//! この段で持たないもの（受け先）:
//! - `dyn` での持ち方（`D-2026-11-21-8` の D7）: `TASK-714`
//! - 応答の大きさの上限の値（未決）
//! - タイマー: 打ち切りは実装が行う。時間は [`NOTICE_AND_JWKS_TIMEOUT`] か
//!   [`AuthConfig::outbound_timeout`](crate::auth_config::AuthConfig::outbound_timeout)（`LIB-2`）
//!
//! 要求・応答には client secret・認証コード・トークン等が載りうるため、ヘッダの値と本文は秘密値の型で持つ
//! （`SECR-10`・`SECR-30`）。`Debug` は値を出さず、`Display`・`Serialize` は実装しない（`SECR-11`・`SECR-12`・`SECR-17`）。

mod allowlist;
mod connection;
#[cfg(test)]
mod contract_support;
#[cfg(test)]
mod contract_tests;
#[cfg(test)]
pub(crate) mod fake;
mod resolution;
#[cfg(test)]
mod scope_contract_tests;

use std::fmt;
use std::future::Future;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

pub use allowlist::{OutboundAllowlist, OutboundAllowlistError};
pub use connection::ConnectionOutbound;
pub use resolution::check_plugin_resolution;

/// 失効の通知の送出と公開鍵（JWKS）の取得の打ち切り時間（2 秒。固定）。名前は仮称で人の確認待ち。
///
/// 根拠: 公開鍵の取得は `D-2026-12-28-4` の (3)(b)、失効の通知は `D-2026-12-28-2` の (3)(e)。
/// この 2 つには [`AuthConfig::outbound_timeout`](crate::auth_config::AuthConfig::outbound_timeout) を当てない。
/// 設定をこの値より短くしても、この値のままにしている（利用者の答え。2026-12-28。仕様への記録は次の回）。
pub const NOTICE_AND_JWKS_TIMEOUT: Duration = Duration::from_secs(2);

/// 要求の方法。`#[non_exhaustive]`（後から足せる）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundMethod {
    Get,
    Post,
}

/// 外向きの要求。欄は非公開で、`new`・`with_*` で組み立てる。
///
/// 秘密値（client secret・コード・`code_verifier`）を URL のクエリに載せない。載せるなら本文かヘッダで、
/// 秘密値の型のまま渡す（`SECR-25` の本体に残る部分の考え方。`secret-values.md`）。
/// `Clone` は付けない（秘密値の複製の経路を増やさない）。
///
/// `Debug` は手書きで、URL は scheme・host・port だけを出し、ほかは伏せる
/// （載せない設計だが、載せられた場合に値をログへ出さないための安全側の締め。この repo の選択）。
#[non_exhaustive]
pub struct OutboundRequest {
    method: OutboundMethod,
    url: String,
    headers: Vec<(String, SecretString)>,
    body: Option<SecretString>,
}

/// 厳密に解釈できない URL を `Debug` に出すときの固定文字列。
const REDACTED_URL: &str = "<redacted-url>";

/// host（英数字・`.`・`-`）または `[` IPv6（16 進と `:`）`]`、続けて任意の `:` と数字だけの port か。
fn is_strict_host_port(authority: &str) -> bool {
    let (host_ok, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        let ok = !inner.is_empty() && inner.chars().all(|c| c.is_ascii_hexdigit() || c == ':');
        if after.is_empty() {
            (ok, None)
        } else {
            match after.strip_prefix(':') {
                Some(p) => (ok, Some(p)),
                None => return false,
            }
        }
    } else {
        let (h, p) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let ok = !h.is_empty()
            && h.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        (ok, p)
    };
    host_ok && port.is_none_or(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// `Debug` 用の URL の伏せ方。出すのは scheme・host・port だけで、ほかは伏せる。
///
/// - URL のどこかに `@` があれば全体を `<redacted-url>` にする（userinfo の中に `/`・`?`・`#`・`://` があっても
///   authority の切り出しに頼らず、値を出さないため）。
/// - `scheme://host[:port]` の厳密な形（scheme は `[A-Za-z][A-Za-z0-9+.-]*`、host は英数字・`.`・`-` か `[` IPv6 `]`、
///   port は数字）だけ scheme・host・port を出す。外れたら全体を伏せる。
/// - path があれば `/<redacted>`、クエリは `?<redacted>`、fragment は `#<redacted>` の固定の印だけを足す。
///
/// 新しい依存は足さず、文字列の位置で切る。`#` より後は fragment（その中の `?` もクエリではない）。
fn redact_url(url: &str) -> String {
    if url.contains('@') {
        return REDACTED_URL.to_owned();
    }
    let (before_frag, has_frag) = match url.split_once('#') {
        Some((b, _)) => (b, true),
        None => (url, false),
    };
    let (base, has_query) = match before_frag.split_once('?') {
        Some((b, _)) => (b, true),
        None => (before_frag, false),
    };
    let Some((scheme, rest)) = base.split_once("://") else {
        return REDACTED_URL.to_owned();
    };
    let mut chars = scheme.chars();
    let scheme_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if !scheme_ok || !is_strict_host_port(authority) {
        return REDACTED_URL.to_owned();
    }
    let mut out = format!("{scheme}://{authority}");
    if !path.is_empty() {
        out.push_str("/<redacted>");
    }
    if has_query {
        out.push_str("?<redacted>");
    }
    if has_frag {
        out.push_str("#<redacted>");
    }
    out
}

impl fmt::Debug for OutboundRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundRequest")
            .field("method", &self.method)
            .field("url", &redact_url(&self.url))
            .field("headers", &self.headers)
            .field("body", &self.body)
            .finish()
    }
}

impl OutboundRequest {
    /// URL は文字列のまま受ける。宛先の検査は [`OutboundAllowlist::check`] が行う。
    pub fn new(method: OutboundMethod, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    /// ヘッダを足す。名前は平文、値は秘密値の型（認証ヘッダを含みうるため）。
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: SecretString) -> Self {
        self.headers.push((name.into(), value));
        self
    }

    #[must_use]
    pub fn with_body(mut self, body: SecretString) -> Self {
        self.body = Some(body);
        self
    }

    pub fn method(&self) -> OutboundMethod {
        self.method
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn headers(&self) -> &[(String, SecretString)] {
        &self.headers
    }

    pub fn body(&self) -> Option<&SecretString> {
        self.body.as_ref()
    }
}

/// 外向きの応答。組込み先のアダプターが `new` で作る。
///
/// 本文は `SecretString` が文字列だけを持つため UTF-8 を前提にする（提案。バイト列の秘密値の型は `TASK-511` の後続）。
/// UTF-8 でない応答は、アダプターが [`OutboundError::InvalidResponse`] で返す。
#[derive(Debug)]
#[non_exhaustive]
pub struct OutboundResponse {
    status: u16,
    headers: Vec<(String, SecretString)>,
    body: SecretString,
}

impl OutboundResponse {
    pub fn new(status: u16, headers: Vec<(String, SecretString)>, body: SecretString) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn headers(&self) -> &[(String, SecretString)] {
        &self.headers
    }

    pub fn body(&self) -> &SecretString {
        &self.body
    }
}

/// 通信の失敗の種別。種別だけを持ち、文字列・原因・URL を持たない（`D-2026-11-21-8` の D8・`HOST-5`・`SECR-23`）。
///
/// 外に出す失敗理由への畳み方は呼び出し側が決める（`THRT-25`・`PLG-32` の考え方）。この型の種別をそのまま
/// 利用者へ見せない。種別の集合は提案で、人の確認待ち。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundError {
    /// 宛先が許されないため送らなかった（許可リスト外、または許可リストと独立の宛先拒否。`HOST-8`。使うのは [`OutboundAllowlist::check`]・[`check_plugin_resolution`]）。
    Denied,
    /// 証明書の検証の失敗（信頼しない CA・名前の不一致。`HOST-7` の (1)）。
    Tls,
    /// 組込み先が持つ期限の内に応答が無かった（`HOST-7` の (3)）。
    Timeout,
    /// 接続できない、または途中で切れた。
    Unavailable,
    /// 応答を受けたが本体に渡せる形でない（非 UTF-8 等）。
    InvalidResponse,
    /// 応答が 3xx だった。[`ConnectionOutbound`] が返し、`Location` も本文も渡さない（`HOST-7` の (2)。〔提案〕）。
    Redirected,
}

impl fmt::Display for OutboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Denied => "outbound request denied",
            Self::Tls => "outbound tls verification failed",
            Self::Timeout => "outbound request timed out",
            Self::Unavailable => "outbound destination unavailable",
            Self::InvalidResponse => "outbound response invalid",
            Self::Redirected => "outbound response was a redirect",
        })
    }
}

impl std::error::Error for OutboundError {}

/// 外向き通信の口（`HOST-7`）。実装は組込み先が持つ。
///
/// 実装する側の義務（`HOST-7`）:
/// 1. 信頼する CA は設定で渡されたものだけにし、OS のストアを使わない。検証を緩める口を持たない。
/// 2. リダイレクトを追わない。`Location` の宛先へ送らず、3xx は受けた状態のまま `Ok` で 1 回だけ返す（〔提案〕）。
///    絞った口 [`ConnectionOutbound`] は、この 3xx を [`OutboundError::Redirected`] にする。
/// 3. 呼び出しごとの打ち切り時間を持ち、超えたら [`OutboundError::Timeout`] を返す（`HOST-17`）。時間は用途で分け、
///    本体は渡さないので、組込み先が実装に持たせないと効かない:
///    - 失効の通知の送出と公開鍵（JWKS）の取得: [`NOTICE_AND_JWKS_TIMEOUT`]。
///    - ほかの外向き通信: [`AuthConfig::outbound_timeout`](crate::auth_config::AuthConfig::outbound_timeout)。
///      SAML のメタデータもこちら（既定 10 秒。利用者の答え。2026-12-29）。値は検査を通った
///      [`ValidConfig::config`](crate::auth_config::ValidConfig::config) から取る。
///    - 打ち切り時間は実装が持つので、JWKS の取得に渡す口と、コード交換などに渡す口は別に作る。
///      口を 1 つしか渡せないときは、実装が要求の宛先を見て、接続の `jwks_uri` 宛を 2 秒で打ち切る。
/// 4. Plugin に渡す口は接続ごとの許可リストで絞る（`HOST-7` の (4)・`HOST-8`。型は [`OutboundAllowlist`]、絞った口は [`ConnectionOutbound`]）。
/// 5. Plugin に渡す口は、許可リストとは独立に、ループバック・リンクローカル・私設のアドレス・
///    クラウドのメタデータの宛先へ送らない（`HOST-8` の原文はここまで。(4) は書き手の追加の提案）。
///    許可リストに載っていても、名前解決の結果が [`check_plugin_resolution`] の拒否する範囲に当たれば、
///    送らず [`OutboundError::Denied`] を返す（`HOST-8`・`D-2026-12-24-5`。範囲は同関数の doc）。
///    [`OutboundAllowlist`] は IP リテラルと localhost の名前を登録させないだけ。
///    そのための実装の義務（〔提案〕）:
///    - 接続のたびに名前を解決し、全件を [`check_plugin_resolution`] に渡す。
///    - `Err` なら接続せず、その `Denied` を返す。
///    - 接続するのは検査を通った IP だけで、検査と接続の間に解決し直さない。
///    - 再試行・別アドレスへの切り替えでも同じで、解決し直したら全件を検査し直す。
///    - IP に固定しても、Host・SNI・証明書の検証は元のホスト名で行う。
///    - 使い回すのは、この口が検査を通した IP に張った接続だけにする。絞りを掛けない口（失効の通知の送出など）と
///      接続プールを共有しない。
///    - 代理サーバーに名前を解決させない。環境の代理の設定を暗黙に使わない。
///    - 網固有の NAT64 の接頭辞（`2000::/3` の中に置く形）は本体の判定を通るので、拒否する（締める向きだけ）。
///
/// 許可リストの扱い（実装義務。`HOST-8`）: 接続ごとの宛先の許可リストは接続の登録時に確定し、外部 IdP の応答
/// （discovery・JWKS・メタデータ等）の内容で拡張・追加しない。満たさない実装は契約に適合しない。
/// 型と検査は [`OutboundAllowlist`]、`send` の前に必ず検査を通す口は [`ConnectionOutbound`]。条件そのものはこの契約の文面で課す。
///
/// 失効の通知の送出の口は 1〜3 だけを共有し、4・5 の絞りは掛けない。宛先は登録済みと https で限る（`RVPG-24`・`RVPG-26`・`RVPG-27`）。
///
/// 失効の通知の送出に使う口だけの義務（1〜5 とは別で、Plugin に渡す口には広げない）: 内容の符号化（圧縮）をかけず
/// （`Content-Encoding` を付けない）、渡された本文のバイト列をそのまま送る（`RVPG-16`・`D-2026-10-23-6`）。
/// 契約テストは、試験専用の crate の `OutboundCase::Unencoded` と `PluginOutboundCase::UnscopedUnencoded`。
///
/// 通信の失敗は必ず `Err` で返し、成功の応答として扱う経路を作らない。Plugin はこの口を介さずに通信しない（`HOST-9`・`PLG-22`。隔離の保証ではない）。
///
/// 返り値は `async fn` と同じ意味で future に `Send` を課す形にしている（`async_fn_in_trait` の警告を避けるため）。実装は `async fn send` と書ける。
/// `dyn` での持ち方は未決（`TASK-714`）。既定の実装つきのメソッドは置かない（`HOST-23` の追記に沿い、安全側の既定も置かない。この repo の選択）。
///
/// ```
/// use fandhe_auth_core::outbound_http::*;
/// use fandhe_auth_secret::SecretString;
///
/// struct Fixed;
/// impl OutboundHttp for Fixed {
///     async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
///         Ok(OutboundResponse::new(200, vec![], SecretString::new("ok")))
///     }
/// }
/// ```
///
/// # Errors
/// 失敗は [`OutboundError`] の種別で返す。
pub trait OutboundHttp: Send + Sync {
    fn send(
        &self,
        req: OutboundRequest,
    ) -> impl Future<Output = Result<OutboundResponse, OutboundError>> + Send;
}

/// `OutboundError` は網羅の `match` を crate の外で書けない。
///
/// ```compile_fail
/// use fandhe_auth_core::outbound_http::OutboundError;
/// fn f(e: OutboundError) -> u8 {
///     match e {
///         OutboundError::Denied => 0,
///         OutboundError::Tls => 1,
///         OutboundError::Timeout => 2,
///         OutboundError::Unavailable => 3,
///         OutboundError::InvalidResponse => 4,
///         OutboundError::Redirected => 5,
///     }
/// }
/// ```
///
/// 要求・応答は構造体リテラルで作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::outbound_http::*;
/// let _ = OutboundResponse { status: 200, headers: vec![], body: fandhe_auth_secret::SecretString::new("x") };
/// ```
#[cfg(doctest)]
struct CompileFailDocs;
