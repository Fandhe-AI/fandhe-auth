//! 外向き通信の口 `OutboundHttp` の契約と、通信の失敗を表す誤りの型（`HOST-7`・`TASK-723`）。
//!
//! 外部 IdP との通信（discovery・JWKS・コード交換・userinfo・SAML のメタデータ）は、本体が口と契約だけを持ち、
//! 実装は組込み先（Hub）が持つ（`D-2026-11-20-4`）。本 crate は HTTP クライアントの具象 crate に依存しない。
//! 実クライアントの選定は Hub の `ARUN-14` で、ここでは値を写さない。
//!
//! 名前（`OutboundHttp`・`OutboundRequest`・`OutboundResponse`・`OutboundMethod`・`OutboundError`）・種別の集合・
//! 置き場は提案で、人の確認待ち（`D-2026-11-21-8` の D11・`ACPT-7`）。この module があることは `HOST-7` を満たしたことを意味しない。
//!
//! この段で持たないもの（受け先）:
//! - 接続ごとの宛先の許可リストの型と検査（`HOST-8`）: #5264
//! - Plugin に渡す絞った口（`HOST-9`・`PLG-22`）: #5265
//! - 3xx の扱い（リダイレクトを追わない）: #5266
//! - 内部向けの宛先の検査: #5267
//! - `dyn` での持ち方（`D-2026-11-21-8` の D7）: `TASK-714`
//! - 応答の大きさの上限・打ち切り時間の値（`HOST-17` の設定。未決）
//!
//! 要求・応答には client secret・認証コード・トークン等が載りうるため、ヘッダの値と本文は秘密値の型で持つ
//! （`SECR-10`・`SECR-30`）。`Debug` は値を出さず、`Display`・`Serialize` は実装しない（`SECR-11`・`SECR-12`・`SECR-17`）。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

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
/// 秘密値の型のまま渡す（`SECR-25`〔→ Hub `ARUN-78`〕の本体に残る部分の考え方。`secret-values.md`）。
/// `Clone` は付けない（秘密値の複製の経路を増やさない）。
///
/// `Debug` は手書きで、URL は scheme・host・path までを出し、userinfo・クエリ・fragment は固定文字列で伏せる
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

/// `Debug` 用に URL から userinfo・クエリ・fragment を除く。新しい依存を足さず、文字列の位置で切る。
///
/// 厳密に解釈できた場合（scheme が `[A-Za-z][A-Za-z0-9+.-]*` で `://` が続き、空でない authority を取り出せ、
/// `@` が 0 または 1 個で `\` を含まない）だけ scheme・host・path を出す。それ以外は URL 全体を伏せる
/// （`new` は URL を検証しないため任意の文字列が来る。迷うときは伏せる側に倒す）。
/// `#` より後は fragment（その中の `?` もクエリではない）、`?` から `#` の前までがクエリ。
fn redact_url(url: &str) -> String {
    let (before_frag, has_frag) = match url.split_once('#') {
        Some((b, _)) => (b, true),
        None => (url, false),
    };
    let (base, has_query) = match before_frag.split_once('?') {
        Some((b, _)) => (b, true),
        None => (before_frag, false),
    };
    let Some(i) = base.find("://") else {
        return REDACTED_URL.to_owned();
    };
    let (scheme, rest) = (&base[..i], &base[i + 3..]);
    let mut chars = scheme.chars();
    let scheme_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if !scheme_ok
        || authority.is_empty()
        || authority.contains('\\')
        || authority.matches('@').count() > 1
    {
        return REDACTED_URL.to_owned();
    }
    let (userinfo, host) = match authority.split_once('@') {
        Some((_, h)) => (true, h),
        None => (false, authority),
    };
    if host.is_empty() {
        return REDACTED_URL.to_owned();
    }
    let mut out = format!("{scheme}://");
    if userinfo {
        out.push_str("<redacted>@");
    }
    out.push_str(host);
    out.push_str(path);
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
            .field("url", &format_args!("{}", redact_url(&self.url)))
            .field("headers", &self.headers)
            .field("body", &self.body)
            .finish()
    }
}

impl OutboundRequest {
    // TODO(#5264): URL の解釈と宛先の検査は許可リストの型が持つ。ここでは文字列のまま受ける。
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
    /// 宛先が許されないため送らなかった（許可リスト外、または許可リストと独立の宛先拒否。`HOST-8`。使うのは #5264・#5267）。
    Denied,
    /// 証明書の検証の失敗（信頼しない CA・名前の不一致。`HOST-7` の (1)）。
    Tls,
    /// 組込み先が持つ期限の内に応答が無かった（`HOST-7` の (3)）。
    Timeout,
    /// 接続できない、または途中で切れた。
    Unavailable,
    /// 応答を受けたが本体に渡せる形でない（非 UTF-8 等）。
    InvalidResponse,
}

impl fmt::Display for OutboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Denied => "outbound request denied",
            Self::Tls => "outbound tls verification failed",
            Self::Timeout => "outbound request timed out",
            Self::Unavailable => "outbound destination unavailable",
            Self::InvalidResponse => "outbound response invalid",
        })
    }
}

impl std::error::Error for OutboundError {}

/// 外向き通信の口（`HOST-7`）。実装は組込み先が持つ。
///
/// 実装する側の義務（`HOST-7`）:
/// 1. 信頼する CA は設定で渡されたものだけにし、OS のストアを使わない。検証を緩める口を持たない。
/// 2. リダイレクトを追わない（扱いの詳細は #5266）。
/// 3. 呼び出しごとの打ち切り時間を持ち、超えたら [`OutboundError::Timeout`] を返す（値は設定。`HOST-17`）。
/// 4. Plugin に渡す口は接続ごとの許可リストで絞る（`HOST-7` の (4)・`HOST-8`。#5264・#5265）。
/// 5. Plugin に渡す口は、許可リストとは独立に、ループバック・リンクローカル・私設のアドレス・
///    クラウドのメタデータの宛先へ送らない（`HOST-8` の原文はここまで。(4) は書き手の追加の提案）。
///    〔提案〕許可リストに載っていても、名前解決の結果がこれらに当たれば送らず [`OutboundError::Denied`] を返す
///    （名前解決の結果での検査は `HOST-8` の原文に無い。この repo の提案）。この拒否の検査の型は #5264 で実装する。
///
/// 許可リストの扱い（実装義務。`HOST-8`）: 接続ごとの宛先の許可リストは接続の登録時に確定する。
/// 外部 IdP の応答（discovery・JWKS・メタデータ等）の内容で許可リストを拡張・追加しない。
/// この条件を満たさない実装は契約に適合しない。許可リストの型と検査の実装は #5264 で行うが、
/// 条件そのものはこの契約の文面で課す。
///
/// 失効の通知の送出の口は 1〜3 だけを共有し、4・5 の絞りは掛けない。宛先は登録済みと https で限る
/// （`RVPG-24`・`RVPG-26`・`RVPG-27`）。
/// 通信の失敗は必ず `Err` で返し、成功の応答として扱う経路を作らない。Plugin はこの口を介さずに通信しない
/// （`HOST-9`・`PLG-22`。隔離の保証ではない）。
///
/// 返り値は `async fn` と同じ意味で future に `Send` を課す形にしている（`async_fn_in_trait` の警告を避けるため）。
/// 実装は `async fn send` と書ける。`dyn` での持ち方は未決（`TASK-714`）。既定の実装つきのメソッドは置かない
/// （`HOST-23` の追記に沿い、安全側の既定も置かない。この repo の選択）。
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
