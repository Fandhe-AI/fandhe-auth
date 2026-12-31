//! loopback 限定の最小の WebDriver クライアント（同期・HTTP/1.1・`Connection: close`）。
//!
//! 役割: [`crate::chrome`] が起動したドライバ（chromedriver）へ、W3C WebDriver と WebAuthn の拡張の命令を送る。
//! 外部の HTTP クライアント・非同期ランタイムを足さないための自前実装で、人の確認待ちの暫定（`docs/harness/e2e.md`）。
//! JSON は `serde_json` で扱う（2026-11-20 の利用者の決定）。
//!
//! 安全: 宛先は型で `127.0.0.1:<port>` に固定しホストを受けない・リダイレクトを追わない（A10）。path に埋める id は
//! 英数字・`-`・`_` だけ（A03）。応答は上限を超えたら・chunked なら・形が合わなければ誤りにする（fail-closed）。
//! 誤りに URL・ポート・path・応答本文を載せない（SECR-11・SECR-23）。

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use fandhe_auth_secret::SecretString;
use serde_json::{Value, json};

use crate::component::E2eComponentKind;
use crate::harness::{E2eError, E2eErrorKind};
use crate::record::BrowserVersion;
use crate::virtual_authenticator::VirtualAuthenticatorOptions;

/// 応答の大きさの上限。ハーネスの安全上の上限で、要件の値ではない。
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// 期限までの残り時間。尽きていたら誤り（0 は socket の timeout に渡せないため）。
fn remaining(deadline: Instant) -> Result<Duration, E2eError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(failed)
}

fn failed() -> E2eError {
    E2eError::new(E2eErrorKind::CommandFailed, E2eComponentKind::BrowserDriver)
}

/// path に埋める id。英数字・`-`・`_` だけを受ける（A03）。`_` は geckodriver が base64url の ID を返すため。
fn validated_id(raw: &str) -> Result<String, E2eError> {
    let ok = !raw.is_empty()
        && raw.len() <= 128
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(raw.to_owned())
    } else {
        Err(failed())
    }
}

/// 要求のメソッド。列挙にして、任意の文字列を要求行へ埋め込めないようにする（A03）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpMethod {
    Get,
    Post,
    Delete,
}

impl HttpMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

/// 要求行に埋める path の検査。`/` で始まり、可視の ASCII（0x21〜0x7e）だけを受ける。
/// 空白・制御文字・改行・非 ASCII は拒否する（要求行・ヘッダーへの注入を防ぐ。A03）。
fn validated_path(path: &str) -> Result<&str, E2eError> {
    let ok = path.starts_with('/') && path.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if ok { Ok(path) } else { Err(failed()) }
}

/// `Debug` で値の代わりに出す固定の文字列（SECR-11）。
const REDACTED: &str = "<redacted>";

/// セッション ID。セッションを操作できる値のため、秘密値の型 `SecretString`（`fandhe-auth-secret`。SECR-31）で持つ
/// （SECR-10・SECR-30。`e2e-harness → secret` の辺は利用者の承認、2026-11-20）。
///
/// `Debug` は固定の文字列だけ。`Display`・`Clone` 以外の暗黙の取り出し経路を持たず、値は要求の path を
/// 組み立てるときだけ [`SessionId::expose`] で借りる（SECR-11・SECR-16）。
#[derive(Clone)]
struct SessionId(SecretString);
// 秘密値を持つ型の一覧への記録: `SessionId`・`WebDriverSession`（`.claude/rules/secret-values.md`。SECR-10・SECR-29）。

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SessionId").field(&REDACTED).finish()
    }
}

impl SessionId {
    fn new(raw: &str) -> Result<Self, E2eError> {
        validated_id(raw).map(|v| Self(SecretString::new(v)))
    }

    /// 要求の path の組み立てだけで使う。戻り値をログ・誤りに渡さない。
    fn expose(&self) -> &str {
        self.0.expose()
    }
}

/// 仮想 authenticator の識別子。ドライバが返した値を検証して持つ。
///
/// `Debug` は値を出さない（SECR-11。authenticator の操作に使う値のため）。
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatorId(String);

impl fmt::Debug for AuthenticatorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AuthenticatorId").field(&REDACTED).finish()
    }
}

impl AuthenticatorId {
    /// 検証して作る。英数字・`-`・`_` 以外を含む値は拒否する。
    pub fn new(raw: &str) -> Result<Self, E2eError> {
        validated_id(raw).map(Self)
    }
}

/// 窓（タブ）の handle。ドライバが返した値を検証して持つ。
///
/// `Debug` は値を出さない（SECR-11。窓の操作に使う値のため）。
#[derive(Clone, PartialEq, Eq)]
pub struct WindowHandle(String);

impl fmt::Debug for WindowHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("WindowHandle").field(&REDACTED).finish()
    }
}

impl WindowHandle {
    /// 検証して作る。英数字・`-`・`_` 以外を含む値は拒否する。
    pub fn new(raw: &str) -> Result<Self, E2eError> {
        validated_id(raw).map(Self)
    }
}

/// 登録で得た credential ID（base64url）。認証の `allowCredentials` に渡すための不透明な値。
///
/// WebAuthn では秘密値でなく外に出る識別子だが、ログ・結果に出さない方針（SECR-11・SECR-23）で `Debug` は固定の文字列。
/// `Display` は実装せず、値は crate 内の `as_str` だけで借りる。パディングなしの正規の base64url（`[A-Za-z0-9_-]`、1〜1366 文字）だけを受ける（A03）。
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialRef(String);

impl fmt::Debug for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CredentialRef").field(&REDACTED).finish()
    }
}

impl CredentialRef {
    /// 検証して作る。外れた値は `CommandFailed`。
    pub fn new(raw: &str) -> Result<Self, E2eError> {
        if is_canonical_base64url(raw) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(failed())
        }
    }

    /// 認証スクリプトの引数にだけ使う。戻り値をログ・誤りに渡さない。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// パディングなしの正規の base64url か（1〜1366 文字）。長さ mod 4 が 1 の値と、末尾の余りビットが 0 でない値は拒否する
/// （認証スクリプトの `atob` が拒否する・再エンコードで一致しない表現を構築時に落とす）。
fn is_canonical_base64url(raw: &str) -> bool {
    let val = |b: u8| match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    };
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 1366 || bytes.len() % 4 == 1 {
        return false;
    }
    let mut last = 0;
    for &b in bytes {
        match val(b) {
            Some(v) => last = v,
            None => return false,
        }
    }
    match bytes.len() % 4 {
        2 => last & 0x0f == 0,
        3 => last & 0x03 == 0,
        _ => true,
    }
}

/// 要素の識別子（W3C の web element reference）。ドライバが返した値を検証して持つ不透明な型。
///
/// `Debug` は値を出さない（SECR-11）。path に埋めるため英数字と `-`・`.`・`_` だけを受ける（`.` だけ・`..` だけは拒否）（A03）。
#[derive(Clone, PartialEq, Eq)]
pub struct ElementRef(String);

impl fmt::Debug for ElementRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ElementRef").field(&REDACTED).finish()
    }
}

impl ElementRef {
    /// 検証して作る。英数字と `-`・`.`・`_` 以外を含む値・空・長すぎる値・`.` だけ・`..` だけの値は拒否する
    /// （chromedriver の要素 ID は `.` を含む。path に埋めるため、それ以外の文字は通さない。A03）。
    pub fn new(raw: &str) -> Result<Self, E2eError> {
        let ok = !raw.is_empty()
            && raw.len() <= 128
            && raw != "."
            && raw != ".."
            && raw
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
        if ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(failed())
        }
    }
}

/// ブラウザの現在の URL。認可コードや `state` を含みうるため、秘密値の型 `SecretString`（SECR-30・SECR-31）で持ち、
/// `Debug` は値を出さない（SECR-11・SECR-23）。値は crate 内の判定だけが [`CurrentUrl::as_str`]（明示的な取り出し）で借りる。
#[derive(Clone)]
pub struct CurrentUrl(SecretString);
// 秘密値を持つ型の一覧への記録: `CurrentUrl`（`.claude/rules/secret-values.md`。SECR-10・SECR-29）。

impl PartialEq for CurrentUrl {
    /// 「ページが動いたか」の比較だけに使う。
    fn eq(&self, other: &Self) -> bool {
        self.0.expose() == other.0.expose()
    }
}

impl Eq for CurrentUrl {}

impl fmt::Debug for CurrentUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CurrentUrl").field(&REDACTED).finish()
    }
}

impl CurrentUrl {
    pub(crate) fn as_str(&self) -> &str {
        self.0.expose()
    }
}

/// W3C の要素参照のキー。
const ELEMENT_KEY: &str = "element-6066-11e4-a52e-4f735466cecf";
/// 1 回の検索が返す要素数の上限。ハーネスの安全上の値で、要件の値ではない。
const MAX_ELEMENTS: usize = 16;
/// 現在の URL の長さの上限。ハーネスの安全上の値で、要件の値ではない。
const MAX_URL_BYTES: usize = 8192;

/// 仮想 authenticator が保持する credential の要約。判定に要る欄だけを持ち、秘密鍵・user handle は保持しない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSummary {
    /// RP ID。
    pub rp_id: String,
    /// resident credential か。
    pub is_resident: bool,
}

/// ドライバ 1 つへの接続先。ポートだけを持つ。
///
/// `Debug` はポートを出さない（SECR-11・SECR-23）。
#[derive(Clone, Copy)]
pub struct WebDriverClient {
    port: u16,
    timeout: Duration,
}

impl fmt::Debug for WebDriverClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDriverClient")
            .field("port", &REDACTED)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl WebDriverClient {
    /// loopback の `port` へ向ける。`timeout` は 1 命令（接続・書き込み・応答の読み取りの全体）の期限に使う。
    pub fn new(port: u16, timeout: Duration) -> Self {
        Self { port, timeout }
    }

    /// 1 命令を送り、応答の `value` を返す。WebDriver の誤り応答・非 2xx・形の不一致は `CommandFailed`。
    ///
    /// 非公開。公開の入口は定義済みの操作（`status`・`new_session` と [`WebDriverSession`] の各操作）だけで、
    /// 仮想 credential の秘密鍵を含み得る応答を生の `Value` として公開しない（A03・SECR-11）。
    fn request(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, E2eError> {
        let path = validated_path(path)?;
        let method = method.as_str();
        let payload = match body {
            Some(v) => serde_json::to_vec(v).map_err(|_| failed())?,
            None => Vec::new(),
        };
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        // 命令全体の期限。少量ずつ返すドライバでも `timeout` を超えて続けない。
        // 期限を表せないほど大きい `timeout` は panic せず誤りにする。
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(failed)?;
        let mut stream =
            TcpStream::connect_timeout(&addr, remaining(deadline)?).map_err(|_| failed())?;
        let mut out = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.port,
            payload.len()
        )
        .into_bytes();
        out.extend_from_slice(&payload);
        // 部分書き込みごとに残り時間を設定し直し、書き込みも命令全体の期限で打ち切る。
        let mut sent = 0;
        while sent < out.len() {
            stream
                .set_write_timeout(Some(remaining(deadline)?))
                .map_err(|_| failed())?;
            match stream.write(&out[sent..]) {
                Ok(0) => return Err(failed()),
                Ok(n) => sent += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(failed()),
            }
        }
        parse_response(&mut stream, deadline)
    }

    /// `GET /status` の応答の `value`。
    pub fn status(&self) -> Result<Value, E2eError> {
        self.request(HttpMethod::Get, "/status", None)
    }

    /// `GET /status` の `ready` が真か。
    pub fn is_ready(&self) -> bool {
        self.request(HttpMethod::Get, "/status", None)
            .ok()
            .and_then(|v| v.get("ready").and_then(Value::as_bool))
            .unwrap_or(false)
    }

    /// 新しいセッションを作る。成功したらセッションとブラウザの版（主番号だけ）を返す。
    ///
    /// 応答の `capabilities.browserName` が `expected_browser_name` と完全一致しなければ、確立したセッションを
    /// 最善で閉じてから `CommandFailed` を返す（別のブラウザのドライバに繋がった記録を作らない。fail-closed）。
    pub fn new_session(
        &self,
        capabilities: &Value,
        expected_browser_name: &str,
    ) -> Result<(WebDriverSession, BrowserVersion), E2eError> {
        let v = self.request(HttpMethod::Post, "/session", Some(capabilities))?;
        let id = v
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(failed)?;
        let version = v
            .pointer("/capabilities/browserVersion")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let session = WebDriverSession {
            client: *self,
            id: SessionId::new(id)?,
        };
        // SECR-23: 主番号の数値だけを持ち、セッション ID・アドレス様の値は Unknown に落とす。
        let version = BrowserVersion::from_driver(&version, id);
        let name_ok = v
            .pointer("/capabilities/browserName")
            .and_then(Value::as_str)
            .is_some_and(|n| n == expected_browser_name);
        if !name_ok {
            let _ = session.delete();
            return Err(failed());
        }
        Ok((session, version))
    }
}

/// 応答を読んで `value` を返す。Content-Length が分かればその分で止め、無ければ EOF まで読む。
fn parse_response(stream: &mut TcpStream, deadline: Instant) -> Result<Value, E2eError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    loop {
        if let (Some(end), Some(cl)) = (header_end, content_length)
            && buf.len() >= end + cl
        {
            break;
        }
        // read ごとに残り時間を設定し、命令全体を期限で打ち切る。
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| failed())?;
        let n = stream.read(&mut chunk).map_err(|_| failed())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(failed());
        }
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            validate_head(&buf[..pos])?;
            content_length = content_length_of(&buf[..pos])?;
            // 上限を超える Content-Length は読む前に拒否する（end + cl の overflow も防ぐ）。
            if content_length.is_some_and(|cl| cl > MAX_RESPONSE_BYTES) {
                return Err(failed());
            }
        }
    }
    let end = header_end.ok_or_else(failed)?;
    let head = &buf[..end - 4];
    // chunked は読まない（fail-closed）。
    if header_value(head, "transfer-encoding").is_some() {
        return Err(failed());
    }
    let status = parse_status_line(head)?;
    let body = &buf[end..];
    let body = match content_length {
        Some(cl) if body.len() >= cl => &body[..cl],
        Some(_) => return Err(failed()),
        None => body,
    };
    let json: Value = serde_json::from_slice(body).map_err(|_| failed())?;
    let value = json.get("value").cloned().ok_or_else(failed)?;
    if !(200..300).contains(&status) || value.get("error").is_some_and(Value::is_string) {
        return Err(failed());
    }
    // 成功として返す直前にも、同じ絶対期限を確かめる（最後の read・解析で期限を過ぎた応答は成功にしない）。
    remaining(deadline)?;
    Ok(value)
}

/// ステータス行を `HTTP/1.1 NNN[ 理由]` の形に限って読む。形が違えば誤り（fail-closed）。
fn parse_status_line(head: &[u8]) -> Result<u16, E2eError> {
    let text = std::str::from_utf8(head).map_err(|_| failed())?;
    let line = text.split("\r\n").next().ok_or_else(failed)?;
    let rest = line.strip_prefix("HTTP/1.1 ").ok_or_else(failed)?;
    let code = rest.split(' ').next().unwrap_or("");
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(failed());
    }
    code.parse::<u16>().map_err(|_| failed())
}

/// 値に許さない制御文字（HTAB を除く 0x00〜0x1f と 0x7f）。
fn is_ctl(b: u8) -> bool {
    (b < 0x20 && b != b'\t') || b == 0x7f
}

/// HTTP の token（空でなく、英数字と ``!#$%&'*+-.^_`|~`` だけ）。
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// ヘッダー部の構文を一度だけ検証する。行は CRLF だけで区切り（裸の CR・LF を含む行は誤り）、
/// 2 行目以降は名前が空でない `名前: 値` の形に限る。解釈できない行を読み飛ばして `Content-Length` を
/// 見落とすことがないようにする（fail-closed）。
fn validate_head(head: &[u8]) -> Result<(), E2eError> {
    let text = std::str::from_utf8(head).map_err(|_| failed())?;
    for (i, line) in text.split("\r\n").enumerate() {
        if line.contains(['\r', '\n']) {
            return Err(failed());
        }
        if i > 0 {
            // 名前は HTTP の token の文字だけ（RFC 9110）。コロンの前の空白も拒否する（名前を trim しない）。
            match line.split_once(':') {
                // 値に制御文字（HTAB 以外の 0x00〜0x1f・0x7f）があれば拒否する。
                Some((name, value)) if is_token(name) && !value.bytes().any(is_ctl) => {}
                _ => return Err(failed()),
            }
        }
    }
    Ok(())
}

/// `Content-Length` を読む。複数あって値が食い違えば誤り。数字以外（`+`・`0x` 等）も誤り。
fn content_length_of(head: &[u8]) -> Result<Option<usize>, E2eError> {
    let mut found: Option<usize> = None;
    for v in header_values(head, "content-length") {
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(failed());
        }
        let n = v.parse::<usize>().map_err(|_| failed())?;
        match found {
            Some(prev) if prev != n => return Err(failed()),
            _ => found = Some(n),
        }
    }
    Ok(found)
}

fn header_values(head: &[u8], name: &str) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(head) else {
        return Vec::new();
    };
    text.split("\r\n")
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            // 取り除くのは HTTP が許す空白（SP・HTAB）だけ（`trim` は VT・FF 等も取り除くため使わない）。
            k.eq_ignore_ascii_case(name)
                .then(|| v.trim_matches([' ', '\t']).to_owned())
        })
        .collect()
}

fn header_value(head: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    text.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

/// 確立したセッション。命令の path に session id を埋める操作をここに集める。
///
/// `Debug` はセッション ID とポートを出さない（SECR-11・SECR-23。セッションを操作できる値のため）。
#[derive(Clone)]
pub struct WebDriverSession {
    client: WebDriverClient,
    id: SessionId,
}

impl fmt::Debug for WebDriverSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDriverSession")
            .field("client", &self.client)
            .field("id", &REDACTED)
            .finish()
    }
}

impl WebDriverSession {
    fn path(&self, tail: &str) -> String {
        format!("/session/{}{tail}", self.id.expose())
    }

    /// セッションを閉じる。
    pub fn delete(&self) -> Result<(), E2eError> {
        self.client
            .request(
                HttpMethod::Delete,
                &format!("/session/{}", self.id.expose()),
                None,
            )
            .map(|_| ())
    }

    /// URL へ移動する。
    pub fn navigate(&self, url: &str) -> Result<(), E2eError> {
        self.client
            .request(
                HttpMethod::Post,
                &self.path("/url"),
                Some(&json!({ "url": url })),
            )
            .map(|_| ())
    }

    /// 非同期スクリプトの時間切れを設定する。
    pub fn set_script_timeout(&self, timeout: Duration) -> Result<(), E2eError> {
        let ms = u64::try_from(timeout.as_millis()).map_err(|_| failed())?;
        self.client
            .request(
                HttpMethod::Post,
                &self.path("/timeouts"),
                Some(&json!({ "script": ms })),
            )
            .map(|_| ())
    }

    /// 非同期スクリプトを実行する。スクリプトは試験の定数で、外部入力を連結しない。
    /// 応答は生の `Value` のため crate の外へ公開しない（呼ぶのは `register_once` 等の定義済みの手順）。
    pub(crate) fn execute_async(&self, script: &str, args: &[Value]) -> Result<Value, E2eError> {
        self.client.request(
            HttpMethod::Post,
            &self.path("/execute/async"),
            Some(&json!({ "script": script, "args": args })),
        )
    }

    /// 同期スクリプトを実行する。スクリプトは定数で、外部入力は `args`（JSON）で渡す。
    /// 応答は生の `Value` のため crate の外へ公開しない。
    pub(crate) fn execute_sync(&self, script: &str, args: &[Value]) -> Result<Value, E2eError> {
        self.client.request(
            HttpMethod::Post,
            &self.path("/execute/sync"),
            Some(&json!({ "script": script, "args": args })),
        )
    }

    /// CSS 選択子で要素を探す。選択子は JSON の値として渡す（A03）。0 件は空で、上限を超えたら `CommandFailed`。
    pub fn find_elements_css(&self, selector: &str) -> Result<Vec<ElementRef>, E2eError> {
        let v = self.client.request(
            HttpMethod::Post,
            &self.path("/elements"),
            Some(&json!({ "using": "css selector", "value": selector })),
        )?;
        let items = v.as_array().ok_or_else(failed)?;
        if items.len() > MAX_ELEMENTS {
            return Err(failed());
        }
        items
            .iter()
            .map(|e| {
                ElementRef::new(
                    e.get(ELEMENT_KEY)
                        .and_then(Value::as_str)
                        .ok_or_else(failed)?,
                )
            })
            .collect()
    }

    /// 要素を押す。
    pub fn click(&self, element: &ElementRef) -> Result<(), E2eError> {
        self.client
            .request(
                HttpMethod::Post,
                &self.path(&format!("/element/{}/click", element.0)),
                Some(&json!({})),
            )
            .map(|_| ())
    }

    /// 現在の窓（タブ）の handle。
    pub fn current_window(&self) -> Result<WindowHandle, E2eError> {
        let v = self
            .client
            .request(HttpMethod::Get, &self.path("/window"), None)?;
        WindowHandle::new(v.as_str().ok_or_else(failed)?)
    }

    /// 新しいタブを開いて handle を返す。現在の窓は切り替わらない。
    /// 応答の `type` が `tab` でなければ `CommandFailed`（別の種類の窓を黙って受けない）。
    pub fn new_tab(&self) -> Result<WindowHandle, E2eError> {
        let v = self.client.request(
            HttpMethod::Post,
            &self.path("/window/new"),
            Some(&json!({ "type": "tab" })),
        )?;
        if v.get("type").and_then(Value::as_str) != Some("tab") {
            return Err(failed());
        }
        WindowHandle::new(v.get("handle").and_then(Value::as_str).ok_or_else(failed)?)
    }

    /// 以後の命令の対象を、指定した窓にする。handle は JSON の値として渡す（A03）。
    pub fn switch_to_window(&self, window: &WindowHandle) -> Result<(), E2eError> {
        self.client
            .request(
                HttpMethod::Post,
                &self.path("/window"),
                Some(&json!({ "handle": window.0 })),
            )
            .map(|_| ())
    }

    /// 現在の URL。
    pub fn current_url(&self) -> Result<CurrentUrl, E2eError> {
        let v = self
            .client
            .request(HttpMethod::Get, &self.path("/url"), None)?;
        let s = v.as_str().ok_or_else(failed)?;
        if s.len() > MAX_URL_BYTES {
            return Err(failed());
        }
        Ok(CurrentUrl(SecretString::new(s)))
    }

    /// 仮想 authenticator を足す。
    pub fn add_virtual_authenticator(
        &self,
        options: &VirtualAuthenticatorOptions,
    ) -> Result<AuthenticatorId, E2eError> {
        let v = self.client.request(
            HttpMethod::Post,
            &self.path("/webauthn/authenticator"),
            Some(&options.to_webdriver_json()),
        )?;
        // 文字列と数値の両方を受理する（chromedriver は文字列。geckodriver 0.37.1 と Firefox 158.0.1 の組でも文字列を観測した）。
        match &v {
            Value::String(s) => AuthenticatorId::new(s),
            // 負数・小数は authenticator の ID として受理しない（符号なし整数だけ）。
            Value::Number(n) => n
                .as_u64()
                .ok_or_else(failed)
                .and_then(|u| AuthenticatorId::new(&u.to_string())),
            _ => Err(failed()),
        }
    }

    /// 仮想 authenticator の User Verified の状態を切り替える（`false` にすると UV 必須の認証が拒否される）。
    pub fn set_user_verified(&self, id: &AuthenticatorId, verified: bool) -> Result<(), E2eError> {
        self.client
            .request(
                HttpMethod::Post,
                &self.path(&format!("/webauthn/authenticator/{}/uv", id.0)),
                Some(&json!({ "isUserVerified": verified })),
            )
            .map(|_| ())
    }

    /// 仮想 authenticator の credential の要約を返す。秘密鍵の欄は読み捨てる。
    pub fn credentials(&self, id: &AuthenticatorId) -> Result<Vec<CredentialSummary>, E2eError> {
        let v = self.client.request(
            HttpMethod::Get,
            &self.path(&format!("/webauthn/authenticator/{}/credentials", id.0)),
            None,
        )?;
        v.as_array()
            .ok_or_else(failed)?
            .iter()
            .map(|c| {
                Ok(CredentialSummary {
                    rp_id: c
                        .get("rpId")
                        .and_then(Value::as_str)
                        .ok_or_else(failed)?
                        .to_owned(),
                    is_resident: c
                        .get("isResidentCredential")
                        .and_then(Value::as_bool)
                        .ok_or_else(failed)?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn session_id_debug_is_redacted_and_value_is_borrowed_only_by_expose() {
        // SECR-11・SECR-30: 秘密値として持つ型。derive(Debug) の入れ物に入れても値が出ない。
        #[derive(Debug)]
        struct Holder {
            _id: SessionId,
        }
        let id = SessionId::new("sid-visible-9").unwrap();
        // 値は共有の秘密値の型で持つ（SECR-31）。
        let _: &SecretString = &id.0;
        assert_eq!(id.expose(), "sid-visible-9");
        for shown in [
            format!("{id:?}"),
            format!("{id:#?}"),
            format!("{:?}", Holder { _id: id.clone() }),
        ] {
            assert!(!shown.contains("sid-visible-9"), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
        }
        assert!(SessionId::new("a/b").is_err());
    }

    #[test]
    fn current_url_debug_is_redacted_and_value_is_borrowed_only_by_as_str() {
        // SECR-11・SECR-30: 認可コードを含みうる URL は秘密値の型で持つ。derive(Debug) の入れ物でも値が出ない。
        #[derive(Debug)]
        struct Holder {
            _u: CurrentUrl,
        }
        let u = CurrentUrl(SecretString::new("http://localhost:1/cb?code=visible-9"));
        assert_eq!(u.as_str(), "http://localhost:1/cb?code=visible-9");
        for shown in [
            format!("{u:?}"),
            format!("{u:#?}"),
            format!("{:?}", Holder { _u: u.clone() }),
        ] {
            assert!(!shown.contains("visible-9"), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
        }
        assert!(u == u.clone());
    }

    #[test]
    fn path_id_accepts_base64url_characters_and_rejects_the_rest() {
        // A03: path に埋める id は英数字・`-`・`_` で 1〜128 文字だけを受ける。
        let longest = "a".repeat(128);
        for ok in ["a", "Ab0", "-", "_", "-xC3_7Ij9-", longest.as_str()] {
            assert_eq!(validated_id(ok).unwrap(), ok);
        }
        let too_long = "a".repeat(129);
        for bad in [
            "",
            too_long.as_str(),
            "a/b",
            ".",
            "..",
            "a%2f",
            "a?b",
            "a#b",
            "a b",
            "a\nb",
            "a\r\nb",
            "é",
            "あ",
        ] {
            assert!(validated_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn path_id_accepts_exactly_64_ascii_characters() {
        // A03: ASCII の 0〜127 を 1 文字ずつ照合し、受けるのが英数字・`-`・`_` の 64 文字だけであることを確かめる。
        let accepted: String = (0u8..128)
            .map(char::from)
            .filter(|c| validated_id(&c.to_string()).is_ok())
            .collect();
        assert_eq!(
            accepted,
            "-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
        );
        assert_eq!(accepted.len(), 64);
    }

    #[test]
    fn unsafe_paths_are_rejected_before_anything_is_sent() {
        // A03: 空白・制御文字・改行を含む path は、接続する前に拒否する（要求行・ヘッダーへの注入を防ぐ）。
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        let c = WebDriverClient::new(port, Duration::from_secs(1));
        for bad in [
            "",
            "status",
            "/a b",
            "/a\r\nX-Injected: 1",
            "/a\nb",
            "/a\tb",
            "/a\0b",
            "/a\x7fb",
            "/日本語",
        ] {
            assert!(c.request(HttpMethod::Get, bad, None).is_err(), "{bad:?}");
        }
        assert!(l.accept().is_err(), "接続が来てはならない");
    }
}
