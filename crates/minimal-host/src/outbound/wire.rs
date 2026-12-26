//! URL の解釈・要求の書き出し・応答の読み取り（HTTP/1.1。同時に送るのは 1 接続 1 要求）。
//!
//! 受けるのは `https` だけで、host は名前か IP リテラル（IPv6 は角かっこ付き）。URL の空白・制御文字、ヘッダの値の CR・LF・NUL、長さや接続を指定する
//! ヘッダ、大きすぎる要求は送らずに拒む。
//! 応答は大きさとヘッダの件数に上限を置き、形が不正なら `InvalidResponse`。上限は試験の固定値で、要件の値ではない。

use std::io::{self, Read};
use std::net::Ipv6Addr;
use std::time::Instant;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundMethod, OutboundRequest, OutboundResponse,
};
use fandhe_auth_secret::SecretString;

pub(super) const MAX_HEAD: usize = 16 * 1024;
pub(super) const MAX_BODY: usize = 64 * 1024;
/// 応答のヘッダの件数の上限。
pub(super) const MAX_HEADERS: usize = 100;
/// 要求全体（要求行・ヘッダ・本文）の上限。
pub(super) const MAX_REQUEST: usize = 64 * 1024;

/// 呼び出し側に指定させないヘッダ（長さと接続はここで決める）。
const RESERVED: [&str; 4] = ["host", "content-length", "transfer-encoding", "connection"];

/// 応答の後に接続をどうするか（`Connection` ヘッダで相手に伝える）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Persistence {
    Close,
    Keep,
}

/// 送る形にした要求。ヘッダの値と本文を含むので、全体を秘密値の型で持つ（`SECR-30`）。
pub(super) struct Encoded {
    pub(super) host: String,
    /// URL の port（省略は 443）。
    pub(super) port: u16,
    pub(super) message: SecretString,
}

struct Target<'a> {
    /// IPv6 リテラルは角かっこを外した値。
    host: &'a str,
    port: u16,
    authority: &'a str,
    path_and_query: String,
}

fn parse_url(url: &str) -> Option<Target<'_>> {
    let rest = url.strip_prefix("https://")?;
    if !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('#') {
        return None;
    }
    let (authority, tail) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    // userinfo の `@` は、どちらの形でも host の検査か port の検査で落ちる。
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (host, after) = bracketed.split_once(']')?;
            host.parse::<Ipv6Addr>().ok()?;
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':')?),
            };
            (host, port)
        }
        None => {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            let host_ok = !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
            if !host_ok {
                return None;
            }
            (host, port)
        }
    };
    let port = match port {
        None => 443,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse::<u16>().ok()?,
        Some(_) => return None,
    };
    if port == 0 {
        return None;
    }
    let path_and_query = if tail.starts_with('/') {
        tail.to_owned()
    } else {
        format!("/{tail}")
    };
    Some(Target {
        host,
        port,
        authority,
        path_and_query,
    })
}

fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn has_line_break_or_nul(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

/// 要求を書き出す。`Err` は `Denied` で、何も送っていない。
pub(super) fn encode(
    req: &OutboundRequest,
    persistence: Persistence,
) -> Result<Encoded, OutboundError> {
    let target = parse_url(req.url()).ok_or(OutboundError::Denied)?;
    let method = match req.method() {
        OutboundMethod::Get => "GET",
        OutboundMethod::Post => "POST",
        _ => return Err(OutboundError::Denied),
    };
    let connection = match persistence {
        Persistence::Close => "close",
        Persistence::Keep => "keep-alive",
    };
    let mut message = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: {connection}\r\n",
        target.path_and_query, target.authority
    );
    for (name, value) in req.headers() {
        if !is_token(name) || RESERVED.iter().any(|r| name.eq_ignore_ascii_case(r)) {
            return Err(OutboundError::Denied);
        }
        let value = value.expose();
        if has_line_break_or_nul(value) {
            return Err(OutboundError::Denied);
        }
        for part in [name.as_str(), ": ", value, "\r\n"] {
            message.push_str(part);
        }
    }
    let body = req.body().map(SecretString::expose);
    if body.is_some() || req.method() == OutboundMethod::Post {
        let length = body.map_or(0, str::len);
        message.push_str(&format!("Content-Length: {length}\r\n"));
    }
    message.push_str("\r\n");
    message.push_str(body.unwrap_or_default());
    if message.len() > MAX_REQUEST {
        return Err(OutboundError::Denied);
    }
    Ok(Encoded {
        host: target.host.to_owned(),
        port: target.port,
        message: SecretString::new(message),
    })
}

struct Head {
    status: u16,
    headers: Vec<(String, SecretString)>,
    content_length: Option<usize>,
    /// HTTP/1.1 で、`Connection: close` が無い。
    keep_alive: bool,
}

fn parse_head(head: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut keep_alive = status_line.starts_with("HTTP/1.1 ");
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))?;
    let code = rest.split(' ').next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = code.parse().ok()?;
    if !(200..=599).contains(&status) {
        return None;
    }
    let mut headers = Vec::new();
    let mut content_length = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value = value.trim_matches([' ', '\t']);
        if !is_token(name)
            || has_line_break_or_nul(value)
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return None;
        }
        if name.eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        {
            keep_alive = false;
        }
        if name.eq_ignore_ascii_case("content-length") {
            let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
            if !digits || content_length.is_some() {
                return None;
            }
            content_length = Some(value.parse().ok()?);
        }
        if headers.len() == MAX_HEADERS {
            return None;
        }
        headers.push((name.to_owned(), SecretString::new(value)));
    }
    Some(Head {
        status,
        headers,
        content_length,
        keep_alive,
    })
}

/// 応答を 1 つ読む。3xx も受けた状態のまま返し、追わない。
///
/// 長さの指定が無い本文は、相手が TLS を正しく閉じたときだけ受ける（切り詰めを成功にしない）。
/// 真偽値は接続を使い回せるか（長さの指定があり、相手が閉じると言っていない）。
pub(super) fn read_response(
    source: &mut impl Read,
    deadline: Instant,
    fail: impl Fn(io::Error) -> OutboundError,
) -> Result<(OutboundResponse, bool), OutboundError> {
    let mut received = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut read_more = |received: &mut Vec<u8>| -> Result<usize, OutboundError> {
        if Instant::now() >= deadline {
            return Err(OutboundError::Timeout);
        }
        let count = source.read(&mut chunk).map_err(&fail)?;
        received.extend_from_slice(&chunk[..count]);
        Ok(count)
    };
    let head_end = loop {
        if let Some(at) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        if received.len() > MAX_HEAD {
            return Err(OutboundError::InvalidResponse);
        }
        if read_more(&mut received)? == 0 {
            return Err(OutboundError::Unavailable);
        }
    };
    if head_end > MAX_HEAD {
        return Err(OutboundError::InvalidResponse);
    }
    let head = parse_head(&received[..head_end]).ok_or(OutboundError::InvalidResponse)?;
    let mut body = received.split_off(head_end + 4);
    let expected = if matches!(head.status, 204 | 304) {
        Some(0)
    } else {
        head.content_length
    };
    loop {
        if body.len() > MAX_BODY || expected.is_some_and(|e| e > MAX_BODY || body.len() > e) {
            return Err(OutboundError::InvalidResponse);
        }
        if expected == Some(body.len()) {
            break;
        }
        if read_more(&mut body)? == 0 {
            if expected.is_some() {
                return Err(OutboundError::Unavailable);
            }
            break;
        }
    }
    let body = String::from_utf8(body).map_err(|_| OutboundError::InvalidResponse)?;
    let reusable = head.keep_alive && head.content_length.is_some();
    let response = OutboundResponse::new(head.status, head.headers, SecretString::new(body));
    Ok((response, reusable))
}
