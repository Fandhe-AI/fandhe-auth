//! `OutboundHttp` の契約の試験（HOST-7・SECR-11・SECR-13）。

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::outbound_http::*;
use fandhe_auth_secret::SecretString;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct Failing(OutboundError);
impl OutboundHttp for Failing {
    async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        Err(self.0)
    }
}

struct Ok200;
impl OutboundHttp for Ok200 {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        Ok(OutboundResponse::new(
            200,
            vec![],
            SecretString::new(format!("echo:{}", req.url())),
        ))
    }
}

fn req() -> OutboundRequest {
    OutboundRequest::new(OutboundMethod::Get, "https://idp.example/jwks")
}

#[test]
fn host7_send_returns_each_error_kind() {
    for k in [
        OutboundError::Denied,
        OutboundError::Tls,
        OutboundError::Timeout,
        OutboundError::Unavailable,
        OutboundError::InvalidResponse,
    ] {
        assert_eq!(block_on(Failing(k).send(req())).unwrap_err(), k);
    }
}

#[test]
fn host7_send_returns_response() {
    let r = block_on(Ok200.send(req())).unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        r.body().expose() == "echo:https://idp.example/jwks",
        "response body differs from the expected echo"
    );
}

fn assert_send<T: Send>(_: &T) {}
fn future_is_send<T: OutboundHttp>(t: &T) {
    let fut = t.send(req());
    assert_send(&fut);
}
fn is_send_sync<T: Send + Sync>() {}

#[test]
fn host7_send_future_is_send() {
    future_is_send(&Ok200);
    is_send_sync::<Ok200>();
}

#[test]
fn outbound_error_display_has_kind_only() {
    assert_eq!(
        OutboundError::Timeout.to_string(),
        "outbound request timed out"
    );
    assert_eq!(format!("{:?}", OutboundError::Denied), "Denied");
    fn is_err<E: std::error::Error + Send + Sync + 'static>() {}
    is_err::<OutboundError>();
}

#[test]
fn secr11_request_response_debug_has_no_values() {
    let secret = format!("{}-{}", "val", 424242);
    let hexed: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    let r = OutboundRequest::new(OutboundMethod::Post, "https://idp.example/token")
        .with_header("authorization", SecretString::new(secret.clone()))
        .with_body(SecretString::new(secret.clone()));
    let resp = OutboundResponse::new(
        201,
        vec![("x-a".into(), SecretString::new(secret.clone()))],
        SecretString::new(secret.clone()),
    );
    for out in [
        format!("{r:?}"),
        format!("{r:#?}"),
        format!("{resp:?}"),
        format!("{resp:#?}"),
    ] {
        assert!(!out.contains(&secret));
        assert!(!out.contains(&hexed));
    }
    assert!(format!("{r:?}").contains("idp.example/token"));
    assert!(format!("{resp:?}").contains("201"));
}

fn debug_of(url: &str) -> String {
    format!("{:?}", OutboundRequest::new(OutboundMethod::Get, url))
}

#[test]
fn secr25_request_debug_redacts_query_and_fragment() {
    let secret = format!("{}-{}", "qv", 909090);
    let hexed: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    for url in [
        format!("https://idp.example/cb?code={secret}"),
        format!("https://idp.example/cb#access_token={secret}"),
        format!("https://idp.example/cb?a=1#frag={secret}"),
        // fragment 内の `?` はクエリではなく、fragment ごと伏せる
        format!("https://idp.example/cb#x?code={secret}"),
        format!("https://idp.example/cb?{secret}"),
        format!("https://idp.example/?{secret}"),
        format!("https://idp.example?{secret}"),
        format!("https://idp.example#{secret}"),
        format!("{}{}:{secret}{}idp.example/cb", "https://", "u", "@"),
    ] {
        for out in [
            debug_of(&url),
            format!(
                "{:#?}",
                OutboundRequest::new(OutboundMethod::Get, url.clone())
            ),
        ] {
            assert!(!out.contains(&secret));
            assert!(!out.contains(&hexed));
        }
    }
}

#[test]
fn secr25_request_debug_shows_scheme_host_path_only() {
    let d = debug_of("https://idp.example/a/b?x=1");
    assert!(d.contains("https://idp.example/a/b?<redacted>"));
    assert!(!d.contains("x=1"));
    let d = debug_of("https://idp.example/a#f");
    assert!(d.contains("https://idp.example/a#<redacted>"));
    let d = debug_of("https://idp.example/a?q#f");
    assert!(d.contains("https://idp.example/a?<redacted>#<redacted>"));
    // クエリも fragment も無ければそのまま
    assert!(debug_of("https://idp.example/a").contains("url: https://idp.example/a,"));
    // 空のクエリ・空の fragment の境界
    assert!(debug_of("https://idp.example/a?").contains("https://idp.example/a?<redacted>"));
    assert!(debug_of("https://idp.example/a#").contains("https://idp.example/a#<redacted>"));
    // `://` を持たない文字列でも値を出さない
    assert!(!debug_of("rel?token=zz").contains("zz"));
    assert!(debug_of("rel?token=zz").contains("<redacted-url>"));
    // userinfo は伏せ、host は残す
    let d = debug_of(&format!(
        "{}{}:{}{}idp.example/p",
        "https://", "user", "pw", "@"
    ));
    assert!(d.contains("https://<redacted>@idp.example/p"));
    assert!(!d.contains("pw"));
}

#[test]
fn secr25_request_debug_redacts_unparsable_urls_entirely() {
    let secret = format!("{}-{}", "pv", 737373);
    let hexed: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    let at = "@";
    let colon = ":";
    let urls = [
        // `://` が無い形
        format!("https{colon}user{colon}{secret}{at}idp.example/p"),
        format!("user{colon}{secret}{at}idp.example/p"),
        format!("//user{colon}{secret}{at}idp.example/p"),
        format!("mailto{colon}a{at}{secret}"),
        format!("https{colon}user{colon}{secret}{at}idp.example/p?q={secret}#f={secret}"),
        // scheme が不正
        format!("1http{colon}//u{colon}{secret}{at}h/p"),
        format!("a b{colon}//u{colon}{secret}{at}h/p"),
        format!("{colon}//u{colon}{secret}{at}h/p"),
        // authority が空・`@` が複数・`\\` を含む・host が空
        format!("https{colon}///p?q={secret}"),
        format!("https{colon}//u{at}{secret}{at}h/p"),
        format!("https{colon}//u{colon}{secret}\\{at}h/p"),
        format!("https{colon}//u{colon}{secret}{at}/p"),
        // scheme 部に userinfo 風の文字列があり、後ろの path に `://` がある
        format!("a{colon}{secret}{at}h/redir/http{colon}//x"),
        String::new(),
    ];
    for url in urls {
        for out in [
            debug_of(&url),
            format!(
                "{:#?}",
                OutboundRequest::new(OutboundMethod::Get, url.clone())
            ),
        ] {
            assert!(!out.contains(&secret), "raw value leaked");
            assert!(!out.contains(&hexed), "hex value leaked");
            assert!(out.contains("<redacted-url>"), "not fully redacted");
        }
    }
}
