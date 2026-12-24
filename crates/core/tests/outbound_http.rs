//! `OutboundHttp` の契約の試験（HOST-7・SECR-11・SECR-13）。

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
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
        OutboundError::Redirected,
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
    assert_eq!(
        OutboundError::Redirected.to_string(),
        "outbound response was a redirect"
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
    assert!(format!("{r:?}").contains("https://idp.example/<redacted>"));
    assert!(!format!("{r:?}").contains("/token"));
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
fn secr25_request_debug_shows_scheme_host_port_only() {
    // 厳密な形だけ scheme・host・port を出し、path・クエリ・fragment は固定の印だけ（String の Debug なので引用符つき）
    let url = |d: String| {
        d.split("url: ")
            .nth(1)
            .unwrap()
            .split(", headers")
            .next()
            .unwrap()
            .to_owned()
    };
    let u = |s: &str| url(debug_of(s));
    assert_eq!(u("https://idp.example"), "\"https://idp.example\"");
    assert_eq!(
        u("https://idp.example:8443"),
        "\"https://idp.example:8443\""
    );
    assert_eq!(
        u("https://idp.example/"),
        "\"https://idp.example/<redacted>\""
    );
    assert_eq!(
        u("https://idp.example/a/b?x=1"),
        "\"https://idp.example/<redacted>?<redacted>\""
    );
    assert_eq!(
        u("https://idp.example?x"),
        "\"https://idp.example?<redacted>\""
    );
    assert_eq!(
        u("https://idp.example#f"),
        "\"https://idp.example#<redacted>\""
    );
    assert_eq!(
        u("https://idp.example/a?q#f"),
        "\"https://idp.example/<redacted>?<redacted>#<redacted>\""
    );
    assert_eq!(
        u("https://idp.example/a?"),
        "\"https://idp.example/<redacted>?<redacted>\""
    );
    assert_eq!(
        u("https://idp.example/a#"),
        "\"https://idp.example/<redacted>#<redacted>\""
    );
    assert_eq!(
        u("https://[::1]:8443/p"),
        "\"https://[::1]:8443/<redacted>\""
    );
    assert_eq!(u("https://[2001:db8::1]"), "\"https://[2001:db8::1]\"");
    assert!(!debug_of("https://idp.example/a/b").contains("a/b"));
    // 外れた形は全体を伏せる
    for bad in [
        "rel?token=zz",
        "",
        "https://",
        "https:///p",
        "https://host:/p",
        "https://host:12x/p",
        "https://ho st/p",
        "https://[zz]/p",
        "https://[::1/p",
        "https://[::1]x/p",
        "https://[]/p",
        "1http://h/p",
        "https://h%41/p",
    ] {
        assert_eq!(u(bad), "\"<redacted-url>\"", "{bad:?}");
    }
}

#[test]
fn secr25_request_debug_redacts_audited_userinfo_forms() {
    let secret = format!("{}-{}", "sv", 565656);
    let hexed: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    let (sch, at, c) = ("https://", "@", ":");
    let urls = [
        // userinfo の中に `/`・`://`・`?`・`#` がある形
        format!("{sch}cid{c}SEC/{secret}{at}idp.example/token"),
        format!("{sch}cid{c}SEC{c}//{secret}{at}idp.example/t"),
        format!("{sch}cid{c}SEC?{secret}{at}idp.example/t"),
        format!("{sch}cid{c}SEC#{secret}{at}idp.example/t"),
        format!("{sch}u{c}12#{secret}{at}h"),
        format!("{sch}u{c}{secret}{at}h"),
        // path・クエリ・fragment に `@` がある形
        format!("{sch}idp.example/p/{secret}{at}x"),
        format!("{sch}idp.example/p?e={secret}{at}x"),
        format!("{sch}idp.example/p#{secret}{at}x"),
        // 改行・制御文字を含む形
        format!("{sch}idp.example/p\n{secret}\r\n"),
        format!("{sch}idp.example\n{secret}"),
        format!("{sch}idp.example/p?q=\x07{secret}"),
        // path にセッション識別子
        format!("{sch}idp.example/p;jsessionid={secret}"),
        format!("{sch}idp.example/p;jsessionid={secret}?a=b"),
        format!("{sch}idp.example/{secret}/x"),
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
            assert!(
                !out.contains('\n') || out.starts_with("OutboundRequest {\n"),
                "newline from url leaked"
            );
        }
    }
    // 改行は String の Debug で逃がされ、1 行の出力に生の改行が出ない
    let d = debug_of(&format!("{sch}idp.example/p\n{secret}"));
    assert!(!d.contains('\n'));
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
