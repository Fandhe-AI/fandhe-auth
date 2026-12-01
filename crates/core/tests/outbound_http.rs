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
    assert_eq!(r.body().expose(), "echo:https://idp.example/jwks");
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
