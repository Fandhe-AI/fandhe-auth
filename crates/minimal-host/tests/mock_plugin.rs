//! 模擬 Plugin と起動時の登録の試験（`LIB-4`〜`LIB-6`・`PLG-20`・`PLG-21`・`PLG-23`）。
//!
//! 本体の開始から完了までの流れは通さない（入口が非公開）。〔モック〕の合格を確定に数えない（`ACPT-7`）。

mod common;
mod host_config;

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_assertion::{AssertionIssuer, EvidenceKind, ExternalSubject};
use fandhe_auth_core::external_login::{ConnectionId, PluginError, PluginId, ReauthRequirement};
use fandhe_auth_core::host_authorizer::Decision;
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_core::plugin_registry::{ExternalAuthMethod, PluginRegisterError, SubjectSource};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretProvider};
use fandhe_auth_minimal_host::{HostError, MinimalHost, MockCompletion, MockPlugin};
use fandhe_auth_secret::SecretString;

const ISSUER: &str = "https://issuer-marker.example";
const SUBJECT: &str = "subject-marker";

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 送信回数を数え、注入した結果を返す通信の代役。
struct CountingHttp {
    sent: AtomicUsize,
    result: Result<u16, OutboundError>,
}

impl CountingHttp {
    fn new(result: Result<u16, OutboundError>) -> Self {
        Self {
            sent: AtomicUsize::new(0),
            result,
        }
    }

    fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }
}

impl OutboundHttp for CountingHttp {
    async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.sent.fetch_add(1, Ordering::SeqCst);
        self.result
            .map(|status| OutboundResponse::new(status, Vec::new(), SecretString::new("")))
    }
}

fn plugin_id(id: &str) -> PluginId {
    PluginId::new(id).unwrap()
}

fn mock(method: ExternalAuthMethod, id: &str, outcome: Result<(), PluginError>) -> MockPlugin {
    let issuer = AssertionIssuer::new(ISSUER).unwrap();
    let subject = ExternalSubject::new(SUBJECT).unwrap();
    match method {
        ExternalAuthMethod::OAuth => MockPlugin::oauth(plugin_id(id), issuer, subject, outcome),
        _ => MockPlugin::oidc(plugin_id(id), issuer, subject, outcome),
    }
}

fn oidc(outcome: Result<(), PluginError>) -> MockPlugin {
    mock(ExternalAuthMethod::Oidc, "mock", outcome)
}

fn connection(conn: &str, plugin: &str) -> (ConnectionId, PluginId) {
    (ConnectionId::new(conn).unwrap(), plugin_id(plugin))
}

fn secrets(conn: &str) -> ConnectionSecrets {
    let value = SecretString::new(format!("secret-marker-{conn}"));
    ConnectionSecrets::new(ConnectionId::new(conn).unwrap(), value)
}

fn allowlist(conn: &str, url: &str) -> OutboundAllowlist {
    OutboundAllowlist::new(ConnectionId::new(conn).unwrap(), [url]).unwrap()
}

/// `conn` の接続で、秘密も通信の口も揃えて完了させる。
fn complete<H: OutboundHttp>(
    plugin: &MockPlugin,
    conn: &str,
    http: &H,
) -> Result<MockCompletion, PluginError> {
    let allow = allowlist(conn, MockPlugin::TOKEN_URL);
    let (connection_id, plugin_id) = connection(conn, "mock");
    block_on(plugin.complete(
        &connection_id,
        &plugin_id,
        &secrets(conn),
        &ConnectionOutbound::new(&allow, http),
    ))
}

fn host() -> MinimalHost {
    MinimalHost::new(
        &host_config::config(),
        common::ports(0, 1, Ok(Decision::Deny)),
    )
    .expect("test config is valid")
}

#[test]
fn plg15_plg24_descriptors_of_both_methods_are_registrable() {
    let mut h = host();
    for (method, id, source) in [
        (ExternalAuthMethod::Oidc, "a", SubjectSource::OidcSub),
        (ExternalAuthMethod::OAuth, "b", SubjectSource::OauthStableId),
    ] {
        h.register_plugin(mock(method, id, Ok(()))).unwrap();
        let d = h.plugins().descriptor(&plugin_id(id)).unwrap();
        assert_eq!(d.method(), method);
        assert_eq!(d.subject_source(), source);
        assert!(d.capabilities().is_empty());
    }
}

#[test]
fn plg23_registration_before_start_is_looked_up() {
    let mut h = host();
    assert!(h.plugins().is_empty());
    h.register_plugin(oidc(Ok(()))).unwrap();
    assert_eq!(
        h.plugin(&plugin_id("mock")).unwrap().plugin_id().as_str(),
        "mock"
    );
    assert!(h.plugins().contains(&plugin_id("mock")));
    assert!(h.plugin(&plugin_id("other")).is_none());
}

#[test]
fn plg23_duplicate_registration_keeps_the_first() {
    let mut h = host();
    h.register_plugin(oidc(Ok(()))).unwrap();
    assert_eq!(
        h.register_plugin(mock(ExternalAuthMethod::OAuth, "mock", Ok(()))),
        Err(HostError::PluginRejected(
            PluginRegisterError::DuplicatePluginId
        ))
    );
    assert_eq!(h.plugins().len(), 1);
    let first = h.plugin(&plugin_id("mock")).unwrap();
    assert_eq!(first.descriptor().method(), ExternalAuthMethod::Oidc);
}

#[test]
fn plg23_registration_after_start_or_stop_is_refused() {
    let mut h = host();
    h.start().unwrap();
    assert_eq!(
        h.register_plugin(oidc(Ok(()))),
        Err(HostError::AlreadyStarted)
    );
    h.stop().unwrap();
    assert_eq!(h.register_plugin(oidc(Ok(()))), Err(HostError::Stopped));
    assert!(h.plugins().is_empty());
    assert!(h.plugin(&plugin_id("mock")).is_none());
}

#[test]
fn lib5_completion_is_built_from_the_given_connection() {
    for (method, kind) in [
        (ExternalAuthMethod::Oidc, EvidenceKind::Oidc),
        (ExternalAuthMethod::OAuth, EvidenceKind::OAuth),
    ] {
        let http = CountingHttp::new(Ok(200));
        let done = complete(&mock(method, "mock", Ok(())), "c1", &http).unwrap();
        assert_eq!(done.identity_key().connection_id().as_str(), "c1");
        assert_eq!(done.identity_key().issuer().as_str(), ISSUER);
        assert_eq!(done.identity_key().subject().as_str(), SUBJECT);
        assert_eq!(done.evidence().kind(), kind);
        assert_eq!(http.sent(), 1);
    }
}

#[test]
fn plg20_mismatched_arguments_are_refused_before_sending() {
    let plugin = oidc(Ok(()));
    for (conn_plugin, secret_conn, http_conn) in [
        ("other", "c1", "c1"),
        ("mock", "c2", "c1"),
        ("mock", "c1", "c2"),
    ] {
        let http = CountingHttp::new(Ok(200));
        let allow = allowlist(http_conn, MockPlugin::TOKEN_URL);
        let (connection_id, plugin_id) = connection("c1", conn_plugin);
        let result = block_on(plugin.complete(
            &connection_id,
            &plugin_id,
            &secrets(secret_conn),
            &ConnectionOutbound::new(&allow, &http),
        ));
        assert_eq!(result.err(), Some(PluginError::IdpUnavailable));
        assert_eq!(http.sent(), 0);
    }
}

#[test]
fn host8_destination_outside_allowlist_is_not_sent() {
    let http = CountingHttp::new(Ok(200));
    let allow = allowlist("c1", "https://other.example/token");
    let (connection_id, plugin_id) = connection("c1", "mock");
    let result = block_on(oidc(Ok(())).complete(
        &connection_id,
        &plugin_id,
        &secrets("c1"),
        &ConnectionOutbound::new(&allow, &http),
    ));
    assert_eq!(result.err(), Some(PluginError::IdpUnavailable));
    assert_eq!(http.sent(), 0);
}

#[test]
fn lib7_failures_never_succeed() {
    let cases = [
        (Err(OutboundError::Denied), PluginError::IdpUnavailable),
        (Err(OutboundError::Tls), PluginError::IdpUnavailable),
        (Err(OutboundError::Timeout), PluginError::IdpUnavailable),
        (Err(OutboundError::Unavailable), PluginError::IdpUnavailable),
        (
            Err(OutboundError::InvalidResponse),
            PluginError::InvalidResponse,
        ),
        (Err(OutboundError::Redirected), PluginError::InvalidResponse),
        (Ok(500), PluginError::IdpUnavailable),
        (Ok(599), PluginError::IdpUnavailable),
        (Ok(201), PluginError::InvalidResponse),
        (Ok(302), PluginError::InvalidResponse),
        (Ok(401), PluginError::InvalidResponse),
    ];
    for (response, expected) in cases {
        let result = complete(&oidc(Ok(())), "c1", &CountingHttp::new(response));
        assert_eq!(result.err(), Some(expected), "{response:?}");
    }
    for injected in [
        PluginError::Signature,
        PluginError::Issuer,
        PluginError::Nonce,
        PluginError::Claim,
        PluginError::IdpUnavailable,
        PluginError::InvalidResponse,
    ] {
        let result = complete(&oidc(Err(injected)), "c1", &CountingHttp::new(Ok(200)));
        assert_eq!(result.err(), Some(injected));
    }
}

#[test]
fn plg21_results_do_not_depend_on_earlier_calls() {
    let shared = oidc(Ok(()));
    let ok = CountingHttp::new(Ok(200));
    let ng = CountingHttp::new(Ok(500));
    for conn in ["c1", "c2", "c1", "c2"] {
        assert!(complete(&shared, conn, &ng).is_err());
        let done = complete(&shared, conn, &ok).unwrap();
        let fresh = complete(&oidc(Ok(())), conn, &ok).unwrap();
        assert_eq!(done.identity_key(), fresh.identity_key());
        assert_eq!(done.evidence(), fresh.evidence());
    }
}

#[test]
fn plg39_begin_marks_reauth_and_refuses_foreign_connection() {
    let plugin = oidc(Ok(()));
    let (_, id) = connection("c1", "mock");
    let plain = plugin.begin(&id, ReauthRequirement::NotRequired).unwrap();
    let reauth = plugin.begin(&id, ReauthRequirement::Required).unwrap();
    assert_ne!(plain, reauth);
    assert!(reauth.starts_with(&plain));
    assert_eq!(
        plugin.begin(&connection("c1", "other").1, ReauthRequirement::NotRequired),
        Err(PluginError::IdpUnavailable)
    );
}

#[test]
fn secr23_outputs_do_not_contain_values() {
    let mut h = host();
    h.register_plugin(oidc(Ok(()))).unwrap();
    let rejected = h.register_plugin(oidc(Ok(()))).unwrap_err();
    let done = complete(&oidc(Ok(())), "c1", &CountingHttp::new(Ok(200))).unwrap();
    let outputs = [
        format!("{:?}", oidc(Ok(()))),
        format!("{done:?}"),
        format!("{:?}", h.plugin(&plugin_id("mock"))),
        format!("{h:?}"),
        format!("{rejected:?}"),
        rejected.to_string(),
    ];
    for out in outputs {
        for marker in ["subject-marker", "issuer-marker", "secret-marker"] {
            assert!(!out.contains(marker), "{marker}");
        }
    }
}

#[test]
fn lib5_completes_with_arguments_from_host_ports() {
    let mut h = host();
    h.register_plugin(oidc(Ok(()))).unwrap();
    let (connection_id, id) = connection("registered", "mock");
    let secrets = block_on(h.ports().secrets().connection_secrets(&connection_id)).unwrap();
    let allow = allowlist("registered", MockPlugin::TOKEN_URL);
    let outbound = ConnectionOutbound::new(&allow, h.ports().http());
    let plugin = h.plugin(&plugin_id("mock")).unwrap();
    let done = block_on(plugin.complete(&connection_id, &id, &secrets, &outbound)).unwrap();
    assert_eq!(done.identity_key().connection_id().as_str(), "registered");
}
