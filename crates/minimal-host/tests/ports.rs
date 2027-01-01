//! 渡したポートで本体の公開の判定が動くことの試験（`LIB-5`・`LIB-7`。〔仮想〕で、確定に数えない）。

mod common;
mod host_config;

use std::future::Future;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, RefusedOutcome, record_attempt};
use fandhe_auth_core::db_contract::{Contact, PresentedInvitation, PrincipalId};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AdminActionDenied, AuthorizeError, Decision, HostAuthorizer, ResourceId,
    authorize_admin_action_recorded,
};
use fandhe_auth_core::invitation::verify_invitation;
use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest,
};
use fandhe_auth_core::ports::{Clock, Rng, RngError};
use fandhe_auth_core::secret_provider::{SecretError, SecretProvider};
use fandhe_auth_minimal_host::{
    FixedAuthorizer, FixedHttp, FixedRng, HostPorts, MemorySink, MinimalHost, SourceClock,
    StubSecrets,
};
use fandhe_auth_secret::SecretString;

const EXPIRES_AT_MS: i64 = 1_000_000;

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

fn host(now_ms: i64, seed: u64, authz: Result<Decision, AuthorizeError>) -> MinimalHost {
    MinimalHost::new(&host_config::config(), common::ports(now_ms, seed, authz))
        .expect("test config is valid")
}

fn admin_allowed(host: &MinimalHost) -> bool {
    let actor = ActorId::new("actor-1").unwrap();
    let resource = ResourceId::new("res-1").unwrap();
    run(authorize_admin_action_recorded(
        host.ports().authorizer(),
        host.ports().sink(),
        host.ports().clock(),
        &actor,
        AdminAction::Invite,
        &resource,
    ))
    .is_ok()
}

/// 要求ごとに作り、`admit` 1 回だけ許可する試験用の口（`HOST-26`）。前段の試行の制限そのものではない。
#[derive(Default)]
struct AllowOnce(AtomicBool);

impl AttemptGate for AllowOnce {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        if self.0.swap(true, Ordering::SeqCst) {
            AttemptDecision::Deny
        } else {
            AttemptDecision::Allow
        }
    }
}

/// 招待の値は実行時に作る（`SECR-23`）。`RandomState` の種を使い、依存を足さない。
fn runtime_bytes(buf: &mut [u8; 16]) {
    for chunk in buf.chunks_mut(8) {
        let word = RandomState::new().build_hasher().finish();
        chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
    }
}

fn invite_starts(host: &MinimalHost) -> bool {
    // 招待の値の形（43 文字）にする。
    let mut hex = String::new();
    while hex.len() < 43 {
        let mut bytes = [0u8; 16];
        runtime_bytes(&mut bytes);
        hex.extend(bytes.iter().map(|b| format!("{b:02x}")));
    }
    let value = hex[..43].to_string();
    let presented = || PresentedInvitation::new(SecretString::new(value.clone()));
    let contact = Contact::new("a@example.invalid".to_string()).unwrap();
    run(host
        .store()
        .seed_invitation_with_contact(&presented().unwrap(), &contact, EXPIRES_AT_MS))
    .unwrap();
    run(verify_invitation(
        &AllowOnce::default(),
        host.store(),
        presented(),
        host.ports().clock().now(),
    ))
    .is_ok()
}

fn random(host: &MinimalHost) -> [u8; 16] {
    let mut buf = [0u8; 16];
    host.ports().rng().fill(&mut buf).unwrap();
    buf
}

#[test]
fn lib5_host14_host15_admin_action_follows_passed_authorizer() {
    let allowed = host(0, 1, Ok(Decision::Allow));
    assert!(admin_allowed(&allowed));
    assert!(allowed.ports().sink().is_empty());
    for refused in [
        Ok(Decision::Deny),
        Err(AuthorizeError::Unavailable),
        Err(AuthorizeError::Timeout),
        Err(AuthorizeError::Failed),
    ] {
        let h = host(0, 1, refused);
        assert!(!admin_allowed(&h), "{refused:?}");
        assert_eq!(h.ports().sink().len(), 1, "{refused:?}");
    }
}

#[test]
fn lib5_audb16_invite_start_follows_passed_clock() {
    let at = |now| invite_starts(&host(now, 1, Ok(Decision::Deny)));
    assert!(at(EXPIRES_AT_MS - 1));
    assert!(!at(EXPIRES_AT_MS));
    assert!(!at(EXPIRES_AT_MS + 1));
}

#[test]
fn lib7_dpol3_same_clock_and_seed_reproduce() {
    let a = host(EXPIRES_AT_MS - 1, 7, Ok(Decision::Deny));
    let b = host(EXPIRES_AT_MS - 1, 7, Ok(Decision::Deny));
    let first = random(&a);
    assert_eq!(first, random(&b));
    let second = random(&a);
    assert_eq!(second, random(&b));
    assert_ne!(first, second);
    assert_eq!(invite_starts(&a), invite_starts(&b));
}

#[test]
fn lib7_host2_rng_failure_is_injected() {
    for failure in [RngError::Unavailable, RngError::Timeout] {
        let mut buf = [0u8; 16];
        assert_eq!(FixedRng::failing(failure).fill(&mut buf), Err(failure));
        assert_eq!(FixedRng::failing(failure).fill(&mut []), Ok(()));
    }
}

#[test]
fn lib7_host7_http_result_is_injected() {
    let request = || OutboundRequest::new(OutboundMethod::Get, "https://idp.example/");
    let h = host(0, 1, Ok(Decision::Deny));
    let ok = run(h.ports().http().send(request())).unwrap();
    assert_eq!(ok.status(), 200);
    for failure in [OutboundError::Timeout, OutboundError::Tls] {
        let got = run(FixedHttp::new(Err(failure)).send(request()));
        assert_eq!(got.unwrap_err(), failure);
    }
}

#[test]
fn lib7_host3_secrets_only_for_registered_connection() {
    let h = host(0, 1, Ok(Decision::Deny));
    let known = ConnectionId::new("registered").unwrap();
    let got = run(h.ports().secrets().connection_secrets(&known)).unwrap();
    assert_eq!(got.connection_id(), &known);
    let unknown = ConnectionId::new("unknown").unwrap();
    let err = run(h.ports().secrets().connection_secrets(&unknown)).unwrap_err();
    assert_eq!(err, SecretError::Missing);
}

// `AuthEvent` は core の外で作れないため、型として渡せることの確認まで。
async fn sink_is_accepted_by_record_attempt<R: RefusedOutcome + Send>(
    sink: &MemorySink,
    ev: AuthEvent,
    refused: R,
) {
    let _ = record_attempt(sink, ev, refused).await;
}

#[test]
fn host3_stub_secrets_refuses_empty_secret() {
    let conn = ConnectionId::new("registered").unwrap();
    let secrets = StubSecrets::new(vec![conn.clone()]);

    assert!(secrets.set_secret(&conn, String::new()));
    let got = run(secrets.connection_secrets(&conn));
    assert!(matches!(got, Err(SecretError::Missing)));

    secrets.replace_connections(vec![(conn.clone(), String::new())]);
    let got = run(secrets.connection_secrets(&conn));
    assert!(matches!(got, Err(SecretError::Missing)));
}

#[test]
fn lib5_substitutes_satisfy_core_ports() {
    fn rng<T: Rng>() {}
    fn http<T: OutboundHttp>() {}
    fn secrets<T: SecretProvider>() {}
    fn sink<T: AuthEventSink>() {}
    fn authorizer<T: HostAuthorizer>() {}
    rng::<FixedRng>();
    http::<FixedHttp>();
    secrets::<StubSecrets>();
    sink::<MemorySink>();
    authorizer::<FixedAuthorizer>();
    let _ = sink_is_accepted_by_record_attempt::<AdminActionDenied>;
    assert!(host(0, 1, Ok(Decision::Deny)).ports().sink().is_empty());
}

/// この crate の外で定義した時計。
struct OwnClock(i64);

impl Clock for OwnClock {
    fn now(&self) -> i64 {
        self.0
    }
}

#[test]
fn lib5_audb16_ports_accept_any_core_clock() {
    let at = |now| {
        let ports = HostPorts::new(
            OwnClock(now),
            FixedRng::seeded(1),
            FixedHttp::new(Ok(200)),
            StubSecrets::new(Vec::new()),
            MemorySink::new(Ok(())),
            FixedAuthorizer::new(Ok(Decision::Deny)),
        );
        invite_starts(&MinimalHost::new(&host_config::config(), ports).expect("config"))
    };
    assert!(at(EXPIRES_AT_MS - 1));
    assert!(!at(EXPIRES_AT_MS));
}

#[test]
#[should_panic(expected = "source clock cannot represent the current time")]
fn source_clock_without_value_panics() {
    let _ = SourceClock::new(|| None).now();
}

#[test]
fn source_clock_debug_has_no_value() {
    let clock = SourceClock::new(|| Some(123_457));
    assert_eq!(clock.now(), 123_457);
    assert_eq!(format!("{clock:?}"), "SourceClock(..)");
}
