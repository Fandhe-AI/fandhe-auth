//! セッション認証の口（`session_call`）の試験（#7891）。結果は〔仮想〕〔モック〕（`ACPT-7`）。

use fandhe_auth_core::ports::RngError;
use fandhe_auth_minimal_host::{
    Decision, FixedAuthorizer, FixedClock, FixedHttp, FixedRng, HostPorts, MemorySink, MinimalHost,
    SessionCallError, SessionCallOutcome, SessionOperation, SessionStoreFailure, StubSecrets,
};

mod host_config;

fn host(rng: FixedRng) -> MinimalHost {
    let ports = HostPorts::new(
        FixedClock::new(1_000_000),
        rng,
        FixedHttp::new(Ok(200)),
        StubSecrets::new(Vec::new()),
        MemorySink::new(Ok(())),
        FixedAuthorizer::new(Ok(Decision::Deny)),
    );
    MinimalHost::new(&host_config::config(), ports).expect("test config is valid")
}

fn started(seed: u64) -> MinimalHost {
    let mut h = host(FixedRng::seeded(seed));
    h.start().unwrap();
    h
}

#[test]
fn authenticates_prepared_session_and_rejects_foreign_value() {
    let h = started(1);
    let call = h.prepare_session_call().unwrap();
    assert_eq!(
        h.authenticate_session_call(&call),
        SessionCallOutcome::Authenticated
    );
    let other = started(1_000).prepare_session_call().unwrap();
    assert_eq!(
        h.authenticate_session_call(&other),
        SessionCallOutcome::NotAuthenticated
    );
    assert_eq!(format!("{call:?}"), "SessionCall(<redacted>)");
}

#[test]
fn not_accepting_and_rng_failure_do_not_succeed() {
    let mut h = host(FixedRng::seeded(1));
    assert_eq!(
        h.prepare_session_call().unwrap_err(),
        SessionCallError::NotAccepting
    );
    h.start().unwrap();
    let call = h.prepare_session_call().unwrap();
    h.stop().unwrap();
    assert_eq!(
        h.prepare_session_call().unwrap_err(),
        SessionCallError::NotAccepting
    );
    assert_eq!(
        h.authenticate_session_call(&call),
        SessionCallOutcome::Unavailable
    );

    let mut h = host(FixedRng::failing(RngError::Unavailable));
    h.start().unwrap();
    assert_eq!(h.prepare_session_call().unwrap_err(), SessionCallError::Rng);
}

#[test]
fn store_failures_are_neither_success_nor_rejection() {
    let h = started(1);
    let call = h.prepare_session_call().unwrap();
    for failure in [
        SessionStoreFailure::Retryable,
        SessionStoreFailure::Unknown,
        SessionStoreFailure::UnknownAfterCommit,
    ] {
        h.store()
            .fail_session_operation(SessionOperation::AuthenticateSession, failure);
        assert_eq!(
            h.authenticate_session_call(&call),
            SessionCallOutcome::Unavailable
        );
        h.store()
            .fail_session_operation(SessionOperation::InsertSession, failure);
        assert_eq!(
            h.prepare_session_call().unwrap_err(),
            SessionCallError::Store
        );
        h.store().clear_session_failures();
    }
}
