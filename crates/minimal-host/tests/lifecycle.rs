//! 最小の組込み先の起動・停止の試験（`LIB-5`。〔仮想〕で、確定に数えない）。

mod common;
mod host_config;

use fandhe_auth_core::host_authorizer::Decision;
use fandhe_auth_minimal_host::{HostError, HostState, MinimalHost};

fn new_host() -> MinimalHost {
    MinimalHost::new(
        &host_config::config(),
        common::ports(0, 1, Ok(Decision::Deny)),
    )
    .expect("test config is valid")
}

#[test]
fn lib5_skeleton_new_is_built_and_not_accepting() {
    let h = new_host();
    assert_eq!(h.state(), HostState::Built);
    assert!(!h.is_accepting());
}

#[test]
fn lib5_skeleton_start_accepts_and_double_start_fails() {
    let mut h = new_host();
    assert_eq!(h.start(), Ok(()));
    assert!(h.is_accepting());
    assert_eq!(h.start(), Err(HostError::AlreadyStarted));
    assert_eq!(h.state(), HostState::Accepting);
}

#[test]
fn lib5_skeleton_stop_before_start_fails_without_change() {
    let mut h = new_host();
    assert_eq!(h.stop(), Err(HostError::NotStarted));
    assert_eq!(h.state(), HostState::Built);
}

#[test]
fn lib5_skeleton_stop_is_idempotent_and_no_restart() {
    let mut h = new_host();
    h.start().unwrap();
    assert_eq!(h.stop(), Ok(()));
    assert_eq!(h.state(), HostState::Stopped);
    assert!(!h.is_accepting());
    assert_eq!(h.stop(), Ok(()));
    assert_eq!(h.start(), Err(HostError::Stopped));
    assert_eq!(h.state(), HostState::Stopped);
}

#[test]
fn lib5_accept_only_while_accepting_and_keeps_state() {
    let mut h = new_host();
    assert_eq!(h.accept().err(), Some(HostError::NotStarted));
    assert_eq!(h.state(), HostState::Built);
    h.start().unwrap();
    assert!(h.accept().is_ok());
    assert_eq!(h.state(), HostState::Accepting);
    h.stop().unwrap();
    assert_eq!(h.accept().err(), Some(HostError::Stopped));
    assert_eq!(h.state(), HostState::Stopped);
}

#[test]
fn lib5_skeleton_error_shows_kind_only() {
    assert_eq!(
        HostError::AlreadyStarted.to_string(),
        "host already started"
    );
    assert_eq!(HostError::NotStarted.to_string(), "host not started");
    assert_eq!(HostError::Stopped.to_string(), "host stopped");
    assert_eq!(format!("{:?}", HostError::NotStarted), "NotStarted");
}

#[test]
fn lib5_skeleton_error_is_std_error() {
    fn assert_err<T: std::error::Error + Send + Sync + 'static>() {}
    assert_err::<HostError>();
}
