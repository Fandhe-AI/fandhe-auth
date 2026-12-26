//! TASK-716 (#7888): 保存先を渡して組み立てる口の試験。〔仮想〕で、確定に数えない（`ACPT-7`）。

mod common;
mod host_config;

use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::host_authorizer::Decision;
use fandhe_auth_minimal_host::{HostState, MinimalHost};

/// `Debug` を実装しない保存先。
struct Marker(&'static str);

/// `Debug` が目印を出す保存先。
#[derive(Debug)]
struct Loud(#[allow(dead_code)] &'static str);

const MARK: &str = "store-marker-7888";

fn with_store<S>(store: S) -> MinimalHost<S> {
    MinimalHost::with_store(
        &host_config::config(),
        common::ports(0, 1, Ok(Decision::Deny)),
        store,
    )
    .expect("test config is valid")
}

#[test]
fn lib5_with_store_keeps_the_given_store() {
    let mut host = with_store(Marker(MARK));
    assert_eq!(host.state(), HostState::Built);
    assert_eq!(host.store().0, MARK);
    host.start().unwrap();
    assert_eq!(host.accept().map(|h| h.store().0), Ok(MARK));
}

#[test]
fn host17_with_store_rejects_invalid_config() {
    let ports = common::ports(0, 1, Ok(Decision::Deny));
    let result = MinimalHost::with_store(&AuthConfig::new(), ports, Marker(MARK));
    assert!(result.is_err());
}

#[test]
fn secr11_debug_never_prints_the_store() {
    let quiet = format!("{:?}", with_store(Marker(MARK)));
    assert!(quiet.contains("MinimalHost") && !quiet.contains(MARK));
    let loud = format!("{:?}", with_store(Loud(MARK)));
    assert!(!loud.contains(MARK) && !loud.contains("Loud"));
}
