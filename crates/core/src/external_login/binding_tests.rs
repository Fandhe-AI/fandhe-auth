//! ブラウザとの結び付けの発行と照合の試験（TASK-729 4/10）。
//! 根拠: PLG-2 の (1)・PLG-5・PLG-32・HOST-2・AUDB-73・SECR-11・SECR-13・SECR-23。
//! 代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。暗号に似た計算は書かず、値ごとに不透明な番号を割り当てる。

use super::binding::{
    BINDING_ENTROPY_BYTES, BindingDigest, BindingMatch, BindingPortFailed, BrowserBindingPort,
    issue_browser_binding, verify_browser_binding,
};
use super::complete_error::CompleteRejectReason;
use super::state_tests::Seq;
use super::{
    BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding, ConnectionId, ConnectionLookup,
    FlowId, FlowPurpose, FlowState, PluginId, RegisteredConnection, begin_external_login,
};
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// 値ごとに番号を割り当てる代替の口。番号が保存形で、値は残さない。
pub(super) struct MapPort {
    seen: Mutex<Vec<SecretString>>,
    fail_protect: AtomicBool,
    fail_matches: AtomicBool,
    match_calls: AtomicUsize,
}

impl MapPort {
    pub(super) fn new() -> Self {
        Self {
            seen: Mutex::default(),
            fail_protect: AtomicBool::new(false),
            fail_matches: AtomicBool::new(false),
            match_calls: AtomicUsize::new(0),
        }
    }
}

impl BrowserBindingPort for MapPort {
    fn protect(&self, value: &SecretString) -> Result<BindingDigest, BindingPortFailed> {
        if self.fail_protect.load(Ordering::Relaxed) {
            return Err(BindingPortFailed);
        }
        let mut seen = self.seen.lock().unwrap();
        let idx = seen
            .iter()
            .position(|v| v.expose() == value.expose())
            .unwrap_or_else(|| {
                seen.push(SecretString::new(value.expose().to_string()));
                seen.len() - 1
            });
        BindingDigest::new(SecretString::new(format!("slot{idx}"))).ok_or(BindingPortFailed)
    }

    fn matches(
        &self,
        stored: &BindingDigest,
        presented: &SecretString,
    ) -> Result<BindingMatch, BindingPortFailed> {
        self.match_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_matches.load(Ordering::Relaxed) {
            return Err(BindingPortFailed);
        }
        let seen = self.seen.lock().unwrap();
        let hit = seen
            .iter()
            .position(|v| v.expose() == presented.expose())
            .is_some_and(|idx| stored.expose() == format!("slot{idx}"));
        Ok(if hit {
            BindingMatch::Matched
        } else {
            BindingMatch::Mismatched
        })
    }
}

struct Failing(AtomicUsize);

impl Rng for Failing {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        if let Some(b) = buf.first_mut() {
            *b = 0xAB;
        }
        Err(RngError::Unavailable)
    }
}

struct Const(u8);

impl Rng for Const {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        buf.fill(self.0);
        Ok(())
    }
}

struct One(RegisteredConnection);

impl ConnectionLookup for One {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        (self.0.connection_id().as_str() == id.as_str()).then(|| self.0.clone())
    }
}

fn registry() -> One {
    One(RegisteredConnection::new(
        ConnectionId::new("corp-idp").unwrap(),
        PluginId::new("plugin-a").unwrap(),
    ))
}

fn start(binding: BrowserBinding, port: &MapPort) -> Result<FlowState, super::BeginError> {
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        binding,
    );
    begin_external_login(
        &req,
        &registry(),
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(1_000),
        BeginPorts {
            rng: &Seq::new(),

            binding: port,

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .map(super::BeginOutcome::into_flow_state)
}

fn binding_of(s: &str) -> BrowserBinding {
    BrowserBinding::new(SecretString::new(s.to_string()))
}

fn issued(seed: u8) -> super::binding::IssuedBrowserBinding {
    issue_browser_binding(&Const(seed)).unwrap()
}

#[test]
fn plg5_issued_binding_has_at_least_128_bits_and_comes_from_rng() {
    let a = issued(1);
    assert_eq!(a.expose().len(), 2 * BINDING_ENTROPY_BYTES);
    assert!(a.expose().bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(a.expose(), issued(1).expose());
    assert_ne!(a.expose(), issued(2).expose());
}

#[test]
fn host2_rng_failure_issues_nothing() {
    let rng = Failing(AtomicUsize::new(0));
    assert!(issue_browser_binding(&rng).is_err());
    assert_eq!(rng.0.load(Ordering::Relaxed), 1);
}

#[test]
fn plg2_matching_binding_verifies_the_same_flow() {
    let port = MapPort::new();
    let b = issued(3);
    let state = start(b.to_binding(), &port).unwrap();
    let ok = verify_browser_binding(&state, Some(&b.to_binding()), &port).unwrap();
    assert_eq!(ok.flow_state().flow_id().as_str(), "flow-1");
}

#[test]
fn plg2_different_or_similar_values_are_rejected() {
    let port = MapPort::new();
    let b = issued(0xab);
    let state = start(b.to_binding(), &port).unwrap();
    let v = b.expose().to_string();
    let variants = [
        issued(4).expose().to_string(),
        v.to_uppercase(),
        format!(" {v}"),
        format!("{v} "),
        v[..v.len() - 1].to_string(),
        format!("{v}0"),
        v.replacen(&v[..1], if &v[..1] == "0" { "1" } else { "0" }, 1),
    ];
    for other in variants {
        let err = verify_browser_binding(&state, Some(&binding_of(&other)), &port).unwrap_err();
        assert_eq!(err.reason(), CompleteRejectReason::BindingMismatch);
    }
}

#[test]
fn plg2_replay_from_another_browser_is_rejected_both_ways() {
    let port = MapPort::new();
    let (a, b) = (issued(5), issued(6));
    let state_a = start(a.to_binding(), &port).unwrap();
    let state_b = start(b.to_binding(), &port).unwrap();
    assert!(verify_browser_binding(&state_a, Some(&b.to_binding()), &port).is_err());
    assert!(verify_browser_binding(&state_b, Some(&a.to_binding()), &port).is_err());
    assert!(verify_browser_binding(&state_a, Some(&a.to_binding()), &port).is_ok());
    assert!(verify_browser_binding(&state_b, Some(&b.to_binding()), &port).is_ok());
}

#[test]
fn plg2_missing_or_empty_binding_is_rejected_without_calling_the_port() {
    let port = MapPort::new();
    let state = start(issued(7).to_binding(), &port).unwrap();
    for presented in [None, Some(binding_of(""))] {
        let err = verify_browser_binding(&state, presented.as_ref(), &port).unwrap_err();
        assert_eq!(err.reason(), CompleteRejectReason::BindingMismatch);
    }
    assert_eq!(port.match_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn port_failure_on_verify_is_rejected_as_unavailable() {
    let port = MapPort::new();
    let b = issued(8);
    let state = start(b.to_binding(), &port).unwrap();
    port.fail_matches.store(true, Ordering::Relaxed);
    let err = verify_browser_binding(&state, Some(&b.to_binding()), &port).unwrap_err();
    assert_eq!(err.reason(), CompleteRejectReason::DependencyUnavailable);
}

#[test]
fn plg32_rejections_look_the_same_outside() {
    let port = MapPort::new();
    let b = issued(9);
    let state = start(b.to_binding(), &port).unwrap();
    let mismatch =
        verify_browser_binding(&state, Some(&issued(10).to_binding()), &port).unwrap_err();
    let missing = verify_browser_binding(&state, None, &port).unwrap_err();
    port.fail_matches.store(true, Ordering::Relaxed);
    let down = verify_browser_binding(&state, Some(&b.to_binding()), &port).unwrap_err();
    for e in [&missing, &down] {
        assert_eq!(e.to_string(), mismatch.to_string());
        assert_eq!(format!("{e:?}"), format!("{mismatch:?}"));
    }
}

#[test]
fn begin_rejects_empty_binding_and_port_failure_without_using_rng() {
    let port = MapPort::new();
    let err = start(binding_of(""), &port).unwrap_err();
    assert_eq!(err.reason(), BeginRejectReason::BindingMissing);
    port.fail_protect.store(true, Ordering::Relaxed);
    let err2 = start(issued(11).to_binding(), &port).unwrap_err();
    assert_eq!(err2.reason(), BeginRejectReason::BindingUnavailable);
    assert_eq!(err.to_string(), err2.to_string());
    assert_eq!(format!("{err:?}"), format!("{err2:?}"));
    // 拒否の経路では乱数を使わない（HOST-2）。
    let rng = Failing(AtomicUsize::new(0));
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        binding_of(""),
    );
    let e = begin_external_login(
        &req,
        &registry(),
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        FlowId::new("f").unwrap(),
        super::flow_ttl_tests::expiry_at(1),
        BeginPorts {
            rng: &rng,

            binding: &MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap_err();
    assert_eq!(e.reason(), BeginRejectReason::BindingMissing);
    assert_eq!(rng.0.load(Ordering::Relaxed), 0);
}

#[test]
fn secr11_nothing_prints_the_binding_value() {
    let port = MapPort::new();
    let b = issued(12);
    let v = b.expose().to_string();
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        b.to_binding(),
    );
    let out = begin_external_login(
        &req,
        &registry(),
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        FlowId::new("f").unwrap(),
        super::flow_ttl_tests::expiry_at(1),
        BeginPorts {
            rng: &Seq::new(),

            binding: &port,

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap();
    let verified = verify_browser_binding(out.flow_state(), Some(&b.to_binding()), &port).unwrap();
    let err = verify_browser_binding(out.flow_state(), None, &port).unwrap_err();
    let digest = port.protect(&SecretString::new(v.clone())).unwrap();
    let shown = [
        format!("{b:?}"),
        format!("{b:#?}"),
        format!("{digest:?}"),
        format!("{:?}", out.flow_state()),
        format!("{out:#?}"),
        format!("{verified:?}"),
        format!("{err:?}"),
        err.to_string(),
    ];
    for s in shown {
        assert!(!s.contains(&v), "value leaked");
        assert!(!s.contains("slot"), "stored form leaked");
    }
}
