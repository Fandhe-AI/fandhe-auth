//! 外部ログインの `nonce` の発行と比較用の保管の試験（TASK-730 5/8）。
//! 根拠: PLG-5・PLG-7・PLG-42・HOST-2・AUDB-73・SECR-11・SECR-23。
//! 代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。暗号に似た計算は書かず、値ごとに不透明な番号を割り当てる。

use super::flow_store::{consume_flow_state, store_flow_state};
use super::flow_store_tests::{EXP, KeyMap, One, run};
use super::memory_flow_store::MemoryFlowStateStore;
use super::nonce::{
    IssuedNonce, NONCE_ENTROPY_BYTES, NonceDigest, NonceDigestPort, NonceMatch, NoncePortFailed,
    issue_nonce, nonce_for_method,
};
use super::pkce_tests::MapCipher;
use super::plugin_check_tests::registry_of;
use super::secrecy_scan::{B64, B64URL, base64_with, dumps, hex};
use super::state_tests::Seq;
use super::{
    BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding, ConnectionId,
    FlowId, FlowPurpose, PluginId, begin_external_login,
};
use crate::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry,
};
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// 値ごとに番号を割り当てる代替の口。番号が保存形で、値は残さない。
pub(super) struct MapNoncePort {
    seen: Mutex<Vec<SecretString>>,
    fail_protect: AtomicBool,
    protect_calls: AtomicUsize,
}

impl MapNoncePort {
    pub(super) fn new() -> Self {
        Self {
            seen: Mutex::default(),
            fail_protect: AtomicBool::new(false),
            protect_calls: AtomicUsize::new(0),
        }
    }
}

impl NonceDigestPort for MapNoncePort {
    fn protect(&self, nonce: &SecretString) -> Result<NonceDigest, NoncePortFailed> {
        self.protect_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_protect.load(Ordering::Relaxed) {
            return Err(NoncePortFailed);
        }
        let mut seen = self.seen.lock().unwrap();
        let idx = seen
            .iter()
            .position(|v| v.expose() == nonce.expose())
            .unwrap_or_else(|| {
                seen.push(SecretString::new(nonce.expose().to_string()));
                seen.len() - 1
            });
        NonceDigest::new(SecretString::new(format!("n-slot{idx}"))).ok_or(NoncePortFailed)
    }

    fn matches(
        &self,
        stored: &NonceDigest,
        presented: &SecretString,
    ) -> Result<NonceMatch, NoncePortFailed> {
        let seen = self.seen.lock().unwrap();
        let hit = seen
            .iter()
            .position(|v| v.expose() == presented.expose())
            .is_some_and(|idx| stored.expose() == format!("n-slot{idx}"));
        Ok(if hit {
            NonceMatch::Matched
        } else {
            NonceMatch::Mismatched
        })
    }
}

/// n 回目（1 始まり）の `fill` から失敗する代替。要求長を記録する。
struct FailFrom(usize, Mutex<Vec<usize>>);

impl Rng for FailFrom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let mut lens = self.1.lock().unwrap();
        lens.push(buf.len());
        if lens.len() >= self.0 {
            return Err(RngError::Unavailable);
        }
        buf.fill(lens.len() as u8);
        Ok(())
    }
}

fn oauth_registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.register(PluginDescriptor::new(
        PluginId::new("plugin-a").unwrap(),
        ExternalAuthMethod::OAuth,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
    ))
    .unwrap();
    r
}

fn begin(
    rng: &dyn Rng,
    plugins: &PluginRegistry,
    cipher: &MapCipher,
    port: &MapNoncePort,
) -> Result<BeginOutcome, super::BeginError> {
    let value: String = ["binding", "for", "nonce", "test"].join("-");
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(value)),
    );
    begin_external_login(
        &req,
        &One,
        plugins,
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(EXP),
        BeginPorts {
            rng,
            binding: &super::binding_tests::MapPort::new(),
            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: cipher,
            nonce: port,
        },
    )
}

#[test]
fn plg5_nonce_has_at_least_128_bits_and_comes_from_rng() {
    let rng = FailFrom(usize::MAX, Mutex::default());
    let n = issue_nonce(&rng).unwrap();
    assert_eq!(n.expose().len(), 2 * NONCE_ENTROPY_BYTES);
    assert_eq!(*rng.1.lock().unwrap(), vec![NONCE_ENTROPY_BYTES]);
}

#[test]
fn host2_nonce_rng_failure_issues_nothing() {
    let rng = FailFrom(1, Mutex::default());
    assert!(issue_nonce(&rng).is_err());
}

#[test]
fn plg7_oidc_begin_stores_only_the_digest() {
    let (cipher, port) = (MapCipher::new(), MapNoncePort::new());
    let out = begin(&Seq::new(), &registry_of(&["plugin-a"]), &cipher, &port).unwrap();
    let issued = out.nonce().expect("OIDC issues a nonce");
    assert!(out.flow_state().nonce_digest().is_some());
    assert_eq!(port.protect_calls.load(Ordering::Relaxed), 1);
    let digest = out.flow_state().nonce_digest().unwrap();
    assert_ne!(digest.expose(), issued.expose());
}

#[test]
fn plg42_oauth_begin_has_no_nonce() {
    let (cipher, port) = (MapCipher::new(), MapNoncePort::new());
    let rng = FailFrom(usize::MAX, Mutex::default());
    let out = begin(&rng, &oauth_registry(), &cipher, &port).unwrap();
    assert!(out.nonce().is_none());
    assert!(out.flow_state().nonce_digest().is_none());
    assert_eq!(rng.1.lock().unwrap().len(), 2);
    assert_eq!(port.protect_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn host2_nonce_rng_failure_after_verifier_starts_nothing() {
    let (cipher, port) = (MapCipher::new(), MapNoncePort::new());
    let rng = FailFrom(3, Mutex::default());
    let e = begin(&rng, &registry_of(&["plugin-a"]), &cipher, &port).unwrap_err();
    assert_eq!(e.reason(), BeginRejectReason::RandomUnavailable);
    assert_eq!(rng.1.lock().unwrap().len(), 3);
    assert_eq!(cipher.seal_calls.load(Ordering::Relaxed), 0);
    assert_eq!(port.protect_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn nonce_port_failure_starts_nothing() {
    let (cipher, port) = (MapCipher::new(), MapNoncePort::new());
    port.fail_protect.store(true, Ordering::Relaxed);
    let e = begin(&Seq::new(), &registry_of(&["plugin-a"]), &cipher, &port).unwrap_err();
    assert_eq!(e.reason(), BeginRejectReason::NonceProtectUnavailable);
    assert_eq!(cipher.seal_calls.load(Ordering::Relaxed), 0);
    assert_eq!(e.to_string(), "external login could not be started");
    assert_eq!(format!("{e:?}"), "BeginError");
}

#[test]
fn audb73_stored_digest_compares_but_never_yields_plaintext() {
    let (cipher, port) = (MapCipher::new(), MapNoncePort::new());
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = begin(&Seq::new(), &registry_of(&["plugin-a"]), &cipher, &port).unwrap();
    run(store_flow_state(&out, &keys, &store)).unwrap();
    let key_src = SecretString::new(out.state().expose().to_string());
    let got = run(consume_flow_state(&key_src, EXP - 1, &keys, &store)).unwrap();
    let stored = got.nonce_digest().expect("digest survives the store");
    let issued = out.nonce().unwrap();
    assert_eq!(
        port.matches(stored, issued.as_secret()),
        Ok(NonceMatch::Matched)
    );
    let other = SecretString::new("another-value".to_string());
    assert_eq!(port.matches(stored, &other), Ok(NonceMatch::Mismatched));
}

#[test]
fn plg5_audb73_secr_no_plaintext_nonce_in_stored_forms() {
    let (cipher, port) = (MapCipher::new(), MapNoncePort::new());
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = begin(&Seq::new(), &registry_of(&["plugin-a"]), &cipher, &port).unwrap();
    let s = out.nonce().unwrap().expose().to_string();
    run(store_flow_state(&out, &keys, &store)).unwrap();
    let key_src = SecretString::new(out.state().expose().to_string());
    let got = run(consume_flow_state(&key_src, EXP - 1, &keys, &store)).unwrap();
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    let needles = [
        s.clone(),
        s.to_uppercase(),
        hex(&bytes, true),
        base64_with(&bytes, B64, true),
        base64_with(&bytes, B64, false),
        base64_with(&bytes, B64URL, false),
        base64_with(s.as_bytes(), B64, true),
        base64_with(s.as_bytes(), B64, false),
        base64_with(s.as_bytes(), B64URL, false),
    ];
    let digest = out.flow_state().nonce_digest().unwrap().clone();
    let mut outputs: Vec<String> = Vec::new();
    outputs.extend(dumps(out.flow_state()));
    outputs.extend(dumps(&digest));
    outputs.extend(dumps(&got));
    outputs.push(digest.expose().to_string());
    outputs.push(got.nonce_digest().unwrap().expose().to_string());
    for o in &outputs {
        for n in &needles {
            assert!(!o.contains(n.as_str()), "plaintext nonce leaked");
        }
    }
}

#[test]
fn secr11_nonce_types_debug_is_fixed() {
    let (cipher, port) = (MapCipher::new(), MapNoncePort::new());
    let out = begin(&Seq::new(), &registry_of(&["plugin-a"]), &cipher, &port).unwrap();
    let issued = out.nonce().unwrap();
    let digest = out.flow_state().nonce_digest().unwrap();
    for text in [format!("{issued:?}"), format!("{issued:#?}")] {
        assert_eq!(text, "IssuedNonce(<redacted>)");
    }
    for text in [format!("{digest:?}"), format!("{digest:#?}")] {
        assert_eq!(text, "NonceDigest(<redacted>)");
    }
    assert_eq!(format!("{:?}", NonceMatch::Matched), "NonceMatch");
    assert_eq!(format!("{:?}", NoncePortFailed), "NoncePortFailed");
}

#[test]
fn plg7_nonce_is_only_for_oidc() {
    assert!(nonce_for_method(ExternalAuthMethod::Oidc));
    assert!(!nonce_for_method(ExternalAuthMethod::OAuth));
    assert!(!nonce_for_method(ExternalAuthMethod::Saml));
}

macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

assert_not_impl!(NonceDigest: PartialEq);
assert_not_impl!(NonceDigest: Default);
assert_not_impl!(NonceDigest: core::fmt::Display);
assert_not_impl!(IssuedNonce: PartialEq);
assert_not_impl!(IssuedNonce: Default);
assert_not_impl!(IssuedNonce: core::fmt::Display);
