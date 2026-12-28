//! 外部ログインの `nonce` の発行と比較用の保管の試験（TASK-730 5/8）。
//! 根拠: PLG-5・PLG-7・PLG-42・HOST-2・AUDB-73・SECR-11・SECR-23。
//! 代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。暗号に似た計算は書かず、値ごとに不透明な番号を割り当てる。

use super::binding::{BrowserBindingVerified, verify_browser_binding};
use super::binding_tests::MapPort;
use super::complete_error::CompleteRejectReason as R;
use super::flow_store::consume_flow_state;
use super::flow_store_tests::{EXP, KeyMap, One, run, store_checked};
use super::memory_flow_store::MemoryFlowStateStore;
use super::nonce::{
    IdTokenNonceVerified, IssuedNonce, NONCE_ENTROPY_BYTES, NonceDigest, NonceDigestPort,
    NonceMatch, NoncePortFailed, issue_nonce, nonce_for_method, verify_id_token_nonce,
};
use super::pkce::CodeVerifier;
use super::pkce_exchange::{
    CodeExchangeAccepted, CodeExchangePort, ExchangeAcknowledged, exchange_authorization_code,
};
use super::pkce_tests::MapCipher;
use super::plugin_check_tests::registry_of;
use super::secrecy_scan::{B64, B64URL, base64_with, dumps, hex};
use super::state_tests::Seq;
use super::{
    BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding, CompleteError,
    ConnectionId, ConnectionLookup, FlowId, FlowPurpose, PluginError, PluginId,
    begin_external_login,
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
    pub(super) fail_matches: AtomicBool,
    pub(super) match_calls: AtomicUsize,
}

impl MapNoncePort {
    pub(super) fn new() -> Self {
        Self {
            seen: Mutex::default(),
            fail_protect: AtomicBool::new(false),
            protect_calls: AtomicUsize::new(0),
            fail_matches: AtomicBool::new(false),
            match_calls: AtomicUsize::new(0),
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
        self.match_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_matches.load(Ordering::Relaxed) {
            return Err(NoncePortFailed);
        }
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

pub(super) fn oauth_registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.register(PluginDescriptor::new_with_subject_source(
        PluginId::new("plugin-a").unwrap(),
        ExternalAuthMethod::OAuth,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
        crate::plugin_registry::SubjectSource::OauthStableId,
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
    run(store_checked(&out, &keys, &store)).unwrap();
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
    run(store_checked(&out, &keys, &store)).unwrap();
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

struct Accepting;

impl CodeExchangePort for Accepting {
    async fn exchange(&self, _: &CodeVerifier) -> Result<ExchangeAcknowledged, PluginError> {
        Ok(ExchangeAcknowledged)
    }
}

pub(super) const BINDING: &str = "binding-for-id-token-check";

/// 結び付けの照合まで通る口の組。同じ口で開始と照合を流す。
pub(super) struct Rig {
    pub(super) bind: MapPort,
    pub(super) nonce: MapNoncePort,
    cipher: MapCipher,
    seq: Seq,
}

impl Rig {
    pub(super) fn new() -> Self {
        Self {
            bind: MapPort::new(),
            nonce: MapNoncePort::new(),
            cipher: MapCipher::new(),
            seq: Seq::new(),
        }
    }

    pub(super) fn start(&self, flow: &str, plugins: &PluginRegistry) -> BeginOutcome {
        self.start_on(&One, "corp-idp", flow, plugins)
    }

    /// この流れの交換を、受け入れる口で通して印を作る。
    pub(super) fn exchange<'a>(
        &self,
        bound: &BrowserBindingVerified<'a>,
    ) -> CodeExchangeAccepted<'a> {
        run(exchange_authorization_code(bound, &self.cipher, &Accepting)).expect("exchange")
    }

    /// 接続を選んで開始する。
    pub(super) fn start_on(
        &self,
        connections: &impl ConnectionLookup,
        connection: &str,
        flow: &str,
        plugins: &PluginRegistry,
    ) -> BeginOutcome {
        let req = BeginRequest::new(
            ConnectionId::new(connection).unwrap(),
            FlowPurpose::Login,
            BrowserBinding::new(SecretString::new(BINDING.to_string())),
        );
        begin_external_login(
            &req,
            connections,
            plugins,
            FlowId::new(flow).unwrap(),
            super::flow_ttl_tests::expiry_at(EXP),
            BeginPorts {
                rng: &self.seq,
                binding: &self.bind,
                digest: &super::pkce_tests::NullDigest,
                verifier_cipher: &self.cipher,
                nonce: &self.nonce,
            },
        )
        .unwrap()
    }

    /// 結び付けの照合を通してから `nonce` を照らす。
    fn check(
        &self,
        out: &BeginOutcome,
        presented: Option<&SecretString>,
    ) -> Result<(), CompleteError> {
        let b = BrowserBinding::new(SecretString::new(BINDING.to_string()));
        let verified = verify_browser_binding(out.flow_state(), Some(&b), &self.bind).unwrap();
        let ok: IdTokenNonceVerified<'_> =
            verify_id_token_nonce(&verified, presented, &self.nonce)?;
        assert!(core::ptr::eq(ok.flow_state(), out.flow_state()));
        Ok(())
    }
}

fn reason_of(r: Result<(), CompleteError>) -> R {
    r.expect_err("must be rejected").reason()
}

fn calls(rig: &Rig) -> usize {
    rig.nonce.match_calls.load(Ordering::Relaxed)
}

// 各 100 件の量の試験と負の試験のまとめは `pkce_nonce_negative_tests`（TASK-730 7/8）。
#[test]
fn plg7_matching_nonce_passes() {
    let rig = Rig::new();
    let out = rig.start("flow-1", &registry_of(&["plugin-a"]));
    let n = SecretString::new(out.nonce().unwrap().expose().to_string());
    assert!(rig.check(&out, Some(&n)).is_ok());
    assert_eq!(calls(&rig), 1);
}

#[test]
fn plg7_mismatched_nonce_is_rejected() {
    let rig = Rig::new();
    let out = rig.start("flow-1", &registry_of(&["plugin-a"]));
    let other = SecretString::new("0".repeat(2 * NONCE_ENTROPY_BYTES));
    assert_eq!(reason_of(rig.check(&out, Some(&other))), R::PluginRejected);
}

#[test]
fn plg7_missing_nonce_is_rejected_without_port_call() {
    let rig = Rig::new();
    let out = rig.start("flow-1", &registry_of(&["plugin-a"]));
    assert_eq!(reason_of(rig.check(&out, None)), R::PluginRejected);
    let empty = SecretString::new(String::new());
    assert_eq!(reason_of(rig.check(&out, Some(&empty))), R::PluginRejected);
    assert_eq!(calls(&rig), 0);
}

#[test]
fn plg7_other_flow_nonce_is_rejected() {
    let rig = Rig::new();
    let plugins = registry_of(&["plugin-a"]);
    let a = rig.start("flow-a", &plugins);
    let b = rig.start("flow-b", &plugins);
    let na = SecretString::new(a.nonce().unwrap().expose().to_string());
    let nb = SecretString::new(b.nonce().unwrap().expose().to_string());
    assert_eq!(reason_of(rig.check(&a, Some(&nb))), R::PluginRejected);
    assert_eq!(reason_of(rig.check(&b, Some(&na))), R::PluginRejected);
    assert!(rig.check(&a, Some(&na)).is_ok());
}

// DPOL-47: 定数時間の比較は口の責務で、型・本試験では示せない。ここでは判定が口の結果だけで決まることを確かめる。
#[test]
fn dpol47_decision_follows_port_only() {
    let rig = Rig::new();
    let out = rig.start("flow-1", &registry_of(&["plugin-a"]));
    let n = SecretString::new(out.nonce().unwrap().expose().to_string());
    let (b, port) = (
        BrowserBinding::new(SecretString::new(BINDING.to_string())),
        AlwaysMismatch(AtomicUsize::new(0)),
    );
    let verified = verify_browser_binding(out.flow_state(), Some(&b), &rig.bind).unwrap();
    let r = verify_id_token_nonce(&verified, Some(&n), &port);
    assert_eq!(r.err().unwrap().reason(), R::PluginRejected);
    assert_eq!(port.0.load(Ordering::Relaxed), 1);
}

struct AlwaysMismatch(AtomicUsize);

impl NonceDigestPort for AlwaysMismatch {
    fn protect(&self, _: &SecretString) -> Result<NonceDigest, NoncePortFailed> {
        Err(NoncePortFailed)
    }

    fn matches(&self, _: &NonceDigest, _: &SecretString) -> Result<NonceMatch, NoncePortFailed> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(NonceMatch::Mismatched)
    }
}

#[test]
fn nonce_port_failure_is_dependency_unavailable() {
    let rig = Rig::new();
    let out = rig.start("flow-1", &registry_of(&["plugin-a"]));
    let n = SecretString::new(out.nonce().unwrap().expose().to_string());
    rig.nonce.fail_matches.store(true, Ordering::Relaxed);
    assert_eq!(
        reason_of(rig.check(&out, Some(&n))),
        R::DependencyUnavailable
    );
}

#[test]
fn plg42_oauth_flow_never_passes_nonce_check() {
    let rig = Rig::new();
    let out = rig.start("flow-1", &oauth_registry());
    let any = SecretString::new("x".repeat(2 * NONCE_ENTROPY_BYTES));
    assert_eq!(reason_of(rig.check(&out, Some(&any))), R::MethodConfused);
    assert_eq!(reason_of(rig.check(&out, None)), R::MethodConfused);
    assert_eq!(calls(&rig), 0);
}

#[test]
fn secr11_nonce_check_outputs_are_fixed() {
    let rig = Rig::new();
    let out = rig.start("flow-1", &registry_of(&["plugin-a"]));
    let n = SecretString::new(out.nonce().unwrap().expose().to_string());
    let b = BrowserBinding::new(SecretString::new(BINDING.to_string()));
    let verified = verify_browser_binding(out.flow_state(), Some(&b), &rig.bind).unwrap();
    let ok = verify_id_token_nonce(&verified, Some(&n), &rig.nonce).unwrap();
    assert_eq!(format!("{ok:?}"), "IdTokenNonceVerified");
    assert_eq!(format!("{ok:#?}"), "IdTokenNonceVerified");
    let other = SecretString::new("f".repeat(2 * NONCE_ENTROPY_BYTES));
    let e = verify_id_token_nonce(&verified, Some(&other), &rig.nonce)
        .err()
        .unwrap();
    for text in [e.to_string(), format!("{e:?}")] {
        assert!(!text.contains(n.expose()) && !text.contains(other.expose()));
    }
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
assert_not_impl!(IdTokenNonceVerified<'static>: Clone);
assert_not_impl!(IdTokenNonceVerified<'static>: Default);
assert_not_impl!(IdTokenNonceVerified<'static>: PartialEq);
