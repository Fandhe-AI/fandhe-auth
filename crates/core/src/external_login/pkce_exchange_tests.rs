//! トークン要求での `code_verifier` の利用の試験（TASK-730 4/8）。
//! 根拠: PLG-6（暗号化した保存・交換のときだけ復号・不一致を成功にしない）・AUDB-73・SECR-11・SECR-16・PLG-32・DPOL-47。
//! 模擬の IdP と代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。SHA-256 も暗号も計算しない。
//! 〔モック〕の合格で〔実機〕の項目を確定にしない（ACPT-7）。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use fandhe_auth_secret::SecretString;

use super::binding::{BrowserBindingVerified, verify_browser_binding};
use super::binding_tests::MapPort;
use super::complete::{CompleteInput, CompletePorts, PluginCompletePort, complete_with_plugin};
use super::complete_error::CompleteRejectReason as R;
use super::complete_tests::{CLOCK, TagHttp, token_post};
use super::completion_target::verify_completion_target;
use super::connection_status::{ConnectionStatus, verify_connection_active};
use super::connection_status_tests::{Answer, SwitchLookup, conn};
use super::connection_validate_tests::descriptor;
use super::evidence_match_tests::{CONN, PLUGIN, matching_assertion, oidc_setup};
use super::flow_store::consume_flow_state;
use super::flow_store_tests::{EXP, KeyMap, one, presented, run, store_checked};
use super::memory_flow_store::MemoryFlowStateStore;
use super::nonce_tests::MapNoncePort;
use super::pkce::{CodeVerifier, SealedCodeVerifier, VerifierCipherFailed};
use super::pkce_exchange::CodeExchangeAccepted;
use super::pkce_tests::MapCipher;
use super::secrecy_scan::{B64, B64URL, base64_with, dumps, error_surface, hex};
use super::state_tests::Seq;
use super::{
    BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding, CompleteError,
    ConnectionId, FlowId, FlowPurpose, PluginError, begin_external_login,
};
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::external_assertion::ExternalAssertion;
use crate::outbound_http::OutboundHttp;
use crate::plugin_registry::{ExternalAuthMethod, PluginDescriptor};
use crate::ports::{Rng, RngError};
use crate::secret_provider::fake::FakeSecretProvider;

/// 入力ごとに番号を割り当てて 32 バイトに入れる代替。SHA-256 を計算しない（DPOL-47）。
pub(super) struct MapDigest(pub(super) Mutex<Vec<SecretString>>);

impl Sha256Port for MapDigest {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let s = String::from_utf8_lossy(input).into_owned();
        let mut seen = self.0.lock().unwrap();
        let idx = seen
            .iter()
            .position(|v| v.expose() == s)
            .unwrap_or_else(|| {
                seen.push(SecretString::new(s));
                seen.len() - 1
            });
        [u8::try_from(idx).unwrap(); 32]
    }
}

/// 開始で受けた `code_challenge` を覚え、交換で渡された verifier から同じ手順で challenge を作って照らす模擬の IdP。
pub(super) struct MockIdp<'a> {
    digest: &'a MapDigest,
    expected: Mutex<Option<String>>,
    force_err: Option<PluginError>,
    pub(super) calls: AtomicUsize,
    received: Mutex<Vec<SecretString>>,
}

impl<'a> MockIdp<'a> {
    pub(super) fn new(digest: &'a MapDigest) -> Self {
        Self {
            digest,
            expected: Mutex::new(None),
            force_err: None,
            calls: AtomicUsize::new(0),
            received: Mutex::new(vec![]),
        }
    }

    pub(super) fn expect_challenge_of(&self, out: &BeginOutcome) {
        *self.expected.lock().unwrap() = Some(out.code_challenge().as_str().to_string());
    }
}

impl MockIdp<'_> {
    /// 交換の役。外部 IdP が拒否したら `Err`。
    fn exchange(&self, verifier: &CodeVerifier) -> Result<(), PluginError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.received
            .lock()
            .unwrap()
            .push(SecretString::new(verifier.expose().to_string()));
        if let Some(e) = self.force_err {
            return Err(e);
        }
        let got = base64url::encode(&self.digest.digest(verifier.expose().as_bytes()));
        let expected = self.expected.lock().unwrap().clone().unwrap_or_default();
        if got.as_bytes() == expected.as_bytes() {
            Ok(())
        } else {
            // invalid_grant 相当。
            Err(PluginError::InvalidResponse)
        }
    }
}

impl PluginCompletePort for MockIdp<'_> {
    fn descriptor(&self) -> &PluginDescriptor {
        static DECLARED: LazyLock<PluginDescriptor> =
            LazyLock::new(|| descriptor(PLUGIN, ExternalAuthMethod::Oidc));
        &DECLARED
    }

    async fn complete<H: OutboundHttp + ?Sized, J: OutboundHttp + ?Sized>(
        &self,
        input: CompleteInput<'_, H, J>,
    ) -> Result<ExternalAssertion, PluginError> {
        self.exchange(input.verifier())?;
        input
            .http()
            .send(token_post())
            .await
            .map_err(|_| PluginError::InvalidResponse)?;
        let a = matching_assertion("unused");
        Ok(ExternalAssertion::new(
            input.scope(),
            a.connection_id().clone(),
            a.issuer().clone(),
            a.subject().clone(),
            a.evidence().clone(),
        ))
    }
}

/// 結び付けを通った流れを、本番の完了の段（秘密・復号・Plugin）に 1 回流して、交換の印を返す。
pub(super) fn exchange_once<'a>(
    bound: &BrowserBindingVerified<'a>,
    cipher: &MapCipher,
    idp: &MockIdp<'_>,
) -> Result<CodeExchangeAccepted<'a>, CompleteError> {
    let (connections, plugins) = oidc_setup();
    let status = SwitchLookup::new(Answer::Status(ConnectionStatus::Enabled));
    let secrets = FakeSecretProvider::new([(conn(CONN), SecretString::new((6 * 7).to_string()))]);
    let target = verify_completion_target(bound, &conn(CONN), FlowPurpose::Login)?;
    let active = verify_connection_active(&target, &status)?;
    let (keys, store) = (KeyMap::default(), MemoryFlowStateStore::default());
    let (binding, nonce) = (MapPort::new(), MapNoncePort::new());
    let (http, key_http) = (TagHttp::default(), TagHttp::default());
    let ports = CompletePorts {
        keys: &keys,
        store: &store,
        binding: &binding,
        status: &status,
        secrets: &secrets,
        cipher,
        plugin: idp,
        http: &http,
        key_http: &key_http,
        clock: &CLOCK,
        nonce: &nonce,
        connections: &connections,
        plugins: &plugins,
    };
    let connection = connections.connection(&conn(CONN)).unwrap();
    let code = SecretString::new("code".to_owned());
    run(complete_with_plugin(
        bound, &active, connection, &code, &ports,
    ))
    .map(|(_, exchanged)| exchanged)
}

struct Rig {
    keys: KeyMap,
    port: MapPort,
    store: MemoryFlowStateStore,
    seq: Seq,
    cipher: MapCipher,
    digest: MapDigest,
}

fn bind(v: &str) -> BrowserBinding {
    BrowserBinding::new(SecretString::new(v.to_string()))
}

impl Rig {
    fn new() -> Self {
        Self {
            keys: KeyMap::default(),
            port: MapPort::new(),
            store: MemoryFlowStateStore::default(),
            seq: Seq::new(),
            cipher: MapCipher::new(),
            digest: MapDigest(Mutex::new(vec![])),
        }
    }

    fn begin_with(
        &self,
        flow: &str,
        binding: &str,
        purpose: FlowPurpose,
        rng: &dyn Rng,
    ) -> Result<BeginOutcome, super::BeginError> {
        let req = BeginRequest::new(
            ConnectionId::new("corp-idp").unwrap(),
            purpose,
            bind(binding),
        );
        begin_external_login(
            &req,
            &one(),
            &super::plugin_check_tests::registry_of(&["plugin-a"]),
            FlowId::new(flow).unwrap(),
            super::flow_ttl_tests::expiry_at(EXP),
            BeginPorts {
                rng,
                binding: &self.port,
                digest: &self.digest,
                verifier_cipher: &self.cipher,
                nonce: &super::nonce_tests::MapNoncePort::new(),
            },
        )
    }

    /// 開始して保存する。
    fn start(&self, flow: &str, binding: &str) -> BeginOutcome {
        let out = self
            .begin_with(flow, binding, FlowPurpose::Login, &self.seq)
            .unwrap();
        run(store_checked(&out, &self.keys, &self.store)).unwrap();
        out
    }

    /// 消費 → 結び付けの照合 → 交換を本番の順に流す。成功は印の `Debug` などの出力で返す（印は流れを借りる）。
    fn complete(
        &self,
        out: &BeginOutcome,
        binding: &str,
        idp: &MockIdp<'_>,
    ) -> Result<Vec<String>, CompleteError> {
        let flow = run(consume_flow_state(
            &presented(out),
            EXP - 1,
            &self.keys,
            &self.store,
        ))?;
        let b = bind(binding);
        let verified = verify_browser_binding(&flow, Some(&b), &self.port)?;
        let accepted = exchange_once(&verified, &self.cipher, idp)?;
        assert!(core::ptr::eq(accepted.flow_state(), &flow));
        Ok(dumps(&accepted).into())
    }
}

fn reason(r: Result<Vec<String>, CompleteError>) -> R {
    r.expect_err("must be rejected").reason()
}

#[test]
fn plg6_roundtrip_exchange_succeeds() {
    let rig = Rig::new();
    let idp = MockIdp::new(&rig.digest);
    let out = rig.start("flow-1", "b-1");
    idp.expect_challenge_of(&out);
    assert!(rig.complete(&out, "b-1", &idp).is_ok());
    // 模擬の IdP が受けた verifier は、開始で暗号化の口へ渡した値と同じ。
    let sealed = rig.cipher.sealed_plaintexts();
    let received = idp.received.lock().unwrap();
    assert_eq!(sealed.len(), 1);
    assert_eq!(received.len(), 1);
    assert_eq!(sealed[0].expose(), received[0].expose());
}

#[test]
fn plg6_mismatched_verifier_is_not_accepted() {
    // 2a: IdP が別の流れの challenge を覚えている。
    let rig = Rig::new();
    let idp = MockIdp::new(&rig.digest);
    let x = rig.start("flow-x", "b-x");
    let y = rig.start("flow-y", "b-y");
    idp.expect_challenge_of(&y);
    assert_eq!(reason(rig.complete(&x, "b-x", &idp)), R::PluginRejected);
    assert_eq!(idp.calls.load(Ordering::Relaxed), 1);

    // 2b: 口が別の（形は正しい）verifier を返す。
    let rig = Rig::new();
    let idp = MockIdp::new(&rig.digest);
    let out = rig.start("flow-1", "b-1");
    idp.expect_challenge_of(&out);
    *rig.cipher.tamper_open.lock().unwrap() = Some(SecretString::new("ab".repeat(32)));
    assert_eq!(reason(rig.complete(&out, "b-1", &idp)), R::PluginRejected);

    // 2c: IdP がどの種別の誤りを返しても成功にしない。
    for e in [
        PluginError::Signature,
        PluginError::Issuer,
        PluginError::Nonce,
        PluginError::Claim,
        PluginError::IdpUnavailable,
        PluginError::InvalidResponse,
    ] {
        let rig = Rig::new();
        let mut idp = MockIdp::new(&rig.digest);
        idp.force_err = Some(e);
        let out = rig.start("flow-1", "b-1");
        idp.expect_challenge_of(&out);
        assert_eq!(reason(rig.complete(&out, "b-1", &idp)), R::PluginRejected);
    }
}

struct DownRng;

impl Rng for DownRng {
    fn fill(&self, _: &mut [u8]) -> Result<(), RngError> {
        Err(RngError::Unavailable)
    }
}

#[test]
fn plg6_decrypt_only_at_exchange() {
    let rig = Rig::new();
    let idp = MockIdp::new(&rig.digest);
    let out = rig.start("flow-1", "b-1");
    idp.expect_challenge_of(&out);
    assert_eq!(rig.cipher.seal_calls.load(Ordering::Relaxed), 1);
    assert_eq!(rig.cipher.open_calls.load(Ordering::Relaxed), 0);
    let flow = run(consume_flow_state(
        &presented(&out),
        EXP - 1,
        &rig.keys,
        &rig.store,
    ))
    .unwrap();
    let b = bind("b-1");
    let verified = verify_browser_binding(&flow, Some(&b), &rig.port).unwrap();
    assert_eq!(rig.cipher.open_calls.load(Ordering::Relaxed), 0);
    exchange_once(&verified, &rig.cipher, &idp).unwrap();
    assert_eq!(rig.cipher.open_calls.load(Ordering::Relaxed), 1);

    // 拒否の経路では暗号化もしない。
    let rig = Rig::new();
    assert!(
        rig.begin_with("f", "b", FlowPurpose::Link, &rig.seq)
            .is_err()
    );
    assert!(
        rig.begin_with("f", "", FlowPurpose::Login, &rig.seq)
            .is_err()
    );
    assert!(
        rig.begin_with("f", "b", FlowPurpose::Login, &DownRng)
            .is_err()
    );
    assert_eq!(rig.cipher.seal_calls.load(Ordering::Relaxed), 0);
    assert_eq!(rig.cipher.open_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn plg6_seal_failure_starts_nothing() {
    let rig = Rig::new();
    rig.cipher.fail_seal.store(true, Ordering::Relaxed);
    let err = rig
        .begin_with("flow-1", "b-1", FlowPurpose::Login, &rig.seq)
        .unwrap_err();
    assert_eq!(err.reason(), BeginRejectReason::VerifierSealUnavailable);
    let other = rig
        .begin_with("flow-1", "b-1", FlowPurpose::Link, &rig.seq)
        .unwrap_err();
    assert_eq!(err.to_string(), other.to_string());
    assert_eq!(format!("{err:?}"), format!("{other:?}"));
}

#[test]
fn plg6_open_failure_and_malformed_fail_closed() {
    let run_case = |setup: &dyn Fn(&Rig)| {
        let rig = Rig::new();
        let idp = MockIdp::new(&rig.digest);
        let out = rig.start("flow-1", "b-1");
        idp.expect_challenge_of(&out);
        setup(&rig);
        let r = reason(rig.complete(&out, "b-1", &idp));
        assert_eq!(
            idp.calls.load(Ordering::Relaxed),
            0,
            "exchange must not run"
        );
        r
    };
    assert_eq!(
        run_case(&|r| r.cipher.fail_open.store(true, Ordering::Relaxed)),
        R::DependencyUnavailable
    );
    let bad = [
        String::new(),
        "ab".repeat(31),
        "ab".repeat(33),
        "AB".repeat(32),
        "g".repeat(64),
        "x".repeat(64),
    ];
    for v in bad {
        let r = run_case(&|rig| {
            *rig.cipher.tamper_open.lock().unwrap() = Some(SecretString::new(v.clone()));
        });
        assert_eq!(r, R::DependencyUnavailable);
    }
    // 別の流れの ID では復号できない（流れへの結び付け）。
    let rig = Rig::new();
    let out = rig.start("flow-1", "b-1");
    let sealed = out.flow_state().sealed_code_verifier();
    assert!(
        rig.cipher
            .open_for_test(&FlowId::new("flow-2").unwrap(), sealed)
            .is_err()
    );
}

#[test]
fn plg6_secr_sealed_form_has_no_plaintext() {
    let rig = Rig::new();
    let idp = MockIdp::new(&rig.digest);
    let out = rig.start("flow-1", "b-1");
    idp.expect_challenge_of(&out);
    let accepted = rig.complete(&out, "b-1", &idp);
    let plain = rig.cipher.sealed_plaintexts();
    assert_eq!(plain.len(), 1);
    let s = plain[0].expose().to_string();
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
    let sealed = out.flow_state().sealed_code_verifier().clone();
    let mut outputs: Vec<String> = Vec::new();
    outputs.extend(dumps(&out));
    outputs.extend(dumps(out.flow_state()));
    outputs.extend(dumps(&sealed));
    outputs.extend(dumps(&VerifierCipherFailed));
    outputs.extend(accepted.unwrap());
    let bad = rig.complete(&out, "b-1", &idp).unwrap_err();
    outputs.extend(error_surface(&bad));
    for o in &outputs {
        for n in &needles {
            assert!(!o.contains(n.as_str()), "plaintext verifier leaked");
        }
    }
    // 暗号文の側にも平文を含めない。
    assert!(!sealed.expose().contains(&s));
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

assert_not_impl!(SealedCodeVerifier: PartialEq);
assert_not_impl!(SealedCodeVerifier: Default);
assert_not_impl!(SealedCodeVerifier: core::fmt::Display);
assert_not_impl!(CodeVerifier: Clone);

#[test]
fn secr11_sealed_debug_is_fixed() {
    let a = SealedCodeVerifier::new(SecretString::new("one")).unwrap();
    let b = SealedCodeVerifier::new(SecretString::new("another-value")).unwrap();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert_eq!(format!("{a:?}"), "SealedCodeVerifier(<redacted>)");
    assert!(SealedCodeVerifier::new(SecretString::new("")).is_none());
}
