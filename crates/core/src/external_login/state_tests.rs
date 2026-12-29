//! 外部ログインの `state` の試験（TASK-729 3/10）。
//! 根拠: PLG-5（128 ビット以上）・HOST-2（乱数は `Rng` から。失敗なら始めない）・SECR-11・SECR-16。
//! 代替の `Rng` は試験ファイルの中だけに置く（DPOL-28〜32）。

use super::{
    BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding, ConnectionId, ConnectionLookup,
    FlowId, FlowPurpose, PluginId, RegisteredConnection, STATE_ENTROPY_BYTES, begin_external_login,
    generate_state,
};
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

/// 呼ぶたびに違うバイト列を返す代替。
pub(super) struct Seq(AtomicU8);

impl Seq {
    pub(super) fn new() -> Self {
        Self::starting_at(1)
    }

    pub(super) fn starting_at(first: u8) -> Self {
        Self(AtomicU8::new(first))
    }
}

impl Rng for Seq {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        for b in buf {
            *b = self.0.fetch_add(7, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// 全部同じ値で埋める代替。長さを記録する。
struct Const(u8, Mutex<Vec<usize>>);

impl Rng for Const {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.1.lock().unwrap().push(buf.len());
        buf.fill(self.0);
        Ok(())
    }
}

/// 一部を書いてから失敗する代替。呼び出し回数を数える。
struct Failing(RngError, AtomicUsize);

impl Rng for Failing {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        if let Some(first) = buf.first_mut() {
            *first = 0xAB;
        }
        Err(self.0)
    }
}

struct One(RegisteredConnection);

impl ConnectionLookup for One {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        (self.0.connection_id().as_str() == id.as_str()).then(|| self.0.clone())
    }
}

fn registered() -> RegisteredConnection {
    RegisteredConnection::new(
        ConnectionId::new("corp-idp").unwrap(),
        PluginId::new("plugin-a").unwrap(),
    )
}

fn request(id: &str) -> BeginRequest {
    let value: String = ["binding", "for", "state", "test"].join("-");
    BeginRequest::new(
        ConnectionId::new(id).unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(value)),
    )
}

fn begin(id: &str, rng: &dyn Rng) -> Result<super::BeginOutcome, super::BeginError> {
    begin_external_login(
        &request(id),
        &One(registered()),
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(1),
        BeginPorts {
            rng,

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
}

#[test]
fn plg5_state_has_at_least_128_bits() {
    let t = generate_state(&Seq::new()).unwrap();
    assert_eq!(t.expose().len(), 2 * STATE_ENTROPY_BYTES);
    assert!(
        t.expose()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
}

#[test]
fn host2_state_comes_from_rng() {
    let a = generate_state(&Const(1, Mutex::default())).unwrap();
    let b = generate_state(&Const(2, Mutex::default())).unwrap();
    let a2 = generate_state(&Const(1, Mutex::default())).unwrap();
    assert_ne!(a.expose(), b.expose());
    assert_eq!(a.expose(), a2.expose());
    let rec = Const(3, Mutex::default());
    generate_state(&rec).unwrap();
    assert_eq!(*rec.1.lock().unwrap(), vec![STATE_ENTROPY_BYTES]);
}

#[test]
fn host2_rng_failure_starts_nothing() {
    let reference = begin("other", &Seq::new()).unwrap_err();
    for e in [RngError::Unavailable, RngError::Timeout] {
        let rng = Failing(e, AtomicUsize::new(0));
        assert!(generate_state(&rng).is_err());
        let err = begin("corp-idp", &rng).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::RandomUnavailable);
        assert_eq!(err.to_string(), reference.to_string());
        assert_eq!(format!("{err:?}"), format!("{reference:?}"));
    }
}

#[test]
fn plg1_rejection_does_not_consume_rng() {
    let rng = Failing(RngError::Unavailable, AtomicUsize::new(0));
    let err = begin("other", &rng).unwrap_err();
    assert_eq!(err.reason(), BeginRejectReason::ConnectionUnknown);
    assert_eq!(rng.1.load(Ordering::Relaxed), 0);
}

#[test]
fn secr11_state_debug_redacted() {
    let out = begin("corp-idp", &Seq::new()).unwrap();
    let value = out.state().expose().to_string();
    let token = format!("{:?}", out.state());
    assert_eq!(token, "StateToken(<redacted>)");
    assert_eq!(format!("{:#?}", out.state()), "StateToken(<redacted>)");
    let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
    for s in [format!("{out:?}"), format!("{out:#?}")] {
        assert!(!s.contains(&value) && !s.contains(&hex));
    }
}

#[test]
fn plg5_flow_state_does_not_hold_state() {
    let out = begin("corp-idp", &Seq::new()).unwrap();
    let value = out.state().expose().to_string();
    let dbg = format!("{:?}", out.flow_state());
    assert!(!dbg.contains(&value));
    // StateToken の Debug は固定文字列なので、欄の混入は型名で検知する。
    assert!(!dbg.contains("StateToken"));
}
