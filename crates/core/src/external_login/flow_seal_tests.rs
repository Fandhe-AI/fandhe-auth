//! 進行中の状態の暗号化と復元の照合（`AUDB-73`・`PLG-3`・`PLG-6`）。暗号の口は試験専用の代替で、暗号は実装しない（`DPOL-47`）。

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::binding::{IssuedBrowserBinding, issue_browser_binding, verify_browser_binding};
use super::binding_tests::MapPort;
use super::complete_error::CompleteRejectReason;
use super::connection_secrets::require_secrets_for_begin;
use super::flow_seal::{
    FlowCipherFailed, FlowCipherPort, SealContext, SealedValue, StoredFlow, encode, expose_fields,
    open_flow_state, purpose_label, seal_flow_state, text,
};
use super::flow_store::StateKey;
use super::flow_store::{StateKeyPort, consume_flow_state, store_flow_state};
use super::flow_store_tests::{EXP, KeyMap, begin, one, presented, run};
use super::memory_flow_store::MemoryFlowStateStore;
use super::state_tests::Seq;
use super::{BeginPorts, BeginRejectReason, BeginRequest, pin_begin_flow};
use super::{CompleteError, ConnectionId, FlowId, FlowPurpose, PluginId, RestoredFlow};
use crate::ports::{Rng, RngError};
use crate::secret_provider::fake::FakeSecretProvider;

/// 暗号文を番号にして、関連データと平文を覚える代替。関連データが完全に同じときだけ開ける（認証付き暗号の代わり）。
#[derive(Default)]
struct TableCipher {
    rows: Mutex<Vec<(SecretString, SecretString)>>,
    /// 立てると関連データを照らさない（義務 1 を守らない口）。
    ignores_context: AtomicBool,
    fail_seal: AtomicBool,
}

impl FlowCipherPort for TableCipher {
    fn seal(
        &self,
        context: &SealContext,
        plaintext: &SecretString,
    ) -> Result<SealedValue, FlowCipherFailed> {
        if self.fail_seal.load(Ordering::Relaxed) {
            return Err(FlowCipherFailed);
        }
        let mut rows = self.rows.lock().unwrap();
        rows.push((context.as_secret().clone(), plaintext.clone()));
        SealedValue::new(text(&format!("ct{}", rows.len() - 1))).ok_or(FlowCipherFailed)
    }

    fn open(
        &self,
        context: &SealContext,
        sealed: &SealedValue,
    ) -> Result<SecretString, FlowCipherFailed> {
        let index: usize = sealed
            .as_secret()
            .expose()
            .strip_prefix("ct")
            .and_then(|n| n.parse().ok())
            .ok_or(FlowCipherFailed)?;
        let rows = self.rows.lock().unwrap();
        let (sealed_context, plaintext) = rows.get(index).ok_or(FlowCipherFailed)?;
        if !self.ignores_context.load(Ordering::Relaxed)
            && sealed_context.expose() != context.as_secret().expose()
        {
            return Err(FlowCipherFailed);
        }
        Ok(plaintext.clone())
    }
}

fn key(name: &str) -> StateKey {
    StateKey::new(text(name)).unwrap()
}

/// 中身の欄（`key0` の行。期限は `EXP`）。
fn good_fields() -> Vec<&'static str> {
    vec![
        "1",
        "key0",
        "10000",
        "corp-idp",
        "plugin-a",
        "flow-id",
        "login",
        "binding-digest",
        "nonce-digest",
        "sealed-verifier",
    ]
}

/// 任意の中身を、`key0` の行の正しい関連データで暗号化して開く（口は正しく、中身だけが違う形）。
fn open_plain(plain: &SecretString) -> Result<RestoredFlow, CompleteError> {
    let cipher = TableCipher::default();
    let sealed = cipher
        .seal(&SealContext::flow_state(&key("key0")), plain)
        .unwrap();
    open_flow_state(&key("key0"), &StoredFlow::new(sealed, EXP), &cipher)
}

fn open_fields(fields: &[&str]) -> Result<RestoredFlow, CompleteError> {
    open_plain(&encode(fields))
}

fn reason(got: Result<RestoredFlow, CompleteError>) -> Option<CompleteRejectReason> {
    got.err().map(|e| e.reason())
}

#[test]
fn audb73_associated_data_is_fixed() {
    let state = SealContext::flow_state(&key("key0"));
    assert_eq!(
        state.as_secret().expose(),
        "45:fandhe-auth-core/external-login/flow-state/v14:key0"
    );
    let verifier = SealContext::code_verifier(
        &FlowId::new("f1").unwrap(),
        &ConnectionId::new("corp-idp").unwrap(),
        &PluginId::new("plugin-a").unwrap(),
    );
    assert_eq!(
        verifier.as_secret().expose(),
        "48:fandhe-auth-core/external-login/code-verifier/v12:f18:corp-idp8:plugin-a"
    );
}

#[test]
fn audb73_every_field_survives_the_round_trip() {
    for (nonce, purpose) in [
        ("nonce-digest", "login"),
        ("", "link"),
        ("nonce-digest", "step_up"),
    ] {
        let mut fields = good_fields();
        fields[6] = purpose;
        fields[8] = nonce;
        let state = open_fields(&fields).unwrap();
        assert_eq!(state.connection_id().as_str(), "corp-idp");
        assert_eq!(state.plugin_id().as_str(), "plugin-a");
        assert_eq!(state.flow_id().as_str(), "flow-id");
        assert_eq!(purpose_label(state.purpose()), purpose);
        assert_eq!(state.binding_digest().expose(), "binding-digest");
        assert_eq!(
            state.sealed_code_verifier().as_secret().expose(),
            "sealed-verifier"
        );
        let got = state.nonce_digest().map(|n| n.expose());
        assert_eq!(got, (!nonce.is_empty()).then_some(nonce));
        assert_eq!(state.expires_at_ms(), EXP);
    }
}

#[test]
fn audb73_restore_reads_the_fields_in_the_order_seal_wrote_them() {
    let out = begin(&Seq::new(), "raw-binding-value");
    let cipher = TableCipher::default();
    let stored = seal_flow_state(&key("key0"), out.flow_state(), &cipher).unwrap();
    let got = open_flow_state(&key("key0"), &stored, &cipher).unwrap();
    let sent = out.flow_state();
    assert_eq!(got.connection_id(), sent.connection_id());
    assert_eq!(got.plugin_id(), sent.plugin_id());
    assert_eq!(got.flow_id(), sent.flow_id());
    assert_eq!(got.purpose(), sent.purpose());
    assert_eq!(got.binding_digest().expose(), sent.binding.expose());
    assert_eq!(
        got.sealed_code_verifier().as_secret().expose(),
        sent.sealed_code_verifier().as_secret().expose()
    );
    assert_eq!(
        got.nonce_digest().map(|n| n.expose()),
        sent.nonce_digest().map(|n| n.expose())
    );
    assert!(got.nonce_digest().is_some());
    assert_eq!(got.expires_at_ms(), sent.expires_at_ms());
}

#[test]
fn audb73_stored_form_hides_the_content_and_raw_values_never_reach_it() {
    let out = begin(&Seq::new(), "raw-binding-value");
    let (cipher, keys) = (TableCipher::default(), KeyMap::default());
    let state_key = keys.derive(&presented(&out)).unwrap();
    let stored = seal_flow_state(&state_key, out.flow_state(), &cipher).unwrap();
    assert_eq!(stored.expires_at_ms(), EXP);
    assert_eq!(stored.sealed().as_secret().expose(), "ct0");
    let rows = cipher.rows.lock().unwrap();
    let plain = rows[0].1.expose();
    // 陽性対照: 中の平文には固定した接続が入っている。
    assert!(plain.contains("corp-idp"));
    assert!(!plain.contains(out.state().expose()), "state");
    assert!(!plain.contains(out.nonce().unwrap().expose()), "nonce");
    assert!(!plain.contains("raw-binding-value"), "binding");
}

#[test]
fn audb73_outer_expiry_that_disagrees_is_rejected() {
    let cipher = TableCipher::default();
    let out = begin(&Seq::new(), "raw-binding-value");
    let stored = seal_flow_state(&key("key0"), out.flow_state(), &cipher).unwrap();
    for outer in [0, EXP - 1, EXP + 1, i64::MAX] {
        let changed = StoredFlow::new(stored.sealed().clone(), outer);
        let got = open_flow_state(&key("key0"), &changed, &cipher);
        assert_eq!(reason(got), Some(CompleteRejectReason::StateUnreadable));
    }
    assert!(open_flow_state(&key("key0"), &stored, &cipher).is_ok());
}

#[test]
fn audb73_row_of_another_key_is_rejected_by_the_port_and_by_the_core() {
    let cipher = TableCipher::default();
    let out = begin(&Seq::new(), "raw-binding-value");
    let stored = seal_flow_state(&key("key0"), out.flow_state(), &cipher).unwrap();
    let got = open_flow_state(&key("key1"), &stored, &cipher);
    assert_eq!(
        reason(got),
        Some(CompleteRejectReason::DependencyUnavailable)
    );
    // 口が関連データを照らさなくても、中の鍵が違うので拒否する。
    cipher.ignores_context.store(true, Ordering::Relaxed);
    let got = open_flow_state(&key("key1"), &stored, &cipher);
    assert_eq!(reason(got), Some(CompleteRejectReason::StateUnreadable));
    assert!(open_flow_state(&key("key0"), &stored, &cipher).is_ok());
}

#[test]
fn audb73_content_of_another_shape_is_rejected() {
    // 陽性対照。
    assert!(open_fields(&good_fields()).is_ok());
    let changes: [(usize, &str); 12] = [
        (0, "2"),
        (0, ""),
        (1, "key1"),
        (2, "10001"),
        (2, "010000"),
        (2, "+10000"),
        (2, "x"),
        (3, ""),
        (5, ""),
        (6, "Login"),
        (7, ""),
        (9, ""),
    ];
    for (index, value) in changes {
        let mut fields = good_fields();
        fields[index] = value;
        assert_eq!(
            reason(open_fields(&fields)),
            Some(CompleteRejectReason::StateUnreadable),
            "field {index}"
        );
    }
    let mut short = good_fields();
    short.pop();
    let mut long = good_fields();
    long.push("");
    for fields in [short, long] {
        assert_eq!(
            reason(open_fields(&fields)),
            Some(CompleteRejectReason::StateUnreadable)
        );
    }
}

#[test]
fn audb73_decode_rejects_bad_lengths_and_rest() {
    assert_eq!(expose_fields::<2>("1:a2:bc"), Some(["a", "bc"]));
    for bad in [
        "",
        "1:a",
        "1:a2:bc ",
        "1:a3:bc",
        "01:a2:bc",
        "+1:a2:bc",
        "1a2:bc",
        "99999999999999999999999:a2:bc",
        // 長さが文字の途中を指す。
        "1:\u{3042}2:bc",
    ] {
        assert_eq!(expose_fields::<2>(bad), None, "{bad:?}");
    }
    // 長さは字数ではなくバイト数。区切りの字を含む値もそのまま戻る。
    let encoded = encode(&["\u{3042}:1", ""]);
    assert_eq!(encoded.expose(), "5:\u{3042}:10:");
    assert_eq!(
        expose_fields::<2>(encoded.expose()),
        Some(["\u{3042}:1", ""])
    );
}

#[test]
fn secr11_debug_of_sealed_types_is_fixed() {
    let sealed = SealedValue::new(text("sealed-body")).unwrap();
    assert!(SealedValue::new(text("")).is_none());
    for (shown, want) in [
        (format!("{sealed:?}"), "SealedValue(<redacted>)"),
        (
            format!("{:?}", StoredFlow::new(sealed.clone(), EXP)),
            "StoredFlow(<redacted>)",
        ),
        (
            format!("{:?}", SealContext::flow_state(&key("key0"))),
            "SealContext(<redacted>)",
        ),
    ] {
        assert_eq!(shown, want);
    }
}

#[test]
fn audb73_seal_failure_stores_nothing() {
    let (cipher, keys) = (TableCipher::default(), KeyMap::default());
    let store = MemoryFlowStateStore::default();
    let out = begin(&Seq::new(), "b-1");
    let conn = out.pinned().connection_id().clone();
    let secrets = FakeSecretProvider::new([(conn, text("test-only"))]);
    let verified = run(require_secrets_for_begin(&out, &secrets)).unwrap();
    cipher.fail_seal.store(true, Ordering::Relaxed);
    let error = run(store_flow_state(&verified, &keys, &cipher, &store)).unwrap_err();
    assert_eq!(error.reason(), BeginRejectReason::StateStoreUnavailable);
    let got = run(consume_flow_state(
        &presented(&out),
        1,
        &keys,
        &cipher,
        &store,
    ));
    assert_eq!(reason(got), Some(CompleteRejectReason::StateMissing));
}

/// 先頭の `n` 回だけ成功する乱数の代替。
struct FailsAfter(usize, AtomicUsize);

impl Rng for FailsAfter {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let call = self.1.fetch_add(1, Ordering::Relaxed);
        if call >= self.0 {
            return Err(RngError::Unavailable);
        }
        buf.fill(u8::try_from(call % 256).unwrap());
        Ok(())
    }
}

fn begin_with(
    rng: &dyn Rng,
    binding: &IssuedBrowserBinding,
    port: &MapPort,
    cipher: &TableCipher,
) -> Result<super::BeginOutcome, super::BeginError> {
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        binding.to_binding(),
    );
    pin_begin_flow(
        &req,
        &one(),
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        super::flow_ttl_tests::expiry_at(EXP),
        BeginPorts {
            rng,
            binding: port,
            digest: &super::pkce_tests::NullDigest,
            cipher,
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
}

#[test]
fn plg2_flow_id_comes_from_the_rng_and_its_failure_starts_nothing() {
    let binding = issue_browser_binding(&Seq::new()).unwrap();
    let (port, cipher) = (MapPort::new(), TableCipher::default());
    let rng = Seq::new();
    let first = begin_with(&rng, &binding, &port, &cipher).unwrap();
    let second = begin_with(&rng, &binding, &port, &cipher).unwrap();
    assert_ne!(first.flow_state().flow_id(), second.flow_state().flow_id());
    // state・`code_verifier`・`nonce` の後の 4 回目が処理 ID。
    let cipher = TableCipher::default();
    let rng = FailsAfter(3, AtomicUsize::new(0));
    let error = begin_with(&rng, &binding, &port, &cipher).unwrap_err();
    assert_eq!(error.reason(), BeginRejectReason::RandomUnavailable);
    assert!(cipher.rows.lock().unwrap().is_empty());
}

#[test]
fn plg2_issued_binding_verifies_the_value_carried_by_the_browser() {
    let issued = issue_browser_binding(&Seq::new()).unwrap();
    let (port, cipher) = (MapPort::new(), TableCipher::default());
    let out = begin_with(&Seq::new(), &issued, &port, &cipher).unwrap();
    let cookie = text(issued.expose());
    let presented = super::BrowserBinding::new(cookie);
    assert!(
        verify_browser_binding(
            super::pkce_tests::restored(out.flow_state()),
            Some(&presented),
            &port
        )
        .is_ok()
    );
    let other = super::BrowserBinding::new(text("other"));
    assert!(
        verify_browser_binding(
            super::pkce_tests::restored(out.flow_state()),
            Some(&other),
            &port
        )
        .is_err()
    );
}

// AUDB-73: 暗号文の中の目的の綴りは固定する（変えると途中の流れが読めなくなる）。
#[test]
fn audb73_purpose_labels_are_fixed() {
    for (purpose, label) in [
        (FlowPurpose::Login, "login"),
        (FlowPurpose::Link, "link"),
        (FlowPurpose::StepUp, "step_up"),
    ] {
        assert_eq!(super::flow_seal::purpose_label(purpose), label);
        assert_eq!(super::flow_seal::purpose_of(label), Some(purpose));
    }
}
