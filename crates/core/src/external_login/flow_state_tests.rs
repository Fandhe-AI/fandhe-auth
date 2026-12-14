//! 外部ログインの進行中の状態 `FlowState` の試験（TASK-729 2/10）。
//! 根拠: PLG-1（接続は開始時に登録簿から固定）・PLG-2（目的・処理 ID・期限を持つ。型の範囲だけ）・
//! SECR-11・SECR-13（結び付けの値を出力に出さない）。
//! 4 種類の拒否（別のブラウザ・処理・接続・目的）の試験は `completion_negative_tests` に置く。
//! 代替の登録簿は試験ファイルの中だけに置く（DPOL-28〜32）。
//! 入口が `pub(crate)` になったため crate の中の単体試験にした（期限の公開まで）。

use super::{
    BeginPorts, BeginRequest, BrowserBinding, ConnectionId, ConnectionLookup, FlowId, FlowPurpose,
    PluginId, RegisteredConnection, begin_external_login,
};
use fandhe_auth_secret::SecretString;

fn plugins() -> crate::plugin_registry::PluginRegistry {
    super::plugin_check_tests::registry_of(&["plugin-a"])
}

fn seq() -> super::state_tests::Seq {
    super::state_tests::Seq::new()
}

/// 完全一致で 1 件だけ返す登録簿。
struct One(RegisteredConnection);

impl ConnectionLookup for One {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        (self.0.connection_id().as_str() == id.as_str()).then(|| self.0.clone())
    }
}

/// 緩い代替: 何を聞かれても同じ接続を返す。
struct AlwaysOther(RegisteredConnection);

impl ConnectionLookup for AlwaysOther {
    fn lookup(&self, _: &ConnectionId) -> Option<RegisteredConnection> {
        Some(self.0.clone())
    }
}

fn registered() -> RegisteredConnection {
    RegisteredConnection::new(
        ConnectionId::new("corp-idp").unwrap(),
        PluginId::new("plugin-a").unwrap(),
    )
}

// SECR-23: 結び付けの値は実行時に組み立てる（固定値をコミットしない）。
fn runtime_binding_value() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    (0..24)
        .map(|k| ALPHABET[(k * 17 + k * k * 3 + 5) % ALPHABET.len()] as char)
        .collect()
}

fn request(id: &str, purpose: FlowPurpose, value: &str) -> BeginRequest {
    BeginRequest::new(
        ConnectionId::new(id).unwrap(),
        purpose,
        BrowserBinding::new(SecretString::new(value)),
    )
}

#[test]
fn plg_1_flow_state_pins_connection_and_plugin_from_registry() {
    let reg = One(registered());
    let req = request("corp-idp", FlowPurpose::Login, &runtime_binding_value());
    let out = begin_external_login(
        &req,
        &reg,
        &plugins(),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(42),
        BeginPorts {
            rng: &seq(),

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap();
    let state = out.flow_state();
    assert_eq!(state.connection_id().as_str(), "corp-idp");
    assert_eq!(state.plugin_id().as_str(), "plugin-a");
    assert_eq!(out.pinned().connection_id().as_str(), "corp-idp");
}

#[test]
fn plg_1_loose_registry_never_yields_a_flow_state() {
    let loose = AlwaysOther(registered());
    let req = request("other", FlowPurpose::Login, &runtime_binding_value());
    assert!(
        begin_external_login(
            &req,
            &loose,
            &plugins(),
            FlowId::new("f").unwrap(),
            super::flow_ttl_tests::expiry_at(1),
            BeginPorts {
                rng: &seq(),

                binding: &super::binding_tests::MapPort::new(),

                digest: &super::pkce_tests::NullDigest,
                verifier_cipher: &super::pkce_tests::MapCipher::new(),
                nonce: &super::nonce_tests::MapNoncePort::new(),
            },
        )
        .is_err()
    );
}

#[test]
fn plg_2_flow_state_carries_purpose_flow_id_and_expiry() {
    let reg = One(registered());
    // Link・StepUp は本人への結び付けができるまで開始できない（IDLK-5・TASK-752）。通るのは Login だけ。
    for purpose in [FlowPurpose::Link, FlowPurpose::StepUp] {
        let req = request("corp-idp", purpose, &runtime_binding_value());
        assert_eq!(req.purpose(), purpose);
        let rejected = begin_external_login(
            &req,
            &reg,
            &plugins(),
            FlowId::new("flow-xyz").unwrap(),
            super::flow_ttl_tests::expiry_at(123_456),
            BeginPorts {
                rng: &seq(),

                binding: &super::binding_tests::MapPort::new(),

                digest: &super::pkce_tests::NullDigest,
                verifier_cipher: &super::pkce_tests::MapCipher::new(),
                nonce: &super::nonce_tests::MapNoncePort::new(),
            },
        );
        assert!(rejected.is_err());
    }
    let req = request("corp-idp", FlowPurpose::Login, &runtime_binding_value());
    assert_eq!(req.purpose(), FlowPurpose::Login);
    let out = begin_external_login(
        &req,
        &reg,
        &plugins(),
        FlowId::new("flow-xyz").unwrap(),
        super::flow_ttl_tests::expiry_at(123_456),
        BeginPorts {
            rng: &seq(),

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap();
    let state = out.into_flow_state();
    assert_eq!(state.purpose(), FlowPurpose::Login);
    assert_eq!(state.flow_id().as_str(), "flow-xyz");
    assert_eq!(state.expires_at_ms(), 123_456);
}

#[test]
fn flow_id_rejects_empty_string() {
    assert!(FlowId::new("").is_err());
}

/// 値そのものと、16 進・base64 の形が出力に含まれないこと（SECR-11・SECR-13）。
fn assert_not_leaked(output: &str, value: &str) {
    assert!(!output.contains(value), "raw value leaked");
    let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
    assert!(!output.contains(&hex), "hex form leaked");
    assert!(
        !output.contains(&base64(value.as_bytes())),
        "base64 form leaked"
    );
    // 一部（先頭 8 文字・末尾 8 文字）も出さない。
    assert!(!output.contains(&value[..8]), "prefix leaked");
    assert!(!output.contains(&value[value.len() - 8..]), "suffix leaked");
}

// 依存を足さないための最小の base64（標準の文字表・パディングあり）。
fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn secr_11_binding_value_is_not_in_any_debug_output() {
    let value = runtime_binding_value();
    let binding = BrowserBinding::new(SecretString::new(value.clone()));
    let req = request("corp-idp", FlowPurpose::Login, &value);
    let out = begin_external_login(
        &req,
        &One(registered()),
        &plugins(),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(1),
        BeginPorts {
            rng: &seq(),

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap();
    let state = out.flow_state().clone();
    assert_eq!(format!("{binding:?}"), "BrowserBinding(<redacted>)");
    assert_eq!(format!("{binding:#?}"), "BrowserBinding(<redacted>)");
    assert_not_leaked(&format!("{binding:?}"), &value);
    assert_not_leaked(&format!("{req:?}"), &value);
    assert_not_leaked(&format!("{req:#?}"), &value);
    assert_not_leaked(&format!("{state:?}"), &value);
    assert_not_leaked(&format!("{state:#?}"), &value);
    assert_not_leaked(&format!("{out:?}"), &value);
    assert_not_leaked(&format!("{out:#?}"), &value);
}

#[test]
fn secr_13_binding_value_is_not_in_rejection_output() {
    let value = runtime_binding_value();
    let req = request("secret-probe-id", FlowPurpose::Login, &value);
    let err = begin_external_login(
        &req,
        &AlwaysOther(registered()),
        &plugins(),
        FlowId::new("f").unwrap(),
        super::flow_ttl_tests::expiry_at(1),
        BeginPorts {
            rng: &seq(),

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap_err();
    assert_not_leaked(&err.to_string(), &value);
    assert_not_leaked(&format!("{err:?}"), &value);
}

#[test]
fn secr_13_derived_debug_on_a_wrapper_does_not_leak_binding() {
    #[derive(Debug)]
    #[allow(dead_code, reason = "only formatted by the test")]
    struct Holder {
        binding: BrowserBinding,
    }
    let value = runtime_binding_value();
    let holder = Holder {
        binding: BrowserBinding::new(SecretString::new(value.clone())),
    };
    assert_not_leaked(&format!("{holder:?}"), &value);
    assert_not_leaked(&format!("{holder:#?}"), &value);
}
