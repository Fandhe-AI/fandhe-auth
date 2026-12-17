//! 外部ログインの開始の入口の試験（TASK-729 1/10）。根拠: PLG-1・PLG-32 の考え方（THRT-25）。
//! 入口が `pub(crate)` になったため crate の中の単体試験にした（期限の公開まで。期待は変えていない）。
//! 代替の登録簿は試験ファイルの中だけに置く（DPOL-28〜32）。

use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding,
    ConnectionId, ConnectionLookup, FlowId, FlowPurpose, PluginId, RegisteredConnection,
    begin_external_login,
};
use fandhe_auth_secret::SecretString;
use std::collections::HashMap;

// SECR-23: 結び付けの値は実行時に組み立てる（固定値をコミットしない）。
fn request(id: &str) -> BeginRequest {
    let value: String = ["binding", "for", "begin", "test"].join("-");
    BeginRequest::new(
        ConnectionId::new(id).unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(value)),
    )
}

fn begin(req: &BeginRequest, reg: &impl ConnectionLookup) -> Result<BeginOutcome, BeginError> {
    begin_external_login(
        req,
        reg,
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(1_000),
        BeginPorts {
            rng: &super::state_tests::Seq::new(),

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
}

fn cid(s: &str) -> ConnectionId {
    ConnectionId::new(s).unwrap()
}

fn conn(c: &str, p: &str) -> RegisteredConnection {
    RegisteredConnection::new(cid(c), PluginId::new(p).unwrap())
}

/// 完全一致のマップ。
struct Exact(HashMap<String, RegisteredConnection>);

impl Exact {
    fn with(c: &str, p: &str) -> Self {
        Self(HashMap::from([(c.to_string(), conn(c, p))]))
    }
}

impl ConnectionLookup for Exact {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        self.0.get(id.as_str()).cloned()
    }
}

/// 緩い代替: 大小文字を区別せず引き、登録の値をそのまま返す。
struct CaseInsensitive(RegisteredConnection);

impl ConnectionLookup for CaseInsensitive {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        id.as_str()
            .eq_ignore_ascii_case(self.0.connection_id().as_str())
            .then(|| self.0.clone())
    }
}

/// 緩い代替: 何を聞かれても同じ接続を返す。
struct AlwaysOther(RegisteredConnection);

impl ConnectionLookup for AlwaysOther {
    fn lookup(&self, _: &ConnectionId) -> Option<RegisteredConnection> {
        Some(self.0.clone())
    }
}

#[test]
fn plg_1_registered_connection_can_begin_and_is_pinned_from_registry() {
    let reg = Exact::with("corp-idp", "plugin-a");
    let out = begin(&request("corp-idp"), &reg).unwrap();
    assert_eq!(out.pinned().connection_id().as_str(), "corp-idp");
    assert_eq!(out.pinned().plugin_id().as_str(), "plugin-a");
}

#[test]
fn plg_1_unregistered_connection_is_rejected() {
    let reg = Exact::with("corp-idp", "plugin-a");
    assert!(begin(&request("other"), &reg).is_err());
}

#[test]
fn plg_1_lookalike_ids_are_rejected() {
    let reg = Exact::with("corp-idp", "plugin-a");
    for id in [
        "CORP-IDP",
        " corp-idp",
        "corp-idp ",
        "corp",
        "idp",
        "corp-idp-2",
        "ｃｏｒｐ-idp",
        "corp-ldp",
    ] {
        assert!(begin(&request(id), &reg).is_err(), "{id}");
    }
}

#[test]
fn plg_1_loose_lookup_result_is_rejected_by_exact_match_check() {
    let loose = CaseInsensitive(conn("corp-idp", "plugin-a"));
    assert!(begin(&request("CORP-IDP"), &loose).is_err());
    let other = AlwaysOther(conn("corp-idp", "plugin-a"));
    assert!(begin(&request("x"), &other).is_err());
}

// 試験名の `plg_32` は PLG-32 の考え方（THRT-25）に沿うことを指す。理由の区別は external_login.rs の中の試験で確かめる。
#[test]
fn plg_32_rejections_look_the_same_and_do_not_echo_the_requested_id() {
    let unknown = begin(&request("secret-probe-id"), &Exact::with("corp-idp", "p")).unwrap_err();
    let mismatch = begin(
        &request("secret-probe-id"),
        &AlwaysOther(conn("corp-idp", "p")),
    )
    .unwrap_err();
    assert_eq!(unknown.to_string(), mismatch.to_string());
    assert_eq!(format!("{unknown:?}"), format!("{mismatch:?}"));
    for e in [&unknown, &mismatch] {
        assert!(!e.to_string().contains("secret-probe-id"));
        assert!(!format!("{e:?}").contains("secret-probe-id"));
    }
}

#[test]
fn plg_1_many_unregistered_ids_are_never_accepted() {
    // 100 は PoC のパラメータで、要件の値ではない。
    let reg = Exact::with("corp-idp", "p");
    let accepted = (0..100)
        .filter(|i| begin(&request(&format!("unreg-{i}")), &reg).is_ok())
        .count();
    assert_eq!(accepted, 0);
}

#[test]
fn identifiers_reject_empty_string() {
    assert!(ConnectionId::new("").is_err());
    assert!(PluginId::new("").is_err());
}

// IDLK-5・PLG-2: 本人への結び付けができるまで（TASK-752）、連結・step-up の開始は拒否する。外向きの形は他の拒否と同じ。
#[test]
fn idlk_5_link_and_step_up_purposes_are_rejected_with_the_same_outward_shape() {
    let reg = Exact::with("corp-idp", "plugin-a");
    let unknown = begin(&request("other"), &reg).unwrap_err();
    for purpose in [FlowPurpose::Link, FlowPurpose::StepUp] {
        let req = BeginRequest::new(
            ConnectionId::new("corp-idp").unwrap(),
            purpose,
            BrowserBinding::new(SecretString::new(
                ["binding", "for", "purpose", "test"].join("-"),
            )),
        );
        let err = begin(&req, &reg).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::PurposeNotSupported);
        assert_eq!(err.to_string(), unknown.to_string());
        assert_eq!(format!("{err:?}"), format!("{unknown:?}"));
    }
    // 陽性対照: 同じ接続・同じ入力でログインなら成立する。
    assert!(begin(&request("corp-idp"), &reg).is_ok());
}
