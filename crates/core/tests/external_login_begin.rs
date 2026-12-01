//! 外部ログインの開始の入口の試験（TASK-729 1/10）。根拠: PLG-1・PLG-32。
//! 代替の登録簿は試験ファイルの中だけに置く（DPOL-28〜32）。

use fandhe_auth_core::external_login::{
    BeginRejectReason, BeginRequest, ConnectionId, ConnectionLookup, PluginId,
    RegisteredConnection, begin_external_login,
};
use std::collections::HashMap;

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
    let out = begin_external_login(&BeginRequest::new(cid("corp-idp")), &reg).unwrap();
    assert_eq!(out.pinned().connection_id().as_str(), "corp-idp");
    assert_eq!(out.pinned().plugin_id().as_str(), "plugin-a");
}

#[test]
fn plg_1_unregistered_connection_is_rejected() {
    let reg = Exact::with("corp-idp", "plugin-a");
    let err = begin_external_login(&BeginRequest::new(cid("other")), &reg).unwrap_err();
    assert_eq!(err.reason(), BeginRejectReason::ConnectionUnknown);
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
        assert!(
            begin_external_login(&BeginRequest::new(cid(id)), &reg).is_err(),
            "{id}"
        );
    }
}

#[test]
fn plg_1_loose_lookup_result_is_rejected_by_exact_match_check() {
    let loose = CaseInsensitive(conn("corp-idp", "plugin-a"));
    let err = begin_external_login(&BeginRequest::new(cid("CORP-IDP")), &loose).unwrap_err();
    assert_eq!(err.reason(), BeginRejectReason::LookupMismatch);
    let other = AlwaysOther(conn("corp-idp", "plugin-a"));
    assert!(begin_external_login(&BeginRequest::new(cid("x")), &other).is_err());
}

#[test]
fn plg_32_rejections_look_the_same_and_do_not_echo_the_requested_id() {
    let unknown = begin_external_login(
        &BeginRequest::new(cid("secret-probe-id")),
        &Exact::with("corp-idp", "p"),
    )
    .unwrap_err();
    let mismatch = begin_external_login(
        &BeginRequest::new(cid("secret-probe-id")),
        &AlwaysOther(conn("corp-idp", "p")),
    )
    .unwrap_err();
    assert_eq!(unknown.reason(), BeginRejectReason::ConnectionUnknown);
    assert_eq!(mismatch.reason(), BeginRejectReason::LookupMismatch);
    assert_ne!(unknown.reason(), mismatch.reason());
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
        .filter(|i| {
            begin_external_login(&BeginRequest::new(cid(&format!("unreg-{i}"))), &reg).is_ok()
        })
        .count();
    assert_eq!(accepted, 0);
}

#[test]
fn identifiers_reject_empty_string() {
    assert!(ConnectionId::new("").is_err());
    assert!(PluginId::new("").is_err());
}
