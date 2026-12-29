//! 検査済みの接続の登録の口の試験（`PLG-42`）。値は試験専用の合成で、要件の値ではない。

use super::connection_check::{ConnectionConfigError, ConnectionConfigErrorKind};
use super::connection_registry::{ConnectionLoadError, ConnectionRegistry};
use super::connection_validate::{ConnectionConfig, MethodConfig, validate_connection};
use super::connection_validate_tests::{oauth, oidc, plugins};
use super::method_check::CheckId;
use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding,
    ConnectionId, ConnectionLookup, FlowId, FlowPurpose, begin_external_login,
};
use fandhe_auth_secret::SecretString;

const OWN: &[&str] = &["https://auth.example"];

fn cid(value: &str) -> ConnectionId {
    ConnectionId::new(value).unwrap()
}

fn register(registry: &mut ConnectionRegistry, conn: &str) -> Result<(), ConnectionConfigError> {
    registry.register_for_test(validate_connection(oidc(conn), &plugins(), OWN).unwrap())
}

fn begin(registry: &ConnectionRegistry, conn: &str) -> Result<BeginOutcome, BeginError> {
    // SECR-23: 結び付けの値は実行時に組み立てる。
    let value: String = ["binding", "for", "registry", "test"].join("-");
    let request = BeginRequest::new(
        cid(conn),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(value)),
    );
    begin_external_login(
        &request,
        registry,
        &plugins(),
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

#[test]
fn plg42_valid_connection_is_registered_and_looked_up_exactly() {
    let mut registry = ConnectionRegistry::new();
    register(&mut registry, "corp-idp").unwrap();
    let found = registry.lookup(&cid("corp-idp")).unwrap();
    assert_eq!(found.plugin_id().as_str(), "p-oidc");
    assert!(registry.lookup(&cid("CORP-IDP")).is_none());
}

#[test]
fn plg42_duplicate_connection_id_changes_nothing() {
    let mut registry = ConnectionRegistry::new();
    register(&mut registry, "corp-idp").unwrap();
    assert_eq!(
        register(&mut registry, "corp-idp"),
        Err(ConnectionConfigError {
            item: CheckId::ConnectionId,
            kind: ConnectionConfigErrorKind::Duplicate,
        })
    );
    assert_eq!(registry.len(), 1);
    let found = registry.lookup(&cid("corp-idp")).unwrap();
    assert_eq!(found.plugin_id().as_str(), "p-oidc");
}

#[test]
fn plg42_rejected_connection_does_not_change_the_registered_set() {
    let mut registry = ConnectionRegistry::new();
    register(&mut registry, "corp-idp").unwrap();
    // 検査を通らない接続は `ValidConnection` にならず、登録の口へ渡せない。
    let error = validate_connection(oidc("other"), &plugins(), &[]).unwrap_err();
    assert_eq!(
        error,
        ConnectionConfigError {
            item: CheckId::SelfIssuerCollision,
            kind: ConnectionConfigErrorKind::Unset,
        }
    );
    assert_eq!(registry.len(), 1);
    assert!(registry.lookup(&cid("other")).is_none());
}

#[test]
fn plg42_only_registered_connections_can_begin() {
    let mut registry = ConnectionRegistry::new();
    register(&mut registry, "corp-idp").unwrap();
    let outcome = begin(&registry, "corp-idp").unwrap();
    assert_eq!(outcome.pinned().plugin_id().as_str(), "p-oidc");
    let error = begin(&registry, "other").unwrap_err();
    assert_eq!(error.reason(), BeginRejectReason::ConnectionUnknown);
}

/// 戻り先だけを差し替える。
fn at(mut config: ConnectionConfig, redirect: &str) -> ConnectionConfig {
    let value = Some(redirect.to_owned());
    match &mut config.method {
        MethodConfig::Oidc { config, .. } => config.redirect_uri = value,
        MethodConfig::OAuth { config, .. } => config.redirect_uri = value,
        MethodConfig::Saml(_) => unreachable!("SAML has no redirect URI"),
    }
    config
}

fn load(configs: Vec<ConnectionConfig>) -> Result<ConnectionRegistry, ConnectionLoadError> {
    ConnectionRegistry::load(configs, &plugins(), OWN)
}

fn at_index(index: usize, error: ConnectionConfigError) -> ConnectionLoadError {
    ConnectionLoadError { index, error }
}

fn duplicate_redirect() -> ConnectionConfigError {
    ConnectionConfigError {
        item: CheckId::RedirectUri,
        kind: ConnectionConfigErrorKind::Duplicate,
    }
}

const FIRST: &str = "https://rp.example/callback/first";
const SECOND: &str = "https://rp.example/callback/second";

// PLG-42: 戻り先の重複は、方式をまたぎ、そろえた形で比べて拒否する（#8201）。
#[test]
fn plg42_shared_redirect_uri_is_rejected_across_methods() {
    let same = [
        FIRST,
        "https://RP.EXAMPLE/callback/first",
        "https://rp.example:443/callback/first",
        "https://rp.example:0443/callback/first",
        "https://rp.example/callback/first/",
        "https://rp.example/x/../callback/first",
        "https://rp.example/callback/./first",
        "https://rp.example/x/%2e%2e/callback/first",
        "https://rp.example/x/%2E%2E/callback/first",
        "https://rp.example/callback/%2e/first",
        "https://rp.example/x/.%2e/callback/first",
        "https://rp.example/../callback/first",
        "https://rp.example/callback/first/.",
        "https://rp.example/callback/first/x/..",
        "https://rp.example/callback/%66irst",
        "https://rp.example/%63allback/first",
    ];
    for spelled in same {
        for (a, b) in [
            (oidc("a"), oauth("b")),
            (oauth("a"), oidc("b")),
            (oidc("a"), oidc("b")),
            (oauth("a"), oauth("b")),
        ] {
            let got = load(vec![at(a, FIRST), at(b, spelled)]);
            let expected = at_index(1, duplicate_redirect());
            assert_eq!(got.err(), Some(expected), "{spelled}");
        }
    }
    // 経路にそのまま書ける文字は、生の形と符号化した形が同じになる。
    for c in ":@!$&'()*+,;=1-_~".chars() {
        let raw = format!("https://rp.example/callback/a{c}b");
        let encoded = format!("https://rp.example/callback/a%{:02x}b", u32::from(c));
        let got = load(vec![at(oidc("a"), &raw), at(oauth("b"), &encoded)]);
        assert_eq!(got.err(), Some(at_index(1, duplicate_redirect())), "{c}");
    }
    // 復号しない符号化は、16 進の大文字小文字だけがそろう。二重の符号化とは別の値のまま。
    for kept in ["%2F", "%20", "%3F", "%23", "%00", "%C3%A9"] {
        let stored = format!("https://rp.example/callback/a{kept}b");
        for (other, rejected) in [
            (kept.to_ascii_lowercase(), true),
            (kept.replace('%', "%25"), false),
        ] {
            let other = format!("https://rp.example/callback/a{other}b");
            let got = load(vec![at(oidc("a"), &stored), at(oauth("b"), &other)]);
            assert_eq!(got.is_err(), rejected, "{other}");
        }
    }
    let slash = "https://rp.example/callback%2Ffirst";
    for (stored, spelled, rejected) in [
        (slash, "https://rp.example/callback%2ffirst", true),
        (slash, FIRST, false),
        (FIRST, "https://rp.example/callback/%2566irst", false),
        (
            "https://rp.example/callback/%41",
            "https://rp.example/callback/%2541",
            false,
        ),
    ] {
        let got = load(vec![at(oidc("a"), stored), at(oauth("b"), spelled)]);
        assert_eq!(got.is_err(), rejected, "{spelled}");
    }
}

// PLG-42: 違う経路は通る。そろえない違い（限界）も、ここで今の形を固定する。
#[test]
fn plg42_distinct_redirect_uris_are_accepted() {
    for distinct in [
        SECOND,
        "https://rp.example/callback/first/x",
        "https://rp.example/callback/first/..x",
        "https://rp.example/callback/...",
        "https://rp.example:8443/callback/first",
        "https://other.example/callback/first",
        // そろえない違い。
        "https://rp.example/callback//first",
        "https://rp.example/callback/First",
        "https://rp.example/callback/first;x",
        "https://rp.example/callback/%2566irst",
    ] {
        let got = load(vec![at(oidc("a"), FIRST), at(oauth("b"), distinct)]);
        assert_eq!(got.map(|r| r.len()).ok(), Some(2), "{distinct}");
    }
}

// PLG-42: 登録する値は変えない。
#[test]
fn plg42_the_registered_redirect_uri_is_not_rewritten() {
    let spelled = "https://RP.example:443/x/../callback/%66irst/";
    let registry = load(vec![at(oidc("a"), spelled)]).unwrap();
    let kept = registry.connection(&cid("a")).expect("loaded");
    let MethodConfig::Oidc { config, .. } = kept.method_config() else {
        panic!("method changed");
    };
    assert_eq!(config.redirect_uri.as_deref(), Some(spelled));
}

// PLG-42: 1 件でも落ちれば全体を拒否する。重複の接続 ID も同じ。
#[test]
fn plg42_one_rejected_connection_rejects_the_whole_load() {
    let good = || at(oidc("a"), FIRST);
    assert_eq!(load(vec![good()]).map(|r| r.len()).ok(), Some(1));
    assert_eq!(load(Vec::new()).map(|r| r.len()).ok(), Some(0));
    let mut bad = at(oauth("b"), SECOND);
    bad.plugin_id = super::PluginId::new("unknown").unwrap();
    let rejected = load(vec![good(), bad]).err().expect("rejected");
    assert_eq!(rejected.index, 1);
    assert_eq!(rejected.error.item, CheckId::PluginId);
    let again = load(vec![good(), at(oidc("a"), SECOND)]).err();
    assert_eq!(again, Some(at_index(1, duplicate_id())));
}

fn duplicate_id() -> ConnectionConfigError {
    ConnectionConfigError {
        item: CheckId::ConnectionId,
        kind: ConnectionConfigErrorKind::Duplicate,
    }
}

/// OAuth 2.0 の名前空間を変える。
fn renamed(mut config: ConnectionConfig) -> ConnectionConfig {
    if let MethodConfig::OAuth { config, .. } = &mut config.method {
        config.identity_namespace = Some("another".to_owned());
    }
    config
}

fn changed_namespace() -> ConnectionConfigError {
    ConnectionConfigError {
        item: CheckId::IdentityNamespace,
        kind: ConnectionConfigErrorKind::Changed,
    }
}

/// OIDC の `issuer` を変える。
fn reissued(mut config: ConnectionConfig) -> ConnectionConfig {
    if let MethodConfig::Oidc { config, .. } = &mut config.method {
        config.issuer = Some("https://other.example".to_owned());
    }
    config
}

/// 接続 ID・戻り先・名前（`issuer` か名前空間）。変わっていないことを見る。
fn snapshot(registry: &ConnectionRegistry) -> Vec<(String, Option<String>, Option<String>)> {
    ["a", "b"]
        .iter()
        .filter_map(|id| registry.connection(&cid(id)))
        .map(|c| {
            let (redirect, name) = match c.method_config() {
                MethodConfig::Oidc { config, .. } => (&config.redirect_uri, config.issuer.clone()),
                MethodConfig::OAuth { config, .. } => {
                    (&config.redirect_uri, config.identity_namespace.clone())
                }
                MethodConfig::Saml(_) => panic!("no SAML connection here"),
            };
            (
                c.connection_id().as_str().to_owned(),
                redirect.clone(),
                name,
            )
        })
        .collect()
}

// IDLK-1: 読み直しは前の登録簿の同じ接続 ID からの `issuer`・方式・名前空間の変更を拒否し、前の登録簿は変わらない。
#[test]
fn idlk1_load_next_rejects_a_changed_identity_and_keeps_the_previous_registry() {
    let previous = load(vec![at(oidc("a"), FIRST), at(oauth("b"), SECOND)]).unwrap();
    let before = snapshot(&previous);
    let next = |configs| previous.load_next(configs, &plugins(), OWN);
    let cases = [
        (
            vec![at(oidc("a"), FIRST), renamed(at(oauth("b"), SECOND))],
            at_index(1, changed_namespace()),
        ),
        (
            vec![reissued(at(oidc("a"), FIRST)), at(oauth("b"), SECOND)],
            at_index(
                0,
                ConnectionConfigError {
                    item: CheckId::Issuer,
                    kind: ConnectionConfigErrorKind::Changed,
                },
            ),
        ),
        (
            vec![at(oauth("a"), FIRST)],
            at_index(
                0,
                ConnectionConfigError {
                    item: CheckId::DescriptorMethodConsistency,
                    kind: ConnectionConfigErrorKind::Changed,
                },
            ),
        ),
        (
            vec![at(oidc("a"), FIRST), at(oidc("a"), SECOND)],
            at_index(1, duplicate_id()),
        ),
    ];
    for (configs, expected) in cases {
        assert_eq!(next(configs).err(), Some(expected));
        assert_eq!(previous.len(), 2);
        assert_eq!(snapshot(&previous), before);
    }
    // 限界: 前の登録簿が無ければ、変更は見つからない。
    assert!(load(vec![renamed(at(oauth("b"), SECOND))]).is_ok());
}

// PLG-42: 戻り先の入れ替え・接続の追加と削除は通る。渡さなかった接続は次の登録簿に載らない。
#[test]
fn plg42_load_next_accepts_swapped_redirects_and_added_or_removed_connections() {
    let previous = load(vec![at(oidc("a"), FIRST), at(oauth("b"), SECOND)]).unwrap();
    let next = |configs| previous.load_next(configs, &plugins(), OWN);
    let got = next(vec![at(oidc("a"), SECOND), at(oauth("b"), FIRST)]);
    assert_eq!(got.map(|r| r.len()).ok(), Some(2));
    let added = next(vec![at(oidc("c"), FIRST)]).unwrap();
    assert_eq!(added.len(), 1);
    assert!(added.connection(&cid("a")).is_none());
}

// PLG-42・IDLK-1: 1 件の確認の口も、変更と戻り先の重複を見る。登録簿は変えない。
#[test]
fn plg42_validate_checks_change_and_redirect_without_changing_the_registry() {
    let registry = load(vec![at(oidc("a"), FIRST), at(oauth("b"), SECOND)]).unwrap();
    let got = |config| registry.validate(config, &plugins(), OWN);
    assert_eq!(got(at(oidc("a"), FIRST)), Ok(()));
    assert_eq!(
        got(at(oidc("c"), "https://rp.example/callback/third")),
        Ok(())
    );
    assert_eq!(got(at(oidc("a"), SECOND)), Err(duplicate_redirect()));
    assert_eq!(got(at(oidc("c"), FIRST)), Err(duplicate_redirect()));
    assert_eq!(
        got(renamed(at(oauth("b"), SECOND))),
        Err(changed_namespace())
    );
    assert_eq!(registry.len(), 2);
}

// SECR-23: 拒否の表示は、項目と種類だけを持つ。
#[test]
fn secr23_registry_errors_hold_no_value() {
    let errors = [
        load(vec![
            at(oidc("zzmark-a"), FIRST),
            at(oauth("zzmark-b"), FIRST),
        ])
        .err(),
        load(vec![
            at(oidc("zzmark-a"), FIRST),
            at(oidc("zzmark-a"), SECOND),
        ])
        .err(),
    ];
    for error in errors {
        let text = format!("{:?}", error.expect("rejected"));
        for value in ["zzmark", "rp.example", "callback"] {
            assert!(!text.contains(value), "{text}");
        }
    }
}
