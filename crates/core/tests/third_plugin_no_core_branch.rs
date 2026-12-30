//! 3 種類目を足しても本体に分岐が要らないことの試験（`PLG-25`・`PLG-23`・`PLG-24`、`TASK-738`）。
//!
//! 既存の 2 種類と 3 種類目を同じ経路（接続 ID → 登録簿の引き → 記述子）に通し、
//! 本体の扱いが Plugin の識別子で変わらないことを公開 API だけで確かめる。
//! 範囲外: 開始から完了までの流れ（#5391・`TASK-714`）、契約テスト（`PLG-36`）、恒常の走査（#5428）、
//! 未登録 Plugin の開始の拒否（#6273）。〔モック〕の合格を確定の根拠にしない（ACPT-7）。

mod support;

use std::collections::BTreeSet;

use fandhe_auth_core::external_login::{
    ClientSecretMethod, ConnectionConfig, ConnectionId, ConnectionRegistry, OAuthConnectionConfig,
    OidcConnectionConfig, PluginId,
};
use fandhe_auth_core::outbound_http::OutboundAllowlist;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry,
};
use support::MockThirdPlugin;

fn descriptor(id: &str, method: ExternalAuthMethod) -> PluginDescriptor {
    PluginDescriptor::new_with_subject_source(
        PluginId::new(id).unwrap(),
        method,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
        source_for(method),
    )
}

fn source_for(method: ExternalAuthMethod) -> fandhe_auth_core::plugin_registry::SubjectSource {
    match method {
        ExternalAuthMethod::OAuth => {
            fandhe_auth_core::plugin_registry::SubjectSource::OauthStableId
        }
        _ => fandhe_auth_core::plugin_registry::SubjectSource::OidcSub,
    }
}

fn first() -> PluginDescriptor {
    descriptor("mock-first", ExternalAuthMethod::Oidc)
}

fn second() -> PluginDescriptor {
    descriptor("mock-second", ExternalAuthMethod::OAuth)
}

const IDP: &str = "https://idp.example";

/// 方式に合う、本番の検査を通る接続の設定。
fn connection(conn: &str, plugin: &str, method: ExternalAuthMethod) -> ConnectionConfig {
    let id = ConnectionId::new(conn).unwrap();
    let paths = [
        ".well-known/openid-configuration",
        "authorize",
        "jwks",
        "token",
        "userinfo",
    ];
    let urls = paths.map(|path| format!("{IDP}/{path}"));
    let allowlist = OutboundAllowlist::new(id.clone(), urls).unwrap();
    let plugin = PluginId::new(plugin).unwrap();
    let redirect = format!("https://rp.example/callback/{conn}");
    let challenge = vec!["S256".to_owned()];
    if method == ExternalAuthMethod::OAuth {
        let config = OAuthConnectionConfig::new()
            .with_client_id("example-client")
            .with_authorization_endpoint(format!("{IDP}/authorize"))
            .with_token_endpoint(format!("{IDP}/token"))
            .with_userinfo_endpoint(format!("{IDP}/userinfo"))
            .with_code_challenge_methods(challenge)
            .with_subject_source(source_for(method))
            .with_client_secret_method(ClientSecretMethod::ClientSecretPost)
            .with_redirect_uri(redirect)
            .with_identity_namespace(conn)
            .with_allowed_scopes(vec!["profile".to_owned()]);
        ConnectionConfig::oauth(id, plugin, config, allowlist)
    } else {
        let config = OidcConnectionConfig::new()
            .with_issuer(IDP)
            .with_client_id("example-client")
            .with_id_token_signing_alg("ES256")
            .with_jwks_uri(format!("{IDP}/jwks"))
            .with_token_endpoint(format!("{IDP}/token"))
            .with_code_challenge_methods(challenge)
            .with_client_secret_method(ClientSecretMethod::ClientSecretBasic)
            .with_authorization_endpoint(format!("{IDP}/authorize"))
            .with_redirect_uri(redirect)
            .with_allowed_scopes(vec!["openid".to_owned()]);
        ConnectionConfig::oidc(id, plugin, config, allowlist)
    }
}

/// 4 件の接続を載せた本体の登録簿。`third` は 3 種類目の方式。載せる時点では 4 つの Plugin を全て登録しておく。
fn connections(third: ExternalAuthMethod) -> ConnectionRegistry {
    let mut all = PluginRegistry::new();
    let fourth = descriptor("mock-fourth", ExternalAuthMethod::Oidc);
    for d in [
        first(),
        second(),
        MockThirdPlugin::new(third).descriptor(),
        fourth,
    ] {
        all.register(d).unwrap();
    }
    let configs = [
        connection("conn-1", "mock-first", ExternalAuthMethod::Oidc),
        connection("conn-2", "mock-second", ExternalAuthMethod::OAuth),
        connection("conn-3", MockThirdPlugin::PLUGIN_ID, third),
        connection("conn-4", "mock-fourth", ExternalAuthMethod::Oidc),
    ];
    ConnectionRegistry::load(configs, &all, &["https://auth.example"]).unwrap()
}

/// 接続 ID から記述子まで。種類ごとの分岐を置かず、全種類を同じ経路に通す。
fn resolve(
    registry: &PluginRegistry,
    lookup: &ConnectionRegistry,
    conn: &str,
) -> Option<PluginDescriptor> {
    let found = lookup.connection(&ConnectionId::new(conn).unwrap())?;
    registry.descriptor(found.plugin_id()).cloned()
}

fn resolve_all(
    registry: &PluginRegistry,
    third: ExternalAuthMethod,
) -> Vec<Option<PluginDescriptor>> {
    let lookup = connections(third);
    ["conn-1", "conn-2", "conn-3"]
        .iter()
        .map(|c| resolve(registry, &lookup, c))
        .collect()
}

#[test]
fn plg25_third_plugin_works_beside_existing_ones_through_the_same_path() {
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        let third = MockThirdPlugin::new(method).descriptor();
        let mut registry = PluginRegistry::new();
        for d in [first(), second(), third.clone()] {
            assert_eq!(registry.register(d), Ok(()));
        }
        assert_eq!(
            resolve_all(&registry, method),
            vec![Some(first()), Some(second()), Some(third)]
        );
    }
}

#[test]
fn plg25_adding_third_plugin_leaves_existing_ones_unchanged() {
    let mut registry = PluginRegistry::new();
    registry.register(first()).unwrap();
    registry.register(second()).unwrap();
    let lookup = connections(ExternalAuthMethod::Oidc);
    let before = [
        resolve(&registry, &lookup, "conn-1"),
        resolve(&registry, &lookup, "conn-2"),
    ];
    assert_eq!(registry.len(), 2);

    registry
        .register(MockThirdPlugin::new(ExternalAuthMethod::Oidc).descriptor())
        .unwrap();

    let after = [
        resolve(&registry, &lookup, "conn-1"),
        resolve(&registry, &lookup, "conn-2"),
    ];
    assert_eq!(before, after);
    assert_eq!(registry.len(), 3);
}

#[test]
fn plg25_registration_order_does_not_change_resolution() {
    let ds = [
        first(),
        second(),
        MockThirdPlugin::new(ExternalAuthMethod::Oidc).descriptor(),
    ];
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut expected: Option<Vec<Option<PluginDescriptor>>> = None;
    for order in orders {
        let mut registry = PluginRegistry::new();
        for i in order {
            registry.register(ds[i].clone()).unwrap();
        }
        let got = resolve_all(&registry, ExternalAuthMethod::Oidc);
        assert!(got.iter().all(Option::is_some), "order {order:?}");
        match &expected {
            None => expected = Some(got),
            Some(e) => assert_eq!(e, &got, "order {order:?}"),
        }
    }
}

#[test]
fn plg25_outcome_does_not_depend_on_plugin_id() {
    // 例であって網羅の一覧ではない。識別子の値で結果が変わらないことの見本。
    let ids = [
        "mock-neutral",
        "google",
        "github",
        "okta",
        "microsoft",
        "apple",
        "auth0",
        "Google-Workspace",
    ];
    let methods = [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ];
    let versions = [
        PluginContractVersion::CURRENT,
        PluginContractVersion::new(PluginContractVersion::CURRENT.major() + 1, 0),
    ];
    // 条件ごとの結果（登録の結果・件数・contains・2 重登録の結果）。
    let run = |id: &str, method, version| {
        let mut registry = PluginRegistry::new();
        let d = PluginDescriptor::new_with_subject_source(
            PluginId::new(id).unwrap(),
            method,
            version,
            BTreeSet::new(),
            source_for(method),
        );
        let first = registry.register(d.clone());
        let second = registry.register(d);
        (
            first,
            second,
            registry.len(),
            registry.contains(&PluginId::new(id).unwrap()),
        )
    };
    for method in methods {
        for version in versions {
            let baseline = run(ids[0], method, version);
            for id in &ids[1..] {
                assert_eq!(
                    run(id, method, version),
                    baseline,
                    "id={id} method={method:?} version={version:?}"
                );
            }
        }
    }
    // 基準そのものの確認（空の検査にしない）。
    assert_eq!(
        run(
            ids[0],
            ExternalAuthMethod::Oidc,
            PluginContractVersion::CURRENT
        ),
        (Ok(()), Err(PluginRegisterError::DuplicatePluginId), 1, true)
    );
    assert_eq!(
        run(
            ids[0],
            ExternalAuthMethod::Saml,
            PluginContractVersion::CURRENT
        )
        .0,
        Err(PluginRegisterError::MethodNotRegistrable)
    );
}

#[test]
fn unregistered_fourth_plugin_is_not_resolved() {
    let mut registry = PluginRegistry::new();
    registry.register(first()).unwrap();
    registry.register(second()).unwrap();
    registry
        .register(MockThirdPlugin::new(ExternalAuthMethod::Oidc).descriptor())
        .unwrap();
    let lookup = connections(ExternalAuthMethod::Oidc);
    assert!(
        lookup
            .connection(&ConnectionId::new("conn-4").unwrap())
            .is_some()
    );
    assert_eq!(resolve(&registry, &lookup, "conn-4"), None);
    assert!(!registry.contains(&PluginId::new("mock-fourth").unwrap()));
}
