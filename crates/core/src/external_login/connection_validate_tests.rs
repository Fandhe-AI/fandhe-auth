//! 接続の登録の検査の入口の試験（`PLG-42`）。値は試験専用の合成で、要件の値ではない。

use super::connection_check::{
    ConnectionConfigError, ConnectionConfigErrorKind as Kind, item_name,
};
use super::connection_validate::{
    ConnectionConfig, MethodConfig, ValidConnection, check_connection_change,
    check_connection_for_test, check_rows_with_config_for_test, refuse_saml, validate_connection,
};
use super::method_check::{CheckId, CheckItem, CheckStage, ContractSuite, method_check_table};
use super::oauth_connection_check::OAuthConnectionConfig;
use super::oidc_connection_check::OidcConnectionConfig;
use super::saml_connection_check::SamlConnectionConfig;
use super::{ClientSecretMethod, ConnectionId, PluginId};
use crate::outbound_http::{OutboundAllowlist, OutboundMethod, OutboundRequest};
use crate::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry, SubjectSource,
};
use std::collections::BTreeSet;

const ISSUER: &str = "https://idp.example/tenant";
const DISCOVERY: &str = "https://idp.example/tenant/.well-known/openid-configuration";
const JWKS: &str = "https://keys.example/jwks";
const TOKEN: &str = "https://idp.example/token";
const AUTHORIZATION: &str = "https://idp.example/authorize";
const USERINFO: &str = "https://api.example/userinfo";
const OWN: &[&str] = &["https://auth.example"];
const REDIRECT: &str = "https://rp.example/callback";
const NAMESPACE: &str = "https://api.example";

/// `value` を 1 か所だけ変えた値（大文字小文字・削除・`inserts` の挿入と置換）。元の値は含まない。
pub(super) fn near(value: &str, inserts: &[&str]) -> BTreeSet<String> {
    let chars: Vec<char> = value.chars().collect();
    let spliced = |at: usize, drop: usize, add: &str| -> String {
        let head: String = chars[..at].iter().collect();
        let tail: String = chars[at + drop..].iter().collect();
        format!("{head}{add}{tail}")
    };
    let mut out = BTreeSet::new();
    for at in 0..=chars.len() {
        for &add in inserts {
            out.insert(spliced(at, 0, add));
            if at < chars.len() {
                out.insert(spliced(at, 1, add));
            }
        }
        if at < chars.len() {
            let c = chars[at];
            let flipped = if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            out.insert(spliced(at, 1, &flipped.to_string()));
            out.insert(spliced(at, 1, ""));
        }
    }
    out.remove(value);
    out
}

fn cid(value: &str) -> ConnectionId {
    ConnectionId::new(value).unwrap()
}

fn pid(value: &str) -> PluginId {
    PluginId::new(value).unwrap()
}

pub(super) fn descriptor(id: &str, method: ExternalAuthMethod) -> PluginDescriptor {
    PluginDescriptor::new(
        pid(id),
        method,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
    )
}

/// `plugin-a` などの OIDC の登録に対して、契約の版だけ・subject の出所だけが違う申告。
pub(super) fn drifted(id: &str) -> [PluginDescriptor; 2] {
    let other = |version, source| {
        PluginDescriptor::new_with_subject_source(
            pid(id),
            ExternalAuthMethod::Oidc,
            version,
            BTreeSet::new(),
            source,
        )
    };
    [
        other(PluginContractVersion::new(1, 1), SubjectSource::OidcSub),
        other(PluginContractVersion::CURRENT, SubjectSource::OauthStableId),
    ]
}

/// OIDC と OAuth 2.0 の Plugin を 1 つずつ持つ登録簿。
pub(super) fn plugins() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.register(descriptor("p-oidc", ExternalAuthMethod::Oidc))
        .unwrap();
    r.register(descriptor("p-oauth", ExternalAuthMethod::OAuth))
        .unwrap();
    r
}

fn oidc_parts() -> OidcConnectionConfig {
    OidcConnectionConfig {
        issuer: Some(ISSUER.to_owned()),
        client_id: Some("client-a".to_owned()),
        id_token_signing_alg: Some("RS256".to_owned()),
        jwks_uri: Some(JWKS.to_owned()),
        token_endpoint: Some(TOKEN.to_owned()),
        code_challenge_methods: vec!["S256".to_owned()],
        client_secret_method: Some(ClientSecretMethod::ClientSecretBasic),
        authorization_endpoint: Some(AUTHORIZATION.to_owned()),
        redirect_uri: Some(REDIRECT.to_owned()),
        allowed_scopes: vec!["openid".to_owned()],
    }
}

fn oauth_parts() -> OAuthConnectionConfig {
    OAuthConnectionConfig {
        client_id: Some("client-a".to_owned()),
        authorization_endpoint: Some(AUTHORIZATION.to_owned()),
        token_endpoint: Some(TOKEN.to_owned()),
        userinfo_endpoint: Some(USERINFO.to_owned()),
        code_challenge_methods: vec!["S256".to_owned()],
        subject_source: Some(SubjectSource::OauthStableId),
        client_secret_method: Some(ClientSecretMethod::ClientSecretPost),
        redirect_uri: Some(REDIRECT.to_owned()),
        identity_namespace: Some(NAMESPACE.to_owned()),
        allowed_scopes: vec!["profile".to_owned()],
    }
}

fn saml_parts() -> SamlConnectionConfig {
    SamlConnectionConfig {
        idp_entity_id: Some("https://idp.example/entity".to_owned()),
        idp_verification_key: Some("synthetic-verification-key".to_owned()),
        signing_alg: Some("synthetic-alg".to_owned()),
        sp_audience: Some("https://sp.example/entity".to_owned()),
        acs_url: Some("https://sp.example/acs".to_owned()),
        authn_context_map: Default::default(),
    }
}

fn allow(conn: &str, urls: &[&str]) -> OutboundAllowlist {
    OutboundAllowlist::new(cid(conn), urls).unwrap()
}

fn connection(conn: &str, plugin: &str, method: MethodConfig) -> ConnectionConfig {
    ConnectionConfig {
        connection_id: cid(conn),
        plugin_id: pid(plugin),
        method,
    }
}

fn oidc_with(conn: &str, config: OidcConnectionConfig) -> ConnectionConfig {
    let allowlist = allow(conn, &[DISCOVERY, JWKS, TOKEN]);
    connection(conn, "p-oidc", MethodConfig::Oidc { config, allowlist })
}

/// 検査を通る OIDC の接続。
pub(super) fn oidc(conn: &str) -> ConnectionConfig {
    oidc_with(conn, oidc_parts())
}

pub(super) fn oauth(conn: &str) -> ConnectionConfig {
    oauth_with(conn, oauth_parts())
}

fn oauth_with(conn: &str, config: OAuthConnectionConfig) -> ConnectionConfig {
    let allowlist = allow(conn, &[AUTHORIZATION, TOKEN, USERINFO]);
    let method = MethodConfig::OAuth { config, allowlist };
    connection(conn, "p-oauth", method)
}

fn saml(config: SamlConnectionConfig) -> ConnectionConfig {
    connection("conn-s", "p-saml", MethodConfig::Saml(config))
}

fn run(config: ConnectionConfig) -> Result<ValidConnection, ConnectionConfigError> {
    validate_connection(config, &plugins(), OWN)
}

fn error(item: CheckId, kind: Kind) -> ConnectionConfigError {
    ConnectionConfigError { item, kind }
}

fn run_saml(config: SamlConnectionConfig, own: &[&str]) -> Result<(), ConnectionConfigError> {
    let d = descriptor("p-saml", ExternalAuthMethod::Saml);
    check_connection_for_test(&saml(config), Some(&d), own)
}

#[test]
fn plg42_complete_oidc_and_oauth_connections_become_valid() {
    let valid = run(oidc("conn-a")).unwrap();
    assert_eq!(valid.connection_id(), &cid("conn-a"));
    assert_eq!(valid.plugin_id(), &pid("p-oidc"));
    let MethodConfig::Oidc { config, allowlist } = valid.method_config() else {
        panic!("method changed");
    };
    assert_eq!(config.issuer.as_deref(), Some(ISSUER));
    let request = OutboundRequest::new(OutboundMethod::Get, JWKS);
    assert!(allowlist.check(&request).is_ok());

    let valid = run(oauth("conn-b")).unwrap();
    assert_eq!(valid.method_config().method(), ExternalAuthMethod::OAuth);
}

#[test]
fn plg42_blank_connection_id_is_rejected_for_every_method() {
    let expected = error(CheckId::ConnectionId, Kind::Unset);
    for id in [" ", " \t\n", "\u{3000}"] {
        for config in [oidc(id), oauth(id)] {
            assert_eq!(run(config).unwrap_err(), expected, "{id:?}");
        }
        let mut config = saml(saml_parts());
        config.connection_id = cid(id);
        let d = descriptor("p-saml", ExternalAuthMethod::Saml);
        let got = check_connection_for_test(&config, Some(&d), OWN);
        assert_eq!(got, Err(expected), "saml {id:?}");
    }
    // 前後に空白がある ID は、切り詰めずそのまま持つ。
    let valid = run(oidc(" conn-a ")).unwrap();
    assert_eq!(valid.connection_id(), &cid(" conn-a "));
}

#[test]
fn plg23_unregistered_plugin_is_rejected() {
    let mut c = oidc("conn-a");
    c.plugin_id = pid("unknown");
    let got = run(c).unwrap_err();
    assert_eq!(got, error(CheckId::PluginId, Kind::NotAllowed));
}

#[test]
fn plg43_descriptor_method_mismatch_is_rejected_both_ways() {
    for (mut config, plugin) in [(oidc("conn-a"), "p-oauth"), (oauth("conn-b"), "p-oidc")] {
        config.plugin_id = pid(plugin);
        let got = run(config).unwrap_err();
        let expected = error(CheckId::DescriptorMethodConsistency, Kind::NotAllowed);
        assert_eq!(got, expected, "{plugin}");
    }
}

#[test]
fn plg29_external_issuer_equal_to_own_issuer_is_rejected() {
    let expected = error(CheckId::SelfIssuerCollision, Kind::NotAllowed);
    for own in [
        ISSUER,
        "https://idp.example/tenant/",
        "https://IDP.Example/tenant",
        "HTTPS://idp.example/tenant",
        "https://idp.example:443/tenant",
        "https://idp.example:0443/tenant",
        "https://idp.example:/tenant",
        " https://idp.example/tenant\n",
    ] {
        let got = validate_connection(oidc("conn-a"), &plugins(), &["https://a.example", own]);
        assert_eq!(got.unwrap_err(), expected, "{own:?}");
        let mut parts = saml_parts();
        parts.idp_entity_id = Some(ISSUER.to_owned());
        assert_eq!(run_saml(parts, &[own]), Err(expected), "saml {own:?}");
    }
}

#[test]
fn plg29_opaque_saml_entity_id_is_compared_as_is() {
    let mut parts = saml_parts();
    parts.idp_entity_id = Some("urn:example:idp".to_owned());
    let expected = error(CheckId::SelfIssuerCollision, Kind::NotAllowed);
    assert_eq!(run_saml(parts, &["urn:example:idp"]), Err(expected));
}

#[test]
fn plg29_lookalike_issuers_are_not_rejected() {
    for own in [
        "https://idp.example",
        "https://idp.example/tenant2",
        "https://idp.example/Tenant",
        "https://idp.example.test/tenant",
        "https://idp.example:8443/tenant",
        "http://idp.example/tenant",
    ] {
        let got = validate_connection(oidc("conn-a"), &plugins(), &[own]);
        assert!(got.is_ok(), "{own}");
    }
}

#[test]
fn plg29_missing_own_issuers_reject_every_method() {
    let expected = error(CheckId::SelfIssuerCollision, Kind::Unset);
    let lists: [&[&str]; 3] = [&[], &[""], &["https://auth.example", "  "]];
    for own in lists {
        for config in [oidc("conn-a"), oauth("conn-b")] {
            let got = validate_connection(config, &plugins(), own);
            assert_eq!(got.unwrap_err(), expected, "{own:?}");
        }
        assert_eq!(run_saml(saml_parts(), own), Err(expected), "{own:?}");
    }
}

#[test]
fn plg42_specific_errors_keep_their_item_through_the_entry() {
    type Break = fn(&mut OidcConnectionConfig);
    let cases: [(CheckId, Kind, Break); 6] = [
        (CheckId::Issuer, Kind::Unset, |c| c.issuer = None),
        (CheckId::ClientId, Kind::Unset, |c| {
            c.client_id = Some(" \t".to_owned())
        }),
        (CheckId::PkceS256Support, Kind::Unset, |c| {
            c.code_challenge_methods.clear()
        }),
        (CheckId::PkceS256Support, Kind::NotAllowed, |c| {
            c.code_challenge_methods = vec!["plain".to_owned()]
        }),
        (CheckId::AllowedSigningAlgorithms, Kind::Unset, |c| {
            c.id_token_signing_alg = None
        }),
        (CheckId::ClientSecretMethod, Kind::Unset, |c| {
            c.client_secret_method = None
        }),
    ];
    for (item, kind, break_it) in cases {
        let mut parts = oidc_parts();
        break_it(&mut parts);
        let got = run(oidc_with("conn-a", parts)).unwrap_err();
        assert_eq!(got, error(item, kind), "{item:?}");
    }
}

#[test]
fn host8_allowlist_outside_or_of_another_connection_is_rejected() {
    let expected = error(CheckId::DestinationAllowlist, Kind::NotAllowed);
    let lists = [
        allow("conn-a", &[DISCOVERY, JWKS]),
        allow("conn-other", &[DISCOVERY, JWKS, TOKEN]),
    ];
    for allowlist in lists {
        let method = MethodConfig::Oidc {
            config: oidc_parts(),
            allowlist,
        };
        let got = run(connection("conn-a", "p-oidc", method)).unwrap_err();
        assert_eq!(got, expected);
    }
}

#[test]
fn plg42_complete_saml_connection_is_rejected_at_the_signing_alg() {
    let expected = error(CheckId::AllowedSigningAlgorithms, Kind::NotAllowed);
    assert_eq!(run_saml(saml_parts(), OWN), Err(expected));
}

// 署名方式の候補に値が入っても、SAML の接続は合格しない。
#[test]
fn plg42_saml_connection_with_a_known_alg_name_is_still_rejected() {
    for alg in ["RS256", "ES256"] {
        let mut parts = saml_parts();
        parts.signing_alg = Some(alg.to_owned());
        assert!(run_saml(parts, OWN).is_err(), "{alg}");
    }
}

#[test]
fn plg42_saml_missing_items_are_rejected_in_table_order() {
    type Break = fn(&mut SamlConnectionConfig);
    // 署名方式の候補が空なので、表で後ろの 2 項目の欠けは署名方式の行が先に拒む。
    let alg = (CheckId::AllowedSigningAlgorithms, Kind::NotAllowed);
    let cases: [(Break, (CheckId, Kind)); 5] = [
        (
            |c| c.idp_entity_id = None,
            (CheckId::IdpEntityId, Kind::Unset),
        ),
        (
            |c| c.idp_verification_key = None,
            (CheckId::IdpVerificationKey, Kind::Unset),
        ),
        (
            |c| c.signing_alg = None,
            (CheckId::AllowedSigningAlgorithms, Kind::Unset),
        ),
        (|c| c.sp_audience = None, alg),
        (|c| c.acs_url = None, alg),
    ];
    for (break_it, (item, kind)) in cases {
        let mut parts = saml_parts();
        break_it(&mut parts);
        assert_eq!(run_saml(parts, OWN), Err(error(item, kind)), "{item:?}");
    }
}

#[test]
fn plg42_saml_is_refused_even_when_its_own_items_pass() {
    let expected = error(CheckId::ConfigCheck, Kind::MethodNotRegistrable);
    assert_eq!(refuse_saml(Ok(())), Err(expected));
    let specific = error(CheckId::AcsUrl, Kind::Unset);
    assert_eq!(refuse_saml(Err(specific)), Err(specific));
}

#[test]
fn plg42_saml_connection_cannot_pass_through_the_public_shape_of_the_entry() {
    // SAML の Plugin は登録できないので、入口では Plugin の行で拒まれる。
    let got = run(saml(saml_parts())).unwrap_err();
    assert_eq!(got, error(CheckId::PluginId, Kind::NotAllowed));
}

#[test]
fn plg42_common_cases_cover_the_common_registration_rows_of_every_method() {
    let covered = [
        CheckId::ConnectionId,
        CheckId::PluginId,
        CheckId::DescriptorMethodConsistency,
        CheckId::SelfIssuerCollision,
        CheckId::ConfigCheck,
    ];
    for method in [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ] {
        let rows: Vec<CheckId> = method_check_table(method)
            .common
            .iter()
            .filter(|r| r.stage == CheckStage::Registration)
            .map(|r| r.id)
            .collect();
        assert_eq!(rows, covered, "{method:?}");
    }
}

#[test]
fn plg43_common_row_without_a_check_is_rejected() {
    let rows = [CheckItem {
        id: CheckId::Issuer,
        stage: CheckStage::Registration,
        suite: ContractSuite::Common,
        refs: &[],
    }];
    let got = check_rows_with_config_for_test(&rows, &oidc("conn-a"), None, OWN);
    assert_eq!(got, Err(error(CheckId::Issuer, Kind::NotImplemented)));
}

#[test]
fn secr23_debug_and_errors_hold_no_value() {
    const MARK: &str = "zzmarkzz";
    let mut parts = oidc_parts();
    parts.client_id = Some(MARK.to_owned());
    let valid = run(oidc_with(MARK, parts)).unwrap();
    assert!(!format!("{valid:?}").contains(MARK));
    assert!(!format!("{:?}", valid.method_config()).contains(MARK));
    assert!(!format!("{:?}", oidc(MARK)).contains(MARK));
    let mut c = oidc(MARK);
    c.plugin_id = pid(MARK);
    assert!(!format!("{:?}", run(c).unwrap_err()).contains(MARK));
}

/// 名前空間だけを差し替えた OAuth 2.0 の接続。
fn oauth_named(conn: &str, namespace: &str) -> ConnectionConfig {
    let mut parts = oauth_parts();
    parts.identity_namespace = Some(namespace.to_owned());
    oauth_with(conn, parts)
}

#[test]
fn plg29_oauth_namespace_equal_to_own_issuer_is_rejected() {
    let expected = error(CheckId::SelfIssuerCollision, Kind::NotAllowed);
    for name in [OWN[0], "https://AUTH.example/", " https://auth.example:443"] {
        let got = run(oauth_named("conn-b", name)).unwrap_err();
        assert_eq!(got, expected, "{name:?}");
    }
    assert!(run(oauth_named("conn-b", "https://auth.example.test")).is_ok());
}

mod negative_tests {
    //! 接続の登録の負の試験（`PLG-42` の操作 (2)(3)(4)）。通った接続は登録まで進め、登録簿が増えないことを見る。
    //! `CASES` は spec の操作の件数に合わせた試験の量で、要件の値ではない。値は合成で、合格は〔モック〕の範囲（`ACPT-7`）。

    use super::*;
    use crate::external_login::connection_registry::ConnectionRegistry;
    use crate::external_login::saml_connection_check::validate_rows_for_test;

    const CASES: usize = 100;
    const BASE: &str = "conn-base";
    /// `str::trim` が空白とする文字。
    const SPACES: [char; 5] = [' ', '\t', '\n', '\r', '\u{3000}'];

    /// 登録済みの 1 件を持つ登録簿。
    fn base() -> ConnectionRegistry {
        let mut r = ConnectionRegistry::new();
        r.register_for_test(run(oidc(BASE)).unwrap()).unwrap();
        r
    }

    /// 検査を通ったら登録まで進める。試す接続の ID は `BASE` と違うので、誤って通せば件数が増える。
    fn attempt(
        registry: &mut ConnectionRegistry,
        config: ConnectionConfig,
        own: &[&str],
    ) -> Result<(), ConnectionConfigError> {
        let valid = validate_connection(config, &plugins(), own)?;
        registry
            .register_for_test(valid)
            .expect("distinct connection id");
        Ok(())
    }

    fn assert_unchanged(registry: &ConnectionRegistry) {
        assert_eq!(registry.len(), 1);
        let kept = registry.connection(&cid(BASE)).expect("base connection");
        assert_eq!(kept.plugin_id(), &pid("p-oidc"));
        let MethodConfig::Oidc { config, .. } = kept.method_config() else {
            panic!("method changed");
        };
        assert_eq!(config.issuer.as_deref(), Some(ISSUER));
        assert_eq!(config.client_id.as_deref(), Some("client-a"));
    }

    /// `parts` を 0 個から `max` 個まで並べた全ての組。
    fn sequences<'a>(parts: &[&'a str], max: usize) -> Vec<Vec<&'a str>> {
        let mut all: Vec<Vec<&str>> = vec![Vec::new()];
        let mut last = all.clone();
        for _ in 0..max {
            last = last
                .iter()
                .flat_map(|head| {
                    parts.iter().map(|p| {
                        let mut next = head.clone();
                        next.push(p);
                        next
                    })
                })
                .collect();
            all.extend(last.iter().cloned());
        }
        all
    }

    /// 空文字と、空白だけの長さ `max` までの文字列。
    fn blanks(max: usize) -> BTreeSet<String> {
        let spaces: Vec<String> = SPACES.iter().map(char::to_string).collect();
        let parts: Vec<&str> = spaces.iter().map(String::as_str).collect();
        sequences(&parts, max).iter().map(|s| s.concat()).collect()
    }

    fn near(value: &str) -> BTreeSet<String> {
        super::near(value, &["a", "x", "0", "2", "-", "_", ".", " "])
    }

    // PLG-42 の操作 (2): S256 を宣言しない接続。
    #[test]
    fn plg42_2_connection_without_s256_is_never_registered() {
        let values = [
            "s256", "S256 ", " S256", "S-256", "S25", "S2566", "plain", "PLAIN", "S384", "",
        ];
        let declared = sequences(&values, 2);
        let mut registry = base();
        let mut count = 0;
        for (n, methods) in declared.iter().enumerate() {
            let owned: Vec<String> = methods.iter().map(|m| (*m).to_owned()).collect();
            let kind = if owned.is_empty() {
                Kind::Unset
            } else {
                Kind::NotAllowed
            };
            let expected = Err(error(CheckId::PkceS256Support, kind));

            let mut parts = oidc_parts();
            parts.code_challenge_methods = owned.clone();
            let config = oidc_with(&format!("conn-oidc-{n}"), parts);
            assert_eq!(attempt(&mut registry, config, OWN), expected, "oidc {n}");

            let mut config = oauth(&format!("conn-oauth-{n}"));
            let MethodConfig::OAuth { config: parts, .. } = &mut config.method else {
                panic!("method changed");
            };
            parts.code_challenge_methods = owned;
            assert_eq!(attempt(&mut registry, config, OWN), expected, "oauth {n}");
            count += 2;
        }
        assert!(count >= CASES, "{count}");
        assert_unchanged(&registry);
        assert!(run(oidc("conn-ok")).is_ok() && run(oauth("conn-ok")).is_ok());
    }

    // PLG-42 の操作 (2): 署名方式の未指定と候補外。
    #[test]
    fn plg42_2_oidc_signing_alg_unset_or_unknown_is_never_registered() {
        let mut unset: Vec<Option<String>> = blanks(3).into_iter().map(Some).collect();
        unset.push(None);

        let mut unknown = near("RS256");
        unknown.append(&mut near("ES256"));
        for alg in ["none", "None", "HS256", "HS384", "HS512", "PS256", "EdDSA"] {
            unknown.insert(alg.to_owned());
        }
        unknown.remove("RS256");
        unknown.remove("ES256");

        assert!(unset.len() >= CASES && unknown.len() >= CASES);
        let unset = unset.into_iter().map(|a| (a, Kind::Unset));
        let unknown = unknown.into_iter().map(|a| (Some(a), Kind::NotAllowed));
        let mut registry = base();
        for (n, (alg, kind)) in unset.chain(unknown).enumerate() {
            let mut parts = oidc_parts();
            parts.id_token_signing_alg = alg;
            let config = oidc_with(&format!("conn-{n}"), parts);
            let expected = Err(error(CheckId::AllowedSigningAlgorithms, kind));
            assert_eq!(attempt(&mut registry, config, OWN), expected, "case {n}");
        }
        assert_unchanged(&registry);
        for alg in ["RS256", "ES256"] {
            let mut parts = oidc_parts();
            parts.id_token_signing_alg = Some(alg.to_owned());
            assert!(run(oidc_with("conn-ok", parts)).is_ok(), "{alg}");
        }
    }

    // PLG-42・PLG-29 の操作 (2): 自社の発行者と一致する接続。
    #[test]
    fn plg42_2_own_issuer_is_never_registered() {
        let origin = "https://idp.example";
        let flips = origin
            .char_indices()
            .filter(|(_, c)| c.is_ascii_alphabetic())
            .map(|(at, c)| {
                let mut value = origin.to_owned();
                value.replace_range(at..=at, &c.to_ascii_uppercase().to_string());
                value
            });
        let origins: BTreeSet<String> = flips.chain([origin.to_owned()]).collect();
        let mut owns = BTreeSet::new();
        for origin in &origins {
            for port in ["", ":", ":443", ":0443"] {
                for slash in ["", "/"] {
                    owns.insert(format!("{origin}{port}/tenant{slash}"));
                }
            }
        }
        assert!(owns.len() >= CASES, "{}", owns.len());

        let expected = Err(error(CheckId::SelfIssuerCollision, Kind::NotAllowed));
        let mut registry = base();
        for (n, own) in owns.iter().enumerate() {
            let config = oidc(&format!("conn-{n}"));
            let got = attempt(&mut registry, config, &["https://auth.example", own]);
            assert_eq!(got, expected, "{own}");
            // OAuth 2.0 は名前空間を比べる。
            let config = oauth_named(&format!("conn-oauth-{n}"), ISSUER);
            let got = attempt(&mut registry, config, &["https://auth.example", own]);
            assert_eq!(got, expected, "oauth {own}");
        }
        assert_unchanged(&registry);
        assert!(run(oidc("conn-ok")).is_ok());
        assert!(run(oauth_named("conn-ok", ISSUER)).is_ok());
    }

    // PLG-42 の操作 (2): 宛先の 1 つだけが許可リストの外。許可リストは正しい宛先のまま持つ。
    #[test]
    fn plg42_2_destination_outside_the_allowlist_is_never_registered() {
        // 照合で同じ宛先にそろう値（`issuer` の末尾の `/`）とドットセグメントは入れない。
        let suffixes = [
            "x", "y", "0", "1", "-", "_", ".", "~", "A", "-2", ".json", "%20", "/x", "/y",
            "/token", "/jwks", "/a/b", "/keys", "/v2", "/z/",
        ];
        type Set = fn(&mut MethodConfig, String);
        let targets: [(&str, &str, Set); 6] = [
            ("oidc", ISSUER, |m, v| {
                if let MethodConfig::Oidc { config, .. } = m {
                    config.issuer = Some(v);
                }
            }),
            ("oidc", JWKS, |m, v| {
                if let MethodConfig::Oidc { config, .. } = m {
                    config.jwks_uri = Some(v);
                }
            }),
            ("oidc", TOKEN, |m, v| {
                if let MethodConfig::Oidc { config, .. } = m {
                    config.token_endpoint = Some(v);
                }
            }),
            ("oauth", AUTHORIZATION, |m, v| {
                if let MethodConfig::OAuth { config, .. } = m {
                    config.authorization_endpoint = Some(v);
                }
            }),
            ("oauth", TOKEN, |m, v| {
                if let MethodConfig::OAuth { config, .. } = m {
                    config.token_endpoint = Some(v);
                }
            }),
            ("oauth", USERINFO, |m, v| {
                if let MethodConfig::OAuth { config, .. } = m {
                    config.userinfo_endpoint = Some(v);
                }
            }),
        ];
        let expected = Err(error(CheckId::DestinationAllowlist, Kind::NotAllowed));
        let mut registry = base();
        let mut seen = BTreeSet::new();
        for (t, (method, url, set)) in targets.into_iter().enumerate() {
            let build = |conn: &str| match method {
                "oidc" => oidc(conn),
                _ => oauth(conn),
            };
            for (n, suffix) in suffixes.iter().enumerate() {
                let value = format!("{url}{suffix}");
                let conn = format!("conn-{t}-{n}");
                let mut config = build(&conn);
                set(&mut config.method, value.clone());
                let got = attempt(&mut registry, config, OWN);
                assert_eq!(got, expected, "{method} {value}");
                seen.insert((t, value));
            }
            // 同じ書き換えの口に元の値を入れると通る。
            let mut config = build("conn-ok");
            set(&mut config.method, url.to_owned());
            assert!(run(config).is_ok(), "{method} {url}");
        }
        assert!(seen.len() >= CASES, "{}", seen.len());
        assert_unchanged(&registry);
    }

    // PLG-42 の操作 (3): SAML の必須の 1 項目の欠け。
    #[test]
    fn plg42_3_saml_with_a_missing_item_is_never_registered() {
        type Set = fn(&mut SamlConnectionConfig, Option<String>);
        let items: [(CheckId, Set); 5] = [
            (CheckId::IdpEntityId, |c, v| c.idp_entity_id = v),
            (CheckId::IdpVerificationKey, |c, v| {
                c.idp_verification_key = v
            }),
            (CheckId::AllowedSigningAlgorithms, |c, v| c.signing_alg = v),
            (CheckId::SpAudience, |c, v| c.sp_audience = v),
            (CheckId::AcsUrl, |c, v| c.acs_url = v),
        ];
        let mut missing: Vec<Option<String>> = blanks(2).into_iter().map(Some).collect();
        missing.push(None);
        let specific = method_check_table(ExternalAuthMethod::Saml).specific;
        // 署名方式の候補が空なので、署名方式の欠けを見るとき以外はその行を外す。
        let rows_for = |item: CheckId| -> Vec<CheckItem> {
            let alg = CheckId::AllowedSigningAlgorithms;
            specific
                .iter()
                .filter(|r| item == alg || r.id != alg)
                .copied()
                .collect()
        };
        assert_eq!(
            validate_rows_for_test(&rows_for(CheckId::AcsUrl), &saml_parts()),
            Ok(())
        );

        let mut registry = base();
        let mut count = 0;
        for (item, set) in items {
            for (n, value) in missing.iter().enumerate() {
                let mut parts = saml_parts();
                set(&mut parts, value.clone());
                let got = validate_rows_for_test(&rows_for(item), &parts);
                assert_eq!(got, Err(error(item, Kind::Unset)), "{item:?} {n}");

                // 入口では SAML の Plugin を登録できないので、Plugin の行で拒まれる。
                let mut config = saml(parts);
                config.connection_id = cid(&format!("conn-{item:?}-{n}"));
                let got = attempt(&mut registry, config, OWN);
                let expected = Err(error(CheckId::PluginId, Kind::NotAllowed));
                assert_eq!(got, expected, "{item:?} {n}");
                count += 1;
            }
        }
        assert!(count >= CASES, "{count}");
        assert_unchanged(&registry);
    }

    // PLG-42 の操作 (4): 記述子の方式と接続の設定の方式の違い。
    #[test]
    fn plg42_4_descriptor_method_mismatch_is_never_registered() {
        type Build = fn(&str) -> ConnectionConfig;
        let saml_config: Build = |conn| {
            let mut config = saml(saml_parts());
            config.connection_id = cid(conn);
            config
        };
        let combos: [(Build, &str); 4] = [
            (oidc, "p-oauth"),
            (oauth, "p-oidc"),
            (saml_config, "p-oidc"),
            (saml_config, "p-oauth"),
        ];
        let expected = Err(error(
            CheckId::DescriptorMethodConsistency,
            Kind::NotAllowed,
        ));
        let mut registry = base();
        let mut count = 0;
        for (c, (build, plugin)) in combos.into_iter().enumerate() {
            for n in 0..30 {
                let mut config = build(&format!("conn-{c}-{n}"));
                config.plugin_id = pid(plugin);
                let got = attempt(&mut registry, config, OWN);
                assert_eq!(got, expected, "combo {c} {n}");
                count += 1;
            }
        }
        assert!(count >= CASES, "{count}");
        assert_unchanged(&registry);
        assert!(run(oidc("conn-ok")).is_ok() && run(oauth("conn-ok")).is_ok());
    }
}

// `D-2026-12-29-2` の (3)(b): Plugin の ID は変えられず、宛先と `client_id` は変えられる。
#[test]
fn idlk1_plugin_id_cannot_change_but_destinations_and_client_id_can() {
    let changed = Err(ConnectionConfigError {
        item: CheckId::PluginId,
        kind: Kind::Changed,
    });
    for make in [oidc, oauth] {
        let kept = validate_connection(make("c"), &plugins(), OWN).unwrap();
        let mut swapped = make("c");
        swapped.plugin_id = PluginId::new("another-plugin").unwrap();
        assert_eq!(check_connection_change(&kept, &swapped), changed);
        // 宛先の変更は受ける（`D-2026-12-29-2` の (3)(b)）。
        let mut moved = make("c");
        match &mut moved.method {
            MethodConfig::Oidc { config, .. } => {
                config.token_endpoint = Some("https://other.example/token".to_owned());
                config.client_id = Some("another-client".to_owned());
            }
            MethodConfig::OAuth { config, .. } => {
                config.token_endpoint = Some("https://other.example/token".to_owned());
            }
            MethodConfig::Saml(_) => unreachable!(),
        }
        assert_eq!(check_connection_change(&kept, &moved), Ok(()));
    }
}

// IDLK-1: 登録の後に変えてはならない値（方式・OIDC の `issuer`・OAuth 2.0 の名前空間）と、別の接続 ID は拒否する。
#[test]
fn idlk1_identity_values_cannot_change_after_registration() {
    let renamed = |value: Option<&str>| {
        let mut config = oauth("c");
        if let MethodConfig::OAuth { config, .. } = &mut config.method {
            config.identity_namespace = value.map(str::to_owned);
        }
        config
    };
    let reissued = |value: Option<&str>| {
        let mut config = oidc("c");
        if let MethodConfig::Oidc { config, .. } = &mut config.method {
            config.issuer = value.map(str::to_owned);
        }
        config
    };
    let (kept_oauth, kept_oidc) = (run(oauth("c")).unwrap(), run(oidc("c")).unwrap());
    assert_eq!(check_connection_change(&kept_oauth, &oauth("c")), Ok(()));
    assert_eq!(check_connection_change(&kept_oidc, &oidc("c")), Ok(()));
    // ほかの項目の変更は、この検査では拒否しない。
    let mut moved = oauth("c");
    if let MethodConfig::OAuth { config, .. } = &mut moved.method {
        config.client_id = Some("another-client".to_owned());
        config.allowed_scopes = vec!["groups".to_owned()];
    }
    assert_eq!(check_connection_change(&kept_oauth, &moved), Ok(()));

    let changed = |item| Err(error(item, Kind::Changed));
    for after in [
        renamed(Some("another")),
        renamed(Some(&NAMESPACE.to_uppercase())),
        renamed(Some(&format!("{NAMESPACE} "))),
        renamed(None),
    ] {
        let got = check_connection_change(&kept_oauth, &after);
        assert_eq!(got, changed(CheckId::IdentityNamespace));
    }
    for after in [
        reissued(Some("https://other.example")),
        reissued(Some(&format!("{ISSUER}/"))),
        reissued(Some(&ISSUER.to_uppercase())),
        reissued(None),
    ] {
        let got = check_connection_change(&kept_oidc, &after);
        assert_eq!(got, changed(CheckId::Issuer));
    }
    // 名前空間を `issuer` と同じ値にしても、方式の違いとして拒否する。
    for (before, after) in [
        (&kept_oauth, oidc("c")),
        (&kept_oidc, renamed(Some(ISSUER))),
        (
            &kept_oidc,
            connection("c", "p-oidc", MethodConfig::Saml(saml_parts())),
        ),
    ] {
        let got = check_connection_change(before, &after);
        assert_eq!(got, changed(CheckId::DescriptorMethodConsistency));
    }
    let got = check_connection_change(&kept_oauth, &oauth("d"));
    assert_eq!(got, changed(CheckId::ConnectionId));
}

fn with_scopes(mut config: ConnectionConfig, scopes: &[&str]) -> ConnectionConfig {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
    match &mut config.method {
        MethodConfig::Oidc { config, .. } => config.allowed_scopes = scopes,
        MethodConfig::OAuth { config, .. } => config.allowed_scopes = scopes,
        MethodConfig::Saml(_) => unreachable!("SAML has no scopes"),
    }
    config
}

// PLG-42: `allowed_scopes` は 1 要素に 1 つの scope-token で、空・重複・規則外の文字を拒否する（#8201）。
#[test]
fn plg42_allowed_scopes_shape_is_checked_for_both_methods() {
    type Build = fn(&str) -> ConnectionConfig;
    let builds: [Build; 2] = [oidc, oauth];
    for build in builds {
        let got = |scopes: &[&str]| run(with_scopes(build("c"), scopes)).map(drop);
        let rejected = |kind| Err(error(CheckId::AllowedScopes, kind));
        assert_eq!(got(&["openid"]), Ok(()));
        // 大文字小文字は区別するので、重複ではない。
        assert_eq!(got(&["openid", "read", "Read", "a!#[]~:/."]), Ok(()));
        assert_eq!(got(&[]), rejected(Kind::Unset));
        for bad in [
            "", " ", "a b", " read", "read ", "a\tb", "a\nb", "a\"b", "a\\b", "a\u{7f}", "読む",
        ] {
            assert_eq!(got(&["openid", bad]), rejected(Kind::NotAllowed), "{bad:?}");
        }
        assert_eq!(got(&["openid", "read", "read"]), rejected(Kind::NotAllowed));
    }
}

// PLG-42: 空白 1 文字でつないだ全長は 8,192 バイトまで。
#[test]
fn plg42_allowed_scopes_joined_length_boundary() {
    // `openid`（6）+ 空白 + 残り。
    let fill = |len: usize| "a".repeat(len - "openid ".len());
    let rejected = Err(error(CheckId::AllowedScopes, Kind::NotAllowed));
    type Build = fn(&str) -> ConnectionConfig;
    let builds: [Build; 2] = [oidc, oauth];
    for build in builds {
        let got = |scopes: &[&str]| run(with_scopes(build("c"), scopes)).map(drop);
        assert_eq!(got(&["openid", &fill(8192)]), Ok(()));
        assert_eq!(got(&["openid", &fill(8193)]), rejected);
    }
    // 要素の間の空白も数える（`openid` の要らない OAuth 2.0 で、2 要素にする）。
    let (left, right) = ("a".repeat(4095), "b".repeat(4096));
    assert_eq!(left.len() + 1 + right.len(), 8192);
    let got = |scopes: &[&str]| run(with_scopes(oauth("c"), scopes)).map(drop);
    assert_eq!(got(&[left.as_str(), right.as_str()]), Ok(()));
    assert_eq!(got(&[left.as_str(), &"b".repeat(4097)]), rejected);
}

// PLG-42: OIDC は `openid` を必須にする。OAuth 2.0 は求めない。
#[test]
fn plg42_oidc_requires_the_openid_scope() {
    let rejected = Err(error(CheckId::AllowedScopes, Kind::NotAllowed));
    for scopes in [&["profile"][..], &["OpenID"], &["openid2", "groups"]] {
        assert_eq!(run(with_scopes(oidc("c"), scopes)).map(drop), rejected);
        assert_eq!(run(with_scopes(oauth("c"), scopes)).map(drop), Ok(()));
    }
    assert_eq!(
        run(with_scopes(oidc("c"), &["groups", "openid"])).map(drop),
        Ok(())
    );
}

// 公開の項目名の対応表を、固定の期待値で照らす。
#[test]
fn item_names_match_the_fixed_table() {
    use CheckId as I;
    let expected = [
        (I::ConnectionId, "connection_id"),
        (I::PluginId, "plugin_id"),
        (I::DescriptorMethodConsistency, "method"),
        (I::ConfigCheck, "method"),
        (I::SelfIssuerCollision, "self_issuer"),
        (I::DestinationAllowlist, "allowlist"),
        (I::Issuer, "issuer"),
        (I::ClientId, "client_id"),
        (I::AllowedSigningAlgorithms, "id_token_signing_alg"),
        (I::JwksUri, "jwks_uri"),
        (I::PkceS256Support, "code_challenge_methods"),
        (I::ClientSecretMethod, "client_secret_method"),
        (I::AuthorizationEndpoint, "authorization_endpoint"),
        (I::TokenEndpoint, "token_endpoint"),
        (I::UserinfoEndpoint, "userinfo_endpoint"),
        (I::RedirectUri, "redirect_uri"),
        (I::AllowedScopes, "allowed_scopes"),
        (I::IdentityNamespace, "identity_namespace"),
        (I::SubjectSource, "subject_source"),
        (I::IdpEntityId, "idp_entity_id"),
        (I::IdpVerificationKey, "idp_verification_key"),
        (I::SpAudience, "sp_audience"),
        (I::AcsUrl, "acs_url"),
        (I::State, "connection"),
    ];
    for (id, name) in expected {
        assert_eq!(item_name(id), name, "{id:?}");
    }
}

// SECR-23: 登録の段の全ての行が、公開の項目名を持つ（行を足して名前を忘れた場合に落ちる）。
#[test]
fn secr23_every_registration_row_has_a_public_item_name() {
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        let table = method_check_table(method);
        let rows = table.common.iter().chain(table.specific);
        for row in rows.filter(|r| r.stage == CheckStage::Registration) {
            assert_ne!(item_name(row.id), "connection", "{:?}", row.id);
        }
    }
}
