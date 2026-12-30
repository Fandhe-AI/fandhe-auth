//! OIDC の接続の登録の検査の試験（`PLG-42`）。値は試験専用の合成で、要件の値ではない。

use super::connection_check::{ConnectionConfigError, ConnectionConfigErrorKind as Kind};
use super::method_check::{CheckId, CheckItem, CheckStage, ContractSuite, method_check_table};
use super::oidc_connection_check::{
    OidcConnectionConfig, validate_oidc_connection, validate_rows_for_test,
};
use super::{ClientSecretMethod, ConnectionId};
use crate::outbound_http::{OutboundAllowlist, OutboundAllowlistError};
use crate::plugin_registry::ExternalAuthMethod;

const ISSUER: &str = "https://idp.example/tenant";
const DISCOVERY: &str = "https://idp.example/tenant/.well-known/openid-configuration";
const JWKS: &str = "https://keys.example/jwks";
const TOKEN: &str = "https://idp.example/token";

fn id(value: &str) -> ConnectionId {
    ConnectionId::new(value).unwrap()
}

fn allow(urls: &[&str]) -> OutboundAllowlist {
    OutboundAllowlist::new(id("conn-a"), urls).unwrap()
}

fn allow_all() -> OutboundAllowlist {
    allow(&[DISCOVERY, JWKS, TOKEN])
}

fn config() -> OidcConnectionConfig {
    OidcConnectionConfig {
        issuer: Some(ISSUER.to_owned()),
        client_id: Some("client-a".to_owned()),
        id_token_signing_alg: Some("RS256".to_owned()),
        jwks_uri: Some(JWKS.to_owned()),
        token_endpoint: Some(TOKEN.to_owned()),
        code_challenge_methods: vec!["S256".to_owned()],
        client_secret_method: Some(ClientSecretMethod::ClientSecretBasic),
        authorization_endpoint: Some("https://idp.example/authorize".to_owned()),
        redirect_uri: Some("https://rp.example/callback".to_owned()),
        allowed_scopes: vec!["openid".to_owned()],
    }
}

fn run(config: &OidcConnectionConfig) -> Result<(), ConnectionConfigError> {
    validate_oidc_connection(&id("conn-a"), config, &allow_all())
}

fn rejected(item: CheckId, kind: Kind) -> Result<(), ConnectionConfigError> {
    Err(ConnectionConfigError { item, kind })
}

type Break = fn(&mut OidcConnectionConfig);
type SetUrl = fn(&mut OidcConnectionConfig, String);

/// 項目を 1 つだけ欠かす例。
const MISSING: [(CheckId, Break); 10] = [
    (CheckId::Issuer, |c| c.issuer = None),
    (CheckId::ClientId, |c| c.client_id = None),
    (CheckId::AllowedSigningAlgorithms, |c| {
        c.id_token_signing_alg = None
    }),
    (CheckId::JwksUri, |c| c.jwks_uri = None),
    (CheckId::PkceS256Support, |c| {
        c.code_challenge_methods.clear()
    }),
    (CheckId::ClientSecretMethod, |c| {
        c.client_secret_method = None
    }),
    (CheckId::AuthorizationEndpoint, |c| {
        c.authorization_endpoint = None
    }),
    (CheckId::RedirectUri, |c| c.redirect_uri = None),
    (CheckId::AllowedScopes, |c| c.allowed_scopes.clear()),
    (CheckId::DestinationAllowlist, |c| c.token_endpoint = None),
];

#[test]
fn plg42_complete_config_is_accepted() {
    for alg in ["RS256", "ES256"] {
        for method in [
            ClientSecretMethod::ClientSecretBasic,
            ClientSecretMethod::ClientSecretPost,
        ] {
            let mut c = config();
            c.id_token_signing_alg = Some(alg.to_owned());
            c.client_secret_method = Some(method);
            assert_eq!(run(&c), Ok(()), "{alg} {method:?}");
        }
    }
    let mut c = config();
    c.code_challenge_methods = vec!["plain".to_owned(), "S256".to_owned()];
    assert_eq!(run(&c), Ok(()));
}

#[test]
fn plg42_each_missing_item_is_rejected_as_that_item() {
    for (item, break_it) in MISSING {
        let mut c = config();
        break_it(&mut c);
        assert_eq!(run(&c), rejected(item, Kind::Unset), "{item:?}");
    }
}

#[test]
fn plg42_missing_cases_cover_the_registration_rows_of_the_table() {
    let rows: Vec<CheckId> = method_check_table(ExternalAuthMethod::Oidc)
        .specific
        .iter()
        .filter(|r| r.stage == CheckStage::Registration)
        .map(|r| r.id)
        .collect();
    let cases: Vec<CheckId> = MISSING.iter().map(|(item, _)| *item).collect();
    assert_eq!(rows, cases);
}

#[test]
fn plg42_empty_strings_are_unset() {
    let cases: [(CheckId, Break); 5] = [
        (CheckId::Issuer, |c| c.issuer = Some(String::new())),
        (CheckId::ClientId, |c| c.client_id = Some(String::new())),
        (CheckId::AllowedSigningAlgorithms, |c| {
            c.id_token_signing_alg = Some(String::new())
        }),
        (CheckId::JwksUri, |c| c.jwks_uri = Some(String::new())),
        (CheckId::DestinationAllowlist, |c| {
            c.token_endpoint = Some(String::new())
        }),
    ];
    for (item, break_it) in cases {
        let mut c = config();
        break_it(&mut c);
        assert_eq!(run(&c), rejected(item, Kind::Unset), "{item:?}");
    }
}

#[test]
fn host17_blank_values_are_unset() {
    let cases: [(CheckId, Break); 4] = [
        (CheckId::Issuer, |c| c.issuer = Some(" ".to_owned())),
        (CheckId::ClientId, |c| {
            c.client_id = Some(" \t\n".to_owned())
        }),
        (CheckId::AllowedSigningAlgorithms, |c| {
            c.id_token_signing_alg = Some("  ".to_owned())
        }),
        (CheckId::JwksUri, |c| {
            c.jwks_uri = Some("\u{3000}".to_owned())
        }),
    ];
    for (item, break_it) in cases {
        let mut c = config();
        break_it(&mut c);
        assert_eq!(run(&c), rejected(item, Kind::Unset), "{item:?}");
    }
}

#[test]
fn plg42_signing_alg_outside_the_candidates_is_rejected() {
    for alg in [
        "none",
        "None",
        "HS256",
        "HS384",
        "HS512",
        "PS256",
        "EdDSA",
        "rs256",
        "es256",
        " RS256",
        "RS256 ",
        "RS256,ES256",
    ] {
        let mut c = config();
        c.id_token_signing_alg = Some(alg.to_owned());
        let expected = rejected(CheckId::AllowedSigningAlgorithms, Kind::NotAllowed);
        assert_eq!(run(&c), expected, "{alg:?}");
    }
}

#[test]
fn plg42_pkce_declaration_without_exact_s256_is_rejected() {
    for methods in [vec!["plain"], vec!["s256"], vec!["S256 "], vec![""]] {
        let mut c = config();
        c.code_challenge_methods = methods.iter().map(|m| (*m).to_owned()).collect();
        let expected = rejected(CheckId::PkceS256Support, Kind::NotAllowed);
        assert_eq!(run(&c), expected, "{methods:?}");
    }
}

#[test]
fn host8_each_destination_outside_the_allowlist_is_rejected() {
    let expected = rejected(CheckId::DestinationAllowlist, Kind::NotAllowed);
    for missing in [DISCOVERY, JWKS, TOKEN] {
        let urls: Vec<&str> = [DISCOVERY, JWKS, TOKEN]
            .into_iter()
            .filter(|u| *u != missing)
            .collect();
        let got = validate_oidc_connection(&id("conn-a"), &config(), &allow(&urls));
        assert_eq!(got, expected, "{missing}");
    }
}

#[test]
fn host8_allowlist_of_another_connection_is_rejected() {
    let got = validate_oidc_connection(&id("conn-b"), &config(), &allow_all());
    assert_eq!(
        got,
        rejected(CheckId::DestinationAllowlist, Kind::NotAllowed)
    );
}

#[test]
fn host8_malformed_issuer_and_jwks_uri_are_rejected() {
    let expected = rejected(CheckId::DestinationAllowlist, Kind::NotAllowed);
    for url in [
        "http://idp.example/tenant",
        "https://user@idp.example/tenant",
        "https://idp.example/tenant?x=1",
        "https://idp.example/tenant#x",
        "https://192.0.2.1/tenant",
        "https://idp.example/a/../tenant",
        "idp.example/tenant",
    ] {
        // 小文字の `https://` で始まらない値は、欄の行が許可リストより先に拒む。
        let prefixed = url.starts_with("https://");
        let want = |field| {
            if prefixed {
                expected
            } else {
                rejected(field, Kind::NotAllowed)
            }
        };
        let mut c = config();
        c.issuer = Some(url.to_owned());
        assert_eq!(run(&c), want(CheckId::Issuer), "issuer {url}");
        let mut c = config();
        c.jwks_uri = Some(url.to_owned());
        assert_eq!(run(&c), want(CheckId::JwksUri), "jwks_uri {url}");
    }
}

#[test]
fn host8_one_trailing_slash_of_the_issuer_is_dropped_for_discovery() {
    let mut c = config();
    c.issuer = Some(format!("{ISSUER}/"));
    assert_eq!(run(&c), Ok(()));
    c.issuer = Some(format!("{ISSUER}//"));
    assert_eq!(
        run(&c),
        rejected(CheckId::DestinationAllowlist, Kind::NotAllowed)
    );
}

#[test]
fn host8_destination_item_alone_rejects_missing_urls() {
    let row = [CheckItem {
        id: CheckId::DestinationAllowlist,
        stage: CheckStage::Registration,
        suite: ContractSuite::Oidc,
        refs: &[],
    }];
    let cases: [Break; 3] = [
        |c| c.issuer = None,
        |c| c.jwks_uri = None,
        |c| c.token_endpoint = None,
    ];
    for break_it in cases {
        let mut c = config();
        break_it(&mut c);
        let got = validate_rows_for_test(&row, &id("conn-a"), &c, &allow_all());
        assert_eq!(got, rejected(CheckId::DestinationAllowlist, Kind::Unset));
    }
}

#[test]
fn plg43_row_without_a_check_is_rejected() {
    let row = [CheckItem {
        id: CheckId::IdpEntityId,
        stage: CheckStage::Registration,
        suite: ContractSuite::Oidc,
        refs: &[],
    }];
    let got = validate_rows_for_test(&row, &id("conn-a"), &config(), &allow_all());
    assert_eq!(got, rejected(CheckId::IdpEntityId, Kind::NotImplemented));
}

#[test]
fn secr23_debug_of_config_and_error_holds_no_value() {
    const MARK: &str = "zzmarkzz";
    let c = OidcConnectionConfig {
        issuer: Some(format!("https://{MARK}.example")),
        client_id: Some(MARK.to_owned()),
        id_token_signing_alg: Some(MARK.to_owned()),
        jwks_uri: Some(MARK.to_owned()),
        token_endpoint: Some(MARK.to_owned()),
        code_challenge_methods: vec![MARK.to_owned()],
        client_secret_method: None,
        authorization_endpoint: Some(MARK.to_owned()),
        redirect_uri: Some(MARK.to_owned()),
        allowed_scopes: vec![MARK.to_owned()],
    };
    assert!(!format!("{c:?}").contains(MARK));
    let error = run(&c).unwrap_err();
    assert!(!format!("{error:?}").contains(MARK));
}

#[test]
fn plg42_badly_shaped_browser_urls_are_rejected_as_that_item() {
    let setters: [(CheckId, SetUrl); 2] = [
        (CheckId::AuthorizationEndpoint, |c, u| {
            c.authorization_endpoint = Some(u)
        }),
        (CheckId::RedirectUri, |c, u| c.redirect_uri = Some(u)),
    ];
    for url in [
        "http://rp.example/callback",
        "https://rp.example/callback?x=1",
        "https://rp.example/callback#f",
        "https://user@rp.example/callback",
        "https:///callback",
        "com.example.app:/callback",
        " https://rp.example/callback",
    ] {
        for (item, set) in setters {
            let mut c = config();
            set(&mut c, url.to_owned());
            assert_eq!(run(&c), rejected(item, Kind::NotAllowed), "{url:?}");
        }
    }
}

// Plugin が値にできない形（クエリ・`#`・userinfo・空白）は、登録の検査が先に拒む。
#[test]
fn plg42_urls_a_plugin_cannot_hold_are_rejected_at_registration() {
    let urls = [
        "https://idp.example/x?k=v",
        "https://idp.example/x#f",
        "https://u@idp.example/x",
        "https://idp.exa mple/x",
        "https://idp.example/x y",
        "https://idp.example/x\u{3000}y",
        "https://idp.example\\x",
    ];
    let cases: [(CheckId, SetUrl); 3] = [
        (CheckId::DestinationAllowlist, |c, u| c.jwks_uri = Some(u)),
        (CheckId::DestinationAllowlist, |c, u| {
            c.token_endpoint = Some(u)
        }),
        (CheckId::RedirectUri, |c, u| c.redirect_uri = Some(u)),
    ];
    for url in urls {
        // 一覧に無いことでなく、形で拒む。登録の検査は同じ解釈で宛先を読む。
        assert_eq!(
            OutboundAllowlist::new(ConnectionId::new("a").unwrap(), [url]).err(),
            Some(OutboundAllowlistError::InvalidDestination),
            "{url:?}"
        );
        for (n, (item, set)) in cases.into_iter().enumerate() {
            let mut c = config();
            set(&mut c, url.to_owned());
            assert_eq!(run(&c), rejected(item, Kind::NotAllowed), "{n} {url:?}");
        }
    }
}

// 認可要求の URL の照合で必ず落ちる値は、登録で拒む。
#[test]
fn plg42_values_that_cannot_appear_in_the_authorization_url_are_rejected() {
    let rejected_as = |item| rejected(item, Kind::NotAllowed);
    for client in ["a\nb", "a\tb", "a\u{7f}", "a\u{85}"] {
        let mut c = config();
        c.client_id = Some(client.to_owned());
        assert_eq!(run(&c), rejected_as(CheckId::ClientId), "{client:?}");
    }
    let mut c = config();
    c.client_id = Some("a".repeat(8192));
    assert_eq!(run(&c), Ok(()));
    c.client_id = Some("a".repeat(8193));
    assert_eq!(run(&c), rejected_as(CheckId::ClientId));

    let url = |len: usize| {
        let base = "https://rp.example/";
        format!("{base}{}", "a".repeat(len - base.len()))
    };
    let mut c = config();
    c.redirect_uri = Some(url(8192));
    assert_eq!(run(&c), Ok(()));
    c.redirect_uri = Some(url(8193));
    assert_eq!(run(&c), rejected_as(CheckId::RedirectUri));
    let mut c = config();
    c.authorization_endpoint = Some(url(8193));
    assert_eq!(run(&c), rejected_as(CheckId::AuthorizationEndpoint));
}

/// `len` バイトの `https://` の URL。
fn url_of_len(len: usize) -> String {
    let base = "https://long.example/";
    format!("{base}{}", "a".repeat(len - base.len()))
}

/// scheme が小文字の `https://` でない値。
const BAD_SCHEMES: [&str; 3] = [
    "HTTPS://idp.example/x",
    "Https://idp.example/x",
    "http://idp.example/x",
];

/// 値を欄に入れ、その値の宛先を許可リストにも足して確かめる（許可リストが理由の拒否にしない）。
fn run_with_url(set: SetUrl, url: &str) -> Result<(), ConnectionConfigError> {
    let mut c = config();
    set(&mut c, url.to_owned());
    let discovery = format!("{url}/.well-known/openid-configuration");
    let mut urls = vec![DISCOVERY, JWKS, TOKEN];
    // 許可リストは `http` の宛先を登録できない。
    if !url.starts_with("http://") {
        urls.extend([url, &discovery]);
    }
    validate_oidc_connection(&id("conn-a"), &c, &allow(&urls))
}

// `token_endpoint` は固有の行が無く、宛先の行で拒む。
#[test]
fn plg42_connection_urls_are_limited_in_length_and_scheme() {
    let fields: [(CheckId, SetUrl); 3] = [
        (CheckId::Issuer, |c, u| c.issuer = Some(u)),
        (CheckId::JwksUri, |c, u| c.jwks_uri = Some(u)),
        (CheckId::DestinationAllowlist, |c, u| {
            c.token_endpoint = Some(u)
        }),
    ];
    for (item, set) in fields {
        assert_eq!(
            run_with_url(set, "https://other.example/x"),
            Ok(()),
            "{item:?}"
        );
        assert_eq!(run_with_url(set, &url_of_len(8192)), Ok(()), "{item:?}");
        let expected = rejected(item, Kind::NotAllowed);
        assert_eq!(run_with_url(set, &url_of_len(8193)), expected, "{item:?}");
        for url in BAD_SCHEMES {
            assert_eq!(run_with_url(set, url), expected, "{item:?} {url}");
        }
    }
}
