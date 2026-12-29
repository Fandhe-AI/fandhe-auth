//! OAuth 2.0 の接続の登録の検査の試験（`PLG-42`）。値は試験専用の合成で、要件の値ではない。

use super::connection_check::{ConnectionConfigError, ConnectionConfigErrorKind as Kind};
use super::method_check::{CheckId, CheckItem, CheckStage, ContractSuite, method_check_table};
use super::oauth_connection_check::{
    OAuthConnectionConfig, validate_oauth_connection, validate_rows_for_test,
};
use super::{ClientSecretMethod, ConnectionId};
use crate::outbound_http::OutboundAllowlist;
use crate::plugin_registry::{ExternalAuthMethod, SubjectSource};

const AUTHORIZATION: &str = "https://idp.example/authorize";
const TOKEN: &str = "https://idp.example/token";
const USERINFO: &str = "https://api.example/userinfo";

fn id(value: &str) -> ConnectionId {
    ConnectionId::new(value).unwrap()
}

fn allow(urls: &[&str]) -> OutboundAllowlist {
    OutboundAllowlist::new(id("conn-a"), urls).unwrap()
}

fn allow_all() -> OutboundAllowlist {
    allow(&[AUTHORIZATION, TOKEN, USERINFO])
}

fn config() -> OAuthConnectionConfig {
    OAuthConnectionConfig {
        client_id: Some("client-a".to_owned()),
        authorization_endpoint: Some(AUTHORIZATION.to_owned()),
        token_endpoint: Some(TOKEN.to_owned()),
        userinfo_endpoint: Some(USERINFO.to_owned()),
        code_challenge_methods: vec!["S256".to_owned()],
        subject_source: Some(SubjectSource::OauthStableId),
        client_secret_method: Some(ClientSecretMethod::ClientSecretBasic),
        redirect_uri: Some("https://rp.example/callback".to_owned()),
        identity_namespace: Some("https://api.example".to_owned()),
        allowed_scopes: vec!["profile".to_owned()],
    }
}

fn run(config: &OAuthConnectionConfig) -> Result<(), ConnectionConfigError> {
    validate_oauth_connection(&id("conn-a"), config, &allow_all())
}

fn rejected(item: CheckId, kind: Kind) -> Result<(), ConnectionConfigError> {
    Err(ConnectionConfigError { item, kind })
}

fn row(id: CheckId) -> [CheckItem; 1] {
    [CheckItem {
        id,
        stage: CheckStage::Registration,
        suite: ContractSuite::OAuth,
        refs: &[],
    }]
}

type Break = fn(&mut OAuthConnectionConfig);
type SetUrl = fn(&mut OAuthConnectionConfig, String);

/// 項目を 1 つだけ欠かす例。宛先の行は、欠けが先の行で見つかるので許可リストの外で確かめる。
const MISSING: [(CheckId, Break); 10] = [
    (CheckId::ClientId, |c| c.client_id = None),
    (CheckId::AuthorizationEndpoint, |c| {
        c.authorization_endpoint = None
    }),
    (CheckId::TokenEndpoint, |c| c.token_endpoint = None),
    (CheckId::UserinfoEndpoint, |c| c.userinfo_endpoint = None),
    (CheckId::PkceS256Support, |c| {
        c.code_challenge_methods.clear()
    }),
    (CheckId::SubjectSource, |c| c.subject_source = None),
    (CheckId::ClientSecretMethod, |c| {
        c.client_secret_method = None
    }),
    (CheckId::RedirectUri, |c| c.redirect_uri = None),
    (CheckId::AllowedScopes, |c| c.allowed_scopes.clear()),
    (CheckId::IdentityNamespace, |c| c.identity_namespace = None),
];

#[test]
fn plg42_complete_config_is_accepted_without_a_signing_alg() {
    for method in [
        ClientSecretMethod::ClientSecretBasic,
        ClientSecretMethod::ClientSecretPost,
    ] {
        let mut c = config();
        c.client_secret_method = Some(method);
        assert_eq!(run(&c), Ok(()), "{method:?}");
    }
}

#[test]
fn plg42_each_missing_item_is_rejected_as_that_item() {
    for (item, break_it) in MISSING {
        let mut c = config();
        break_it(&mut c);
        assert_eq!(run(&c), rejected(item, Kind::Unset), "{item:?}");
    }
    let got = validate_oauth_connection(
        &id("conn-a"),
        &config(),
        &allow(&["https://other.example/x"]),
    );
    assert_eq!(
        got,
        rejected(CheckId::DestinationAllowlist, Kind::NotAllowed)
    );
}

#[test]
fn plg42_missing_cases_cover_the_registration_rows_of_the_table() {
    let rows: Vec<CheckId> = method_check_table(ExternalAuthMethod::OAuth)
        .specific
        .iter()
        .filter(|r| r.stage == CheckStage::Registration)
        .map(|r| r.id)
        .collect();
    let mut cases: Vec<CheckId> = MISSING.iter().map(|(item, _)| *item).collect();
    cases.push(CheckId::DestinationAllowlist);
    assert_eq!(rows, cases);
}

#[test]
fn plg42_empty_strings_are_unset() {
    let cases: [(CheckId, Break); 4] = [
        (CheckId::ClientId, |c| c.client_id = Some(String::new())),
        (CheckId::AuthorizationEndpoint, |c| {
            c.authorization_endpoint = Some(String::new())
        }),
        (CheckId::TokenEndpoint, |c| {
            c.token_endpoint = Some(String::new())
        }),
        (CheckId::UserinfoEndpoint, |c| {
            c.userinfo_endpoint = Some(String::new())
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
        (CheckId::ClientId, |c| c.client_id = Some(" ".to_owned())),
        (CheckId::AuthorizationEndpoint, |c| {
            c.authorization_endpoint = Some("\t".to_owned())
        }),
        (CheckId::TokenEndpoint, |c| {
            c.token_endpoint = Some("\n".to_owned())
        }),
        (CheckId::UserinfoEndpoint, |c| {
            c.userinfo_endpoint = Some("\u{3000}".to_owned())
        }),
    ];
    for (item, break_it) in cases {
        let mut c = config();
        break_it(&mut c);
        assert_eq!(run(&c), rejected(item, Kind::Unset), "{item:?}");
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
fn plg15_oidc_sub_is_not_a_subject_source_for_oauth() {
    let mut c = config();
    c.subject_source = Some(SubjectSource::OidcSub);
    assert_eq!(run(&c), rejected(CheckId::SubjectSource, Kind::NotAllowed));
}

#[test]
fn host8_each_destination_outside_the_allowlist_is_rejected() {
    let expected = rejected(CheckId::DestinationAllowlist, Kind::NotAllowed);
    for missing in [AUTHORIZATION, TOKEN, USERINFO] {
        let urls: Vec<&str> = [AUTHORIZATION, TOKEN, USERINFO]
            .into_iter()
            .filter(|u| *u != missing)
            .collect();
        let got = validate_oauth_connection(&id("conn-a"), &config(), &allow(&urls));
        assert_eq!(got, expected, "{missing}");
    }
}

#[test]
fn host8_allowlist_of_another_connection_is_rejected() {
    let got = validate_oauth_connection(&id("conn-b"), &config(), &allow_all());
    assert_eq!(
        got,
        rejected(CheckId::DestinationAllowlist, Kind::NotAllowed)
    );
}

#[test]
fn host8_malformed_destinations_are_rejected() {
    let expected = rejected(CheckId::DestinationAllowlist, Kind::NotAllowed);
    let setters: [(CheckId, SetUrl); 3] = [
        (CheckId::AuthorizationEndpoint, |c, u| {
            c.authorization_endpoint = Some(u)
        }),
        (CheckId::TokenEndpoint, |c, u| c.token_endpoint = Some(u)),
        (CheckId::UserinfoEndpoint, |c, u| {
            c.userinfo_endpoint = Some(u)
        }),
    ];
    for url in [
        "http://idp.example/token",
        "https://user@idp.example/token",
        "https://idp.example/token?x=1",
        "https://192.0.2.1/token",
    ] {
        for (item, set) in setters {
            let mut c = config();
            set(&mut c, url.to_owned());
            // 認可の宛先の形の悪さと、小文字の `https://` でない値は、固有の行が許可リストより先に拒む。
            let by_row = !url.starts_with("https://")
                || (item == CheckId::AuthorizationEndpoint && url != "https://192.0.2.1/token");
            let want = if by_row {
                rejected(item, Kind::NotAllowed)
            } else {
                expected
            };
            assert_eq!(run(&c), want, "{item:?} {url}");
        }
    }
}

#[test]
fn host8_destination_item_alone_rejects_missing_urls() {
    let cases: [Break; 3] = [
        |c| c.authorization_endpoint = None,
        |c| c.token_endpoint = None,
        |c| c.userinfo_endpoint = None,
    ];
    for break_it in cases {
        let mut c = config();
        break_it(&mut c);
        let rows = row(CheckId::DestinationAllowlist);
        let got = validate_rows_for_test(&rows, &id("conn-a"), &c, &allow_all());
        assert_eq!(got, rejected(CheckId::DestinationAllowlist, Kind::Unset));
    }
}

#[test]
fn plg43_row_without_a_check_is_rejected() {
    let rows = row(CheckId::AllowedSigningAlgorithms);
    let got = validate_rows_for_test(&rows, &id("conn-a"), &config(), &allow_all());
    let expected = rejected(CheckId::AllowedSigningAlgorithms, Kind::NotImplemented);
    assert_eq!(got, expected);
}

#[test]
fn secr23_debug_of_config_and_error_holds_no_value() {
    const MARK: &str = "zzmarkzz";
    let c = OAuthConnectionConfig {
        client_id: Some(MARK.to_owned()),
        authorization_endpoint: Some(MARK.to_owned()),
        token_endpoint: Some(MARK.to_owned()),
        userinfo_endpoint: Some(MARK.to_owned()),
        code_challenge_methods: vec![MARK.to_owned()],
        subject_source: None,
        client_secret_method: None,
        redirect_uri: Some(MARK.to_owned()),
        identity_namespace: Some(MARK.to_owned()),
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

// 名前空間の形は 2026-12-28 の利用者の答え。#7788 に記録。
#[test]
fn identity_namespace_of_the_accepted_shape_passes() {
    let longest = "a".repeat(128);
    for value in [
        "a",
        "7",
        longest.as_str(),
        "provider",
        "https://idp.example",
        "urn:example:idp",
        "a.b_c-d:e/f",
    ] {
        let mut c = config();
        c.identity_namespace = Some(value.to_owned());
        assert_eq!(run(&c), Ok(()), "{value:?}");
    }
}

#[test]
fn identity_namespace_of_another_shape_is_rejected_without_being_repaired() {
    let too_long = "a".repeat(129);
    let expected = rejected(CheckId::IdentityNamespace, Kind::NotAllowed);
    let mut values = vec![
        too_long,
        "Provider".to_owned(),
        "provideR".to_owned(),
        "https://IDP.example".to_owned(),
    ];
    for value in [
        " idp",
        "idp ",
        "idp x",
        "idp\n",
        "idp\nx",
        "idp\tx",
        "idp\u{0}x",
        "idp\u{7f}x",
        "idp\u{85}x",
        "idp\u{200b}x",
        "idp\u{200b}",
        "\u{200b}",
        "idéa",
        "ｉdp",
        "idp/",
        "idp.",
        "idp:",
        "idp_",
        "idp-",
        "-idp",
        ".idp",
        "/idp",
        "idp?x",
        "idp#x",
        "idp@x",
        "idp%x",
    ] {
        values.push(value.to_owned());
    }
    for value in values {
        let mut c = config();
        c.identity_namespace = Some(value.clone());
        assert_eq!(run(&c), expected, "{value:?}");
    }
}

// 無い・空・空白だけは、今までどおり未設定。
#[test]
fn identity_namespace_missing_or_blank_is_unset() {
    let expected = rejected(CheckId::IdentityNamespace, Kind::Unset);
    for value in [None, Some(""), Some("   "), Some("\n\t"), Some("\u{3000}")] {
        let mut c = config();
        c.identity_namespace = value.map(str::to_owned);
        assert_eq!(run(&c), expected, "{value:?}");
    }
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
    let mut urls = vec![AUTHORIZATION, TOKEN, USERINFO];
    // 許可リストは `http` の宛先を登録できない。
    if !url.starts_with("http://") {
        urls.push(url);
    }
    validate_oauth_connection(&id("conn-a"), &c, &allow(&urls))
}

#[test]
fn plg42_connection_urls_are_limited_in_length_and_scheme() {
    let fields: [(CheckId, SetUrl); 2] = [
        (CheckId::TokenEndpoint, |c, u| c.token_endpoint = Some(u)),
        (CheckId::UserinfoEndpoint, |c, u| {
            c.userinfo_endpoint = Some(u)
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
