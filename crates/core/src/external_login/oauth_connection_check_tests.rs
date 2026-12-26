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

/// 項目を 1 つだけ欠かす例。宛先の行は、欠けが先の行で見つかるので許可リストの外で確かめる。
const MISSING: [(CheckId, Break); 7] = [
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
    let setters: [fn(&mut OAuthConnectionConfig, String); 3] = [
        |c, u| c.authorization_endpoint = Some(u),
        |c, u| c.token_endpoint = Some(u),
        |c, u| c.userinfo_endpoint = Some(u),
    ];
    for url in [
        "http://idp.example/token",
        "https://user@idp.example/token",
        "https://idp.example/token?x=1",
        "https://192.0.2.1/token",
    ] {
        for (index, set) in setters.iter().enumerate() {
            let mut c = config();
            set(&mut c, url.to_owned());
            assert_eq!(run(&c), expected, "{index} {url}");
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
    };
    assert!(!format!("{c:?}").contains(MARK));
    let error = run(&c).unwrap_err();
    assert!(!format!("{error:?}").contains(MARK));
}
