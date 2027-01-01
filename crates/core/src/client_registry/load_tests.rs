//! 静的な登録の読み込みの試験（TASK-296 2/8。`OCL-1`・`OCL-3`・`SECR-11`・`SECR-13`・`SECR-30`）。
//! 期待は実装から導かず、試験側のリテラルで持つ。

use fandhe_auth_secret::SecretString;

use super::client_name::RejectionReason;
use super::client_secret::{ClientSecretFormReason, phc_fixture};
use super::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax,
};
use super::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
    RegistrationLoadErrorKind, RegistrationValue as V, UnknownItem,
};
use super::unbound::load_registrations as load_with_limit;
use super::{CLIENT_REGISTRATION_ITEM_NAMES, ClientType, TokenEndpointAuthMethod};
use crate::provider_profile::ProviderProfile;
use crate::signing_alg::SigningAlg;

fn dev_profile() -> ProviderProfile {
    ProviderProfile::development_for_issuer("http://localhost").unwrap()
}

/// 試験用の共通の上限（`u64::MAX`）で、プロファイルを指定して読む。上限は既存の試験の宣言した上限より大きい値で、要件の値ではない。
fn load_with_profile(
    entries: Vec<RegistrationEntry>,
    profile: ProviderProfile,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_with_limit(
        entries,
        profile,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
}

/// 本番のプロファイルで読む。
fn load_registrations(
    entries: Vec<RegistrationEntry>,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_with_profile(entries, ProviderProfile::Production)
}

// SECR-23: 秘密値らしい固定値をコミットしないため、試験の値は実行時に組み立てる。
fn runtime_value(i: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    (0..16)
        .map(|k| ALPHABET[(i * 31 + k * 7 + k * k) % ALPHABET.len()] as char)
        .collect()
}

fn t(s: &str) -> V {
    V::Text(s.to_owned())
}

fn l(items: &[&str]) -> V {
    V::TextList(items.iter().map(|s| (*s).to_owned()).collect())
}

fn entry(items: Vec<(&str, V)>) -> RegistrationEntry {
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

/// 必須の 10 項目を持つ public の入力。
fn required(id: &str) -> Vec<(&'static str, V)> {
    vec![
        ("client_id", t(id)),
        ("client_name", t("n")),
        ("client_type", t("public")),
        ("redirect_uris", l(&["https://x.example/cb"])),
        ("default_scopes", l(&["openid"])),
        ("grantable_scopes", l(&["openid", "profile"])),
        ("token_lifetime_secs", V::Integer(11)),
        ("declared_max_lifetime_secs", V::Integer(22)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(true)),
        ("stateless_verification_only", V::Flag(false)),
    ]
}

const REQUIRED_NAMES: [&str; 11] = [
    "client_id",
    "client_name",
    "client_type",
    "redirect_uris",
    "default_scopes",
    "grantable_scopes",
    "token_lifetime_secs",
    "declared_max_lifetime_secs",
    "dpop_required",
    "first_party_rp",
    "stateless_verification_only",
];

fn failure_of(items: Vec<(&str, V)>) -> LoadFailure {
    match load_registrations(vec![entry(items)]) {
        Ok(_) => panic!("expected a rejection"),
        Err(e) => e.failure().clone(),
    }
}

fn with(name: &'static str, v: V) -> Vec<(&'static str, V)> {
    let mut items: Vec<_> = required("a")
        .into_iter()
        .filter(|(n, _)| *n != name)
        .collect();
    items.push((name, v));
    items
}

#[test]
fn ocl1_three_confidential_clients_are_loaded_in_order() {
    let secret = phc_fixture(1);
    let mut a = with("client_type", t("confidential"));
    a.push(("token_endpoint_auth_method", t("private_key_jwt")));
    a.push(("verification_keys", l(&["jwk-a"])));
    let mut b = required("b");
    b.retain(|(n, _)| *n != "client_type");
    b.push(("client_type", t("confidential")));
    b.push(("token_endpoint_auth_method", t("private_key_jwt")));
    b.push(("verification_keys", l(&["jwk-b"])));
    b.push(("id_token_alg", V::Alg(SigningAlg::Rs256)));
    let mut c = required("c");
    c.retain(|(n, _)| *n != "client_type");
    c.push(("client_type", t("confidential")));
    c.push(("token_endpoint_auth_method", t("client_secret_basic")));
    c.push((
        "client_secret_hash",
        V::Secret(SecretString::new(secret.as_str())),
    ));
    c.push(("sector_identifier", t("c.example")));
    c.push(("backchannel_logout_uri", t("https://c.example/bcl")));
    c.push(("introspect_audiences", l(&["rs1"])));
    let loaded = load_registrations(vec![entry(a), entry(b), entry(c)]).unwrap();
    assert_eq!(loaded.len(), 3);
    assert!(!loaded.is_empty());
    let ids: Vec<_> = loaded.iter().map(|r| r.client_id().as_str()).collect();
    assert_eq!(ids, ["a", "b", "c"]);
    let a = loaded.get("a").unwrap();
    assert_eq!(a.client_type(), ClientType::Confidential);
    assert_eq!(
        a.token_endpoint_auth_method(),
        Some(TokenEndpointAuthMethod::PrivateKeyJwt)
    );
    assert_eq!(a.verification_keys()[0].as_str(), "jwk-a");
    assert_eq!(a.redirect_uris()[0].as_str(), "https://x.example/cb");
    assert_eq!(a.token_lifetime_secs().get(), 11);
    assert_eq!(a.declared_max_lifetime_secs().get(), 22);
    assert!(a.first_party_rp() && !a.dpop_required());
    assert_eq!(a.grantable_scopes().len(), 2);
    assert_eq!(
        loaded.get("b").unwrap().id_token_alg(),
        Some(SigningAlg::Rs256)
    );
    let c = loaded.get("c").unwrap();
    assert_eq!(
        c.token_endpoint_auth_method(),
        Some(TokenEndpointAuthMethod::ClientSecretBasic)
    );
    assert_eq!(c.sector_identifier().map(|s| s.as_str()), Some("c.example"));
    assert_eq!(c.backchannel_logout_uri(), Some("https://c.example/bcl"));
    assert!(c.introspect_audiences().contains("rs1"));
    // 秘密値は assert_eq! に渡さない（secret-values.md）。
    let same = c.client_secret_hash().map(|s| s.expose() == secret);
    assert!(same == Some(true), "stored client secret hash differs");
    assert!(loaded.get("z").is_none());
}

#[test]
fn public_client_loads_without_credentials_and_optionals_are_absent() {
    let loaded = load_registrations(vec![entry(required("p"))]).unwrap();
    let p = loaded.get("p").unwrap();
    assert_eq!(p.client_type(), ClientType::Public);
    assert!(p.backchannel_logout_uri().is_none());
    assert!(p.id_token_alg().is_none());
    assert!(p.token_endpoint_auth_method().is_none());
    assert!(p.verification_keys().is_empty());
    assert!(p.client_secret_hash().is_none());
    assert!(p.sector_identifier().is_none());
    assert!(p.introspect_audiences().is_empty());
}

#[test]
fn empty_input_loads_empty() {
    let loaded = load_registrations(vec![]).unwrap();
    assert!(loaded.is_empty() && loaded.get("a").is_none());
}

#[test]
fn loader_knows_every_listed_item() {
    // 一覧に項目が増えたら、この試験が落ちて読み込みの対応漏れに気づく。
    let known: Vec<&str> = REQUIRED_NAMES
        .iter()
        .copied()
        .chain([
            "backchannel_logout_uri",
            "id_token_alg",
            "token_endpoint_auth_method",
            "verification_keys",
            "client_secret_hash",
            "sector_identifier",
            "introspect_audiences",
            "allow_post",
        ])
        .collect();
    assert_eq!(known.len(), CLIENT_REGISTRATION_ITEM_NAMES.len());
    for n in CLIENT_REGISTRATION_ITEM_NAMES {
        assert!(known.contains(n), "item not covered by the loader tests");
    }
}

#[test]
fn each_required_item_missing_is_rejected_with_its_name() {
    for name in REQUIRED_NAMES {
        let mut items = required("a");
        items.retain(|(n, _)| *n != name);
        assert_eq!(failure_of(items), LoadFailure::MissingItem(name));
    }
}

#[test]
fn wrong_value_kinds_are_rejected_with_the_item_name() {
    let cases: Vec<(&'static str, V)> = vec![
        ("client_id", V::Flag(true)),
        ("client_name", V::Integer(1)),
        ("client_type", V::Integer(1)),
        ("redirect_uris", t("https://x.example/cb")),
        ("default_scopes", V::Flag(true)),
        ("grantable_scopes", t("openid")),
        ("token_lifetime_secs", t("11")),
        ("token_lifetime_secs", V::Integer(-1)),
        ("declared_max_lifetime_secs", V::Flag(true)),
        ("dpop_required", t("true")),
        ("first_party_rp", V::Integer(1)),
        ("backchannel_logout_uri", V::Flag(true)),
        ("id_token_alg", t("ES256")),
        ("token_endpoint_auth_method", V::Flag(true)),
        ("verification_keys", t("jwk")),
        ("client_secret_hash", t("hash")),
        ("sector_identifier", V::Integer(1)),
        ("introspect_audiences", t("rs")),
        ("allow_post", t("true")),
        ("allow_post", V::Integer(1)),
    ];
    for (name, v) in cases {
        assert_eq!(failure_of(with(name, v)), LoadFailure::InvalidItem(name));
    }
}

#[test]
fn only_exact_spellings_of_type_and_auth_method_are_accepted() {
    for bad in ["Public", "", "PUBLIC", "public "] {
        assert_eq!(
            failure_of(with("client_type", t(bad))),
            LoadFailure::InvalidItem("client_type")
        );
    }
    for bad in ["client_secret_post", "none", "Private_Key_Jwt", ""] {
        assert_eq!(
            failure_of(with("token_endpoint_auth_method", t(bad))),
            LoadFailure::InvalidItem("token_endpoint_auth_method")
        );
    }
}

#[test]
fn unknown_repeated_and_duplicate_client_id_are_rejected() {
    let mut items = required("a");
    items.push(("no_such_item", t("n")));
    assert_eq!(
        failure_of(items),
        LoadFailure::UnknownItem(UnknownItem::new(11))
    );
    let mut items = required("a");
    items.push(("dpop_required", V::Flag(true)));
    assert_eq!(
        failure_of(items),
        LoadFailure::RepeatedItem("dpop_required")
    );
    let e = load_registrations(vec![entry(required("a")), entry(required("a"))]).err();
    let e = e.unwrap();
    assert_eq!(
        (e.index(), e.failure()),
        (Some(1), &LoadFailure::RepeatedClientId)
    );
}

#[test]
fn one_bad_entry_rejects_everything_with_its_position() {
    let mut bad = required("b");
    bad.retain(|(n, _)| *n != "client_type");
    let e = load_registrations(vec![entry(required("a")), entry(bad)])
        .err()
        .unwrap();
    assert_eq!(e.index(), Some(1));
    assert_eq!(e.failure(), &LoadFailure::MissingItem("client_type"));
}

#[test]
fn secr11_secr13_secr30_no_value_reaches_debug_or_error_text() {
    let secret = phc_fixture(7);
    let mut items = with("client_type", t("confidential"));
    items.push(("token_endpoint_auth_method", t("client_secret_basic")));
    items.push((
        "client_secret_hash",
        V::Secret(SecretString::new(secret.as_str())),
    ));
    let e = entry(items);
    let mut outs = vec![format!("{e:?}"), format!("{e:#?}")];
    let loaded = load_registrations(vec![e]).unwrap();
    outs.push(format!("{loaded:?}"));
    outs.push(format!("{loaded:#?}"));
    // Text に入った秘密値は拒否され、誤りにも出力にも出ない。
    let mut bad = with("client_secret_hash", V::Text(secret.clone()));
    bad.push(("unknown", t(&secret)));
    let err = load_registrations(vec![entry(bad)]).err().unwrap();
    outs.push(format!("{err:?}"));
    outs.push(format!("{err}"));
    let err = load_registrations(vec![entry(with(
        "client_secret_hash",
        V::Text(secret.clone()),
    ))])
    .err()
    .unwrap();
    outs.extend([
        format!("{err:?}"),
        format!("{err}"),
        format!("{:?}", V::Text(secret.clone())),
    ]);
    // 項目名の側に入った秘密値も出さない。
    let mut keyed = required("a");
    keyed.push((secret.as_str(), t("x")));
    let err = load_registrations(vec![entry(keyed)]).err().unwrap();
    outs.extend([format!("{err:?}"), format!("{err}")]);
    for o in outs {
        assert!(!o.contains(secret.as_str()), "output shows a secret value");
        assert!(
            !o.contains("https://x.example"),
            "output shows an input value"
        );
    }
}

fn combo(
    ty: &str,
    method: Option<&str>,
    keys: bool,
    secret: Option<&str>,
) -> Vec<(&'static str, V)> {
    let mut items = with("client_type", t(ty));
    if let Some(m) = method {
        items.push(("token_endpoint_auth_method", t(m)));
    }
    if keys {
        items.push(("verification_keys", l(&["jwk"])));
    }
    if let Some(s) = secret {
        items.push(("client_secret_hash", V::Secret(SecretString::new(s))));
    }
    items
}

fn combo_text(items: Vec<(&'static str, V)>) -> String {
    load_registrations(vec![entry(items)])
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default()
}

#[test]
fn ocl5_three_wrong_combinations_are_rejected_with_the_item_name() {
    let s = runtime_value(3);
    let pre = "registration 0: rejected combination ";
    // (1) confidential で認証方式なし
    assert_eq!(
        combo_text(combo("confidential", None, false, None)),
        format!("{pre}token_endpoint_auth_method: required for a confidential client")
    );
    // (2) confidential で検証鍵も secret も無い
    assert_eq!(
        combo_text(combo("confidential", Some("private_key_jwt"), false, None)),
        format!("{pre}verification_keys: required by the registered authentication method")
    );
    assert_eq!(
        combo_text(combo(
            "confidential",
            Some("client_secret_basic"),
            false,
            None
        )),
        format!("{pre}client_secret_hash: required by the registered authentication method")
    );
    // (3) public が secret または検証鍵を持つ
    assert_eq!(
        combo_text(combo("public", None, false, Some(&s))),
        format!("{pre}client_secret_hash: not allowed for a public client")
    );
    assert_eq!(
        combo_text(combo("public", None, true, None)),
        format!("{pre}verification_keys: not allowed for a public client")
    );
    assert!(matches!(
        failure_of(combo("public", None, true, None)),
        LoadFailure::RejectedCombination(_)
    ));
}

#[test]
fn ocl5_valid_combinations_load() {
    let s = phc_fixture(4);
    assert!(load_registrations(vec![entry(required("a"))]).is_ok());
    assert!(
        load_registrations(vec![entry(combo(
            "confidential",
            Some("private_key_jwt"),
            true,
            None
        ))])
        .is_ok()
    );
    assert!(
        load_registrations(vec![entry(combo(
            "confidential",
            Some("client_secret_basic"),
            false,
            Some(&s)
        ))])
        .is_ok()
    );
    // 空の一覧は省略と区別できず、public では受理される。
    let mut items = required("a");
    items.push(("verification_keys", l(&[])));
    assert!(load_registrations(vec![entry(items)]).is_ok());
}

#[test]
fn ocl5_bad_second_entry_rejects_everything_at_position_one() {
    let e = load_registrations(vec![
        entry(required("a")),
        entry(with("client_type", t("confidential"))),
    ])
    .err()
    .unwrap();
    assert_eq!(e.index(), Some(1));
    assert!(matches!(e.failure(), LoadFailure::RejectedCombination(_)));
}

#[test]
fn ocl5_rejection_text_does_not_contain_secret_or_key() {
    let s = runtime_value(5);
    let mut items = combo("public", None, false, Some(&s));
    items.push(("verification_keys", l(&[s.as_str()])));
    let e = load_registrations(vec![entry(items)]).err().unwrap();
    for o in [format!("{e}"), format!("{e:?}"), format!("{e:#?}")] {
        assert!(!o.contains(s.as_str()), "output shows a secret value");
    }
}

#[test]
fn each_required_item_missing_has_a_reason_text_naming_it() {
    let expected: [(&str, &str); 10] = [
        ("client_id", "registration 0: missing item client_id"),
        ("client_name", "registration 0: missing item client_name"),
        ("client_type", "registration 0: missing item client_type"),
        (
            "redirect_uris",
            "registration 0: missing item redirect_uris",
        ),
        (
            "default_scopes",
            "registration 0: missing item default_scopes",
        ),
        (
            "grantable_scopes",
            "registration 0: missing item grantable_scopes",
        ),
        (
            "token_lifetime_secs",
            "registration 0: missing item token_lifetime_secs",
        ),
        (
            "declared_max_lifetime_secs",
            "registration 0: missing item declared_max_lifetime_secs",
        ),
        (
            "dpop_required",
            "registration 0: missing item dpop_required",
        ),
        (
            "first_party_rp",
            "registration 0: missing item first_party_rp",
        ),
    ];
    assert_eq!(expected.len(), 10);
    for (name, text) in expected {
        let mut items = required("a");
        items.retain(|(n, _)| *n != name);
        let e = load_registrations(vec![entry(items)]).err().unwrap();
        assert_eq!(e.to_string(), text);
    }
}

#[test]
fn missing_item_in_second_entry_reports_position_one() {
    let mut bad = required("b");
    bad.retain(|(n, _)| *n != "dpop_required");
    let e = load_registrations(vec![entry(required("a")), entry(bad)])
        .err()
        .unwrap();
    assert_eq!(e.to_string(), "registration 1: missing item dpop_required");
}

#[test]
fn ocl63_bad_client_name_is_rejected_by_the_loader() {
    let cases: [(&str, RejectionReason, &str); 4] = [
        (
            "",
            RejectionReason::Length,
            "length must be 1 to 64 characters",
        ),
        (
            "a\u{200B}b",
            RejectionReason::RejectedCodePoint,
            "contains a rejected code point",
        ),
        (
            " ab",
            RejectionReason::SurroundingWhiteSpace,
            "has leading or trailing white space",
        ),
        ("e\u{0301}", RejectionReason::NotNfc, "is not in NFC"),
    ];
    for (name, reason, why) in cases {
        let e = load_registrations(vec![
            entry(required("a")),
            entry(with("client_name", t(name))),
        ])
        .err()
        .unwrap();
        assert_eq!(e.index(), Some(1));
        let LoadFailure::RejectedItem(r) = e.failure() else {
            panic!("expected RejectedItem");
        };
        assert_eq!(r.item(), "client_name");
        assert_eq!(r.reason(), reason);
        assert_eq!(
            e.to_string(),
            format!("registration 1: rejected item client_name: {why}")
        );
    }
}

#[test]
fn rejected_client_name_text_does_not_contain_the_input() {
    let name = "zq\u{200B}marker";
    let e = load_registrations(vec![entry(with("client_name", t(name)))])
        .err()
        .unwrap();
    for out in [format!("{e}"), format!("{e:?}")] {
        assert!(!out.contains("zq"));
        assert!(!out.contains("marker"));
    }
}

fn unknown_text(items: Vec<(&str, V)>) -> String {
    load_registrations(vec![entry(items)])
        .err()
        .unwrap()
        .to_string()
}

#[test]
fn ocl3_ten_wrong_kinds_have_a_reason_text_naming_the_item() {
    let cases: [(&str, V); 10] = [
        ("client_id", V::Flag(true)),
        ("client_name", V::Integer(1)),
        ("client_type", V::Integer(1)),
        ("redirect_uris", t("x")),
        ("default_scopes", V::Flag(true)),
        ("token_lifetime_secs", t("11")),
        ("dpop_required", t("true")),
        ("first_party_rp", V::Integer(1)),
        ("id_token_alg", t("ES256")),
        ("introspect_audiences", t("rs")),
    ];
    for (name, v) in cases {
        let e = load_registrations(vec![entry(with(name, v))])
            .err()
            .unwrap();
        assert_eq!(
            e.to_string(),
            format!("registration 0: invalid item {name}")
        );
    }
}

#[test]
fn ocl3_ten_unknown_items_are_rejected_without_their_names() {
    let names = [
        "subject_type",
        "sub_unit",
        "sid_unit",
        "client_secret",
        "client_secret_post",
        "redirect_uri",
        "scopes",
        "contacts",
        "logo_uri",
        "tos_uri",
    ];
    assert_eq!(names.len(), 10);
    for name in names {
        let mut items = required("a");
        items.push((name, t("v")));
        assert_eq!(
            unknown_text(items),
            "registration 0: unknown item at position 11 (name withheld)"
        );
    }
}

/// SECR-11・SECR-23: 小文字だけの秘密値が名前に入っても、Display・Debug のどちらにも出ない。
#[test]
fn unknown_item_names_are_never_retained_or_printed() {
    let secretish = "correcthorsebatterystaple".to_owned();
    let long41 = "a".repeat(41);
    let hidden: Vec<&str> = vec![
        "",
        "client_id ",
        "a\nregistration 9: ok",
        "\u{3042}",
        "abc1",
        "somesecretpassword",
        &secretish,
        &long41,
    ];
    for name in hidden {
        let mut items = required("a");
        items.push((name, t("v")));
        let e = load_registrations(vec![entry(items)]).err().unwrap();
        assert_eq!(
            e.to_string(),
            "registration 0: unknown item at position 11 (name withheld)"
        );
        if !name.is_empty() {
            for out in [format!("{e}"), format!("{e:?}")] {
                assert!(!out.contains(name), "{out}");
            }
        }
        let LoadFailure::UnknownItem(u) = e.failure() else {
            panic!("expected UnknownItem");
        };
        assert_eq!(u.position(), 11);
    }
}

#[test]
fn unknown_or_wrong_kind_in_second_entry_rejects_everything_at_position_one() {
    let mut unknown = required("b");
    unknown.insert(0, ("extra_item", t("v")));
    let e = load_registrations(vec![entry(required("a")), entry(unknown)])
        .err()
        .unwrap();
    assert_eq!(e.index(), Some(1));
    assert_eq!(
        e.to_string(),
        "registration 1: unknown item at position 0 (name withheld)"
    );
    let e = load_registrations(vec![
        entry(required("a")),
        entry(with("dpop_required", t("true"))),
    ])
    .err()
    .unwrap();
    assert_eq!(e.index(), Some(1));
    assert_eq!(e.to_string(), "registration 1: invalid item dpop_required");
}

#[test]
fn ocl5_loaded_public_client_needs_pkce_but_no_credentials() {
    use super::public_exchange::{
        PresentedCredentials, PublicExchangeRejection, check_public_code_exchange,
    };
    use crate::db_contract::PkceS256Challenge;
    let loaded = load_registrations(vec![entry(required("p"))]).unwrap();
    let p = loaded.get("p").unwrap();
    let c = PkceS256Challenge::new(&[1u8; 32]).unwrap();
    assert_eq!(
        check_public_code_exchange(p, PresentedCredentials::Absent, Some(&c)),
        Ok(())
    );
    assert_eq!(
        check_public_code_exchange(p, PresentedCredentials::Absent, None),
        Err(PublicExchangeRejection::PkceMissing)
    );
}

#[test]
fn ocl13_loaded_https_bcl_is_accepted_and_absent_is_accepted() {
    let mut c = required("a");
    c.push(("backchannel_logout_uri", t("https://rp.example/bcl")));
    assert!(load_registrations(vec![entry(c), entry(required("b"))]).is_ok());
}

#[test]
fn ocl13_loaded_http_bcl_is_rejected_with_index() {
    use super::backchannel_logout::BackchannelLogoutReason;
    let mut bad = required("b");
    bad.push(("backchannel_logout_uri", t("http://rp.example/bcl")));
    let e = load_registrations(vec![entry(required("a")), entry(bad)])
        .err()
        .unwrap();
    assert_eq!(e.index(), Some(1));
    match e.failure() {
        LoadFailure::RejectedBackchannelLogoutUri(r) => {
            assert_eq!(r.item(), "backchannel_logout_uri");
            assert_eq!(r.reason(), BackchannelLogoutReason::NotHttps);
        }
        other => panic!("unexpected failure: {other:?}"),
    }
    assert_eq!(
        e.to_string(),
        "registration 1: rejected item backchannel_logout_uri: must be an https URL"
    );
}

#[test]
fn ocl13_loaded_userinfo_bcl_is_rejected_with_index() {
    use super::backchannel_logout::BackchannelLogoutReason;
    let uri = format!("{}://{}@rp.example/bcl", "https", "u:p");
    let mut bad = required("b");
    bad.push(("backchannel_logout_uri", t(&uri)));
    let e = load_registrations(vec![entry(required("a")), entry(bad)])
        .err()
        .unwrap();
    assert_eq!(e.index(), Some(1));
    match e.failure() {
        LoadFailure::RejectedBackchannelLogoutUri(r) => {
            assert_eq!(r.item(), "backchannel_logout_uri");
            assert_eq!(r.reason(), BackchannelLogoutReason::UserInfo);
        }
        other => panic!("unexpected failure: {other:?}"),
    }
    assert_eq!(
        e.to_string(),
        "registration 1: rejected item backchannel_logout_uri: must not contain user information"
    );
}

fn bcl_items(uri: &str) -> Vec<(&'static str, V)> {
    with("backchannel_logout_uri", t(uri))
}

#[test]
fn ocl13_dev_profile_accepts_localhost_http_and_production_rejects_it() {
    let uri = "http://localhost:8080/bcl";
    assert!(load_with_profile(vec![entry(bcl_items(uri))], dev_profile()).is_ok());
    let e = load_with_profile(vec![entry(bcl_items(uri))], ProviderProfile::Production)
        .err()
        .unwrap();
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedBackchannelLogoutUri(r)
            if r.reason() == super::backchannel_logout::BackchannelLogoutReason::NotHttps
    ));
}

#[test]
fn ocl13_dev_profile_rejects_userinfo_for_the_whole_load() {
    let uri = format!("http://{}@localhost/", "u:p");
    let e = load_with_profile(
        vec![entry(required("a")), entry(bcl_items(&uri))],
        dev_profile(),
    )
    .err()
    .unwrap();
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedBackchannelLogoutUri(r)
            if r.reason() == super::backchannel_logout::BackchannelLogoutReason::UserInfo
    ));
}

#[cfg(test)]
mod bcl_one_per_client_tests;
#[cfg(test)]
mod dev_non_localhost_tests;

// SECR-8・OCL-18: 保存値が PHC 文字列の形でなければ全体を拒否し、値は出さない。
#[test]
fn secr8_non_phc_client_secret_rejects_whole_set_without_value() {
    let plain = runtime_value(9);
    for bad in [plain.clone(), String::new()] {
        let e = load_registrations(vec![
            entry(required("a")),
            entry(combo(
                "confidential",
                Some("client_secret_basic"),
                false,
                Some(&bad),
            )),
        ])
        .err()
        .unwrap();
        assert_eq!(e.index(), Some(1));
        let LoadFailure::RejectedClientSecretForm(r) = e.failure() else {
            panic!("not a client secret form rejection");
        };
        assert_eq!(r.item(), "client_secret_hash");
        let want = if bad.is_empty() {
            ClientSecretFormReason::Empty
        } else {
            ClientSecretFormReason::NotPhcForm
        };
        assert_eq!(r.reason(), want);
        for o in [format!("{e:?}"), format!("{e}")] {
            assert!(
                bad.is_empty() || !o.contains(plain.as_str()),
                "output shows a secret value"
            );
        }
    }
}

#[test]
fn secr8_phc_client_secret_value_does_not_reach_output() {
    let s = phc_fixture(5);
    let loaded = load_registrations(vec![entry(combo(
        "confidential",
        Some("client_secret_basic"),
        false,
        Some(&s),
    ))])
    .unwrap();
    for o in [format!("{loaded:?}"), format!("{loaded:#?}")] {
        assert!(!o.contains(s.as_str()), "output shows a secret value");
    }
}

/// 受理される 3 通りの組み合わせに、`allow_post` の指定（`None` は省略）を足した入力。
fn accepted_combos(allow_post: Option<bool>) -> Vec<Vec<(&'static str, V)>> {
    let s = phc_fixture(6);
    let mut all = vec![
        required("a"),
        combo("confidential", Some("private_key_jwt"), true, None),
        combo("confidential", Some("client_secret_basic"), false, Some(&s)),
    ];
    if let Some(v) = allow_post {
        for items in &mut all {
            items.push(("allow_post", V::Flag(v)));
        }
    }
    all
}

#[test]
fn ocl19_allow_post_defaults_to_false() {
    for allow_post in [None, Some(false)] {
        for items in accepted_combos(allow_post) {
            let loaded = load_registrations(vec![entry(items)]).unwrap();
            assert!(!loaded.get("a").unwrap().allow_post());
        }
    }
}

#[test]
fn ocl19_allow_post_true_is_rejected_in_every_profile() {
    for profile in [ProviderProfile::Production, dev_profile()] {
        for first_party in [true, false] {
            for mut items in accepted_combos(Some(true)) {
                items.retain(|(n, _)| *n != "first_party_rp");
                items.push(("first_party_rp", V::Flag(first_party)));
                let e = load_with_profile(vec![entry(items)], profile).expect_err("must reject");
                assert_eq!(
                    (e.index(), e.item(), e.kind()),
                    (
                        Some(0),
                        Some("allow_post"),
                        RegistrationLoadErrorKind::RejectedValue
                    )
                );
                assert_eq!(
                    e.to_string(),
                    "registration 0: rejected item allow_post: client_secret_post is not allowed"
                );
            }
        }
    }
}

#[test]
fn ocl19_allow_post_true_in_second_entry_rejects_everything() {
    let mut second = required("b");
    second.push(("allow_post", V::Flag(true)));
    let e = load_registrations(vec![entry(required("a")), entry(second)]).expect_err("must reject");
    assert_eq!((e.index(), e.item()), (Some(1), Some("allow_post")));
}

fn redirect_items(id: &'static str, uris: &[&str]) -> Vec<(&'static str, V)> {
    let mut items = required(id);
    items.retain(|(n, _)| *n != "redirect_uris");
    items.push(("redirect_uris", l(uris)));
    items
}

#[test]
fn oprv73_loopback_http_redirect_uri_rejects_the_whole_load() {
    let e = load_registrations(vec![
        entry(required("a")),
        entry(redirect_items("b", &["http://127.0.0.1/cb"])),
    ])
    .expect_err("loopback http");
    assert_eq!(e.index(), Some(1));
    assert_eq!(e.item(), Some("redirect_uris"));
    assert_eq!(e.kind(), RegistrationLoadErrorKind::RejectedValue);
    assert_eq!(
        e.to_string(),
        "registration 1: rejected item redirect_uris: must be an https URL"
    );
}

#[test]
fn oprv73_dev_profile_also_rejects_localhost_http_redirect_uri() {
    let load_one =
        |uri: &str, profile| load_with_profile(vec![entry(redirect_items("a", &[uri]))], profile);
    assert!(load_one("https://app.example/cb", dev_profile()).is_ok());
    assert!(load_one("http://localhost:8080/cb", ProviderProfile::Production).is_err());
    for uri in [
        "http://localhost:8080/cb",
        "http://127.0.0.1/cb",
        "com.example.app:/cb",
    ] {
        let e = load_one(uri, dev_profile()).expect_err(uri);
        assert_eq!(e.item(), Some("redirect_uris"), "{uri}");
    }
}

#[test]
fn oprv7_accepted_redirect_uris_are_kept_as_written() {
    let uris = [
        "HTTPS://App.Example./cb",
        "https://app.example:8443/a%2F?x=1",
    ];
    let loaded = load_registrations(vec![entry(redirect_items("a", &uris))]).expect("loads");
    let c = loaded.iter().next().expect("one");
    let kept: Vec<&str> = c.redirect_uris().iter().map(|u| u.as_str()).collect();
    assert_eq!(kept, uris);
}

#[test]
fn oprv8_one_bad_redirect_uri_rejects_the_list_and_empty_list_loads() {
    let mixed = redirect_items("a", &["https://x.example/cb", "http://x.example/cb"]);
    assert!(load_registrations(vec![entry(mixed)]).is_err());
    let bad_first = redirect_items("a", &["http://x.example/cb", "https://x.example/cb"]);
    assert!(load_registrations(vec![entry(bad_first)]).is_err());
    assert!(load_registrations(vec![entry(redirect_items("a", &[]))]).is_ok());
}

#[test]
fn secr23_rejected_redirect_uri_does_not_reach_error_output() {
    let (user, path) = (runtime_value(1), runtime_value(2));
    let host = runtime_value(3).replace('_', "-");
    let uri = format!("http://{user}@{host}/{path}");
    let e = load_registrations(vec![entry(redirect_items("a", &[&uri]))]).expect_err("http");
    let out = format!("{e} {e:?} {e:#?}");
    for value in [&user, &host, &path] {
        assert!(!out.contains(value.as_str()), "value leaked");
    }
}
