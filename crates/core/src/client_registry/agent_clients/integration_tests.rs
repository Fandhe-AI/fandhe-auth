//! エージェント用クライアントを他のクライアントと同じ 1 回の読み込みに載せる試験
//! （TASK-301 2/4。`OCL-12`・`OCL-3`・`OCL-5`・`OCL-7`）。〔モック〕の単体試験で、`OCL-12` を確定にしない（`ACPT-7`）。
//! 期待は実装から導かず、試験側のリテラルで持つ。

use fandhe_auth_secret::SecretString;

use super::{agent_bearer_entry, agent_dpop_entry};
use crate::client_registry::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason, StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
    RegistrationValue as V,
};
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{CLIENT_REGISTRATION_ITEM_NAMES, ClientType, TokenEndpointAuthMethod};

/// 読み込みを呼ぶ唯一の箇所。
fn load(
    entries: Vec<RegistrationEntry>,
    common_max: u64,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(common_max),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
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

// SECR-23・SECR-8: 実行時に組み立てる PHC 形の値（読み込みが形を検査する）。
fn runtime_value() -> String {
    crate::client_registry::client_secret::phc_fixture(0)
}

/// 非エージェントの共通の項目。寿命・上限はエージェントの値（37/74・13/26）と重ならず、上限は 73 以下。
fn base(
    id: &str,
    kind: &str,
    lifetime: i64,
    declared: i64,
    first_party: bool,
) -> Vec<(&'static str, V)> {
    vec![
        ("client_id", t(id)),
        ("client_name", t("Other")),
        ("client_type", t(kind)),
        ("redirect_uris", l(&["https://x.example/cb"])),
        ("default_scopes", l(&["openid"])),
        ("grantable_scopes", l(&["openid", "profile"])),
        ("token_lifetime_secs", V::Integer(lifetime)),
        ("declared_max_lifetime_secs", V::Integer(declared)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(first_party)),
        ("stateless_verification_only", V::Flag(false)),
    ]
}

fn conf_jwt() -> RegistrationEntry {
    let mut v = base("conf-jwt", "confidential", 21, 53, false);
    v.push(("token_endpoint_auth_method", t("private_key_jwt")));
    v.push(("verification_keys", l(&["jwk-x"])));
    entry(v)
}

fn conf_basic() -> RegistrationEntry {
    let mut v = base("conf-basic", "confidential", 29, 61, false);
    v.push(("token_endpoint_auth_method", t("client_secret_basic")));
    v.push((
        "client_secret_hash",
        V::Secret(SecretString::new(runtime_value().as_str())),
    ));
    entry(v)
}

fn web_public() -> RegistrationEntry {
    entry(base("web-public", "public", 17, 43, true))
}

pub(super) fn others() -> Vec<RegistrationEntry> {
    vec![conf_jwt(), conf_basic(), web_public()]
}

/// `agent-dpop` と同じ形の項目を、実装を参照せず手で持つ（意図的な複製）。
fn agent_shaped_items() -> Vec<(&'static str, V)> {
    vec![
        ("client_id", t("agent-dpop")),
        ("client_name", t("Agent DPoP")),
        ("client_type", t("public")),
        ("redirect_uris", l(&[])),
        ("default_scopes", l(&["agent-test-a"])),
        ("grantable_scopes", l(&["agent-test-a"])),
        ("token_lifetime_secs", V::Integer(37)),
        ("declared_max_lifetime_secs", V::Integer(74)),
        ("dpop_required", V::Flag(true)),
        ("first_party_rp", V::Flag(false)),
        ("stateless_verification_only", V::Flag(false)),
    ]
}

fn with_item(
    mut v: Vec<(&'static str, V)>,
    name: &'static str,
    value: V,
) -> Vec<(&'static str, V)> {
    v.retain(|(n, _)| *n != name);
    v.push((name, value));
    v
}

fn without(mut v: Vec<(&'static str, V)>, name: &str) -> Vec<(&'static str, V)> {
    v.retain(|(n, _)| *n != name);
    v
}

/// 項目ごとの要約（資格情報の値は含めず、有無だけ）。
fn summary(r: &LoadedRegistrations, id: &str) -> String {
    let c = r.get(id).unwrap();
    format!(
        "{:?}|{:?}|{:?}|{}|{:?}|{:?}|{:?}|{}|{}|{}|{}",
        c.client_id().as_str(),
        c.client_type(),
        c.token_endpoint_auth_method(),
        c.verification_keys().len(),
        c.redirect_uris().len(),
        c.default_scopes(),
        c.grantable_scopes(),
        c.token_lifetime_secs().get(),
        c.declared_max_lifetime_secs().get(),
        c.dpop_required(),
        c.client_secret_hash().is_some() as u8 * 10 + c.first_party_rp() as u8,
    )
}

fn mixed() -> Vec<RegistrationEntry> {
    let mut v = vec![agent_dpop_entry(), agent_bearer_entry()];
    v.extend(others());
    v
}

#[test]
fn ocl12_agents_load_with_other_clients_in_one_call() {
    let r = load(mixed(), 100).unwrap();
    assert_eq!(r.len(), 5);
    let ids: Vec<_> = r.iter().map(|c| c.client_id().as_str()).collect();
    assert_eq!(
        ids,
        [
            "agent-dpop",
            "agent-bearer",
            "conf-jwt",
            "conf-basic",
            "web-public"
        ]
    );
    assert_eq!(
        r.get("conf-jwt").unwrap().client_type(),
        ClientType::Confidential
    );
    assert_eq!(
        r.get("conf-basic").unwrap().token_endpoint_auth_method(),
        Some(TokenEndpointAuthMethod::ClientSecretBasic)
    );
    assert_eq!(
        r.get("web-public").unwrap().client_type(),
        ClientType::Public
    );
    let d = r.get("agent-dpop").unwrap();
    assert_eq!(d.client_type(), ClientType::Public);
    assert_eq!(d.token_lifetime_secs().get(), 37);
    assert_eq!(d.declared_max_lifetime_secs().get(), 74);
    assert!(d.dpop_required());
    let b = r.get("agent-bearer").unwrap();
    assert_eq!(b.token_lifetime_secs().get(), 13);
    assert_eq!(b.declared_max_lifetime_secs().get(), 26);
    assert!(!b.dpop_required());
    for c in [d, b] {
        assert!(c.token_endpoint_auth_method().is_none());
        assert!(c.verification_keys().is_empty());
        assert!(c.client_secret_hash().is_none());
        assert!(c.redirect_uris().is_empty());
    }
}

#[test]
fn ocl12_other_clients_unchanged_by_agent_entries() {
    let alone = load(others(), 100).unwrap();
    let together = load(mixed(), 100).unwrap();
    for id in ["conf-jwt", "conf-basic", "web-public"] {
        assert_eq!(summary(&alone, id), summary(&together, id));
    }
}

#[test]
fn ocl12_agent_values_independent_of_position() {
    let front = load(mixed(), 100).unwrap();
    let mut v = others();
    v.push(agent_dpop_entry());
    v.push(agent_bearer_entry());
    let back = load(v, 100).unwrap();
    for id in ["agent-dpop", "agent-bearer"] {
        assert_eq!(summary(&front, id), summary(&back, id));
    }
}

#[test]
fn ocl12_agent_over_declared_max_rejects_whole_set() {
    let over = with_item(agent_shaped_items(), "token_lifetime_secs", V::Integer(75));
    let mut v = others();
    v.push(entry(over));
    let e = load(v, 100).expect_err("whole set must be rejected");
    assert_eq!(e.index(), Some(3));
    match e.failure() {
        LoadFailure::RejectedLifetime(r) => {
            assert_eq!(r.item(), "token_lifetime_secs");
            assert_eq!(r.reason(), LifetimeLimitReason::ExceedsDeclaredMax);
        }
        _ => panic!("expected a lifetime rejection"),
    }
}

#[test]
fn ocl12_agent_over_common_max_rejected_like_others() {
    let mut v = vec![conf_jwt()];
    v.push(agent_dpop_entry());
    v.push(web_public());
    let e = load(v, 73).expect_err("must be rejected");
    assert_eq!(e.index(), Some(1));
    match e.failure() {
        LoadFailure::RejectedLifetime(r) => {
            assert_eq!(r.item(), "declared_max_lifetime_secs");
            assert_eq!(r.reason(), LifetimeLimitReason::ExceedsCommonMax);
        }
        _ => panic!("expected a lifetime rejection"),
    }
}

#[test]
fn ocl12_agent_missing_dpop_required_is_missing_item() {
    let a = load(
        vec![entry(without(agent_shaped_items(), "dpop_required"))],
        100,
    )
    .err()
    .unwrap();
    let o = load(
        vec![entry(without(
            base("p", "public", 17, 43, true),
            "dpop_required",
        ))],
        100,
    )
    .err()
    .unwrap();
    assert_eq!(a.failure(), &LoadFailure::MissingItem("dpop_required"));
    assert_eq!(a.failure(), o.failure());
}

#[test]
fn ocl12_agent_unknown_item_rejected_by_position() {
    let mut items = agent_shaped_items();
    items.push(("agent_only_item", V::Flag(true)));
    let e = load(vec![entry(items)], 100).err().unwrap();
    assert_eq!(e.index(), Some(0));
    match e.failure() {
        LoadFailure::UnknownItem(u) => assert_eq!(u.position(), 11),
        _ => panic!("expected an unknown item rejection"),
    }
}

#[test]
fn ocl12_client_id_shared_with_agent_is_repeated() {
    let dup = entry(with_item(
        base("x", "public", 17, 43, true),
        "client_id",
        t("agent-dpop"),
    ));
    let e = load(vec![agent_dpop_entry(), dup], 100).err().unwrap();
    assert_eq!(e.index(), Some(1));
    assert_eq!(e.failure(), &LoadFailure::RepeatedClientId);
}

#[test]
fn ocl12_agent_items_are_all_in_common_list() {
    for (name, _) in agent_shaped_items() {
        assert!(CLIENT_REGISTRATION_ITEM_NAMES.contains(&name), "{name}");
    }
}

// 発見的な走査。人のレビュー（TASK-83）の代わりにならない。
#[test]
fn ocl12_agent_module_has_no_own_loader() {
    let src = include_str!("../agent_clients.rs");
    assert!(src.contains("fn agent_dpop_entry"));
    for needle in ["ClientRegistration {", "check_", "fn load", "fn convert"] {
        assert!(!src.contains(needle), "{needle}");
    }
}
