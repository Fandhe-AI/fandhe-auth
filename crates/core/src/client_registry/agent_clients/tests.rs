//! エージェント用クライアントの登録の入力の試験（TASK-301 1/4。`OCL-12`・`OCL-5`）。
//! 期待は実装から導かず、試験側のリテラルで持つ。

use fandhe_auth_secret::SecretString;

use super::{AGENT_BEARER, AGENT_DPOP, agent_bearer_entry, agent_dpop_entry};
use crate::client_registry::ClientType;
use crate::client_registry::credentials::CombinationReason;
use crate::client_registry::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError, RegistrationValue,
};
use crate::client_registry::unbound::load_registrations as load_with_limit;

/// 試験用の共通の上限。登録の寿命より大きい値で、要件の値ではない。
fn load(entries: Vec<RegistrationEntry>) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_with_limit(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
}

/// 実装の 2 件の入力（`agent_dpop_entry`・`agent_bearer_entry`）を、共通の上限つきで読み込む。
fn loaded() -> LoadedRegistrations {
    load(vec![agent_dpop_entry(), agent_bearer_entry()]).unwrap()
}

/// 期待の集合を試験側のリテラルから作る。
fn set(v: &[&str]) -> std::collections::BTreeSet<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn ocl12_agent_clients_load_as_public() {
    let r = loaded();
    assert_eq!(r.len(), 2);
    assert_eq!(
        r.get("agent-dpop").unwrap().client_type(),
        ClientType::Public
    );
    assert_eq!(
        r.get("agent-bearer").unwrap().client_type(),
        ClientType::Public
    );
    assert_eq!(AGENT_DPOP, "agent-dpop");
    assert_eq!(AGENT_BEARER, "agent-bearer");
}

#[test]
fn ocl12_registration_carries_scope_lifetime_and_dpop() {
    let r = loaded();
    let d = r.get("agent-dpop").unwrap();
    assert_eq!(d.default_scopes(), &set(&["agent-test-a"]));
    assert_eq!(
        d.grantable_scopes(),
        &set(&["agent-test-a", "agent-test-b"])
    );
    assert_eq!(d.token_lifetime_secs().get(), 37);
    assert_eq!(d.declared_max_lifetime_secs().get(), 74);
    assert!(d.dpop_required());
    let b = r.get("agent-bearer").unwrap();
    assert_eq!(b.default_scopes(), &set(&["agent-test-a"]));
    assert_eq!(b.grantable_scopes(), &set(&["agent-test-a"]));
    assert_eq!(b.token_lifetime_secs().get(), 13);
    assert_eq!(b.declared_max_lifetime_secs().get(), 26);
    assert!(!b.dpop_required());
}

#[test]
fn ocl12_agent_clients_have_no_credentials() {
    let r = loaded();
    for id in ["agent-dpop", "agent-bearer"] {
        let c = r.get(id).unwrap();
        assert!(c.token_endpoint_auth_method().is_none());
        assert!(c.verification_keys().is_empty());
        assert!(c.client_secret_hash().is_none());
        assert!(c.redirect_uris().is_empty());
        assert!(!c.first_party_rp());
    }
}

// SECR-23: 秘密値らしい固定値をコミットしないため、実行時に組み立てる。
fn runtime_secret() -> String {
    (0..16)
        .map(|k| char::from(b'a' + ((k * 7 + 3) % 26) as u8))
        .collect()
}

fn rejection_of(extra: (&str, RegistrationValue)) -> (&'static str, CombinationReason) {
    // 拒否の試験は実装の入力を流用せず、`entry_items` の独立した入力へ 1 項目だけ足して検査する
    // （実装側の値の変更で、検査する入力が暗黙に変わらないようにするため）。
    let mut items = entry_items();
    items.push((extra.0.to_owned(), extra.1));
    let e = load(vec![RegistrationEntry::new(items)]).err().unwrap();
    match e.failure() {
        LoadFailure::RejectedCombination(r) => (r.item(), r.reason()),
        _ => panic!("expected a combination rejection"),
    }
}

/// `agent_dpop_entry` と同じ形の入力を、実装を参照せず手で持つ（意図的な複製。期待を実装から導かない）。
fn entry_items() -> Vec<(String, RegistrationValue)> {
    use RegistrationValue as V;
    let t = |s: &str| V::Text(s.to_owned());
    vec![
        ("client_id".to_owned(), t("agent-dpop")),
        ("client_name".to_owned(), t("Agent DPoP")),
        ("client_type".to_owned(), t("public")),
        ("redirect_uris".to_owned(), V::TextList(vec![])),
        (
            "default_scopes".to_owned(),
            V::TextList(vec!["agent-test-a".to_owned()]),
        ),
        (
            "grantable_scopes".to_owned(),
            V::TextList(vec!["agent-test-a".to_owned()]),
        ),
        ("token_lifetime_secs".to_owned(), V::Integer(37)),
        ("declared_max_lifetime_secs".to_owned(), V::Integer(74)),
        ("dpop_required".to_owned(), V::Flag(true)),
        ("first_party_rp".to_owned(), V::Flag(false)),
        ("stateless_verification_only".to_owned(), V::Flag(false)),
    ]
}

#[test]
fn ocl12_agent_entry_with_credentials_is_rejected() {
    let s = runtime_secret();
    let (item, reason) = rejection_of((
        "client_secret_hash",
        RegistrationValue::Secret(SecretString::new(s.as_str())),
    ));
    assert_eq!(item, "client_secret_hash");
    assert_eq!(reason, CombinationReason::NotAllowedForPublic);
    let (item, reason) = rejection_of((
        "token_endpoint_auth_method",
        RegistrationValue::Text("client_secret_basic".to_owned()),
    ));
    assert_eq!(item, "token_endpoint_auth_method");
    assert_eq!(reason, CombinationReason::NotAllowedForPublic);
}

#[test]
fn ocl12_no_exchange_scope_in_agent_registrations() {
    let r = loaded();
    for id in ["agent-dpop", "agent-bearer"] {
        let c = r.get(id).unwrap();
        assert!(!c.grantable_scopes().contains("token_exchange"));
        assert!(!c.default_scopes().contains("token_exchange"));
    }
}
