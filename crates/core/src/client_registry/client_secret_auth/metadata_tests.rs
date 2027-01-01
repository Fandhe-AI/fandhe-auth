//! discovery に載せる認証方式の名前の試験（`OCL-19`・`OPRV-43`・`OCL-29`。〔モック〕）。
//!
//! 期待は試験側のリテラルで持つ。認証との突き合わせは、照合の口の代わりの実装を使う。

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::super::auth_methods_metadata::token_endpoint_auth_methods_supported;
use super::super::client_secret::phc_fixture;
use super::tests::{
    Answers, BASIC, FIRST_PARTY_N, FakePort, allow, entry, entry_marked, first_party_basic, load,
    method, registrations, run, secret,
};
use super::{authenticate_client_secret_basic, authenticate_client_secret_post};
use crate::client_registry::unbound::with_allow_post;
use crate::client_registry::{LoadedRegistrations, RegistrationEntry, RegistrationValue as V};

const BASIC_NAME: &str = "client_secret_basic";
const POST_NAME: &str = "client_secret_post";
const JWT_NAME: &str = "private_key_jwt";
const NONE_NAME: &str = "none";

fn names(registrations: &LoadedRegistrations) -> Vec<&'static str> {
    token_endpoint_auth_methods_supported(registrations)
        .into_iter()
        .collect()
}

fn public(first_party: bool, id: &str) -> RegistrationEntry {
    entry_marked(first_party, id, "public", vec![])
}

fn private_key_jwt(first_party: bool, id: &str) -> RegistrationEntry {
    let jwk = V::TextList(vec!["jwk".to_owned()]);
    let extra = vec![method(JWT_NAME), ("verification_keys", jwk)];
    entry_marked(first_party, id, "confidential", extra)
}

fn basic(i: usize) -> RegistrationEntry {
    let hash = V::Secret(SecretString::new(phc_fixture(i)));
    let extra = vec![method(BASIC_NAME), ("client_secret_hash", hash)];
    entry(BASIC[i], "confidential", extra)
}

#[test]
fn oprv43_no_registration_lists_nothing() {
    assert_eq!(names(&load(vec![])), Vec::<&str>::new());
}

#[test]
fn oprv43_public_only_lists_none() {
    assert_eq!(names(&load(vec![public(false, "public")])), [NONE_NAME]);
}

#[test]
fn oprv43_private_key_jwt_only_lists_private_key_jwt() {
    let regs = load(vec![private_key_jwt(false, "jwt")]);
    assert_eq!(names(&regs), [JWT_NAME]);
}

#[test]
fn ocl19_secret_clients_list_basic_once_and_no_post() {
    let regs = load(vec![basic(0), basic(1), basic(2)]);
    assert_eq!(names(&regs), [BASIC_NAME]);
}

#[test]
fn ocl19_mixed_loaded_registrations_never_list_post() {
    assert_eq!(names(&registrations()), [BASIC_NAME, NONE_NAME, JWT_NAME]);
}

#[test]
fn ocl29_first_party_secret_client_lists_nothing() {
    let regs = load(vec![first_party_basic()]);
    assert_eq!(names(&regs), Vec::<&str>::new());
}

#[test]
fn ocl29_first_party_private_key_jwt_lists_private_key_jwt() {
    let regs = load(vec![private_key_jwt(true, "rp-jwt")]);
    assert_eq!(names(&regs), [JWT_NAME]);
}

#[test]
fn ocl29_first_party_public_lists_nothing() {
    let regs = load(vec![public(true, "rp-public")]);
    assert_eq!(names(&regs), Vec::<&str>::new());
}

#[test]
fn ocl19_allow_post_adds_post() {
    let regs = with_allow_post(load(vec![basic(0)]), BASIC[0]);
    assert_eq!(names(&regs), [BASIC_NAME, POST_NAME]);
}

#[test]
fn ocl29_allow_post_on_non_secret_client_adds_nothing() {
    let cases = [
        (first_party_basic(), "first-party", Vec::new()),
        (public(false, "public"), "public", vec![NONE_NAME]),
        (private_key_jwt(false, "jwt"), "jwt", vec![JWT_NAME]),
    ];
    for (entry, id, expected) in cases {
        let regs = with_allow_post(load(vec![entry]), id);
        assert_eq!(names(&regs), expected, "{id}");
    }
}

/// 名前が載ることと、正しい secret で通る登録があることが一致する。
#[test]
fn oprv43_listed_secret_methods_match_what_authentication_accepts() {
    let sets = [
        ("mixed", registrations()),
        ("post allowed", with_allow_post(registrations(), BASIC[0])),
        ("first party only", load(vec![first_party_basic()])),
    ];
    let ids: Vec<(&str, usize)> = BASIC
        .iter()
        .copied()
        .enumerate()
        .map(|(i, id)| (id, i))
        .chain([("first-party", FIRST_PARTY_N)])
        .collect();
    let port = FakePort::new(Answers::Table);
    let mut seen = BTreeSet::new();
    for (label, regs) in &sets {
        let basic_ok = ids.iter().any(|&(id, i)| {
            let presented = secret(i);
            run(authenticate_client_secret_basic(
                &allow(),
                &port,
                regs,
                id,
                &presented,
            ))
            .is_ok()
        });
        let post_ok = ids.iter().any(|&(id, i)| {
            let presented = secret(i);
            run(authenticate_client_secret_post(
                &allow(),
                &port,
                regs,
                id,
                &presented,
            ))
            .is_ok()
        });
        let listed = token_endpoint_auth_methods_supported(regs);
        assert_eq!(listed.contains(BASIC_NAME), basic_ok, "basic: {label}");
        assert_eq!(listed.contains(POST_NAME), post_ok, "post: {label}");
        seen.insert((basic_ok, post_ok));
    }
    // 通る側と通らない側の両方を比べたことを固定する。
    let expected = BTreeSet::from([(true, false), (true, true), (false, false)]);
    assert_eq!(seen, expected);
}
