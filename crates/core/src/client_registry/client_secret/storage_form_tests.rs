//! 読み込んだ登録の集合で client secret の列の保存形を検査する試験（`SECR-8`・`OCL-18`・`OCL-19`・`SECR-23`。TASK-507 3/4）。
//! 「列」は登録の項目 `client_secret_hash`（DB の表の検査は組込み先の担当）。期待は実装の関数から導かず、試験側のリテラルと素朴な字句の判定で持つ。
//! 〔モック〕相当の単体の試験で、`SECR-8` の充足・確定の根拠にしない（`ACPT-7`・`CG-2`）。

use fandhe_auth_secret::SecretString;

use super::{ClientSecretFormReason, phc_fixture};
use crate::client_registry::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
    RegistrationValue as V, UnknownItem,
};
use crate::client_registry::tests::base;
use crate::client_registry::unbound::load_registrations as load_with_limit;
use crate::client_registry::{
    CLIENT_REGISTRATION_ITEM_NAMES, ClientRegistration, ClientType, TokenEndpointAuthMethod,
};
use crate::provider_profile::ProviderProfile;

fn load(entries: Vec<RegistrationEntry>) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_with_limit(
        entries,
        ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
}

// SECR-23: 平文らしい値は実行時に組み立てる。
fn plain_value(i: usize) -> String {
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

/// 必須の 11 項目（種別は public）。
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

fn entry(items: Vec<(&'static str, V)>) -> RegistrationEntry {
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

fn combo(
    id: &str,
    ty: &str,
    method: Option<&str>,
    keys: bool,
    secret: Option<&str>,
) -> Vec<(&'static str, V)> {
    let mut items: Vec<_> = required(id)
        .into_iter()
        .filter(|(n, _)| *n != "client_type")
        .collect();
    items.push(("client_type", t(ty)));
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

/// 試験側の字句の判定: 先頭・6 片・渡した値とのバイト一致。実装の `is_phc_form` は使わない。
fn looks_like_given_phc(stored: &SecretString, given: &[String]) -> bool {
    let v = stored.expose();
    v.starts_with("$argon2id$v=19$m=") && v.split('$').count() == 6 && given.iter().any(|g| g == v)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    used_phc: usize,
    used_bad: usize,
    unused_empty: usize,
    unused_filled: usize,
}

/// 各登録の列を数える。値は比較の bool だけに使い、出力へ渡さない。
fn tally(items: &[(&ClientRegistration, bool)], phc_values: &[String]) -> Tally {
    let mut t = Tally::default();
    for (reg, used) in items {
        match (reg.client_secret_hash(), *used) {
            (Some(s), true) if looks_like_given_phc(s, phc_values) => t.used_phc += 1,
            (_, true) => t.used_bad += 1,
            (None, false) => t.unused_empty += 1,
            (Some(_), false) => t.unused_filled += 1,
        }
    }
    t
}

/// 種別・方式の試験側の表（confidential かつ `client_secret_basic` だけが使う）。
fn expected_use(ty: &str, method: Option<&str>) -> bool {
    matches!((ty, method), ("confidential", Some("client_secret_basic")))
}

#[derive(Clone, Copy)]
enum Kind {
    None,
    Phc,
    Plain,
    Empty,
}

#[test]
fn secr8_loaded_matrix_stores_only_phc_or_empty() {
    let phc = phc_fixture(1);
    let plain = plain_value(2);
    let mut accepted = 0;
    let mut violations = 0;
    for ty in ["public", "confidential"] {
        for method in [None, Some("private_key_jwt"), Some("client_secret_basic")] {
            for keys in [false, true] {
                for kind in [Kind::None, Kind::Phc, Kind::Plain, Kind::Empty] {
                    let secret = match kind {
                        Kind::None => None,
                        Kind::Phc => Some(phc.as_str()),
                        Kind::Plain => Some(plain.as_str()),
                        Kind::Empty => Some(""),
                    };
                    // 受理は 3 通りだけ（試験側のリテラル）。
                    let want_ok = matches!(
                        (ty, method, keys, kind),
                        ("public", None, false, Kind::None)
                            | ("confidential", Some("private_key_jwt"), true, Kind::None)
                            | (
                                "confidential",
                                Some("client_secret_basic"),
                                false,
                                Kind::Phc
                            )
                    );
                    let r = load(vec![entry(combo("a", ty, method, keys, secret))]);
                    assert_eq!(
                        r.is_ok(),
                        want_ok,
                        "acceptance differs for ty={ty} method={method:?} keys={keys}"
                    );
                    let Ok(loaded) = r else { continue };
                    accepted += 1;
                    let used = expected_use(ty, method);
                    for reg in loaded.iter() {
                        let has = reg.client_secret_hash().is_some();
                        let form_ok = reg
                            .client_secret_hash()
                            .is_none_or(|s| looks_like_given_phc(s, std::slice::from_ref(&phc)));
                        if has != used || !form_ok {
                            violations += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(accepted, 3);
    assert_eq!(violations, 0, "stored column form violations");
}

/// 3 種の受理される登録を各 3 件。添字 k = 0 public、1 private_key_jwt、2 client_secret_basic。
fn nine(phcs: &[String]) -> Vec<Vec<(&'static str, V)>> {
    (0..9)
        .map(|i| {
            let id = format!("c{i}");
            match i % 3 {
                0 => combo(&id, "public", None, false, None),
                1 => combo(&id, "confidential", Some("private_key_jwt"), true, None),
                _ => combo(
                    &id,
                    "confidential",
                    Some("client_secret_basic"),
                    false,
                    Some(&phcs[i / 3]),
                ),
            }
        })
        .collect()
}

fn phc_set() -> Vec<String> {
    (0..3).map(|i| phc_fixture(10 + i)).collect()
}

#[test]
fn secr8_mixed_set_unused_clients_have_empty_column() {
    let phcs = phc_set();
    let loaded = load(nine(&phcs).into_iter().map(entry).collect()).unwrap();
    assert_eq!(loaded.len(), 9);
    let items: Vec<(&ClientRegistration, bool)> = loaded
        .iter()
        .enumerate()
        .map(|(i, r)| (r, i % 3 == 2))
        .collect();
    assert_eq!(
        tally(&items, &phcs),
        Tally {
            used_phc: 3,
            used_bad: 0,
            unused_empty: 6,
            unused_filled: 0
        }
    );
}

#[test]
fn secr8_set_with_plain_secret_stores_nothing() {
    let phcs = phc_set();
    let plain = plain_value(3);
    for (bad, empty) in [(plain.as_str(), false), ("", true)] {
        let mut sets = nine(&phcs);
        sets[5] = combo(
            "c5",
            "confidential",
            Some("client_secret_basic"),
            false,
            Some(bad),
        );
        let e = load(sets.into_iter().map(entry).collect()).err().unwrap();
        assert_eq!(e.index(), Some(5));
        let LoadFailure::RejectedClientSecretForm(r) = e.failure() else {
            panic!("not a client secret form rejection");
        };
        assert_eq!(r.item(), "client_secret_hash");
        let want = if empty {
            ClientSecretFormReason::Empty
        } else {
            ClientSecretFormReason::NotPhcForm
        };
        assert_eq!(r.reason(), want);
        if !bad.is_empty() {
            for o in [format!("{e}"), format!("{e:?}")] {
                assert!(!o.contains(bad), "output shows a secret value");
            }
        }
    }
}

/// 構造体のフィールドを `..` なしで列挙する。項目が増えるとここがコンパイルできず、秘密を持つ列が増えていないかの見直しに気づける。
/// 秘密を持つのは `client_secret_hash` だけ。
fn secret_column_inventory(r: ClientRegistration) -> usize {
    let ClientRegistration {
        client_id: _,
        client_type: _,
        redirect_uris: _,
        default_scopes: _,
        grantable_scopes: _,
        token_lifetime_secs: _,
        declared_max_lifetime_secs: _,
        dpop_required: _,
        backchannel_logout_uri: _,
        id_token_alg: _,
        token_endpoint_auth_method: _,
        verification_keys: _,
        client_secret_hash,
        sector_identifier: _,
        first_party_rp: _,
        introspect_audiences: _,
        client_name: _,
        stateless_verification_only: _,
        allow_post: _,
    } = r;
    usize::from(client_secret_hash.is_none())
}

/// 値の種類の検査（`Secret` 以外を拒否）は `load_tests` の `wrong_value_kinds_are_rejected_with_the_item_name` が持つ。
#[test]
fn secr8_only_one_secret_column_and_it_is_the_hash() {
    let secretish: Vec<&str> = CLIENT_REGISTRATION_ITEM_NAMES
        .iter()
        .copied()
        .filter(|n| n.contains("secret"))
        .collect();
    assert_eq!(secretish, ["client_secret_hash"]);
    for plain_name in ["client_secret", "client_secret_plain"] {
        assert!(!CLIENT_REGISTRATION_ITEM_NAMES.contains(&plain_name));
    }
    assert_eq!(secret_column_inventory(base("a", ClientType::Public)), 1);

    let value = plain_value(4);
    let mut items = required("a");
    items.push((
        "client_secret",
        V::Secret(SecretString::new(value.as_str())),
    ));
    let e = load(vec![entry(items)]).err().unwrap();
    let LoadFailure::UnknownItem(u) = e.failure() else {
        panic!("expected UnknownItem");
    };
    assert_eq!(*u, UnknownItem::new(11));
    for o in [format!("{e}"), format!("{e:?}")] {
        assert!(!o.contains(value.as_str()), "output shows a secret value");
    }
}

#[test]
fn secr8_inspection_detects_violations() {
    let phcs = vec![phc_fixture(20)];
    let plain = plain_value(5);

    let mut used_plain = base("u", ClientType::Confidential);
    used_plain.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::ClientSecretBasic);
    used_plain.client_secret_hash = Some(SecretString::new(plain.as_str()));
    let mut unused_filled = base("v", ClientType::Confidential);
    unused_filled.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::PrivateKeyJwt);
    unused_filled.client_secret_hash = Some(SecretString::new(phcs[0].as_str()));
    assert_eq!(
        tally(&[(&used_plain, true), (&unused_filled, false)], &phcs),
        Tally {
            used_phc: 0,
            used_bad: 1,
            unused_empty: 0,
            unused_filled: 1
        }
    );

    let mut good = base("g", ClientType::Confidential);
    good.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::ClientSecretBasic);
    good.client_secret_hash = Some(SecretString::new(phcs[0].as_str()));
    let none = base("p", ClientType::Public);
    assert_eq!(
        tally(&[(&good, true), (&none, false)], &phcs),
        Tally {
            used_phc: 1,
            used_bad: 0,
            unused_empty: 1,
            unused_filled: 0
        }
    );
}
