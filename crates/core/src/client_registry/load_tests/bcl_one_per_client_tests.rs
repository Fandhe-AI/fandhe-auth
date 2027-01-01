//! `backchannel_logout_uri` の 1 クライアント 1 件と構成別の試験（`OCL-13`。TASK-302 4/4・#435）。
//! 期待は実装から導かず、試験側のリテラルで持つ。
//! sector の受け口（`OCL-42`）の欄の形と、その受け口を `backchannel_logout_uri` に重ねて書いた登録の拒否は
//! TASK-316（#2152・#2155）が持つので、ここでは試験しない。ここは今ある項目の範囲だけを固定する。

use super::super::CLIENT_REGISTRATION_ITEM_NAMES;
use super::super::backchannel_logout::BackchannelLogoutReason as R;
use super::{
    LoadFailure, ProviderProfile, V, dev_profile, entry, l, load_with_profile, required, t, with,
};

const ITEM: &str = "backchannel_logout_uri";

fn profiles() -> [(&'static str, ProviderProfile); 2] {
    [
        ("production", ProviderProfile::Production),
        ("development", dev_profile()),
    ]
}

fn failure_in(items: Vec<(&str, V)>, p: ProviderProfile) -> LoadFailure {
    match load_with_profile(vec![entry(items)], p) {
        Ok(_) => panic!("expected a rejection"),
        Err(e) => e.failure().clone(),
    }
}

/// 同じ項目を 2 回入れた登録。
fn doubled(first: &str, second: &str) -> Vec<(&'static str, V)> {
    let mut c = with(ITEM, t(first));
    c.push((ITEM, t(second)));
    c
}

#[test]
fn two_uris_in_one_registration_are_a_repeated_item_in_both_profiles() {
    let ui = format!("{}://{}@rp.example/b", "https", "u:p");
    let pairs: Vec<(String, String)> = vec![
        ("https://rp.example/a".into(), "https://rp.example/a".into()),
        (
            "https://rp.example/a".into(),
            "https://rp2.example/b".into(),
        ),
        ("https://rp.example/a".into(), "http://rp.example/b".into()),
        ("https://rp.example/a".into(), ui),
        ("http://localhost/a".into(), "http://localhost/b".into()),
    ];
    for (name, p) in profiles() {
        for (a, b) in &pairs {
            let f = failure_in(doubled(a, b), p);
            assert!(
                matches!(f, LoadFailure::RepeatedItem(n) if n == ITEM),
                "{name}: {f:?}"
            );
        }
    }
}

#[test]
fn a_list_value_is_an_invalid_item_whatever_its_length() {
    for (name, p) in profiles() {
        for list in [
            l(&["https://rp.example/a", "https://rp2.example/b"]),
            l(&["https://rp.example/a"]),
        ] {
            let f = failure_in(with(ITEM, list), p);
            assert!(
                matches!(f, LoadFailure::InvalidItem(n) if n == ITEM),
                "{name}: {f:?}"
            );
        }
    }
}

#[test]
fn a_second_registration_of_the_same_client_id_is_rejected_at_index_one() {
    for (name, p) in profiles() {
        let a = with(ITEM, t("https://rp.example/a"));
        let b = with(ITEM, t("https://rp2.example/b"));
        let e = load_with_profile(vec![entry(a), entry(b)], p)
            .err()
            .unwrap();
        assert_eq!(e.index(), Some(1), "{name}");
        assert!(
            matches!(e.failure(), LoadFailure::RepeatedClientId),
            "{name}"
        );
    }
}

#[test]
fn a_single_uri_is_kept_as_is() {
    for (name, p) in profiles() {
        let loaded = load_with_profile(
            vec![
                entry(with(ITEM, t("https://rp.example/a"))),
                entry(required("b")),
            ],
            p,
        )
        .unwrap();
        assert_eq!(
            loaded.get("a").unwrap().backchannel_logout_uri(),
            Some("https://rp.example/a"),
            "{name}"
        );
        assert_eq!(
            loaded.get("b").unwrap().backchannel_logout_uri(),
            None,
            "{name}"
        );
    }
}

#[test]
fn repeated_item_text_does_not_contain_the_input() {
    let ui = format!("{}://{}@leak.example/b", "https", "u:p");
    let e = load_with_profile(
        vec![entry(doubled("https://rp.example/a", &ui))],
        ProviderProfile::Production,
    )
    .err()
    .unwrap();
    assert_eq!(
        e.to_string(),
        "registration 0: repeated item backchannel_logout_uri"
    );
    let dbg = format!("{e:?}");
    for frag in ["leak.example", "rp.example", "u:p"] {
        assert!(!dbg.contains(frag) && !e.to_string().contains(frag));
    }
}

#[test]
fn only_one_logout_destination_item_exists_and_it_is_not_a_sector_item() {
    let logout: Vec<_> = CLIENT_REGISTRATION_ITEM_NAMES
        .iter()
        .filter(|n| n.contains("logout"))
        .collect();
    assert_eq!(logout, [&ITEM]);
    let sector: Vec<_> = CLIENT_REGISTRATION_ITEM_NAMES
        .iter()
        .filter(|n| n.contains("sector"))
        .collect();
    assert_eq!(sector, [&"sector_identifier"]);
}

#[test]
fn uri_judgement_does_not_depend_on_sector_or_first_party_items() {
    let ui = format!("{}://{}@rp.example/b", "https", "u:p");
    let cases: [(&str, Option<R>); 3] = [
        ("https://rp.example/a", None),
        ("http://rp.example/a", Some(R::NotHttps)),
        (ui.as_str(), Some(R::UserInfo)),
    ];
    for (uri, want) in cases {
        for sector in [None, Some("sector.example")] {
            for first_party in [true, false] {
                let mut c = with(ITEM, t(uri));
                c.retain(|(n, _)| *n != "first_party_rp");
                c.push(("first_party_rp", V::Flag(first_party)));
                if let Some(s) = sector {
                    c.push(("sector_identifier", t(s)));
                }
                let got = load_with_profile(vec![entry(c)], ProviderProfile::Production);
                match want {
                    None => assert!(got.is_ok(), "{uri} {sector:?} {first_party}"),
                    Some(r) => assert!(
                        matches!(got.err().unwrap().failure(),
                            LoadFailure::RejectedBackchannelLogoutUri(x) if x.reason() == r),
                        "{uri} {sector:?} {first_party}"
                    ),
                }
            }
        }
    }
}

#[test]
fn clients_sharing_a_sector_keep_their_own_uri() {
    let mk = |id: &str, uri: &str| {
        let mut c = required(id);
        c.push((ITEM, t(uri)));
        c.push(("sector_identifier", t("sector.example")));
        entry(c)
    };
    let loaded = load_with_profile(
        vec![
            mk("a", "https://rp.example/a"),
            mk("b", "https://rp2.example/b"),
        ],
        ProviderProfile::Production,
    )
    .unwrap();
    assert_eq!(
        loaded.get("a").unwrap().backchannel_logout_uri(),
        Some("https://rp.example/a")
    );
    assert_eq!(
        loaded.get("b").unwrap().backchannel_logout_uri(),
        Some("https://rp2.example/b")
    );
}

/// `None` は受け付け、`Some` は拒否の理由。
type Want = Option<R>;

#[test]
fn production_and_development_tables_match_the_literals() {
    let ui_https = format!("{}://{}@rp.example/b", "https", "u:p");
    let ui_local = format!("http://{}@localhost/b", "u:p");
    let rows: Vec<(String, Want, Want)> = vec![
        ("https://rp.example/bcl".into(), None, None),
        (
            "http://rp.example/bcl".into(),
            Some(R::NotHttps),
            Some(R::NotHttps),
        ),
        ("http://localhost:8080/bcl".into(), Some(R::NotHttps), None),
        ("http://rp.localhost/bcl".into(), Some(R::NotHttps), None),
        (
            "http://127.0.0.1/bcl".into(),
            Some(R::NotHttps),
            Some(R::NotHttps),
        ),
        (
            "http://[::1]/bcl".into(),
            Some(R::NotHttps),
            Some(R::NotHttps),
        ),
        (ui_https, Some(R::UserInfo), Some(R::UserInfo)),
        (ui_local, Some(R::NotHttps), Some(R::UserInfo)),
        (
            "https://rp.example/bcl#".into(),
            Some(R::Fragment),
            Some(R::Fragment),
        ),
        (
            "http://localhost:8080/bcl#f".into(),
            Some(R::NotHttps),
            Some(R::Fragment),
        ),
        (
            "ftp://localhost/x".into(),
            Some(R::NotHttps),
            Some(R::NotHttps),
        ),
        (
            "http://localhost:0/".into(),
            Some(R::NotHttps),
            Some(R::Malformed),
        ),
    ];
    for (uri, prod, dev) in rows {
        for ((name, p), want) in profiles().into_iter().zip([prod, dev]) {
            let got = load_with_profile(vec![entry(required("z")), entry(with(ITEM, t(&uri)))], p);
            match want {
                None => assert!(got.is_ok(), "{name}: {uri}"),
                Some(r) => {
                    let e = got.err().unwrap();
                    assert_eq!(e.index(), Some(1), "{name}: {uri}");
                    assert!(
                        matches!(e.failure(),
                            LoadFailure::RejectedBackchannelLogoutUri(x)
                                if x.item() == ITEM && x.reason() == r),
                        "{name}: {uri}: {:?}",
                        e.failure()
                    );
                }
            }
        }
    }
}

#[test]
fn omitted_uri_is_accepted_in_both_profiles() {
    for (name, p) in profiles() {
        assert!(
            load_with_profile(vec![entry(required("a"))], p).is_ok(),
            "{name}"
        );
    }
}
