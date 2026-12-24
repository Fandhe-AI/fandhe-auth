//! 通知の独自の名前の単体の試験（`RVPG-13`。〔モック〕）。通っても確定にしない（ACPT-7）。
//! 期待値は本体の定数を参照せずに直書きする。

use super::*;

const ISS: &str = "https://issuer.example.test";

const NAMES: [NoticeName; 6] = [
    SESSIONS_CLAIM,
    STATE_VERSION_CLAIM,
    SESSION_REVOKED_EVENT,
    PRINCIPAL_DELETED_EVENT,
    PRINCIPAL_SUSPENDED_EVENT,
    PRINCIPAL_ENABLED_EVENT,
];

fn built(iss: &str) -> Vec<String> {
    NAMES
        .iter()
        .map(|name| name.under(iss).expect("accepted"))
        .collect()
}

#[test]
fn names_are_the_fixed_strings_under_the_issuer() {
    assert_eq!(
        built(ISS),
        [
            "https://issuer.example.test/claims/sessions",
            "https://issuer.example.test/claims/state_version",
            "https://issuer.example.test/event/session-revoked",
            "https://issuer.example.test/event/principal-deleted",
            "https://issuer.example.test/event/principal-suspended",
            "https://issuer.example.test/event/principal-enabled",
        ]
    );
}

#[test]
fn only_the_issuer_part_follows_the_issuer() {
    let other = "https://other.example.test/tenant";
    for (a, b) in built(ISS).iter().zip(built(other)) {
        assert_eq!(a.strip_prefix(ISS), b.strip_prefix(other));
    }
}

#[test]
fn last_words_are_at_most_32_characters() {
    for name in built(ISS) {
        let (_, last) = name.rsplit_once('/').expect("has a path");
        assert!((1..=32).contains(&last.chars().count()), "{last}");
    }
}

#[test]
fn empty_or_slash_terminated_issuer_is_rejected() {
    for iss in ["", "/", "https://issuer.example.test/"] {
        for name in NAMES {
            assert!(name.under(iss).is_err(), "accepted {iss:?}");
        }
    }
}
