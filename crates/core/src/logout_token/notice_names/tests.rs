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

// 「標準の名前」の範囲は spec に定めが無い。下の一覧は提案で、人の確認待ち（`RVPG-13`）。

/// IANA の JWT Claims の登録（2026-12-23 更新の版）からの抜粋。
/// 登録の全件に `/`・`:` を含む名前は無いので、接尾辞との照合は抜粋で足りる。
const STANDARD_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "events",
    "toe",
    "txn",
    "sid",
    "sub_id",
    "nonce",
    "auth_time",
    "azp",
    "acr",
    "amr",
    "at_hash",
    "c_hash",
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "email",
    "email_verified",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
    "phone_number_verified",
    "address",
    "updated_at",
    "cnf",
    "act",
    "may_act",
    "scope",
    "client_id",
    "roles",
    "groups",
    "entitlements",
    "authorization_details",
    "status",
];

/// Back-Channel Logout 1.0・CAEP 1.0・RISC 1.0・Shared Signals Framework 1.0・RFC 9967 のイベント名。
/// `(名前空間, 末尾)` の組。
const STANDARD_EVENTS: &[(&str, &[&str])] = &[
    ("http://schemas.openid.net/event/", &["backchannel-logout"]),
    (
        "https://schemas.openid.net/secevent/caep/event-type/",
        &[
            "assurance-level-change",
            "credential-change",
            "device-compliance-change",
            "risk-level-change",
            "session-established",
            "session-presented",
            "session-revoked",
            "token-claims-change",
        ],
    ),
    (
        "https://schemas.openid.net/secevent/risc/event-type/",
        &[
            "account-credential-change-required",
            "account-disabled",
            "account-enabled",
            "account-purged",
            "credential-compromise",
            "identifier-changed",
            "identifier-recycled",
            "opt-in",
            "opt-out-cancelled",
            "opt-out-effective",
            "opt-out-initiated",
            "recovery-activated",
            "recovery-information-changed",
            "sessions-revoked",
        ],
    ),
    (
        "https://schemas.openid.net/secevent/ssf/event-type/",
        &["stream-updated", "verification"],
    ),
    (
        "urn:ietf:params:scim:event:",
        &[
            "feed:add",
            "feed:remove",
            "misc:asyncresp",
            "prov:activate",
            "prov:deactivate",
            "prov:delete",
            "prov:create:full",
            "prov:create:notice",
            "prov:patch:full",
            "prov:patch:notice",
            "prov:put:full",
            "prov:put:notice",
        ],
    ),
];

fn standard_events() -> Vec<String> {
    STANDARD_EVENTS
        .iter()
        .flat_map(|(base, lasts)| lasts.iter().map(move |last| format!("{base}{last}")))
        .collect()
}

/// `iss` が何でも、接尾辞で終わらない標準の名前とは一致しない。
fn collides(standard: &str, name: NoticeName) -> bool {
    standard.ends_with(name.0)
}

#[test]
fn rvpg13_names_do_not_collide_with_standard_claims() {
    for claim in STANDARD_CLAIMS {
        assert!(!claim.contains('/'), "{claim}");
        for name in NAMES {
            assert!(!collides(claim, name), "{claim}");
        }
    }
}

#[test]
fn rvpg13_names_do_not_collide_with_standard_events() {
    for event in standard_events() {
        for name in NAMES {
            assert!(!collides(&event, name), "{event}");
        }
    }
}

/// 標準の名前空間を発行者に置いても、完全一致は無い。
#[test]
fn rvpg13_built_names_match_no_standard_name() {
    let issuers = [
        ISS,
        "https://other.example.test/tenant",
        "http://schemas.openid.net",
        "https://schemas.openid.net/secevent/caep",
    ];
    let events = standard_events();
    for iss in issuers {
        for own in built(iss) {
            assert!(!events.contains(&own), "{own}");
            assert!(!STANDARD_CLAIMS.contains(&own.as_str()), "{own}");
        }
    }
}

#[test]
fn rvpg13_names_are_distinct() {
    let unique: std::collections::BTreeSet<String> = built(ISS).into_iter().collect();
    assert_eq!(unique.len(), 6);
}

#[test]
fn rvpg13_built_names_have_no_poc_prefix() {
    for own in built(ISS) {
        assert!(
            !own.to_ascii_lowercase().contains("urn:fandhe:poc"),
            "{own}"
        );
    }
}

#[test]
fn rvpg13_collision_check_detects_a_suffix_match() {
    assert!(collides(
        "https://x.example.test/event/session-revoked",
        SESSION_REVOKED_EVENT
    ));
}

/// 定数は `/` で始まる `<iss>` に続く部分で、`//` も末尾の `/` も持たない。
#[test]
fn rvpg13_fixed_parts_have_no_double_slash() {
    for name in NAMES {
        assert!(name.0.starts_with('/'), "{}", name.0);
        assert!(!name.0.contains("//"), "{}", name.0);
        assert!(!name.0.ends_with('/'), "{}", name.0);
    }
}

/// 判定は本体の検査関数に頼らず、試験の側でスキームを外して数える。
#[test]
fn rvpg13_built_names_have_no_double_slash_after_the_scheme() {
    let issuers = [
        ("https://", "issuer.example.test"),
        ("https://", "issuer.example.test/tenant/a"),
        ("https://", "issuer.example.test:8443"),
        ("http://", "localhost:8080"),
        ("HTTPS://", "issuer.example.test"),
    ];
    for (scheme, rest) in issuers {
        for own in built(&format!("{scheme}{rest}")) {
            let path = own.strip_prefix(scheme).expect("scheme");
            assert!(!path.starts_with('/') && !path.contains("//"), "{own}");
        }
    }
}

#[test]
fn rvpg13_issuer_that_makes_a_double_slash_is_rejected() {
    let issuers = [
        "https://issuer.example.test/a//b",
        "https://issuer.example.test//tenant",
        "http://localhost:8080//tenant",
        "https:///x",
        "a//b",
        "https://a.example.test/x://y",
    ];
    for iss in issuers {
        for name in NAMES {
            assert!(name.under(iss).is_err(), "accepted {iss:?}");
        }
    }
}

#[test]
fn rvpg13_double_slash_check_skips_only_the_scheme_separator() {
    for name in ["https://a/b", "http://a/b", "HtTpS://a/b", "a/b", "/b"] {
        assert!(!has_double_slash(name), "{name}");
    }
    for name in [
        "https://a//b",
        "https:///b",
        "ftp://a/b",
        "a//b",
        "https://a/x://y",
    ] {
        assert!(has_double_slash(name), "{name}");
    }
}
