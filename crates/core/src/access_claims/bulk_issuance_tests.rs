//! 3 クライアント × 1,000 件の発行を通しで数える試験（CLM-1・CLM-2・CLM-3。#451）。〔モック〕で、確定の根拠にしない（ACPT-7）。
//! 直列化は持たないので、トークンが載せるクレーム名の集合を数える。値は合成で、assert に値・`jti` を出さない（SECR-23）。

use super::draft::AccessTokenClaimsDraft;
use super::{
    ACCESS_TOKEN_CLAIM_NAMES, AUTH_EVENT_ID_CLAIM_PATH, AUTHN_CLAIM_NAMES, AccessTokenClaims,
    is_forbidden_claim_name,
};
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};
use std::collections::HashSet;

const ISS: &str = "https://issuer.example.test";
const PER_CLIENT: usize = 1_000;
const AMR: [&str; 1] = ["amr-value-q9"];

struct ClientDef {
    client_id: &'static str,
    aud: [&'static str; 1],
    sid: &'static str,
}

const CLIENTS: [ClientDef; 3] = [
    ClientDef {
        client_id: "client-value-a",
        aud: ["rs-value-a"],
        sid: "sid-value-a",
    },
    ClientDef {
        client_id: "client-value-b",
        aud: ["rs-value-b"],
        sid: "sid-value-b",
    },
    ClientDef {
        client_id: "client-value-c",
        aud: ["rs-value-c"],
        sid: "sid-value-c",
    },
];

struct ConstantRng;

impl Rng for ConstantRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        buf.fill(0x5a);
        Ok(())
    }
}

/// 試験側で独立に持つ CLM-3 のパターン（実装の表に頼らない）。(名前, 前方一致か)
const FORBIDDEN: [(&str, bool); 11] = [
    ("act", false),
    ("act_", true),
    ("account", true),
    ("org", true),
    ("member", true),
    ("consent", true),
    ("tenant", true),
    ("workspace", true),
    ("role", true),
    ("group", false),
    ("groups", false),
];

fn hits(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    FORBIDDEN
        .iter()
        .any(|(p, prefix)| if *prefix { n.starts_with(p) } else { n == *p })
}

fn has_forbidden(names: &[&str]) -> bool {
    names
        .iter()
        .any(|n| hits(n) || n.rsplit_once('/').is_some_and(|(_, t)| hits(t)))
}

const NINE: [&str; 9] = [
    "iss",
    "sub",
    "aud",
    "iat",
    "exp",
    "jti",
    "sid",
    "client_id",
    "scope",
];

fn missing_nine(names: &[&str]) -> bool {
    NINE.iter().any(|n| !names.contains(n))
}

fn additional_four() -> [String; 4] {
    [
        "auth_time".to_owned(),
        "acr".to_owned(),
        "amr".to_owned(),
        format!("{ISS}/claims/auth_event_id"),
    ]
}

fn missing_additional(names: &[&str]) -> bool {
    additional_four()
        .iter()
        .any(|n| !names.contains(&n.as_str()))
}

/// 1 件発行してクレーム名の列を返す。
fn issue(rng: &dyn Rng, c: &ClientDef) -> (AccessTokenClaims, Vec<String>) {
    let jti = super::jti::new_access_jti(rng).expect("rng");
    let claims = AccessTokenClaims::from_draft(AccessTokenClaimsDraft {
        iss: Some(ISS),
        sub: Some("subject-value-q1"),
        aud: Some(&c.aud),
        iat: Some(1_700_000_111),
        exp: Some(1_700_000_999),
        jti: Some(jti.as_str()),
        sid: Some(c.sid),
        client_id: Some(c.client_id),
        scope: Some("scope-value-q5"),
        auth_time: 1_700_000_050,
        acr: "acr-value-q8",
        amr: &AMR,
        auth_event_id: "event-value-q10",
    })
    .expect("issuance refused");
    let mut names: Vec<String> = claims
        .members()
        .iter()
        .map(|(n, _)| (*n).to_owned())
        .collect();
    names.extend(
        claims
            .additional_members()
            .iter()
            .map(|(n, _)| (*n).to_owned()),
    );
    (claims, names)
}

#[test]
fn clm_1_2_3_three_clients_by_1000_issuances() {
    let rng = FixedRng::new(1);
    let (mut ok, mut missing, mut forbidden, mut no_additional, mut mismatch) = (0, 0, 0, 0, 0);
    let mut jtis = HashSet::new();
    for c in &CLIENTS {
        let mut per_client = 0;
        for _ in 0..PER_CLIENT {
            let (claims, names) = issue(&rng, c);
            per_client += 1;
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let set_names = claims.claim_names();
            if set_names.iter().any(|n| !refs.contains(n)) || refs.len() != set_names.len() {
                mismatch += 1;
            }
            missing += usize::from(missing_nine(&refs));
            forbidden += usize::from(has_forbidden(&refs))
                + usize::from(refs.iter().any(|n| is_forbidden_claim_name(n)));
            no_additional += usize::from(missing_additional(&refs));
            if claims.sub().is_empty() || claims.client_id() != c.client_id {
                mismatch += 1;
            }
            jtis.insert(claims.jti().to_owned());
        }
        assert_eq!(per_client, PER_CLIENT, "issuance count per client");
        ok += per_client;
    }
    assert_eq!(ok, 3 * PER_CLIENT, "issued total");
    assert_eq!(missing, 0, "tokens missing a CLM-1 claim");
    assert_eq!(forbidden, 0, "tokens with a CLM-3 claim");
    assert_eq!(no_additional, 0, "tokens without CLM-2 claims");
    assert_eq!(mismatch, 0, "claim set or client mismatch");
    assert_eq!(jtis.len(), 3 * PER_CLIENT, "distinct jti count");
}

#[test]
fn counters_use_the_same_names_as_the_implementation() {
    assert_eq!(ACCESS_TOKEN_CLAIM_NAMES, NINE);
    assert_eq!(AUTHN_CLAIM_NAMES, ["auth_time", "acr", "amr"]);
    assert_eq!(AUTH_EVENT_ID_CLAIM_PATH, "/claims/auth_event_id");
}

#[test]
fn clm_1_missing_counter_detects_each_dropped_claim() {
    for skip in 0..NINE.len() {
        let names: Vec<&str> = NINE
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip)
            .map(|(_, n)| *n)
            .collect();
        assert!(missing_nine(&names), "dropped index {skip}");
    }
    assert!(!missing_nine(&NINE));
}

#[test]
fn clm_2_additional_counter_detects_each_dropped_claim() {
    let all = additional_four();
    for skip in 0..all.len() {
        let names: Vec<&str> = all
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip)
            .map(|(_, n)| n.as_str())
            .collect();
        assert!(missing_additional(&names), "dropped index {skip}");
    }
}

#[test]
fn clm_3_forbidden_counter_detects_each_pattern() {
    for name in [
        "act",
        "act_x",
        "account_id",
        "org_id",
        "member_of",
        "consent_id",
        "tenant_id",
        "workspace_id",
        "role_x",
        "group",
        "groups",
        "Role",
        "ACT",
        "https://issuer.example.test/claims/tenant",
    ] {
        assert!(has_forbidden(&["iss", name]), "pattern {name}");
        assert!(is_forbidden_claim_name(name), "impl pattern {name}");
    }
    for name in ["actor", "group_x", "sub", "scope"] {
        assert!(!has_forbidden(&[name]), "near miss {name}");
        assert!(!is_forbidden_claim_name(name), "impl near miss {name}");
    }
}

#[test]
fn clm_1_duplicate_counter_detects_constant_rng() {
    let mut jtis = HashSet::new();
    for c in &CLIENTS {
        for _ in 0..PER_CLIENT {
            jtis.insert(issue(&ConstantRng, c).0.jti().to_owned());
        }
    }
    assert_eq!(jtis.len(), 1);
}
