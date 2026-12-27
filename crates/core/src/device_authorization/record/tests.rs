//! DGRT-3: scope の省略と明示の記録の試験（〔モック〕。TASK-411 6/8）。

use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::approval_summary::{
    ApprovalSummary, DeclaredEnvironment, RecordedScopes, RegisteredClient, StartSource, StartedAt,
    SummaryItem, SummaryValue,
};
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationValue as V, StatelessExceptionLifetimeMax,
};
use crate::device_authorization::{
    AuthorizationHeader, check_start_client, check_start_request, check_start_scope,
};

const FORM: Option<&str> = Some("application/x-www-form-urlencoded");

// (client_id, 既定, 追加可能)。`app-empty` は既定が空。
const CLIENTS: [(&str, &[&str], &[&str]); 5] = [
    ("app-a", &["a"], &["b", "c"]),
    ("app-b", &["a", "b", "c"], &[]),
    ("app-c", &["x:1", "y:2"], &["z:3"]),
    ("app-d", &["d"], &["e", "f", "g"]),
    ("app-empty", &[], &["g"]),
];

fn t(s: &str) -> V {
    V::Text(s.to_owned())
}

fn l(items: &[&str]) -> V {
    V::TextList(items.iter().map(|s| (*s).to_owned()).collect())
}

fn registrations() -> LoadedRegistrations {
    let entries = CLIENTS
        .iter()
        .map(|(id, def, grant)| {
            let items = vec![
                ("client_id", t(id)),
                ("client_name", t("n")),
                ("client_type", t("public")),
                ("redirect_uris", l(&["https://x.example/cb"])),
                ("default_scopes", l(def)),
                ("grantable_scopes", l(grant)),
                ("token_lifetime_secs", V::Integer(11)),
                ("declared_max_lifetime_secs", V::Integer(22)),
                ("dpop_required", V::Flag(false)),
                ("first_party_rp", V::Flag(true)),
                ("stateless_verification_only", V::Flag(false)),
            ];
            RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
        })
        .collect();
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

fn record(regs: &LoadedRegistrations, body: &str) -> Option<StartRecordedScope> {
    let req = check_start_request(FORM, body.as_bytes()).unwrap();
    let client = check_start_client(req, AuthorizationHeader::Absent, regs).unwrap();
    let scoped = check_start_scope(client).unwrap();
    record_start_scope(&scoped)
}

fn recorded(r: &StartRecordedScope) -> Vec<String> {
    r.iter().map(str::to_owned).collect()
}

/// 記録から `RecordedScopes` を経て要約を作り、項目 `Scope` の値の列を返す。
fn via_summary(r: &StartRecordedScope) -> (Vec<String>, Vec<String>) {
    let s = ApprovalSummary::new(
        RegisteredClient::from_registration("n".to_owned(), "app".to_owned()),
        RecordedScopes::from_device_start(r),
        DeclaredEnvironment::from_unverified_declaration(String::new()),
        StartedAt::from_unix_millis_utc(0),
        StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    let SummaryValue::Scopes(v) = s.value(SummaryItem::Scope) else {
        panic!("Scope の値が Scopes ではない");
    };
    (s.scopes().to_vec(), v.as_slice().to_vec())
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn omitted_records_registered_defaults_100() {
    let regs = registrations();
    // 既定が空でない 4 登録を巡回する。期待は辞書順で書いた値。
    let cases: [(&str, &[&str]); 4] = [
        ("app-a", &["a"]),
        ("app-b", &["a", "b", "c"]),
        ("app-c", &["x:1", "y:2"]),
        ("app-d", &["d"]),
    ];
    let mut mismatches = 0;
    for i in 0..100 {
        let (id, want) = cases[i % cases.len()];
        let r = record(&regs, &format!("client_id={id}")).expect("recorded");
        let (a, b) = via_summary(&r);
        let want = strings(want);
        if recorded(&r) != want || a != want || b != want {
            mismatches += 1;
        }
    }
    assert_eq!(mismatches, 0);
}

#[test]
fn explicit_records_only_the_explicit_scope_100() {
    let regs = registrations();
    let mut mismatches = 0;
    for i in 0..100usize {
        let (id, def, grant) = CLIENTS[i % 4];
        let allowed: Vec<&str> = def.iter().chain(grant.iter()).copied().collect();
        // 許可の範囲内の空でない部分集合。順序・重複を変える。
        let mask = i / 4 % ((1usize << allowed.len()) - 1) + 1;
        let mut pick: Vec<&str> = (0..allowed.len())
            .filter(|b| mask >> b & 1 == 1)
            .map(|b| allowed[b])
            .collect();
        let mut want = strings(&pick);
        want.sort();
        if i % 2 == 1 {
            pick.reverse();
        }
        if i % 3 == 0 {
            pick.push(pick[0]);
        }
        let body = format!("client_id={id}&scope={}", pick.join("%20"));
        let r = record(&regs, &body).expect("recorded");
        let (a, b) = via_summary(&r);
        if recorded(&r) != want || a != want || b != want {
            mismatches += 1;
        }
    }
    assert_eq!(mismatches, 0);
}

#[test]
fn explicit_without_default_does_not_add_default() {
    let regs = registrations();
    let r = record(&regs, "client_id=app-a&scope=c").unwrap();
    assert_eq!(recorded(&r), strings(&["c"]));
    let r = record(&regs, "client_id=app-d&scope=g%20e").unwrap();
    assert_eq!(recorded(&r), strings(&["e", "g"]));
}

#[test]
fn explicit_order_and_duplicates_are_not_kept() {
    let regs = registrations();
    let r = record(&regs, "client_id=app-a&scope=c%20b%20c%20a").unwrap();
    assert_eq!(recorded(&r), strings(&["a", "b", "c"]));
}

#[test]
fn empty_default_is_not_recorded_when_omitted() {
    let regs = registrations();
    assert!(record(&regs, "client_id=app-empty").is_none());
    let r = record(&regs, "client_id=app-empty&scope=g").unwrap();
    assert_eq!(recorded(&r), strings(&["g"]));
}

#[test]
fn debug_does_not_show_values() {
    let regs = registrations();
    let r = record(&regs, "client_id=app-c").unwrap();
    let s = format!("{r:?} {r:#?}");
    assert!(!s.contains("x:1") && !s.contains("y:2"), "{s}");
    assert_eq!(format!("{r:?}"), "StartRecordedScope(..)");
}
