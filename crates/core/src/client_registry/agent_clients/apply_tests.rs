//! 読み込んだ登録が scope・有効期限・DPoP の要否の適用へそのまま届くかの試験
//! （TASK-301 3/4。`OCL-12`。関連 `OCL-11`・`OCL-6`・`OCL-7`）。〔モック〕の単体試験で、`OCL-12` を確定にしない（`ACPT-7`）。
//! 値は全て試験の値で、要件の値ではない。期待は実装から導かず、試験側のリテラルの表で持つ。
//! DPoP は登録が渡す `dpop_required()` の値まで。拒否は 4/4（#1157）、証明の検証は `AGCR-11`〜`AGCR-24`。

use super::integration_tests::others;
use super::{AGENT_BEARER, AGENT_DPOP, agent_bearer_entry, agent_dpop_entry, public_agent};
use crate::client_registry::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{LoadedRegistrations, RegistrationEntry};
use crate::client_registry::scope_grant::{ScopeRejection, check_registered, grant_scope};
use crate::client_registry::token_lifetime::issued_window;
use crate::client_registry::unbound::load_registrations;

/// (client_id, 既定の scope, 追加できる scope, 寿命, DPoP の要否)。
type Row = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    u64,
    bool,
);

const TABLE: [Row; 5] = [
    (
        AGENT_DPOP,
        &["agent-test-a"],
        &["agent-test-a", "agent-test-b"],
        37,
        true,
    ),
    (
        AGENT_BEARER,
        &["agent-test-a"],
        &["agent-test-a"],
        13,
        false,
    ),
    ("conf-jwt", &["openid"], &["openid", "profile"], 21, false),
    ("conf-basic", &["openid"], &["openid", "profile"], 29, false),
    ("web-public", &["openid"], &["openid", "profile"], 17, false),
];

const PROBES: [&str; 4] = ["agent-test-a", "agent-test-b", "openid", "profile"];

/// 全ての宣言した上限より大きい試験用の共通の上限。
fn load(entries: Vec<RegistrationEntry>) -> LoadedRegistrations {
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(1_000),
        FirstPartyRpLifetimeMax::new(1_000),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

fn mixed() -> Vec<RegistrationEntry> {
    let mut v = vec![agent_dpop_entry(), agent_bearer_entry()];
    v.extend(others());
    v
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[derive(Default, Debug)]
struct Tally {
    compared: usize,
    mismatch: usize,
    refused: usize,
}

impl Tally {
    fn check(&mut self, ok: bool) {
        self.compared += 1;
        if !ok {
            self.mismatch += 1;
        }
    }
}

fn granted(r: &LoadedRegistrations, id: &str, req: Option<&[String]>) -> Option<Vec<String>> {
    grant_scope(r.get(id).unwrap(), req)
        .ok()
        .map(|s| s.iter().map(str::to_owned).collect())
}

fn sorted(mut v: Vec<&str>) -> Option<Vec<String>> {
    v.sort_unstable();
    v.dedup();
    Some(v.into_iter().map(str::to_owned).collect())
}

fn scope_tally(r: &LoadedRegistrations) -> Tally {
    let mut t = Tally::default();
    for (id, default, grantable, _, _) in TABLE {
        let reg = r.get(id).unwrap();
        t.check(granted(r, id, None) == sorted(default.to_vec()));
        for g in grantable {
            let req = strs(&[g]);
            let want = sorted(default.iter().copied().chain([*g]).collect());
            t.check(granted(r, id, Some(&req)) == want);
            t.check(check_registered(reg, &req).is_ok());
        }
        // 登録に無い scope は全体を拒否する。
        for other in PROBES {
            if default.contains(&other) || grantable.contains(&other) {
                continue;
            }
            let req = strs(&[other]);
            t.check(grant_scope(reg, Some(&req)) == Err(ScopeRejection::NotRegistered));
        }
    }
    t
}

fn lifetime_tally(r: &LoadedRegistrations) -> Tally {
    let mut t = Tally::default();
    for (id, _, _, lifetime, _) in TABLE {
        let reg = r.get(id).unwrap();
        for k in 0..1_000_i64 {
            let now_ms = 1_700_000_000_000 + k * 7_919 + (k % 1_000);
            match issued_window(reg, now_ms) {
                Ok(w) => t.check(w.exp() - w.iat() == lifetime),
                Err(_) => t.refused += 1,
            }
        }
    }
    t
}

fn dpop_tally(r: &LoadedRegistrations) -> Tally {
    let mut t = Tally::default();
    for (id, _, _, _, dpop) in TABLE {
        t.check(r.get(id).unwrap().dpop_required() == dpop);
    }
    t
}

fn expected_scope_count() -> usize {
    TABLE
        .iter()
        .map(|(_, d, g, _, _)| {
            1 + 2 * g.len()
                + PROBES
                    .iter()
                    .filter(|o| !d.contains(o) && !g.contains(o))
                    .count()
        })
        .sum()
}

#[test]
fn ocl12_scope_applied_as_registered() {
    let t = scope_tally(&load(mixed()));
    assert_eq!(t.mismatch, 0, "scope mismatches: {}", t.mismatch);
    assert_eq!(t.compared, expected_scope_count());
}

#[test]
fn ocl12_lifetime_applied_as_registered() {
    let t = lifetime_tally(&load(mixed()));
    assert_eq!(t.mismatch, 0, "lifetime mismatches: {}", t.mismatch);
    assert_eq!(t.refused, 0);
    assert_eq!(t.compared, 5 * 1_000);
}

#[test]
fn ocl12_dpop_requirement_handed_as_registered() {
    let t = dpop_tally(&load(mixed()));
    assert_eq!(t.mismatch, 0, "dpop mismatches: {}", t.mismatch);
    assert_eq!(t.compared, 5);
}

#[test]
fn ocl12_application_independent_of_order() {
    let mut v = mixed();
    v.reverse();
    let r = load(v);
    assert_eq!(scope_tally(&r).mismatch, 0);
    let lifetime = lifetime_tally(&r);
    assert_eq!(lifetime.mismatch, 0);
    assert_eq!(lifetime.refused, 0);
    assert_eq!(lifetime.compared, TABLE.len() * 1_000);
    assert_eq!(dpop_tally(&r).mismatch, 0);
}

/// 対照: 2 件の値を入れ替えた登録を同じ集計に通すと、食い違いを数える。
#[test]
fn ocl12_tally_detects_swapped_registration() {
    let swapped_dpop = public_agent(
        AGENT_DPOP,
        "Agent DPoP",
        &["agent-test-a"],
        &["agent-test-a"],
        13,
        26,
        false,
    );
    let swapped_bearer = public_agent(
        AGENT_BEARER,
        "Agent Bearer",
        &["agent-test-a"],
        &["agent-test-a", "agent-test-b"],
        37,
        74,
        true,
    );
    let mut v = vec![swapped_dpop, swapped_bearer];
    v.extend(others());
    let r = load(v);
    assert!(scope_tally(&r).mismatch > 0);
    assert!(lifetime_tally(&r).mismatch > 0);
    assert!(dpop_tally(&r).mismatch > 0);
}
