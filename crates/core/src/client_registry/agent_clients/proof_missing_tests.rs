//! DPoP 必須のクライアントで証明の無い要求の発行が 0 件であることの試験
//! （TASK-301 4/4。`OCL-12`・`AGCR-2`）。〔モック〕の単体試験で、`OCL-12` を確定にしない（`ACPT-7`）。
//! core に発行の経路は無く、「発行 0 件」は判定が全件拒否し `Ok` が 0 件であることで示す（結線は TASK-423）。
//! 証明の検証（`AGCR-11`〜`AGCR-24`）とは切り分ける。期待は試験側のリテラルの表で持つ。値は試験の値。

use super::integration_tests::others;
use super::{AGENT_BEARER, AGENT_DPOP, agent_bearer_entry, agent_dpop_entry, public_agent};
use crate::client_registry::dpop_requirement::{PresentedDpopProof, require_dpop_proof};
use crate::client_registry::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{LoadedRegistrations, RegistrationEntry};
use crate::client_registry::unbound::load_registrations;

/// (client_id, DPoP 必須か)。
const TABLE: [(&str, bool); 5] = [
    (AGENT_DPOP, true),
    (AGENT_BEARER, false),
    ("conf-jwt", false),
    ("conf-basic", false),
    ("web-public", false),
];

/// 試験用の繰り返しの回数。
const N: usize = 100;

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

#[derive(Default, Debug)]
struct Tally {
    issued: usize,
    rejected: usize,
}

/// 表の各クライアントに `proof` の要求を `N` 回掛け、(必須の側, 不要の側) の集計を返す。
fn tally(r: &LoadedRegistrations, proof: PresentedDpopProof) -> (Tally, Tally) {
    let (mut required, mut optional) = (Tally::default(), Tally::default());
    for (id, dpop) in TABLE {
        let reg = r.get(id).unwrap();
        let t = if dpop { &mut required } else { &mut optional };
        for _ in 0..N {
            match require_dpop_proof(reg, proof) {
                Ok(()) => t.issued += 1,
                Err(_) => t.rejected += 1,
            }
        }
    }
    (required, optional)
}

/// 交換と refresh の区別は判定の入力に無く、どちらにも同じ規則が掛かる。
#[test]
fn ocl12_dpop_required_without_proof_issues_none() {
    let (required, _) = tally(&load(mixed()), PresentedDpopProof::Absent);
    assert_eq!(required.issued, 0);
    assert_eq!(required.rejected, N);
}

/// 対照: DPoP 不要の 4 件は証明が無くても通る（`AGCR-2` の bearer 併用。空振りしないことの確かめ）。
#[test]
fn ocl12_not_required_clients_without_proof_pass_gate() {
    let (_, optional) = tally(&load(mixed()), PresentedDpopProof::Absent);
    assert_eq!(optional.issued, 4 * N);
    assert_eq!(optional.rejected, 0);
}

/// `Present` は受理ではなく、検証部へ渡すだけ。
#[test]
fn ocl12_proof_present_is_not_rejected_by_requirement() {
    let (required, optional) = tally(&load(mixed()), PresentedDpopProof::Present);
    assert_eq!(required.issued, N);
    assert_eq!(optional.issued, 4 * N);
    assert_eq!(required.rejected + optional.rejected, 0);
}

#[test]
fn ocl12_reversed_order_same_tally() {
    let mut v = mixed();
    v.reverse();
    let (required, optional) = tally(&load(v), PresentedDpopProof::Absent);
    assert_eq!((required.issued, required.rejected), (0, N));
    assert_eq!((optional.issued, optional.rejected), (4 * N, 0));
}

/// 対照: 値を入れ替えた登録では結果が逆になる（`client_id` ではなく登録の値を読んでいる）。
#[test]
fn ocl12_swapped_dpop_flag_changes_tally() {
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
        &["agent-test-a"],
        37,
        74,
        true,
    );
    let mut v = vec![swapped_dpop, swapped_bearer];
    v.extend(others());
    let r = load(v);
    let rejected =
        |id: &str| require_dpop_proof(r.get(id).unwrap(), PresentedDpopProof::Absent).is_err();
    assert!(!rejected(AGENT_DPOP));
    assert!(rejected(AGENT_BEARER));
}
