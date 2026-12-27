//! DPoP 必須の判定の試験（`OCL-12`・`AGCR-2`。TASK-301 4/4）。期待は実装から導かず、リテラルで持つ。

use super::DpopRequirementRejection::ProofMissing;
use super::PresentedDpopProof::{Absent, Present};
use super::require_dpop_proof;
use crate::client_registry::agent_clients::{agent_bearer_entry, agent_dpop_entry};
use crate::client_registry::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax,
};
use crate::client_registry::unbound::load_registrations;

fn run(
    dpop_entry_first: bool,
    proof: super::PresentedDpopProof,
    id: &str,
) -> Result<(), super::DpopRequirementRejection> {
    let v = if dpop_entry_first {
        vec![agent_dpop_entry(), agent_bearer_entry()]
    } else {
        vec![agent_bearer_entry(), agent_dpop_entry()]
    };
    let r = load_registrations(
        v,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(1_000),
        FirstPartyRpLifetimeMax::new(1_000),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap();
    require_dpop_proof(r.get(id).unwrap(), proof)
}

#[test]
fn ocl12_truth_table() {
    assert_eq!(run(true, Absent, "agent-dpop"), Err(ProofMissing));
    assert_eq!(run(true, Present, "agent-dpop"), Ok(()));
    assert_eq!(run(true, Absent, "agent-bearer"), Ok(()));
    assert_eq!(run(true, Present, "agent-bearer"), Ok(()));
}

#[test]
fn ocl12_result_independent_of_order() {
    assert_eq!(run(false, Absent, "agent-dpop"), Err(ProofMissing));
    assert_eq!(run(false, Absent, "agent-bearer"), Ok(()));
}

/// 発見的な走査で、人のレビュー（TASK-83）の代わりにならない。
#[test]
fn ocl12_requirement_is_separate_from_proof_verification() {
    let src = include_str!("../dpop_requirement.rs");
    let body = src.split("#[cfg(test)]").next().unwrap();
    let code: String = body
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for needle in ["crate::dpop", "super::super::dpop", "invalid_dpop_proof"] {
        assert!(!code.contains(needle), "{needle}");
    }
}
