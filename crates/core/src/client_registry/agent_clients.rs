//! エージェント用クライアント `agent-dpop`・`agent-bearer` の試験用の登録の入力（TASK-301 の 1/4。`OCL-12`）。
//!
//! 値はすべて試験の値で、要件の値ではない（`ACPT-7`）。本番の登録の値は組込み先が設定として持つ
//! （`AGCR-4`・`AGCR-6` の担当の分割。`D-2026-10-16-14` の (10)）。本体に本番の値を置かない。
//! 入力は `load::load_registrations` だけを通し、検査を外す経路を持たない。
//! 他のクライアントと同じ 1 回の読み込みの試験は `integration_tests`（2/4）。
//! 登録のとおりの適用の試験は `apply_tests`（3/4）。
//! 証明の無い要求の拒否の試験は `proof_missing_tests`（4/4）。

use super::load::{RegistrationEntry, RegistrationValue as V};

#[cfg(test)]
mod apply_tests;
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod proof_missing_tests;
#[cfg(test)]
mod tests;

/// DPoP 必須のクライアントの `client_id`。
pub(super) const AGENT_DPOP: &str = "agent-dpop";
/// bearer のクライアントの `client_id`。
pub(super) const AGENT_BEARER: &str = "agent-bearer";

fn t(s: &str) -> V {
    V::Text(s.to_owned())
}

fn l(items: &[&str]) -> V {
    V::TextList(items.iter().map(|s| (*s).to_owned()).collect())
}

/// public のエージェント用クライアントの入力。資格情報・リダイレクトは持たない（`OCL-5`）。
fn public_agent(
    id: &str,
    name: &str,
    default_scopes: &[&str],
    grantable_scopes: &[&str],
    lifetime: i64,
    declared_max: i64,
    dpop_required: bool,
) -> RegistrationEntry {
    let items = vec![
        ("client_id", t(id)),
        ("client_name", t(name)),
        ("client_type", t("public")),
        ("redirect_uris", l(&[])),
        ("default_scopes", l(default_scopes)),
        ("grantable_scopes", l(grantable_scopes)),
        ("token_lifetime_secs", V::Integer(lifetime)),
        ("declared_max_lifetime_secs", V::Integer(declared_max)),
        ("dpop_required", V::Flag(dpop_required)),
        ("first_party_rp", V::Flag(false)),
        ("stateless_verification_only", V::Flag(false)),
    ];
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

/// `agent-dpop` の入力（DPoP 必須。寿命 37・上限 74 は試験の値）。
pub(super) fn agent_dpop_entry() -> RegistrationEntry {
    public_agent(
        AGENT_DPOP,
        "Agent DPoP",
        &["agent-test-a"],
        &["agent-test-a", "agent-test-b"],
        37,
        74,
        true,
    )
}

/// `agent-bearer` の入力（DPoP 不要。寿命 13・上限 26 は試験の値）。
pub(super) fn agent_bearer_entry() -> RegistrationEntry {
    public_agent(
        AGENT_BEARER,
        "Agent Bearer",
        &["agent-test-a"],
        &["agent-test-a"],
        13,
        26,
        false,
    )
}
