//! 拒否理由を組込み先へ渡す文の試験（`OCL-8`。TASK-298 8/8・#462）。期待は実装から導かず、リテラルで持つ。
//! 通知の経路・終了コード・待ち受けは組込み先の範囲（`D-2026-10-30-1`）。本体が渡すのは `RegistrationLoadError` の文まで。
//! 数値は試験の値で、要件の値ではない。結果は〔モック〕で、`OCL-8` を確定にしない（`ACPT-7`）。

use super::tests::entry;
use super::{CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax};
use crate::client_registry::load::{RegistrationEntry, RegistrationLoadError};
use crate::client_registry::unbound::load_registrations;

const MAX: u64 = 300;

fn rejected(entries: Vec<RegistrationEntry>) -> RegistrationLoadError {
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .map(|_| ())
    .expect_err("must reject")
}

fn assert_reportable<E: std::error::Error + Send + Sync + 'static>() {}

const DECLARED: &str = "token_lifetime_secs: exceeds declared_max_lifetime_secs";
const COMMON: &str = "declared_max_lifetime_secs: exceeds common lifetime limit";

fn cases() -> Vec<(Vec<RegistrationEntry>, String)> {
    let ok = || entry("ok", 60, 60);
    vec![
        (
            vec![entry("a", 61, 60)],
            format!("registration 0: rejected item {DECLARED}"),
        ),
        (
            vec![ok(), entry("b", 61, 60)],
            format!("registration 1: rejected item {DECLARED}"),
        ),
        (
            vec![ok(), ok_other(), entry("c", 61, 60)],
            format!("registration 2: rejected item {DECLARED}"),
        ),
        (
            vec![entry("a", 60, 301)],
            format!("registration 0: rejected item {COMMON}"),
        ),
        (
            vec![ok(), ok_other(), entry("c", 60, 301)],
            format!("registration 2: rejected item {COMMON}"),
        ),
    ]
}

fn ok_other() -> RegistrationEntry {
    entry("ok2", 60, 60)
}

#[test]
fn ocl8_load_error_is_a_standard_error_the_embedder_can_report() {
    assert_reportable::<RegistrationLoadError>();
    let boxed: Box<dyn std::error::Error + Send + Sync> =
        Box::new(rejected(vec![entry("a", 61, 60)]));
    assert_eq!(
        boxed.to_string(),
        "registration 0: rejected item token_lifetime_secs: exceeds declared_max_lifetime_secs"
    );
}

#[test]
fn ocl8_each_lifetime_rejection_gives_a_distinct_operator_text() {
    let mut seen = std::collections::BTreeSet::new();
    let total = cases().len();
    for (entries, expected) in cases() {
        let text = rejected(entries).to_string();
        assert_eq!(text, expected);
        seen.insert(text);
    }
    assert_eq!(seen.len(), total);
}

#[test]
fn ocl8_rejection_text_has_position_item_and_reason_but_no_values() {
    for (id, lifetime, max) in [
        ("zz-client-7f3a", 7_654_321, 1_234_567),
        ("zz-client-7f3a", 60, 7_654_321),
    ] {
        let e = rejected(vec![entry(id, lifetime, max)]);
        for s in [e.to_string(), format!("{e:?}")] {
            assert!(!s.contains("zz-client-7f3a"), "{s}");
            assert!(!s.contains("7654321") && !s.contains("1234567"), "{s}");
        }
        let s = e.to_string();
        assert!(s.contains("registration 0") && s.contains("exceeds"), "{s}");
    }
}

#[test]
fn ocl8_rejection_text_is_a_single_printable_line() {
    for (entries, _) in cases() {
        let s = rejected(entries).to_string();
        assert!(!s.is_empty() && !s.chars().any(char::is_control), "{s:?}");
    }
    let dup = rejected(vec![entry("a", 60, 60), entry("a", 60, 60)]).to_string();
    assert_eq!(dup, "registration 1: duplicate client_id");
    assert!(!dup.chars().any(char::is_control));
}
