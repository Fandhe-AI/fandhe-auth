//! `RpProfile` の型の試験（TASK-197 1/8。`PKEY-17`・`PKEY-18`・`PKEY-24`）。
//! 期待は実装から導かず、試験側のリテラルで持つ。

use fandhe_auth_core::rp_config::RpProfile;

/// wildcard の腕が無い `match`。列挙子が 2 つであることを、コンパイルで固定する。
fn label(p: RpProfile) -> &'static str {
    match p {
        RpProfile::Development => "dev",
        RpProfile::Production => "prod",
    }
}

#[test]
fn exhaustive_match_covers_both_variants() {
    assert_eq!(label(RpProfile::Development), "dev");
    assert_eq!(label(RpProfile::Production), "prod");
}

#[test]
fn variants_are_distinct() {
    assert_ne!(RpProfile::Development, RpProfile::Production);
}

#[test]
fn debug_form_is_the_variant_name() {
    assert_eq!(format!("{:?}", RpProfile::Development), "Development");
    assert_eq!(format!("{:?}", RpProfile::Production), "Production");
}
