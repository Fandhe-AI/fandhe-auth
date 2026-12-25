//! 変異 M21-2 のモデル〔モック〕: ミリ秒の整数の書き込みを `(t / 1000) * 1000` に丸める形（AUDB-36。ADB-21）。
//!
//! 判定と枠がこの形を落とせることの自己試験にとどまり、M21-2 の検知の根拠にしない。
//! 本命は参照実装に当てる `crates/adapter-pg/tests/type_roundtrip_pg.rs`。不合格の理由は件数だけ（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_db_tests::contract::type_roundtrip::{
    CASE_SEED, RoundTripKind, RoundTripSamples, TypeRoundTrip, cases, run_type_roundtrip,
};
use fandhe_auth_db_tests::runner::{Case, run_cases};

/// 受けた値をそのまま返す模擬。`m21_2` が真ならミリ秒だけ秒に丸める。
struct MemRoundTrip {
    m21_2: bool,
}

impl TypeRoundTrip for MemRoundTrip {
    async fn round_trip_uuid(&self, v: &[[u8; 16]]) -> Result<Vec<[u8; 16]>, StoreError> {
        Ok(v.to_vec())
    }
    async fn round_trip_bytea(&self, v: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, StoreError> {
        Ok(v.to_vec())
    }
    async fn round_trip_millis(&self, v: &[i64]) -> Result<Vec<i64>, StoreError> {
        Ok(v.iter()
            .map(|t| if self.m21_2 { (t / 1000) * 1000 } else { *t })
            .collect())
    }
    async fn round_trip_text(&self, v: &[String]) -> Result<Vec<String>, StoreError> {
        Ok(v.to_vec())
    }
}

fn table() -> Vec<Case<MemRoundTrip>> {
    cases::<MemRoundTrip>()
}

const M21_2: Mutant = Mutant {
    id: "M21-2",
    shape: Shape::RoundsMillisToSeconds,
    targets: &["ADB-21/millis"],
};

fn control() -> MemRoundTrip {
    MemRoundTrip { m21_2: false }
}

fn m21_2() -> MemRoundTrip {
    MemRoundTrip { m21_2: true }
}

fn detect(factory: impl Fn() -> MemRoundTrip) -> Detection {
    block_on(run_mutant(
        ("control", control, &table()),
        (&M21_2, factory, &table()),
    ))
}

#[test]
fn m21_2_is_detected_on_millis_only() {
    assert_eq!(
        detect(m21_2),
        Detection::Detected {
            failed: vec!["ADB-21/millis"]
        }
    );
}

#[test]
fn control_passes_and_is_undetected_as_mutant() {
    let r = block_on(run_cases("control", control, &table()));
    assert_eq!((r.executed(), r.failed()), (4, 0));
    assert_eq!(detect(control), Detection::Undetected { failed: vec![] });
}

#[test]
fn m21_2_signature_is_millis_mismatch_only() {
    let samples = RoundTripSamples::generate(CASE_SEED);
    let non_second = samples.millis.iter().filter(|v| *v % 1000 != 0).count();
    assert!(non_second > 0);
    let t = block_on(run_type_roundtrip(&m21_2(), &samples));
    let m = t.of(RoundTripKind::MillisInt);
    assert_eq!(m.mismatches, non_second);
    assert_eq!((m.errored, m.returned), (0, m.sent));
    for kind in [
        RoundTripKind::Uuid,
        RoundTripKind::Bytea,
        RoundTripKind::Text,
    ] {
        assert_eq!(t.of(kind).mismatches, 0);
    }
}

#[test]
fn failure_reason_has_counts_only() {
    let r = block_on(run_cases("m21_2", m21_2, &table()));
    let reason = r
        .outcomes()
        .iter()
        .find(|o| o.id() == "ADB-21/millis")
        .and_then(|o| o.failure().map(str::to_string))
        .expect("millis fails");
    assert!(reason.starts_with("ADB-21/millis"), "{reason}");
    assert!(reason.contains("mismatches="), "{reason}");
    for v in ["1999", "1_999", "1800000000123", "1_800_000_000_123"] {
        assert!(!reason.contains(v), "{reason}");
    }
}

#[test]
fn summary_records_m21_2() {
    let mut summary = MutationSummary::default();
    summary.push(&M21_2, detect(m21_2));
    assert_eq!((summary.executed(), summary.undetected()), (1, 0));
}
