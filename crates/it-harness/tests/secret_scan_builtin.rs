//! TASK-500 (5/6): 標準の対照 `builtin_control` の試験（AAUD-31）。失敗の文言は固定で、値・パスを assert に渡さない。
#![cfg(unix)]

use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    ScanPlan, Surface, SurfaceKind, builtin_control, checked_scan, run_controls,
};

#[test]
fn builtin_control_passes_one_three_two() {
    let r = run_controls(&builtin_control());
    assert!(r.raw_detected() == (1, 1), "raw was not detected 1/1");
    assert!(r.variants_detected() == (3, 3), "variants were not 3/3");
    assert!(
        r.negatives_clean() == (2, 2),
        "negatives were not clean 2/2"
    );
    assert!(r.passed(), "builtin control did not pass");
}

/// 実行時の乱数（`RandomState` の種）から作る模擬の値。固定の値を置かない（secret-values.md）。
fn runtime_value() -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    let mut v = Vec::with_capacity(32);
    let mut n = 0u64;
    while v.len() < 32 {
        let mut h = state.build_hasher();
        h.write_u64(n);
        n += 1;
        for b in h.finish().to_le_bytes() {
            v.push(b'a' + b % 26);
        }
    }
    v
}

fn prod_registry() -> (ValueRegistry, StageLabel, Vec<u8>) {
    let stage = StageLabel::new("prod").unwrap();
    let mut reg = ValueRegistry::new();
    let value = runtime_value();
    reg.record_bytes(RegistryKind::SigningKeyScalar, &stage, &value)
        .unwrap();
    (reg, stage, value)
}

fn plan(stage: StageLabel) -> ScanPlan {
    ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::Log],
        registry_path: None,
    }
}

#[test]
fn summary_has_fixed_vocabulary_only() {
    let (reg, stage, value) = prod_registry();
    let clean = Surface::bytes(SurfaceKind::Log, b"nothing here\n".to_vec());
    let cs = checked_scan(&reg, &plan(stage), &[clean], &builtin_control());
    assert!(cs.exit_code() == 0, "clean surface was not 0");
    let s = cs.summary();
    assert!(s.starts_with("format: fandhe-auth-secret-scan-report/1\n"));
    assert!(
        s.contains("exit: 0\n")
            && s.contains("controls: passed=true raw=1/1 variants=3/3 negatives=2/2")
    );
    assert!(
        !s.contains("prod") && !s.contains("control\n"),
        "summary leaked a stage name"
    );
    assert!(
        !s.contains(&String::from_utf8(value).unwrap()),
        "summary leaked a value"
    );
}

#[test]
fn summary_does_not_leak_values_on_match() {
    let (reg, stage, value) = prod_registry();
    let mut line = b"x=".to_vec();
    line.extend(&value);
    line.push(b'\n');
    let hit = Surface::bytes(SurfaceKind::Log, line);
    let cs = checked_scan(&reg, &plan(stage), &[hit], &builtin_control());
    assert!(cs.exit_code() == 1, "match was not 1");
    assert!(
        !cs.summary().contains(&String::from_utf8(value).unwrap()),
        "summary leaked a value"
    );
}

#[test]
fn builtin_values_differ_between_runs() {
    // 値は実行時の乱数。符号化した行が同じなら固定の値と見なす。
    let a = format!("{:?}", builtin_control().registry.entries()[0].kind());
    assert!(!a.is_empty());
    let n = |c: &fandhe_auth_it_harness::secret_scan::PowerControl| {
        c.registry.entries()[0].hex_value().expose().to_owned()
    };
    assert!(
        n(&builtin_control()) != n(&builtin_control()),
        "value was fixed"
    );
}
