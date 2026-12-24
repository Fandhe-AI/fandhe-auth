//! TASK-510 (1/8): DB のダンプを取れないときは、走査が検査不能（2）になる（SECR-6）。Docker 不要。
#![cfg(unix)]

use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    ScanPlan, SurfaceKind, Unscannable, collect_db_dump, scan,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig};
use ring::rand::{SecureRandom, SystemRandom};

#[test]
fn dump_before_start_is_unscannable_not_clean() {
    let stage = StageLabel::new("s1").expect("stage");
    let mut registry = ValueRegistry::new();
    // 走査に針を持たせるための値は実行時に作る（SECR-23）。
    let mut value = [0u8; 32];
    SystemRandom::new().fill(&mut value).expect("rng");
    registry
        .record_bytes(RegistryKind::AccessToken, &stage, &value)
        .expect("record");
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::DbDump],
        registry_path: None,
    };
    let surface = collect_db_dump(&Database::new(DatabaseConfig::new()).dump_handle());
    let report = scan(&registry, &plan, &[surface]);
    assert_eq!(report.exit_code(), 2);
    assert_eq!(report.total_matches(), 0);
    assert_eq!(
        report.unscannable.get(&Unscannable::SurfaceUnreadable),
        Some(&1)
    );
    assert!(
        !report
            .unscannable
            .contains_key(&Unscannable::MissingSurfaceKind)
    );
}
