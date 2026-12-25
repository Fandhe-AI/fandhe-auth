//! TASK-510 (2/8): 運用の試験（鍵の更新・復元・再起動・障害・監査）で使った秘密値が登録簿に入る（SECR-6・SECR-24）。
//!
//! 駆動部を通す試験は Docker が要るので `#[ignore]`（`make it-db`）。ダンプの走査の合否はここでは判定しない（#1397）。
//! 参照実装・〔仮想〕の結果は確定に数えない（ACPT-7・CG-2）。失敗の文言は固定の語だけ（SECR-23）。

mod common;

use std::collections::HashSet;

#[cfg(unix)]
use common::ops_registry::scan_plan;
use common::ops_registry::{OpsCollector, OpsStage, SCALAR_OFFSET, signing_scalar_matches};
use common::rand_secret;
use common::storage_dump::STAGE as STORAGE_STAGE;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
#[cfg(unix)]
use fandhe_auth_it_harness::secret_scan::{Surface, SurfaceKind, Unscannable, scan};
use fandhe_auth_secret::SecretString;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

/// 全ての段に実経路の値を 1 件ずつ入れる。`skip` の段は入れない。
fn collect(skip: Option<OpsStage>) -> OpsCollector {
    let mut base = ValueRegistry::new();
    let storage = StageLabel::new(STORAGE_STAGE).expect("stage");
    base.record_bytes(
        RegistryKind::SessionValue,
        &storage,
        rand_secret().as_bytes(),
    )
    .expect("record");
    let mut c = OpsCollector::new(base);
    for stage in OpsStage::ALL {
        if Some(stage) != skip {
            let value = SecretString::new(rand_secret());
            c.record(stage, RegistryKind::RefreshToken, &value);
        }
    }
    c
}

#[cfg(unix)]
fn surfaces() -> [Surface; 1] {
    [Surface::bytes(SurfaceKind::DbDump, b"no secret".to_vec())]
}

fn entries(r: &ValueRegistry) -> Vec<(RegistryKind, &str, &str)> {
    r.entries()
        .iter()
        .map(|e| (e.kind(), e.stage().as_str(), e.hex_value().expose()))
        .collect()
}

/// 書き出して読み戻した内容が一致し、1 行目が形式の識別子でモードが 600。
#[cfg(unix)]
fn assert_round_trip(registry: &ValueRegistry) {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    let surface = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let file = registry
        .write_new(&std::env::temp_dir(), &[surface])
        .expect("write registry");
    let mode = std::fs::metadata(file.path())
        .expect("metadata")
        .permissions()
        .mode();
    assert!(mode & 0o777 == 0o600, "registry mode");
    let text = SecretString::new(std::fs::read_to_string(file.path()).expect("read"));
    assert!(
        text.expose().lines().next()
            == Some(fandhe_auth_it_harness::scan_registry::REGISTRY_FORMAT),
        "registry format"
    );
    let back = ValueRegistry::read_from(file.path()).expect("read registry");
    assert!(entries(&back) == entries(registry), "round trip");
    file.close().expect("cleanup");
}

#[test]
fn stage_labels_are_valid_and_distinct() {
    let labels: HashSet<_> = OpsStage::ALL.iter().map(|s| s.stage()).collect();
    assert_eq!(labels.len(), OpsStage::ALL.len());
}

#[test]
fn every_key_generation_is_kept_as_a_separate_entry() {
    let mut c = OpsCollector::new(ValueRegistry::new());
    for _ in 0..3 {
        c.issue_signing_key(OpsStage::KeyUpdate);
    }
    let got = entries(c.registry());
    assert_eq!(got.len(), 6);
    let distinct: HashSet<&str> = got.iter().map(|e| e.2).collect();
    assert_eq!(distinct.len(), 6);
}

#[test]
fn scalar_position_is_checked_against_the_public_key() {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("generate");
    assert!(signing_scalar_matches(pkcs8.as_ref(), SCALAR_OFFSET));
    for wrong in [SCALAR_OFFSET - 1, SCALAR_OFFSET + 1] {
        assert!(!signing_scalar_matches(pkcs8.as_ref(), wrong));
    }
}

/// 段が 1 つ欠けると、集める側は失敗し、走査の計画は検査不能になる。
/// 走査は非 Unix では常に検査不能になるので、Unix だけで流す。
#[cfg(unix)]
#[test]
fn a_missing_stage_is_never_a_pass() {
    let full = collect(None).finish().expect("all stages");
    let report = scan(&full.registry, &scan_plan(None), &surfaces());
    assert_eq!(report.exit_code(), 0);

    for stage in OpsStage::ALL {
        let c = collect(Some(stage));
        let report = scan(c.registry(), &scan_plan(None), &surfaces());
        assert_eq!(report.exit_code(), 2);
        assert!(report.unscannable.contains_key(&Unscannable::MissingStage));
        assert_eq!(c.finish().map(|_| ()).map_err(|m| m.0), Err(stage));
    }
}

#[test]
fn a_stage_with_only_stand_ins_fails() {
    let mut c = collect(Some(OpsStage::Audit));
    let _ = c.issue_stand_in(OpsStage::Audit, RegistryKind::Kek);
    assert_eq!(
        c.finish().map(|_| ()).map_err(|m| m.0),
        Err(OpsStage::Audit)
    );
}

#[test]
fn debug_output_has_no_registered_value() {
    let c = collect(None);
    let values: Vec<String> = entries(c.registry())
        .iter()
        .map(|e| e.2.to_owned())
        .collect();
    let in_progress = format!("{c:?}");
    let finished = format!("{:?}", c.finish().expect("all stages"));
    for v in &values {
        assert!(!in_progress.contains(v.as_str()) && !finished.contains(v.as_str()));
    }
}

#[cfg(unix)]
#[test]
fn registry_survives_a_file_round_trip() {
    let mut c = collect(None);
    c.issue_signing_key(OpsStage::KeyUpdate);
    c.issue_client_key(OpsStage::KeyUpdate);
    assert_round_trip(c.registry());
}

#[cfg(unix)]
mod docker {
    use super::*;
    use common::issuance_stop::run_issuance_child;
    use common::ops_registry::StageCounts;
    use common::ops_run::run_operations;
    use common::storage_dump::PER_KIND;
    use fandhe_auth_it_harness::secret_scan::{ScanPlan, collect_db_dump};
    use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};

    /// 子の試験名。argv にこの名前があるときだけ子として動く。
    const CHILD_NAME: &str = "docker::ops_registry_child";

    /// 子の入口。親が引数付きで起動し直したときだけ動く。
    #[test]
    #[ignore = "child entry: spawned by the parent test"]
    fn ops_registry_child() {
        run_issuance_child(CHILD_NAME);
    }

    fn expected_kinds(stage: OpsStage) -> HashSet<RegistryKind> {
        use RegistryKind as K;
        let exchange = [K::SessionValue, K::AuthorizationCode, K::RefreshToken];
        let keys = [K::SigningKeyPkcs8, K::SigningKeyScalar];
        match stage {
            OpsStage::Setup => HashSet::from([K::DbPassword]),
            OpsStage::KeyUpdate => exchange
                .into_iter()
                .chain(keys)
                .chain([
                    K::Kek,
                    K::ClientPrivateKey,
                    K::ClientSecret,
                    K::HmacKey,
                    K::ServiceSharedValue,
                ])
                .collect(),
            OpsStage::Restore => keys.into_iter().chain([K::RefreshToken]).collect(),
            OpsStage::Restart | OpsStage::Fault => exchange.into_iter().collect(),
            OpsStage::Audit => HashSet::from([K::RefreshToken]),
        }
    }

    /// 段ごとの (実経路, 代役) の件数。
    fn expected_counts(stage: OpsStage) -> (usize, usize) {
        match stage {
            OpsStage::Setup => (1, 0),
            // 3 世代の交換と、鍵 3 世代 + 代役 5 種の 2 世代。
            OpsStage::KeyUpdate => (9, 16),
            OpsStage::Restore => (6, 2),
            // 子 4 つ分の交換。
            OpsStage::Restart => (12, 0),
            OpsStage::Fault => (3, 0),
            OpsStage::Audit => (2, 0),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires docker (dev/postgres); run via make it-db"]
    async fn every_operation_leaves_its_secrets_in_the_registry() {
        let db = Database::new(DatabaseConfig::new());
        let handle = db.endpoint_handle();
        let dump = db.dump_handle();
        let running =
            Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
        let password = handle.get().expect("endpoint").password;

        let run = run_operations(handle, CHILD_NAME).await;

        for stage in OpsStage::ALL {
            let kinds: HashSet<RegistryKind> = run
                .registry
                .entries()
                .iter()
                .filter(|e| e.stage().as_str() == stage.label())
                .map(|e| e.kind())
                .collect();
            assert!(kinds == expected_kinds(stage), "kinds of {}", stage.label());
            // 件数が合えば、鍵の全世代と、復元で DB から消えた値も残っている。
            let (real, stand_in) = expected_counts(stage);
            assert!(
                run.counts[&stage] == StageCounts { real, stand_in },
                "counts of {}",
                stage.label()
            );
            assert!(run.registry.count_in_stage(&stage.stage()) == real + stand_in);
        }
        // 先に流した発行・消費・失効の流れの値も、同じ登録簿に残る。
        let storage = StageLabel::new(STORAGE_STAGE).expect("stage");
        assert!(run.registry.count_in_stage(&storage) >= PER_KIND);
        let mut expected = ValueRegistry::new();
        let setup = OpsStage::Setup.stage();
        expected
            .record_value(RegistryKind::DbPassword, &setup, &password)
            .expect("record");
        let registered: Vec<_> = entries(&run.registry)
            .into_iter()
            .filter(|e| e.0 == RegistryKind::DbPassword)
            .collect();
        assert!(registered == entries(&expected), "database password");
        assert_round_trip(&run.registry);

        // 面が取れることだけを、DB に入れていない値で確かめる（登録簿との一致の判定は #1397）。
        let (surface, stopped) = running.stop_with(|| collect_db_dump(&dump));
        stopped.expect("stops");
        let mut probe = ValueRegistry::new();
        probe
            .record_bytes(RegistryKind::Kek, &setup, rand_secret().as_bytes())
            .expect("record");
        let plan = ScanPlan {
            expected_stages: vec![setup],
            expected_surfaces: vec![SurfaceKind::DbDump],
            registry_path: None,
        };
        assert_eq!(scan(&probe, &plan, &[surface]).exit_code(), 0);
    }
}
