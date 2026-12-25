//! TASK-510 (2/8・3/8): 運用の試験（鍵の更新・復元・再起動・障害・監査）で使った秘密値が登録簿に入り、
//! 運用の後の DB 全体のダンプに、生・base64・base64url・16 進のどの形でも一致しない（SECR-6・SECR-24・AAUD-30）。
//!
//! 駆動部を通す試験は Docker が要るので `#[ignore]`（`make it-db`）。
//! 参照実装・〔仮想〕の結果は確定に数えない（ACPT-7・CG-2）。失敗の文言は固定の語だけ（SECR-23）。

mod common;

use std::collections::HashSet;

use common::ops_registry::{OpsCollector, OpsStage, SCALAR_OFFSET, signing_scalar_matches};
#[cfg(unix)]
use common::ops_registry::{is_clean, scan_ops_dump, scan_plan};
use common::rand_secret;
use common::storage_dump::STAGE as STORAGE_STAGE;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
#[cfg(unix)]
use fandhe_auth_it_harness::secret_scan::{Form, Surface, SurfaceKind, Unscannable, scan};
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

/// 登録簿の 16 進の欄を元のバイト列に戻す。
#[cfg(unix)]
fn decode_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex");
            u8::from_str_radix(pair, 16).expect("hex")
        })
        .collect()
}

#[cfg(unix)]
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `bytea` の 16 進で出る形の SHA-256。失敗の文言に値が出ないよう、バイト列のまま計算する。
#[cfg(unix)]
fn sha256_hex(bytes: &[u8]) -> String {
    to_hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

/// `dump` の写しに `value` を `form` の形で 1 行足す。
#[cfg(unix)]
fn leaked(dump: &[u8], value: &[u8], form: Form) -> Vec<u8> {
    let encoded = match form {
        Form::Raw => value.to_vec(),
        Form::Base64 => common::base64url(value)
            .replace('-', "+")
            .replace('_', "/")
            .into_bytes(),
        Form::Base64Url => common::base64url(value).into_bytes(),
        Form::Hex => to_hex(value).into_bytes(),
    };
    [dump, b"\n", &encoded, b"\n"].concat()
}

/// 足した形で検知され、合格にならないことを確かめる。
#[cfg(unix)]
fn assert_detected(registry: &ValueRegistry, dump: &[u8], value: &[u8], form: Form) {
    let dirty = leaked(dump, value, form);
    let len = dirty.len();
    let checked = scan_ops_dump(registry, dirty);
    assert!(
        checked.main.count_by_form(form) >= 1,
        "{}",
        checked.summary()
    );
    assert!(checked.exit_code() == 1, "{}", checked.summary());
    assert!(!is_clean(&checked, len), "{}", checked.summary());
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

/// 値の無いダンプと、ハッシュだけを持つダンプは合格になる。
#[cfg(unix)]
#[test]
fn a_dump_without_values_is_clean() {
    let run = collect(None).finish().expect("all stages");
    let mut dump = b"-- no secret\n".to_vec();
    let checked = scan_ops_dump(&run.registry, dump.clone());
    assert!(is_clean(&checked, dump.len()), "{}", checked.summary());

    for e in run.registry.entries() {
        let hash = sha256_hex(&decode_hex(e.hex_value().expose()));
        dump.extend_from_slice(format!("\\x{hash}\n").as_bytes());
    }
    let len = dump.len();
    let checked = scan_ops_dump(&run.registry, dump);
    assert!(is_clean(&checked, len), "{}", checked.summary());
}

/// 運用の各段の値と、UTF-8 でない値（署名鍵のスカラー）の漏れは、足した形で検知される。
#[cfg(unix)]
#[test]
fn a_leaked_value_is_detected_in_every_form() {
    let mut c = collect(None);
    c.issue_signing_key(OpsStage::KeyUpdate);
    let run = c.finish().expect("all stages");
    let clean = b"-- no secret\n";
    for stage in OpsStage::ALL {
        let value = run
            .registry
            .entries()
            .iter()
            .find(|e| e.stage().as_str() == stage.label())
            .map(|e| decode_hex(e.hex_value().expose()))
            .expect("value of stage");
        for form in Form::ALL {
            assert_detected(&run.registry, clean, &value, form);
        }
    }
    let scalar = run
        .registry
        .entries()
        .iter()
        .find(|e| e.kind() == RegistryKind::SigningKeyScalar)
        .map(|e| decode_hex(e.hex_value().expose()))
        .expect("scalar");
    assert_detected(&run.registry, clean, &scalar, Form::Hex);
}

/// 空のダンプと段の欠けは検査不能で、合格にならない。
#[cfg(unix)]
#[test]
fn an_empty_dump_or_a_missing_stage_is_not_clean() {
    let full = collect(None).finish().expect("all stages");
    let checked = scan_ops_dump(&full.registry, Vec::new());
    assert!(checked.exit_code() == 2, "{}", checked.summary());
    assert!(!is_clean(&checked, 0), "{}", checked.summary());

    let partial = collect(Some(OpsStage::Fault));
    let dump = b"-- no secret\n".to_vec();
    let len = dump.len();
    let checked = scan_ops_dump(partial.registry(), dump);
    assert!(checked.exit_code() == 2, "{}", checked.summary());
    assert!(!is_clean(&checked, len), "{}", checked.summary());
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
    async fn operation_secrets_are_registered_and_absent_from_the_dump() {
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

        // ダンプは停止の前に 1 回だけ取り、走査と陽性対照に同じバイト列を使う。
        let (bytes, stopped) = running.stop_with(|| dump.plain_dump());
        stopped.expect("stops");
        let bytes = bytes.expect("dump");

        let checked = scan_ops_dump(&run.registry, bytes.clone());
        println!("{}", checked.summary());
        println!(
            "dump bytes={} needles={}",
            bytes.len(),
            checked.main.needle_count
        );
        assert!(is_clean(&checked, bytes.len()), "{}", checked.summary());

        assert_hashes_in_dump(&run.registry, &bytes);
        let probe = run
            .registry
            .entries()
            .iter()
            .find(|e| {
                e.stage().as_str() == OpsStage::KeyUpdate.label()
                    && e.kind() == RegistryKind::RefreshToken
            })
            .map(|e| decode_hex(e.hex_value().expose()))
            .expect("refresh of key update");
        for form in Form::ALL {
            assert_detected(&run.registry, &bytes, &probe, form);
        }
    }

    /// 0 件が空振りでないことの対照。実経路の値の SHA-256（`bytea` の 16 進）が段ごとの件数だけ入っている。
    fn assert_hashes_in_dump(registry: &ValueRegistry, dump: &[u8]) {
        use RegistryKind as K;
        // 復元の段は、巻き戻しで消える 2 件を除く。
        for (stage, expected) in [
            (OpsStage::KeyUpdate, 9),
            (OpsStage::Restore, 4),
            (OpsStage::Restart, 12),
            (OpsStage::Fault, 3),
            (OpsStage::Audit, 2),
        ] {
            let found = registry
                .entries()
                .iter()
                .filter(|e| e.stage().as_str() == stage.label())
                .filter(|e| {
                    matches!(
                        e.kind(),
                        K::SessionValue | K::AuthorizationCode | K::RefreshToken
                    )
                })
                .filter(|e| {
                    let hash = sha256_hex(&decode_hex(e.hex_value().expose()));
                    dump.windows(hash.len()).any(|w| w == hash.as_bytes())
                })
                .count();
            println!("hashes in dump {}: {found}", stage.label());
            assert!(found == expected, "hash count of {}", stage.label());
        }
    }
}
