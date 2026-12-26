//! TASK-510 (2/8・3/8): 運用の試験（鍵の更新・復元・再起動・障害・監査）で使った秘密値が登録簿に入り、
//! 運用の後の DB 全体のダンプに、生・base64・base64url・16 進のどの形でも一致しない（SECR-6・SECR-24・AAUD-30）。
//! 4/8: KEK と DB パスワードは、全ての表の行に限った検査でも 0 件と種類・表の位置つきの検知を確かめる。
//! 5/8: 運用の後の論理バックアップと、それを戻した DB のダンプが、元と同じ行を持つ（SECR-24）。
//! 6/8: バックアップのテキストと復元後のダンプにも、同じ走査で一致が無い（SECR-24）。
//! 7/8: その 2 つから取り出した列の値（`bytea` は復号する）にも、平文の資格情報が無い（SECR-24・SECR-6）。
//!
//! 駆動部を通す試験は Docker が要るので `#[ignore]`（`make it-db`）。
//! 参照実装・〔仮想〕の結果は確定に数えない（ACPT-7・CG-2）。失敗の文言は固定の語だけ（SECR-23）。

mod common;

use std::collections::HashSet;

#[cfg(unix)]
use common::backup_values::encoded;
use common::ops_registry::{
    OpsCollector, OpsStage, SCALAR_OFFSET, signing_scalar_matches, table_rows,
};
#[cfg(unix)]
use common::ops_registry::{is_clean, kek_and_db_password, scan_ops_dump, scan_plan, scan_tables};
#[cfg(unix)]
use common::outbox_proc::{hex, unhex};
use common::rand_secret;
use common::storage_dump::STAGE as STORAGE_STAGE;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
#[cfg(unix)]
use fandhe_auth_it_harness::secret_scan::{Detail, Form, Surface, SurfaceKind, Unscannable, scan};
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

/// `bytea` の 16 進で出る形の SHA-256。失敗の文言に値が出ないよう、バイト列のまま計算する。
#[cfg(unix)]
fn sha256_hex(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

/// `dump` の写しに `value` を `form` の形で 1 行足す。
#[cfg(unix)]
fn leaked(dump: &[u8], value: &[u8], form: Form) -> Vec<u8> {
    [dump, b"\n", &encoded(value, form), b"\n"].concat()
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

/// custom 形式のバイト列は走査できず、合格にならない。
#[cfg(unix)]
fn assert_archive_is_unscannable(registry: &ValueRegistry, archive: Vec<u8>) {
    let len = archive.len();
    let checked = scan_ops_dump(registry, archive);
    let unscannable = &checked.main.unscannable;
    assert!(
        unscannable.contains_key(&Unscannable::SurfaceCompressed),
        "{}",
        checked.summary()
    );
    assert!(checked.exit_code() == 2, "{}", checked.summary());
    assert!(!is_clean(&checked, len), "{}", checked.summary());
}

/// `output` に登録簿の値が無く、`probe` を足せばどの形でも検知される。`label` は固定の語だけ。
#[cfg(unix)]
fn assert_output_is_clean(registry: &ValueRegistry, label: &str, output: &[u8], probe: &[u8]) {
    let checked = scan_ops_dump(registry, output.to_vec());
    println!(
        "{label}: bytes={} needles={}\n{}",
        output.len(),
        checked.main.needle_count,
        checked.summary()
    );
    assert!(
        is_clean(&checked, output.len()),
        "{label}: {}",
        checked.summary()
    );
    for form in Form::ALL {
        assert_detected(registry, output, probe, form);
    }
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
        let hash = sha256_hex(&unhex(e.hex_value().expose()).expect("hex"));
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
            .map(|e| unhex(e.hex_value().expose()).expect("hex"))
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
        .map(|e| unhex(e.hex_value().expose()).expect("hex"))
        .expect("scalar");
    assert_detected(&run.registry, clean, &scalar, Form::Hex);
}

/// 圧縮された custom 形式のバックアップは検査不能で、合格にならない。
#[cfg(unix)]
#[test]
fn a_custom_archive_is_never_a_pass() {
    let full = collect(None).finish().expect("all stages");
    assert_archive_is_unscannable(&full.registry, b"PGDMP\x01\x0e\x00 archive".to_vec());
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
    c.issue_kek(OpsStage::Audit);
    assert_eq!(
        c.finish().map(|_| ()).map_err(|m| m.0),
        Err(OpsStage::Audit)
    );
}

#[test]
fn a_kek_stand_in_is_a_fresh_32_byte_value() {
    let mut c = collect(None);
    c.issue_kek(OpsStage::KeyUpdate);
    c.issue_kek(OpsStage::KeyUpdate);
    let keks: Vec<&str> = entries(c.registry())
        .into_iter()
        .filter(|e| e.0 == RegistryKind::Kek)
        .map(|e| e.2)
        .collect();
    assert!(keks.len() == 2, "kek entries");
    assert!(keks.iter().all(|k| k.len() == 64), "kek length");
    assert!(keks[0] != keks[1], "kek values");
    let run = c.finish().expect("all stages");
    assert!(run.counts[&OpsStage::KeyUpdate].stand_in == 2);
}

/// 値の行が見出しに似た表、行の無い表、2 列の表を持つダンプ。
const SYNTHETIC_DUMP: &[u8] = b"-- header\n\
COPY public.a (v) FROM stdin;\n\
COPY public.x (v) FROM stdin;\n\
row\n\
\\.\n\
COPY public.empty (v) FROM stdin;\n\
\\.\n\
COPY other.c (x, y) FROM stdin;\n\
1\t2\n\
\\.\n";

#[test]
fn table_rows_are_split_by_copy_blocks() {
    let rows = table_rows(SYNTHETIC_DUMP).expect("blocks");
    let got: Vec<(&str, &[u8])> = rows
        .iter()
        .map(|(n, r)| (n.as_str(), r.as_slice()))
        .collect();
    let expected: [(&str, &[u8]); 3] = [
        ("public.a", b"COPY public.x (v) FROM stdin;\nrow\n"),
        ("public.empty", b""),
        ("other.c", b"1\t2\n"),
    ];
    assert_eq!(got, expected);
}

#[test]
fn an_incomplete_dump_has_no_table_rows() {
    let unterminated: &[u8] = b"COPY public.a (v) FROM stdin;\nrow\n";
    let twice: &[u8] = b"COPY public.a (v) FROM stdin;\n\\.\nCOPY public.a (v) FROM stdin;\n\\.\n";
    let unnamed: &[u8] = b"COPY public.a FROM stdin;\n\\.\n";
    for dump in [unterminated, twice, unnamed, b"-- no table\n", b""] {
        assert!(table_rows(dump).is_none());
    }
}

/// 全ての段の実経路の値に、DB パスワードと KEK を 1 件ずつ足した登録簿。
#[cfg(unix)]
fn with_kek_and_password() -> ValueRegistry {
    let mut c = collect(None);
    let password = SecretString::new(rand_secret());
    c.record(OpsStage::Setup, RegistryKind::DbPassword, &password);
    c.issue_kek(OpsStage::KeyUpdate);
    c.finish().expect("all stages").registry
}

#[cfg(unix)]
fn row_bytes(rows: &[(String, Vec<u8>)]) -> usize {
    rows.iter().map(|t| t.1.len()).sum()
}

/// KEK と DB パスワードのそれぞれを 4 形で `table` 番目の表の行に足すと、種類・形・表の位置つきで検知される。
#[cfg(unix)]
fn assert_leak_in_table(registry: &ValueRegistry, rows: &[(String, Vec<u8>)], table: usize) {
    for kind in [RegistryKind::Kek, RegistryKind::DbPassword] {
        let value = registry
            .entries()
            .iter()
            .find(|e| e.kind() == kind)
            .map(|e| unhex(e.hex_value().expose()).expect("hex"))
            .expect("value of kind");
        for form in Form::ALL {
            let mut dirty = rows.to_vec();
            dirty[table].1 = leaked(&dirty[table].1, &value, form);
            let checked = scan_tables(registry, &dirty).expect("both kinds");
            let found = checked.main.detections.iter().any(|d| {
                d.secret_kind == kind
                    && d.form == form
                    && d.detail == Detail::Primary
                    && !d.wrapped
                    && d.surface_index == table
            });
            assert!(found, "{}", checked.summary());
            assert!(checked.exit_code() == 1, "{}", checked.summary());
            assert!(
                !is_clean(&checked, row_bytes(&dirty)),
                "{}",
                checked.summary()
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn only_kek_and_db_password_are_picked_and_both_are_required() {
    let full = with_kek_and_password();
    let picked = kek_and_db_password(&full).expect("both kinds");
    let expected: Vec<_> = entries(&full)
        .into_iter()
        .filter(|e| matches!(e.0, RegistryKind::Kek | RegistryKind::DbPassword))
        .collect();
    assert!(entries(&picked) == expected, "picked entries");
    assert!(picked.len() == 2, "picked count");

    let rows = table_rows(SYNTHETIC_DUMP).expect("blocks");
    for only in [RegistryKind::Kek, RegistryKind::DbPassword] {
        let mut partial = ValueRegistry::new();
        let stage = OpsStage::Setup.stage();
        partial
            .record_bytes(only, &stage, rand_secret().as_bytes())
            .expect("record");
        assert!(kek_and_db_password(&partial).is_none());
        assert!(scan_tables(&partial, &rows).is_none());
    }
}

/// 値の無い表は合格し、行が 1 つも無ければ合格にならない。
#[cfg(unix)]
#[test]
fn clean_tables_pass_and_all_empty_tables_do_not() {
    let registry = with_kek_and_password();
    let mut rows = table_rows(SYNTHETIC_DUMP).expect("blocks");
    let checked = scan_tables(&registry, &rows).expect("both kinds");
    assert!(
        is_clean(&checked, row_bytes(&rows)),
        "{}",
        checked.summary()
    );

    rows.iter_mut().for_each(|t| t.1.clear());
    let checked = scan_tables(&registry, &rows).expect("both kinds");
    assert!(!is_clean(&checked, 0), "{}", checked.summary());
}

/// 行の無かった表と、後ろの表のどちらへの漏れも検知される。
#[cfg(unix)]
#[test]
fn a_kek_or_db_password_in_a_table_is_detected_in_every_form() {
    let registry = with_kek_and_password();
    let rows = table_rows(SYNTHETIC_DUMP).expect("blocks");
    for table in [1, 2] {
        assert_leak_in_table(&registry, &rows, table);
    }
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
    use common::backup_values::{
        REQUIRED, assert_detected_in_table, bytea_field, extract_values, representative,
        scan_values, value_bytes,
    };
    use common::dump_lines::differing_lines;
    use common::idle::wait_sessions_gone;
    use common::issuance_stop::run_issuance_child;
    use common::ops_registry::StageCounts;
    use common::ops_run::{connect, run_operations};
    use common::storage_dump::PER_KIND;
    use fandhe_auth_it_harness::{Database, DatabaseConfig, DumpError, Harness, HarnessConfig};
    use sqlx::PgPool;
    use std::collections::BTreeSet;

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
    async fn operation_secrets_are_registered_and_absent_from_the_dump_and_backup() {
        let db = Database::new(DatabaseConfig::new());
        let handle = db.endpoint_handle();
        let dump = db.dump_handle();
        let backup = db.backup_handle();
        let running =
            Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
        let endpoint = handle.get().expect("endpoint");

        let run = run_operations(handle, &backup, CHILD_NAME).await;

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
            .record_value(RegistryKind::DbPassword, &setup, &endpoint.password)
            .expect("record");
        let registered: Vec<_> = entries(&run.registry)
            .into_iter()
            .filter(|e| e.0 == RegistryKind::DbPassword)
            .collect();
        assert!(registered == entries(&expected), "database password");
        assert_round_trip(&run.registry);

        let pool = connect(&endpoint).await;
        let catalog = catalog_tables(&pool).await;
        let hidden = containers_without_dumped_rows(&pool).await;
        pool.close().await;
        assert!(hidden == 0, "values outside the dumped rows: {hidden}");

        // ダンプ・バックアップ・復元は停止の前に流す。
        let (taken, stopped) = running.stop_with(|| -> Result<_, DumpError> {
            let bytes = dump.plain_dump()?;
            let archive = backup.backup()?;
            let text = backup.backup_text(&archive)?;
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(wait_sessions_gone(&endpoint));
            });
            backup.restore(&archive)?;
            Ok((bytes, archive, text, dump.plain_dump()?))
        });
        stopped.expect("stops");
        let (bytes, archive, text, restored) = taken.expect("dump, backup and restore");

        for other in [&text, &restored] {
            assert!(
                copied_tables(other) == catalog,
                "tables differ from catalog"
            );
            assert_hashes_in_dump(&run.registry, other);
        }
        let differing = differing_lines(&bytes, &restored);
        assert!(differing == 0, "restored dump differs: {differing} lines");

        assert_hashes_in_dump(&run.registry, &bytes);
        let probe = run
            .registry
            .entries()
            .iter()
            .find(|e| {
                e.stage().as_str() == OpsStage::KeyUpdate.label()
                    && e.kind() == RegistryKind::RefreshToken
            })
            .map(|e| unhex(e.hex_value().expose()).expect("hex"))
            .expect("refresh of key update");
        for (label, output) in [
            ("db dump", &bytes),
            ("backup text", &text),
            ("restored dump", &restored),
        ] {
            assert_output_is_clean(&run.registry, label, output, &probe);
        }
        for (label, output) in [("backup text", &text), ("restored dump", &restored)] {
            assert_extracted_values_are_clean(&run.registry, label, output, &catalog);
        }
        assert_extraction_detects_leaks(&run.registry, &text);
        assert_archive_is_unscannable(&run.registry, archive);

        assert_kek_and_password_absent(&run.registry, &bytes, &catalog);
    }

    /// `COPY` の本体を持つ表の集合。
    fn copied_tables(dump: &[u8]) -> BTreeSet<String> {
        let rows = table_rows(dump).expect("copy blocks");
        rows.into_iter().map(|t| t.0).collect()
    }

    /// システム以外のスキーマの通常の表（`schema.table`）。
    async fn catalog_tables(pool: &PgPool) -> BTreeSet<String> {
        sqlx::query_scalar(concat!(
            "SELECT n.nspname::text || '.' || c.relname::text FROM pg_class c ",
            "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' ",
            "AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'"
        ))
        .fetch_all(pool)
        .await
        .expect("catalog")
        .into_iter()
        .collect()
    }

    /// ダンプの表の行に値が出ない入れ物（マテリアライズドビュー・外部表・保存される生成列・ラージオブジェクト）の数。
    async fn containers_without_dumped_rows(pool: &PgPool) -> i64 {
        sqlx::query_scalar(concat!(
            "SELECT count(*) + (SELECT count(*) FROM pg_largeobject_metadata) FROM pg_class c ",
            "JOIN pg_namespace n ON n.oid = c.relnamespace ",
            "LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 ",
            "AND NOT a.attisdropped AND a.attgenerated <> '' ",
            "WHERE n.nspname <> 'information_schema' AND n.nspname !~ '^pg_' ",
            "AND (c.relkind IN ('m', 'f') OR a.attname IS NOT NULL)"
        ))
        .fetch_one(pool)
        .await
        .expect("catalog")
    }

    /// 全ての表の行に KEK と DB パスワードが無く、同じ行に足せば検知される（4/8。SECR-6）。
    fn assert_kek_and_password_absent(
        registry: &ValueRegistry,
        dump: &[u8],
        catalog: &BTreeSet<String>,
    ) {
        let rows = table_rows(dump).expect("copy blocks");
        let tables: BTreeSet<String> = rows.iter().map(|t| t.0.clone()).collect();
        assert!(!catalog.is_empty(), "catalog is empty");
        assert!(
            &tables == catalog,
            "dump tables differ from catalog: {}",
            tables.symmetric_difference(catalog).count()
        );

        let picked = kek_and_db_password(registry).expect("both kinds");
        let count = |kind| picked.entries().iter().filter(|e| e.kind() == kind).count();
        assert!(count(RegistryKind::Kek) == 2, "kek entries");
        assert!(count(RegistryKind::DbPassword) == 1, "db password entries");

        let checked = scan_tables(registry, &rows).expect("both kinds");
        println!("{}", checked.summary());
        println!(
            "tables={} row bytes={} needles={}",
            rows.len(),
            row_bytes(&rows),
            checked.main.needle_count
        );
        assert!(
            is_clean(&checked, row_bytes(&rows)),
            "{}",
            checked.summary()
        );
        assert_leak_in_table(registry, &rows, rows.len() - 1);
    }

    /// 0 件が空振りでないことの対照。実経路の値の SHA-256（`bytea` の 16 進）が段ごとの件数だけ入っている。
    fn assert_hashes_in_dump(registry: &ValueRegistry, dump: &[u8]) {
        assert_hashes_present(registry, "dump", |hash| {
            let text = hex(hash);
            dump.windows(text.len()).any(|w| w == text.as_bytes())
        });
    }

    /// 実経路の値の SHA-256 のうち `present` が真のものが、段ごとの件数だけある。
    fn assert_hashes_present(
        registry: &ValueRegistry,
        label: &str,
        present: impl Fn(&[u8]) -> bool,
    ) {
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
                    let value = unhex(e.hex_value().expose()).expect("hex");
                    present(ring::digest::digest(&ring::digest::SHA256, &value).as_ref())
                })
                .count();
            println!("hashes in {label} {}: {found}", stage.label());
            assert!(found == expected, "hash count of {}", stage.label());
        }
    }

    /// 取り出した列の値に登録簿の値が無い（7/8。SECR-24・SECR-6）。
    /// 表の集合がカタログと一致し、ハッシュの生のバイト列が取り出せていることで空振りを除く。
    fn assert_extracted_values_are_clean(
        registry: &ValueRegistry,
        label: &str,
        dump: &[u8],
        catalog: &BTreeSet<String>,
    ) {
        let values = extract_values(dump).expect("values");
        let tables: BTreeSet<String> = values.iter().map(|t| t.0.clone()).collect();
        assert!(&tables == catalog, "{label}: tables differ from catalog");
        for kind in REQUIRED {
            let count = registry.entries().iter().filter(|e| e.kind() == kind);
            let count = count.count();
            println!("{label}: entries of {}={count}", kind.label());
            assert!(count >= 1, "entries of {}", kind.label());
        }
        let checked = scan_values(registry, &values).expect("required kinds");
        println!(
            "{label}: tables={} value bytes={} needles={}\n{}",
            values.len(),
            value_bytes(&values),
            checked.main.needle_count,
            checked.summary()
        );
        assert!(
            is_clean(&checked, value_bytes(&values)),
            "{label}: {}",
            checked.summary()
        );
        assert_hashes_present(registry, label, |hash| {
            values
                .iter()
                .any(|(_, v)| v.windows(hash.len()).any(|w| w == hash))
        });
    }

    /// 同じダンプの末尾の `bytea` の列に 5 種を足すと、形ごとに検知される（陽性対照）。
    fn assert_extraction_detects_leaks(registry: &ValueRegistry, dump: &[u8]) {
        for form in Form::ALL {
            let fields: Vec<Vec<u8>> = REQUIRED
                .iter()
                .map(|k| bytea_field(&encoded(&representative(registry, *k), form)))
                .collect();
            assert_detected_in_table(registry, dump, &fields, &REQUIRED, form);
        }
    }
}
