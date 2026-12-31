//! TASK-509 (4/8): 保存面の分離の判定の部品を、合成のダンプで確かめる（`SECR-9`）。
//! 実物の DB への判定は `key_separation_pg.rs`（Docker）。
//!
//! 走査は Unix だけで動く。失敗の文言は固定の語・用途の名前・`summary()` だけ（`SECR-23`）。
#![cfg(unix)]

mod common;

use common::backup_values::{bytea_field, encoded, representative, with_table};
use common::key_separation::{KeyUse, OutputScan, carry_user_code_key, scan_output, stand_ins};
use common::outbox_proc::unhex;
use common::rand_secret;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{CheckedScan, Detail, Form, Unscannable};

/// 秘密でない固定の値の表と、行の無い表。
const BASE_DUMP: &[u8] = b"-- header\n\
COPY public.a (v) FROM stdin;\n\
row\n\
\\.\n\
COPY public.empty (v) FROM stdin;\n\
\\.\n";

fn key_of(registry: &ValueRegistry, key_use: KeyUse) -> Vec<u8> {
    registry
        .entries()
        .iter()
        .find(|e| e.stage().as_str() == key_use.label())
        .and_then(|e| unhex(e.hex_value().expose()))
        .expect("key of use")
}

/// `key_use` の段・種類・`form` の形の検知があり、ほかの用途の段の検知が無い。
fn assert_found(checked: &CheckedScan, key_use: KeyUse, form: Form) {
    let found = checked.main.detections.iter().any(|d| {
        d.stage == key_use.label()
            && d.secret_kind == key_use.kind()
            && d.form == form
            && d.detail == Detail::Primary
            && !d.wrapped
    });
    let label = key_use.label();
    assert!(found, "{label}: {}", checked.summary());
    let only = checked.main.detections.iter().all(|d| d.stage == label);
    assert!(only, "{label}: detection of another use");
    assert!(checked.exit_code() == 1, "{label}: {}", checked.summary());
}

fn assert_separated(scan: &OutputScan) {
    assert!(
        scan.is_separated(),
        "{}{}",
        scan.text.summary(),
        scan.columns.summary()
    );
}

/// 用途が一覧から黙って消えると落ちる。
#[test]
fn every_key_use_has_its_own_stage() {
    let labels: Vec<&str> = KeyUse::ALL.iter().map(|u| u.label()).collect();
    assert_eq!(
        labels,
        [
            "sep-kek",
            "sep-sub-mac",
            "sep-sid-mac",
            "sep-device-match",
            "sep-user-code",
            "sep-confirmation-code",
            "sep-delivered-login-code",
            "sep-recovery-confirmation",
            "sep-dpop-nonce",
        ]
    );
    let registry = stand_ins(&KeyUse::ALL);
    for key_use in KeyUse::ALL {
        assert_eq!(registry.count_in_stage(&key_use.stage()), 1);
    }
}

#[test]
fn a_dump_without_keys_is_separated() {
    let registry = stand_ins(&KeyUse::ALL);
    let hashes: Vec<Vec<u8>> = KeyUse::ALL
        .iter()
        .map(|u| {
            let hash = ring::digest::digest(&ring::digest::SHA256, &key_of(&registry, *u));
            bytea_field(hash.as_ref())
        })
        .collect();
    for dump in [BASE_DUMP.to_vec(), with_table(BASE_DUMP, &hashes)] {
        assert_separated(&scan_output(&registry, &dump).expect("readable"));
    }
}

#[test]
fn a_missing_key_use_is_never_a_pass() {
    for missing in KeyUse::ALL {
        let uses: Vec<KeyUse> = KeyUse::ALL.into_iter().filter(|u| *u != missing).collect();
        let scan = scan_output(&stand_ins(&uses), BASE_DUMP).expect("readable");
        for checked in [&scan.text, &scan.columns] {
            assert!(checked.exit_code() == 2, "{}", checked.summary());
            let unscannable = &checked.main.unscannable;
            assert!(unscannable.contains_key(&Unscannable::MissingStage));
        }
        assert!(!scan.is_separated(), "{}", missing.label());
    }
}

#[test]
fn a_key_in_a_bytea_column_is_detected_for_every_use_and_form() {
    let registry = stand_ins(&KeyUse::ALL);
    for key_use in KeyUse::ALL {
        for form in Form::ALL {
            let field = bytea_field(&encoded(&key_of(&registry, key_use), form));
            let dump = with_table(BASE_DUMP, &[field]);
            let scan = scan_output(&registry, &dump).expect("readable");
            assert_found(&scan.columns, key_use, form);
            assert!(!scan.is_separated(), "{}", key_use.label());
        }
    }
}

#[test]
fn a_raw_key_in_bytea_is_seen_as_hex_in_the_text() {
    let registry = stand_ins(&KeyUse::ALL);
    let field = bytea_field(&representative(&registry, RegistryKind::Kek));
    let scan = scan_output(&registry, &with_table(BASE_DUMP, &[field])).expect("readable");
    assert_found(&scan.text, KeyUse::Kek, Form::Hex);
    assert_found(&scan.columns, KeyUse::Kek, Form::Raw);
}

#[test]
fn an_empty_or_cut_dump_is_never_a_pass() {
    let registry = stand_ins(&KeyUse::ALL);
    let cut: &[u8] = b"COPY public.a (v) FROM stdin;\nrow\n";
    for dump in [&b""[..], cut] {
        assert!(scan_output(&registry, dump).is_none());
    }
    let empty = b"COPY public.empty (v) FROM stdin;\n\\.\n";
    let scan = scan_output(&registry, empty).expect("readable");
    assert!(scan.column_bytes == 0, "empty tables have no bytes");
    assert!(!scan.is_separated());
}

#[test]
fn the_used_key_is_carried_only_when_there_is_exactly_one() {
    let stage = StageLabel::new("sep-flow").expect("stage");
    let mut used = ValueRegistry::new();
    let mut into = stand_ins(&[KeyUse::Kek]);
    assert!(carry_user_code_key(&mut into, &used).is_none());

    let key = rand_secret();
    used.record_bytes(RegistryKind::HmacKey, &stage, key.as_bytes())
        .expect("record");
    assert!(carry_user_code_key(&mut into, &used).is_some());
    assert!(into.len() == 2, "carried entry");
    let carried = key_of(&into, KeyUse::UserCode);
    assert!(carried == key.as_bytes(), "carried value");

    used.record_bytes(RegistryKind::HmacKey, &stage, rand_secret().as_bytes())
        .expect("record");
    assert!(carry_user_code_key(&mut into, &used).is_none());
    assert!(into.len() == 2, "nothing carried");
}
