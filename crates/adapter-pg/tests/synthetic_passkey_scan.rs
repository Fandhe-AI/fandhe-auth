//! TASK-509 (5/8): 合成の試行の passkey の鍵の走査の判定を、合成の面で確かめる（`SECR-9`）。
//! 実物の DB への判定は `synthetic_passkey_pg.rs`（Docker）。
//!
//! 走査は Unix だけで動く。失敗の文言は固定の語・段の名前・`summary()` だけ（`SECR-23`）。
#![cfg(unix)]

mod common;

use common::backup_values::{bytea_field, encoded, with_table};
use common::synthetic_passkey::{
    PKCS8_STAGE, SCALAR_STAGE, STAGES, found, key_bytes, registry_of, scan_db_output, scan_surface,
};
use fandhe_auth_it_harness::secret_scan::{Form, SurfaceKind, Unscannable};

/// 秘密でない固定の値の表。
const BASE_DUMP: &[u8] = b"-- header\n\
COPY public.a (v) FROM stdin;\n\
row\n\
\\.\n";
const LINE: &[u8] = b"LOG:  statement: SELECT 1\n";
const SURFACES: [SurfaceKind; 2] = [SurfaceKind::Log, SurfaceKind::Audit];

#[test]
fn surfaces_without_the_key_are_separated() {
    let registry = registry_of(&STAGES);
    // 公開鍵（PKCS#8 の末尾 65 バイト）と、鍵の SHA-256 は鍵そのものではない。
    let pkcs8 = key_bytes(&registry, PKCS8_STAGE);
    let public = pkcs8[pkcs8.len() - 65..].to_vec();
    let hash = ring::digest::digest(&ring::digest::SHA256, &pkcs8);
    for value in [&public[..], hash.as_ref()] {
        for form in Form::ALL {
            let shown = encoded(value, form);
            let dump = with_table(BASE_DUMP, &[bytea_field(&shown)]);
            let scan = scan_db_output(&registry, &dump).expect("readable");
            assert!(scan.is_separated(), "{}", scan.columns.summary());
            for kind in SURFACES {
                let scan = scan_surface(&registry, kind, &[LINE, &shown].concat());
                assert!(scan.is_separated(), "{}", scan.checked.summary());
            }
        }
    }
}

#[test]
fn a_key_on_any_surface_is_detected_in_every_form() {
    let registry = registry_of(&STAGES);
    for label in STAGES {
        for form in Form::ALL {
            let shown = encoded(&key_bytes(&registry, label), form);
            let dump = with_table(BASE_DUMP, &[bytea_field(&shown)]);
            let scan = scan_db_output(&registry, &dump).expect("readable");
            assert!(found(&scan.columns, label, form), "{label}: db dump");
            assert!(scan.columns.exit_code() == 1, "{label}: db dump");
            assert!(!scan.is_separated(), "{label}: db dump passed");
            for kind in SURFACES {
                let scan = scan_surface(&registry, kind, &[LINE, &shown].concat());
                let summary = scan.checked.summary();
                assert!(found(&scan.checked, label, form), "{label}: {summary}");
                assert!(scan.checked.exit_code() == 1, "{label}: {summary}");
                assert!(!scan.is_separated(), "{label}: passed");
            }
        }
    }
}

#[test]
fn a_missing_stage_or_an_empty_surface_is_never_a_pass() {
    for only in [PKCS8_STAGE, SCALAR_STAGE] {
        let registry = registry_of(&[only]);
        let db = scan_db_output(&registry, BASE_DUMP).expect("readable");
        let log = scan_surface(&registry, SurfaceKind::Log, LINE);
        for checked in [&db.text, &db.columns, &log.checked] {
            assert!(checked.exit_code() == 2, "{only}: {}", checked.summary());
            let unscannable = &checked.main.unscannable;
            assert!(unscannable.contains_key(&Unscannable::MissingStage));
        }
        assert!(!db.is_separated() && !log.is_separated(), "{only}");
    }
    let registry = registry_of(&STAGES);
    assert!(scan_db_output(&registry, b"").is_none());
    for kind in SURFACES {
        assert!(!scan_surface(&registry, kind, b"").is_separated());
    }
}
