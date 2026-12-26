//! TASK-510 (7/8): バックアップのテキストから取り出した列の値に、平文の資格情報が無いことの判定の部品を
//! 合成のダンプで確かめる（SECR-24・SECR-6）。実物のバックアップへの判定は `ops_registry_pg.rs`（Docker）。
//!
//! 走査は Unix だけで動く。失敗の文言は固定の語・件数・`summary()` だけ（SECR-23）。
#![cfg(unix)]

mod common;

use common::backup_values::{
    REQUIRED, assert_detected_in_table, bytea_field, encoded, extract_values, representative,
    scan_values, value_bytes, with_table,
};
use common::ops_registry::{OpsCollector, OpsStage, is_clean, scan_ops_dump};
use common::rand_secret;
use common::storage_dump::STAGE as STORAGE_STAGE;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{Form, Unscannable};
use fandhe_auth_secret::SecretString;

/// 秘密でない固定の値だけを持つダンプ（逃がし・NULL・空文字・`bytea`・行の無い表）。
const SYNTHETIC_DUMP: &[u8] = b"-- header\n\
COPY public.a (v, w, x) FROM stdin;\n\
a\\tb\\\\c\\nd\\b\\f\\r\\v\t\\N\t\n\
\\\\x6869\t\\\\x\t\\\\N\n\
\\.\n\
COPY public.empty (v) FROM stdin;\n\
\\.\n\
COPY public.b (v) FROM stdin;\n\
\\\\xabc\n\
\\\\x+f\n\
\\.\n";

/// 全ての段の実経路の値に `REQUIRED` の種類をそろえた登録簿。`skip` の段は入れない。
fn registry(skip: Option<OpsStage>, without: Option<RegistryKind>) -> ValueRegistry {
    let mut base = ValueRegistry::new();
    let storage = StageLabel::new(STORAGE_STAGE).expect("stage");
    base.record_bytes(
        RegistryKind::SessionValue,
        &storage,
        rand_secret().as_bytes(),
    )
    .expect("record");
    let mut c = OpsCollector::new(base);
    for stage in OpsStage::ALL.into_iter().filter(|s| Some(*s) != skip) {
        c.record(
            stage,
            RegistryKind::RefreshToken,
            &SecretString::new(rand_secret()),
        );
    }
    for kind in [RegistryKind::AuthorizationCode, RegistryKind::DbPassword] {
        if Some(kind) != without {
            c.record(OpsStage::Setup, kind, &SecretString::new(rand_secret()));
        }
    }
    if without != Some(RegistryKind::Kek) {
        c.issue_kek(OpsStage::KeyUpdate);
    }
    let full = c.registry();
    let mut out = ValueRegistry::new();
    for e in full.entries().iter().filter(|e| Some(e.kind()) != without) {
        let value = common::outbox_proc::unhex(e.hex_value().expose()).expect("hex");
        out.record_bytes(e.kind(), e.stage(), &value)
            .expect("record");
    }
    out
}

#[test]
fn column_values_are_extracted_and_bytea_is_decoded() {
    let values = extract_values(SYNTHETIC_DUMP).expect("values");
    let got: Vec<(&str, &[u8])> = values
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_slice()))
        .collect();
    let expected: [(&str, &[u8]); 3] = [
        (
            "public.a",
            b"\na\tb\\c\nd\x08\x0c\r\x0b\n\n\\x6869\nhi\n\\x\n\\N",
        ),
        ("public.empty", b""),
        ("public.b", b"\n\\xabc\n\\x+f"),
    ];
    assert_eq!(got, expected);
}

#[test]
fn an_unreadable_dump_has_no_values() {
    let unknown: &[u8] = b"COPY public.a (v) FROM stdin;\n\\q\n\\.\n";
    let trailing: &[u8] = b"COPY public.a (v) FROM stdin;\nv\\\n\\.\n";
    let uneven: &[u8] = b"COPY public.a (v, w) FROM stdin;\n1\t2\n1\n\\.\n";
    let unterminated: &[u8] = b"COPY public.a (v) FROM stdin;\nrow\n";
    for dump in [unknown, trailing, uneven, unterminated, b""] {
        assert!(extract_values(dump).is_none());
    }
}

/// 値の無い行と、SHA-256 だけを `bytea` に持つ行は合格する。
#[test]
fn values_without_secrets_are_clean() {
    let registry = registry(None, None);
    let mut fields = vec![b"\\N".to_vec(), Vec::new()];
    fields.extend(REQUIRED.iter().map(|k| {
        let value = representative(&registry, *k);
        let hash = ring::digest::digest(&ring::digest::SHA256, &value);
        bytea_field(hash.as_ref())
    }));
    for dump in [SYNTHETIC_DUMP.to_vec(), with_table(SYNTHETIC_DUMP, &fields)] {
        let values = extract_values(&dump).expect("values");
        let checked = scan_values(&registry, &values).expect("required kinds");
        assert!(
            is_clean(&checked, value_bytes(&values)),
            "{}",
            checked.summary()
        );
    }
}

#[test]
fn a_value_in_a_bytea_column_is_detected_in_every_form() {
    let registry = registry(None, None);
    for kind in REQUIRED {
        let value = representative(&registry, kind);
        for form in Form::ALL {
            let field = bytea_field(&encoded(&value, form));
            assert_detected_in_table(&registry, SYNTHETIC_DUMP, &[field], &[kind], form);
        }
    }
}

/// 文字列の列。`COPY` の欄にそのまま置ける値だけ（KEK の生の値は除く）。
#[test]
fn a_value_in_a_text_column_is_detected_in_every_form() {
    let registry = registry(None, None);
    for kind in REQUIRED {
        let value = representative(&registry, kind);
        for form in Form::ALL {
            if kind == RegistryKind::Kek && form == Form::Raw {
                continue;
            }
            let field = encoded(&value, form);
            assert_detected_in_table(&registry, SYNTHETIC_DUMP, &[field], &[kind], form);
        }
    }
}

/// 16 進の文字列を `bytea` に入れた値は、ダンプの文字列の走査（6/8）では見えず、取り出した値の走査で見える。
#[test]
fn a_hex_string_in_bytea_is_only_found_after_decoding() {
    let registry = registry(None, None);
    for kind in REQUIRED {
        let field = bytea_field(&encoded(&representative(&registry, kind), Form::Hex));
        let dump = with_table(SYNTHETIC_DUMP, std::slice::from_ref(&field));
        let len = dump.len();
        let checked = scan_ops_dump(&registry, dump);
        assert!(is_clean(&checked, len), "{}", checked.summary());
        assert_detected_in_table(&registry, SYNTHETIC_DUMP, &[field], &[kind], Form::Hex);
    }
}

#[test]
fn a_missing_required_kind_is_never_a_pass() {
    let values = extract_values(SYNTHETIC_DUMP).expect("values");
    for kind in REQUIRED {
        assert!(scan_values(&registry(None, Some(kind)), &values).is_none());
    }
}

#[test]
fn a_missing_stage_or_empty_tables_are_not_clean() {
    let values = extract_values(SYNTHETIC_DUMP).expect("values");
    let partial = registry(Some(OpsStage::Fault), None);
    let checked = scan_values(&partial, &values).expect("required kinds");
    assert!(checked.exit_code() == 2, "{}", checked.summary());
    let unscannable = &checked.main.unscannable;
    assert!(unscannable.contains_key(&Unscannable::MissingStage));
    assert!(!is_clean(&checked, value_bytes(&values)));

    let empty = extract_values(b"COPY public.empty (v) FROM stdin;\n\\.\n").expect("values");
    let checked = scan_values(&registry(None, None), &empty).expect("required kinds");
    assert!(value_bytes(&empty) == 0, "empty tables have no bytes");
    assert!(!is_clean(&checked, 0), "{}", checked.summary());
}

#[test]
fn a_decoded_compression_magic_is_still_scanned() {
    let registry = registry(None, None);
    let dump = with_table(
        b"",
        &[bytea_field(&[0x1f, 0x8b, 0, 0]), bytea_field(b"PGDMP")],
    );
    let values = extract_values(&dump).expect("values");
    let checked = scan_values(&registry, &values).expect("required kinds");
    assert!(
        is_clean(&checked, value_bytes(&values)),
        "{}",
        checked.summary()
    );
}
