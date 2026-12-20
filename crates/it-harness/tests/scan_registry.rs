//! TASK-500 (2/6): 登録簿の型の試験（AAUD-30・SECR-11）。値は実行時に作り、固定の秘密値を置かない。

use fandhe_auth_it_harness::scan_registry::{
    RegistryError, RegistryKind, STAGE_MAX_LEN, StageLabel, ValueRegistry,
};
use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    SystemRandom::new().fill(&mut v).expect("rng");
    v
}

fn stage(s: &str) -> StageLabel {
    StageLabel::new(s).expect("stage")
}

#[test]
fn records_and_counts_without_overwriting() {
    let mut r = ValueRegistry::new();
    let (a, b) = (stage("login"), stage("refresh"));
    r.record_bytes(RegistryKind::SessionValue, &a, &random(16))
        .unwrap();
    r.record_bytes(RegistryKind::SessionValue, &a, &random(16))
        .unwrap();
    r.record_bytes(RegistryKind::HmacKey, &b, &random(32))
        .unwrap();
    assert_eq!(r.len(), 3);
    assert_eq!(r.count_in_stage(&a), 2);
    assert_eq!(r.count_in_stage(&b), 1);
    assert_eq!(r.entries().len(), 3);
}

#[test]
fn hex_roundtrips_including_non_utf8() {
    let mut r = ValueRegistry::new();
    let bytes = vec![0x00, 0xff, 0x80, 0xc3, 0x28, 0x7f];
    r.record_bytes(RegistryKind::SigningKeyPkcs8, &stage("s"), &bytes)
        .unwrap();
    let hex = r.entries()[0].hex_value().expose().to_owned();
    assert_eq!(hex.len(), bytes.len() * 2);
    let back: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(back, bytes);
}

#[test]
fn record_value_registers_secret_string_as_hex() {
    let mut r = ValueRegistry::new();
    let v = SecretString::new(hex_of(&random(12)));
    r.record_value(RegistryKind::AccessToken, &stage("s"), &v)
        .unwrap();
    assert_eq!(
        r.entries()[0].hex_value().expose().len(),
        v.expose().len() * 2
    );
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn empty_value_is_rejected() {
    let mut r = ValueRegistry::new();
    assert_eq!(
        r.record_bytes(RegistryKind::Kek, &stage("s"), &[]),
        Err(RegistryError::EmptyValue)
    );
    assert!(r.is_empty());
}

#[test]
fn short_value_is_still_registered() {
    let mut r = ValueRegistry::new();
    r.record_bytes(RegistryKind::UserCode, &stage("s"), &[1])
        .unwrap();
    assert_eq!(r.len(), 1);
}

#[test]
fn invalid_stage_labels_are_rejected() {
    let long = "a".repeat(STAGE_MAX_LEN + 1);
    for bad in ["", "A", "a b", "a\nb", "a\tb", "a/b", "a_b", long.as_str()] {
        assert_eq!(
            StageLabel::new(bad),
            Err(RegistryError::InvalidStage),
            "{bad:?}"
        );
    }
    assert!(StageLabel::new(&"a".repeat(STAGE_MAX_LEN)).is_ok());
    assert!(StageLabel::new("stage-1").is_ok());
}

#[test]
fn kind_labels_are_unique_and_do_not_collide_with_count() {
    let mut seen = std::collections::HashSet::new();
    for k in RegistryKind::ALL {
        let l = k.label();
        assert!(
            l.bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'-' || b.is_ascii_digit())
        );
        assert!(seen.insert(l), "{l}");
        assert_ne!(l, "count");
    }
}

#[test]
fn debug_and_errors_do_not_show_values() {
    let mut r = ValueRegistry::new();
    let bytes = random(24);
    let hex = hex_of(&bytes);
    r.record_bytes(RegistryKind::ClientSecret, &stage("s"), &bytes)
        .unwrap();
    let shown = format!("{r:?}{r:#?}{:?}{:#?}", r.entries()[0], r.entries()[0]);
    assert!(!shown.contains(&hex));
    assert!(!shown.contains(&hex[..8]));
    assert!(shown.contains("client") || shown.contains("ClientSecret"));
    let errs = [
        RegistryError::EmptyValue,
        RegistryError::InvalidStage,
        RegistryError::EmptyRegistry,
        RegistryError::PlacementNotAbsolute,
        RegistryError::PlacementUnavailable,
        RegistryError::PlacementInRepository,
        RegistryError::NoSurface,
        RegistryError::SurfaceUnavailable,
        RegistryError::PlacementInSurface,
        RegistryError::CreateFailed,
        RegistryError::ModeMismatch,
        RegistryError::WriteFailed,
        RegistryError::CleanupFailed,
        RegistryError::PlacementWritableByOthers,
        RegistryError::ReadFailed,
        RegistryError::UnknownFormat,
        RegistryError::Truncated,
        RegistryError::MalformedEntry,
    ];
    for e in errs {
        let s = format!("{e} {e:?}");
        assert!(s.is_ascii() && !s.contains('/'));
    }
}
