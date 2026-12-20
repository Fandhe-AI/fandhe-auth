//! TASK-500 (3/6): 登録簿の読み戻しの試験（AAUD-30）。値・パスは assert に渡さない（SECR-23）。
#![cfg(unix)]

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fandhe_auth_it_harness::scan_registry::{
    RegistryError, RegistryKind, StageLabel, ValueRegistry,
};
use ring::rand::{SecureRandom, SystemRandom};

static N: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "fandhe-regread-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        DirBuilder::new().mode(0o700).create(&p).expect("mkdir");
        Self(p.canonicalize().expect("canon"))
    }
    fn file_with(&self, body: &str) -> PathBuf {
        let p = self
            .0
            .join(format!("r{}", N.fetch_add(1, Ordering::Relaxed)));
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        p
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn registry() -> ValueRegistry {
    let mut r = ValueRegistry::new();
    for (k, st, n) in [
        (RegistryKind::SessionValue, "login", 16),
        (RegistryKind::HmacKey, "api", 32),
        (RegistryKind::ClientAssertion, "api", 9),
    ] {
        let mut b = vec![0u8; n];
        SystemRandom::new().fill(&mut b).unwrap();
        r.record_bytes(k, &StageLabel::new(st).unwrap(), &b)
            .unwrap();
    }
    r
}

const H: &str = "fandhe-auth-scan-registry/1";

/// 実行時の乱数から作る 16 バイトの小文字 16 進（SECR-23: 固定値を置かない）。
/// 大文字化の試験のため、英字を必ず 1 つ含むまで引き直す。
fn random_hex() -> String {
    loop {
        let mut b = [0u8; 16];
        SystemRandom::new().fill(&mut b).unwrap();
        let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
        if h.bytes().any(|c| c.is_ascii_lowercase()) {
            return h;
        }
    }
}

#[test]
fn round_trip_keeps_kind_stage_and_value() {
    let t = TestDir::new();
    let place = t.0.join("place");
    let surface = t.0.join("surface");
    for d in [&place, &surface] {
        DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let r = registry();
    let f = r.write_new(&place, &[&surface]).unwrap();
    let back = ValueRegistry::read_from(f.path()).unwrap();
    assert!(back.len() == r.len());
    for (a, b) in r.entries().iter().zip(back.entries()) {
        let same = a.kind() == b.kind()
            && a.stage() == b.stage()
            && a.hex_value().expose() == b.hex_value().expose();
        assert!(same, "entry differs after the round trip");
    }
}

#[test]
fn broken_files_are_rejected_with_the_expected_kind() {
    let t = TestDir::new();
    let v = random_hex();
    let v = v.as_str();
    let bad: Vec<(String, RegistryError)> = vec![
        (
            format!("other/1\nsession-value\ts\t{v}\ncount\t1\n"),
            RegistryError::UnknownFormat,
        ),
        (
            format!("{H}\nsession-value\ts\t{v}\n"),
            RegistryError::Truncated,
        ),
        (
            format!("{H}\nsession-value\ts\t{v}\ncount\t2\n"),
            RegistryError::Truncated,
        ),
        (
            format!("{H}\nsession-value\ts\t{v}\ncount\t1"),
            RegistryError::Truncated,
        ),
        (
            format!("{H}\nsession-value\ts\t{v}\ncount\t1\nsession-value\ts\t{v}\n"),
            RegistryError::Truncated,
        ),
        (format!("{H}\ncount\t0\n"), RegistryError::EmptyRegistry),
        (
            format!("{H}\nsession-value\ts\ncount\t1\n"),
            RegistryError::MalformedEntry,
        ),
        (
            format!("{H}\nnope\ts\t{v}\ncount\t1\n"),
            RegistryError::MalformedEntry,
        ),
        (
            format!("{H}\nsession-value\tBad\t{v}\ncount\t1\n"),
            RegistryError::MalformedEntry,
        ),
        (
            format!("{H}\nsession-value\ts\t{}\ncount\t1\n", &v[1..]),
            RegistryError::MalformedEntry,
        ),
        (
            format!("{H}\nsession-value\ts\t{}\ncount\t1\n", v.to_uppercase()),
            RegistryError::MalformedEntry,
        ),
        (
            format!("{H}\nsession-value\ts\t\ncount\t1\n"),
            RegistryError::MalformedEntry,
        ),
    ];
    for (body, want) in bad {
        let p = t.file_with(&body);
        assert!(
            ValueRegistry::read_from(&p).err() == Some(want),
            "unexpected result for a broken file"
        );
    }
    let p = t.0.join("invalid-utf8");
    fs::write(&p, [0xff, 0xfe, b'\n']).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(ValueRegistry::read_from(&p).is_err());
}

#[test]
fn mode_link_and_missing_are_rejected() {
    let t = TestDir::new();
    let ok = format!("{H}\nsession-value\ts\t{}\ncount\t1\n", random_hex());
    let p = t.file_with(&ok);
    assert!(ValueRegistry::read_from(&p).is_ok());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(ValueRegistry::read_from(&p).err() == Some(RegistryError::ModeMismatch));
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let link = t.0.join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert!(ValueRegistry::read_from(&link).err() == Some(RegistryError::ReadFailed));
    assert!(
        ValueRegistry::read_from(&t.0.join("missing")).err() == Some(RegistryError::ReadFailed)
    );
    assert!(ValueRegistry::read_from(&t.0).err() == Some(RegistryError::ReadFailed));
}
