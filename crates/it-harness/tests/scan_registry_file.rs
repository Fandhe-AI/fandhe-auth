//! TASK-500 (2/6): 登録簿のファイルの試験（AAUD-30）。置き場は `temp_dir()` の下に作る。
//! `TMPDIR` がリポジトリの中を指す環境では置き場の検査が拒否して失敗する（検査は緩めない）。
#![cfg(unix)]

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fandhe_auth_it_harness::scan_registry::{
    RegistryError, RegistryKind, StageLabel, ValueRegistry,
};
use ring::rand::{SecureRandom, SystemRandom};

static N: AtomicU64 = AtomicU64::new(0);

/// 試験用のディレクトリ。終わりに消す（試験の中だけ）。
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        SystemRandom::new().fill(&mut r).expect("rng");
        let name = format!(
            "fandhe-reg-test-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed),
            r.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let p = std::env::temp_dir().join(name);
        DirBuilder::new().mode(0o700).create(&p).expect("mkdir");
        Self(p.canonicalize().expect("canon"))
    }
    fn sub(&self, n: &str) -> PathBuf {
        let p = self.0.join(n);
        DirBuilder::new().mode(0o700).create(&p).expect("mkdir");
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
    let mut a = [0u8; 16];
    let mut b = [0u8; 32];
    SystemRandom::new().fill(&mut a).unwrap();
    SystemRandom::new().fill(&mut b).unwrap();
    let s = StageLabel::new("login").unwrap();
    r.record_bytes(RegistryKind::SessionValue, &s, &a).unwrap();
    r.record_bytes(RegistryKind::HmacKey, &StageLabel::new("api").unwrap(), &b)
        .unwrap();
    r
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn names(p: &Path) -> Vec<String> {
    fs::read_dir(p)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn writes_with_owner_only_modes_and_expected_format() {
    let t = TestDir::new();
    let place = t.sub("place");
    let surface = t.sub("surface");
    let r = registry();
    let f = r.write_new(&place, &[&surface]).unwrap();
    assert_eq!(mode(f.path()), 0o600);
    assert_eq!(mode(f.path().parent().unwrap()), 0o700);
    let text = fs::read_to_string(f.path()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    // SECR-23: 行・パスは assert_eq!/assert_ne! に渡さない。固定の文言の真偽値で見る。
    assert!(
        lines[0] == "fandhe-auth-scan-registry/1",
        "format line differs"
    );
    assert_eq!(lines.len(), r.len() + 2);
    for (l, e) in lines[1..=r.len()].iter().zip(r.entries()) {
        let cols: Vec<&str> = l.split('\t').collect();
        // SECR-23: 値を含む列は assert_eq! に渡さない（失敗時に値が出る）。真偽値で比べる。
        let same = cols.len() == 3
            && cols[0] == e.kind().label()
            && cols[1] == e.stage().as_str()
            && cols[2] == e.hex_value().expose();
        assert!(same, "registry line differs from entry");
    }
    assert!(
        lines[r.len() + 1] == format!("count\t{}", r.len()),
        "count line differs"
    );
    assert!(text.ends_with('\n'));
}

#[test]
fn two_writes_make_distinct_files_and_do_not_touch_the_first() {
    let t = TestDir::new();
    let place = t.sub("place");
    let surface = t.sub("surface");
    let r = registry();
    let a = r.write_new(&place, &[&surface]).unwrap();
    let before = fs::read(a.path()).unwrap();
    let b = r.write_new(&place, &[&surface]).unwrap();
    assert!(a.path() != b.path(), "the two files share a path");
    // SECR-23: ファイル全体は値を含むので真偽値で比べる。
    assert!(
        fs::read(a.path()).unwrap() == before,
        "first file was modified"
    );
}

#[test]
fn empty_registry_is_rejected_and_nothing_is_created() {
    let t = TestDir::new();
    let place = t.sub("place");
    let surface = t.sub("surface");
    let e = ValueRegistry::new().write_new(&place, &[&surface]);
    assert_eq!(e.err(), Some(RegistryError::EmptyRegistry));
    assert!(names(&place).is_empty());
}

#[test]
fn repository_and_target_locations_are_rejected() {
    let t = TestDir::new();
    let surface = t.sub("surface");
    let r = registry();
    for p in [env!("CARGO_MANIFEST_DIR"), env!("CARGO_TARGET_TMPDIR")] {
        let e = r.write_new(Path::new(p), &[&surface]);
        assert!(
            e.err() == Some(RegistryError::PlacementInRepository),
            "repository placement was not rejected"
        );
    }
}

#[test]
fn git_dir_or_gitfile_and_cachedir_tag_reject_nested_places() {
    let r = registry();
    for marker in [".git", "CACHEDIR.TAG"] {
        let t = TestDir::new();
        let surface = t.sub("surface");
        let root = t.sub("root");
        if marker == ".git" {
            // worktree・submodule では .git がファイル。ディレクトリの場合も同じく拒否する。
            fs::write(root.join(".git"), b"gitdir: x\n").unwrap();
            let dir_root = t.sub("root2");
            fs::create_dir(dir_root.join(".git")).unwrap();
            let deep = dir_root.join("a");
            fs::create_dir(&deep).unwrap();
            assert_eq!(
                r.write_new(&deep, &[&surface]).err(),
                Some(RegistryError::PlacementInRepository)
            );
        } else {
            fs::write(root.join(marker), b"sig\n").unwrap();
        }
        let deep = root.join("a").join("b");
        fs::create_dir_all(&deep).unwrap();
        for p in [&root, &deep] {
            assert_eq!(
                r.write_new(p, &[&surface]).err(),
                Some(RegistryError::PlacementInRepository),
                "{marker}"
            );
            assert!(
                !names(p)
                    .iter()
                    .any(|n| n.starts_with("fandhe-scan-registry"))
            );
        }
    }
}

#[test]
fn surface_conflicts_are_rejected() {
    let t = TestDir::new();
    let surface = t.sub("surface");
    let inside = surface.join("in");
    fs::create_dir(&inside).unwrap();
    let link = t.0.join("link");
    std::os::unix::fs::symlink(&inside, &link).unwrap();
    let r = registry();
    let other = t.sub("other");
    assert_eq!(
        r.write_new(&surface, &[&surface]).err(),
        Some(RegistryError::PlacementInSurface)
    );
    assert_eq!(
        r.write_new(&inside, &[&surface]).err(),
        Some(RegistryError::PlacementInSurface)
    );
    assert_eq!(
        r.write_new(&link, &[&surface]).err(),
        Some(RegistryError::PlacementInSurface)
    );
    assert_eq!(
        r.write_new(&other, &[]).err(),
        Some(RegistryError::NoSurface)
    );
    let missing = t.0.join("missing");
    assert_eq!(
        r.write_new(&other, &[&missing]).err(),
        Some(RegistryError::SurfaceUnavailable)
    );
    assert!(names(&inside).is_empty() && names(&other).is_empty());
}

#[test]
fn bad_places_are_rejected() {
    let t = TestDir::new();
    let surface = t.sub("surface");
    let r = registry();
    let file = t.0.join("f");
    fs::write(&file, b"x").unwrap();
    assert_eq!(
        r.write_new(Path::new("relative/dir"), &[&surface]).err(),
        Some(RegistryError::PlacementNotAbsolute)
    );
    assert_eq!(
        r.write_new(&t.0.join("nope"), &[&surface]).err(),
        Some(RegistryError::PlacementUnavailable)
    );
    assert_eq!(
        r.write_new(&file, &[&surface]).err(),
        Some(RegistryError::PlacementUnavailable)
    );
}

#[test]
fn close_and_drop_remove_only_own_files() {
    let t = TestDir::new();
    let place = t.sub("place");
    let surface = t.sub("surface");
    let unrelated = place.join("keep.txt");
    fs::write(&unrelated, b"x").unwrap();
    let r = registry();

    let f = r.write_new(&place, &[&surface]).unwrap();
    let (p, d) = (f.path().to_owned(), f.path().parent().unwrap().to_owned());
    f.close().unwrap();
    assert!(!p.exists() && !d.exists() && unrelated.exists());

    let f = r.write_new(&place, &[&surface]).unwrap();
    let (p, d) = (f.path().to_owned(), f.path().parent().unwrap().to_owned());
    drop(f);
    assert!(!p.exists() && !d.exists() && unrelated.exists());

    // 他のファイルが入ったディレクトリは消さず、誤りを返す。
    let f = r.write_new(&place, &[&surface]).unwrap();
    let d = f.path().parent().unwrap().to_owned();
    let stray = d.join("stray");
    fs::write(&stray, b"x").unwrap();
    assert_eq!(f.close().err(), Some(RegistryError::CleanupFailed));
    assert!(stray.exists());
}

#[test]
fn registry_file_debug_shows_no_path() {
    let t = TestDir::new();
    let place = t.sub("place");
    let surface = t.sub("surface");
    let f = registry().write_new(&place, &[&surface]).unwrap();
    let shown = format!("{f:?}{f:#?}");
    assert!(!shown.contains(place.to_str().unwrap()) && !shown.contains('/'));
}

#[test]
fn placement_writable_by_others_is_rejected_unless_sticky() {
    let r = registry();
    // umask に依らせず、モードを明示する。
    for (m, ok) in [
        (0o777, false),
        (0o775, false),
        (0o770, false),
        (0o1777, true),
        (0o755, true),
        (0o700, true),
    ] {
        let t = TestDir::new();
        let surface = t.sub("surface");
        let place = t.sub("place");
        fs::set_permissions(&place, fs::Permissions::from_mode(m)).unwrap();
        let res = r.write_new(&place, &[&surface]);
        if ok {
            assert!(res.is_ok(), "an acceptable placement was rejected");
        } else {
            assert!(
                res.err() == Some(RegistryError::PlacementWritableByOthers),
                "a writable placement was accepted"
            );
            assert!(names(&place).is_empty());
        }
    }
}
