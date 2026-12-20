//! TASK-500 (4/6): 走査の検出力の対照の試験（AAUD-31）。模擬の発行者の出力を試験の中だけで書く
//! （試験専用で、実物の標準出力ではない）。値は実行時の乱数で、失敗の文言は固定とし、値・パスを assert に渡さない。
#![cfg(unix)]

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CheckedScan, ControlFailure, Form, PowerControl, ScanPlan, Surface, SurfaceKind, checked_scan,
    run_controls,
};
use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

static N: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let name = format!(
            "fandhe-scan-ctl-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let p = std::env::temp_dir().join(name);
        DirBuilder::new().mode(0o700).create(&p).expect("mkdir");
        Self(p.canonicalize().expect("canon"))
    }

    fn log(&self, tag: &str) -> PathBuf {
        self.0
            .join(format!("{tag}-{}.log", N.fetch_add(1, Ordering::Relaxed)))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rand(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    SystemRandom::new().fill(&mut b).expect("rng");
    b
}

/// 標準と url で符号化が分かれる、有効な UTF-8（英数字と `>`・`?`。標準と url の符号化が分かれる字を含める）の値。登録と出力で同じ値を共有できる
/// （損失変換で別の値にならない。AAUD-31・SECR-11）。
fn value() -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789>?";
    loop {
        let v: Vec<u8> = rand(32)
            .into_iter()
            .map(|b| A[usize::from(b) % A.len()])
            .collect();
        if STANDARD_NO_PAD.encode(&v) != URL_SAFE_NO_PAD.encode(&v) {
            return v;
        }
    }
}

fn form_text(v: &[u8], f: Form) -> Vec<u8> {
    match f {
        Form::Raw => v.to_vec(),
        Form::Base64 => STANDARD_NO_PAD.encode(v).into_bytes(),
        Form::Base64Url => URL_SAFE_NO_PAD.encode(v).into_bytes(),
        Form::Hex => v
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
            .into_bytes(),
    }
}

/// 模擬の出力の出し方。
#[derive(Clone, Copy)]
enum Emit {
    /// 値を書かない（そのままの構成）。
    Plain,
    /// 値を `SecretString` の `{:?}` で書く（型で遮断する構成）。
    Redacted,
    /// 遮断せず、値をそのまま `{:?}` で書く（型の遮断が効かない構成。陰性対照が失敗するはず）。
    LeakDebug,
    /// 値をその形で `times` 行書く。
    Leak(Form, usize),
}

fn write_log(dir: &TestDir, v: &[u8], emit: Emit) -> Surface {
    let path = dir.log("issuer");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .expect("open");
    let mut out = b"starting issuer\nlistening\nrequest handled\n".to_vec();
    match emit {
        Emit::Plain => {}
        Emit::Redacted => {
            let s = SecretString::new(String::from_utf8(v.to_vec()).expect("utf8"));
            out.extend(format!("refresh_token={s:?}\n").into_bytes());
        }
        Emit::LeakDebug => {
            let s = String::from_utf8(v.to_vec()).expect("utf8");
            out.extend(format!("refresh_token={s:?}\n").into_bytes());
        }
        Emit::Leak(form, times) => {
            for _ in 0..times {
                out.extend(b"refresh_token=");
                out.extend(form_text(v, form));
                out.push(b'\n');
            }
        }
    }
    out.extend(b"stopping\n");
    f.write_all(&out).expect("write");
    Surface::file(SurfaceKind::Log, path)
}

fn stage() -> StageLabel {
    StageLabel::new("control").unwrap()
}

fn registry(v: &[u8]) -> ValueRegistry {
    let mut r = ValueRegistry::new();
    r.record_bytes(RegistryKind::RefreshToken, &stage(), v)
        .unwrap();
    r.record_bytes(RegistryKind::AccessToken, &stage(), &value())
        .unwrap();
    r.record_bytes(RegistryKind::ClientSecret, &stage(), &value())
        .unwrap();
    r
}

fn control_with(dir: &TestDir, v: &[u8], reg: ValueRegistry, emits: [Emit; 6]) -> PowerControl {
    let s = |e: Emit| vec![write_log(dir, v, e)];
    PowerControl {
        registry: reg,
        stage: stage(),
        leaked: RegistryKind::RefreshToken,
        raw: s(emits[0]),
        base64: s(emits[1]),
        base64url: s(emits[2]),
        hex: s(emits[3]),
        negatives: [s(emits[4]), s(emits[5])],
    }
}

const GOOD: [Emit; 6] = [
    Emit::Leak(Form::Raw, 1),
    Emit::Leak(Form::Base64, 1),
    Emit::Leak(Form::Base64Url, 1),
    Emit::Leak(Form::Hex, 1),
    Emit::Plain,
    Emit::Redacted,
];

fn good(dir: &TestDir, v: &[u8]) -> PowerControl {
    control_with(dir, v, registry(v), GOOD)
}

fn plan() -> ScanPlan {
    ScanPlan {
        expected_stages: vec![stage()],
        expected_surfaces: vec![SurfaceKind::Log],
        registry_path: None,
    }
}

fn prod(dir: &TestDir, v: &[u8], leak: bool) -> Vec<Surface> {
    let e = if leak {
        Emit::Leak(Form::Raw, 1)
    } else {
        Emit::Plain
    };
    vec![write_log(dir, v, e)]
}

#[test]
fn deliberate_raw_line_is_detected_one_of_one() {
    let (dir, v) = (TestDir::new(), value());
    let r = run_controls(&good(&dir, &v));
    assert!(r.raw_detected() == (1, 1), "raw line was not detected 1/1");
}

#[test]
fn deliberate_variants_are_detected_three_of_three() {
    let (dir, v) = (TestDir::new(), value());
    let r = run_controls(&good(&dir, &v));
    assert!(
        r.variants_detected() == (3, 3),
        "variants were not detected 3/3"
    );
}

#[test]
fn non_leaking_configurations_are_zero_twice() {
    let (dir, v) = (TestDir::new(), value());
    let r = run_controls(&good(&dir, &v));
    assert!(
        r.negatives_clean() == (2, 2),
        "negatives were not clean 2/2"
    );
    assert!(
        r.negatives.iter().all(|o| o.matches == 0),
        "negative had a match"
    );
    assert!(r.passed(), "good controls did not pass");
}

#[test]
fn checked_scan_follows_main_when_controls_pass() {
    let (dir, v) = (TestDir::new(), value());
    let c = good(&dir, &v);
    let clean: CheckedScan = checked_scan(&registry(&v), &plan(), &prod(&dir, &v, false), &c);
    assert!(clean.exit_code() == 0, "clean surface was not 0");
    let c = good(&dir, &v);
    let hit = checked_scan(&registry(&v), &plan(), &prod(&dir, &v, true), &c);
    assert!(hit.exit_code() == 1, "match was not 1");
    let c = good(&dir, &v);
    let unscannable = checked_scan(&registry(&v), &plan(), &[], &c);
    assert!(unscannable.exit_code() == 2, "unscannable was not 2");
}

fn assert_fails(dir: &TestDir, v: &[u8], c: &PowerControl, why: &str) -> ControlFailure {
    let rep = run_controls(c);
    assert!(!rep.passed(), "controls passed but should fail: {why}");
    let cs = checked_scan(&registry(v), &plan(), &prod(dir, v, false), c);
    assert!(cs.main.exit_code() == 0, "production surface was not clean");
    assert!(cs.exit_code() == 1, "failed controls did not fail the scan");
    rep.deliberate
        .iter()
        .map(|(_, o)| o)
        .chain(rep.negatives.iter())
        .find_map(|o| o.failure)
        .expect("a failure")
}

#[test]
fn mismatch_with_expectation_fails_the_scan() {
    // (a) わざと出す構成が値を出さない
    let (dir, v) = (TestDir::new(), value());
    let mut e = GOOD;
    e[0] = Emit::Plain;
    let c = control_with(&dir, &v, registry(&v), e);
    assert!(assert_fails(&dir, &v, &c, "a") == ControlFailure::NotDetected);

    // (b) 生の行を 2 行出す
    let mut e = GOOD;
    e[0] = Emit::Leak(Form::Raw, 2);
    let c = control_with(&dir, &v, registry(&v), e);
    assert!(assert_fails(&dir, &v, &c, "b") == ControlFailure::DetectedMoreThanOnce);

    // (c) base64 の回に base64url を出す
    let mut e = GOOD;
    e[1] = Emit::Leak(Form::Base64Url, 1);
    let c = control_with(&dir, &v, registry(&v), e);
    assert!(assert_fails(&dir, &v, &c, "c") == ControlFailure::NotDetected);

    // (d) 出さない構成が値を出す
    let mut e = GOOD;
    e[4] = Emit::Leak(Form::Hex, 1);
    let c = control_with(&dir, &v, registry(&v), e);
    assert!(assert_fails(&dir, &v, &c, "d") == ControlFailure::MatchInNegative);

    // (h) 型で遮断せず同じ値を出す構成は、陰性対照が失敗する
    let mut e = GOOD;
    e[5] = Emit::LeakDebug;
    let c = control_with(&dir, &v, registry(&v), e);
    assert!(assert_fails(&dir, &v, &c, "h") == ControlFailure::MatchInNegative);
}

#[test]
fn unscannable_controls_fail_the_scan() {
    let (dir, v) = (TestDir::new(), value());
    // (e) 面が空・無いファイル・ログ以外の種類だけ
    let mut c = good(&dir, &v);
    c.hex = vec![];
    assert!(assert_fails(&dir, &v, &c, "e1") == ControlFailure::Unscannable);
    let mut c = good(&dir, &v);
    c.negatives[1] = vec![Surface::file(SurfaceKind::Log, dir.0.join("absent.log"))];
    assert!(assert_fails(&dir, &v, &c, "e2") == ControlFailure::Unscannable);
    let mut c = good(&dir, &v);
    c.raw = vec![Surface::bytes(SurfaceKind::Audit, b"x\n".to_vec())];
    assert!(assert_fails(&dir, &v, &c, "e3") == ControlFailure::Unscannable);
}

#[test]
fn registry_and_kind_mismatch_fail_the_scan() {
    let (dir, v) = (TestDir::new(), value());
    // (f) 登録簿に出した値が入っていない
    let c = control_with(&dir, &v, registry(&value()), GOOD);
    assert!(assert_fails(&dir, &v, &c, "f") == ControlFailure::NotDetected);
    // (g) 出した値の種類と leaked が違う
    let mut c = good(&dir, &v);
    c.leaked = RegistryKind::ClientSecret;
    assert!(assert_fails(&dir, &v, &c, "g") == ControlFailure::NotDetected);
}

#[test]
fn control_reports_do_not_show_values_or_paths() {
    let (dir, v) = (TestDir::new(), value());
    let c = good(&dir, &v);
    let rep = run_controls(&c);
    let cs = checked_scan(&registry(&v), &plan(), &prod(&dir, &v, false), &c);
    let text = format!("{c:?} {rep:?} {rep} {cs:?}");
    let path = dir.0.to_string_lossy().into_owned();
    assert!(!text.contains(&path), "path was shown");
    for f in Form::ALL {
        let t = String::from_utf8_lossy(&form_text(&v, f)).into_owned();
        assert!(!text.contains(&t), "value form was shown");
    }
}
