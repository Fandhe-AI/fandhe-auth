//! TASK-518 (2/6): ログの経路別の捕獲と誤りの応答の見本の収集の試験（SECR-23・SECR-26・AAUD-30・AAUD-31）。
//! 値は実行時の乱数で、assert には一致の有無・件数・終了コードだけを渡す。合格は確定ではない（ACPT-7）。
#![cfg(unix)]

use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};

use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CaptureBuffer, Emission, ErrorSamples, Form, LogCapture, LogPath, PowerControl, ScanPlan,
    Surface, SurfaceKind, builtin_control, checked_scan, route_control, run_controls,
};
use fandhe_auth_it_harness::{
    ComponentKind, Harness, HarnessConfig, HarnessErrorKind, RpStubComponent,
};
use fandhe_auth_rp_stub::config::{RpStubConfig, StubValue};
use fandhe_auth_secret::SecretString;

use std::time::Duration;

fn passes(c: &PowerControl) {
    let r = run_controls(c);
    assert!(r.raw_detected() == (1, 1), "raw was not detected 1/1");
    assert!(r.variants_detected() == (3, 3), "variants were not 3/3");
    assert!(
        r.negatives_clean() == (2, 2),
        "negatives were not clean 2/2"
    );
    assert!(r.passed(), "route control did not pass");
}

/// 子プロセスに stdin で本文を渡し、stdout か stderr に出させて `LogCapture` に取り込む。
fn through_child(path: LogPath, body: &[u8]) -> Surface {
    let script = if path == LogPath::Stderr {
        "cat >&2"
    } else {
        "cat"
    };
    let mut child = Command::new("sh")
        .args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sh");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(body)
        .expect("write stdin");
    let out = child.wait_with_output().expect("child output");
    let cap = LogCapture::new();
    cap.push_output(&out);
    let buf = cap.buffer(path);
    buf.take_surface(SurfaceKind::Log)
}

fn emission_bytes(e: Emission<'_>) -> Vec<u8> {
    match e {
        Emission::Leak(_) => e.leak_line().expect("leak line"),
        Emission::Silent => b"nothing to see".to_vec(),
        Emission::Redacted(s) => format!("value={s:?}").into_bytes(),
    }
}

#[test]
fn secr23_stdout_route_control_detects_one_and_three() {
    passes(&route_control(|e| {
        let mut b = emission_bytes(e);
        b.push(b'\n');
        through_child(LogPath::Stdout, &b)
    }));
}

#[test]
fn secr23_stderr_route_control_detects_one_and_three() {
    passes(&route_control(|e| {
        let mut b = emission_bytes(e);
        b.push(b'\n');
        through_child(LogPath::Stderr, &b)
    }));
}

#[test]
fn secr23_tracing_route_control_detects_one_and_three() {
    passes(&route_control(|e| {
        let buf = LogCapture::new().buffer(LogPath::Tracing);
        let sub = tracing_subscriber::fmt()
            .with_writer({
                let b = buf.clone();
                move || b.clone()
            })
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::with_default(sub, || match &e {
            Emission::Leak(_) => {
                let l = e.leak_line().expect("leak line");
                tracing::info!("{}", String::from_utf8_lossy(&l));
            }
            Emission::Silent => tracing::info!("nothing to see"),
            Emission::Redacted(s) => tracing::info!(value = ?s, "debug field"),
        });
        buf.take_surface(SurfaceKind::Log)
    }));
}

#[test]
fn secr23_tracing_stdout_via_closure_is_a_make_writer() {
    // `Fn() -> CaptureBuffer` が MakeWriter になることの確認（書かれた片が貯まる）。
    let buf = CaptureBuffer::new();
    let b = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || b.clone())
        .finish();
    tracing::subscriber::with_default(sub, || tracing::warn!("x"));
    assert!(!buf.is_empty(), "nothing was captured");
}

/// `Debug` は固定の文字列にして、値は `Display` の連鎖の 2 段目にしか出ないようにする。
struct Inner(SecretString);
impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Inner")
    }
}
impl fmt::Display for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "inner {}", self.0.expose())
    }
}
impl std::error::Error for Inner {}

struct Outer(Inner);
impl fmt::Debug for Outer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Outer")
    }
}
impl fmt::Display for Outer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("outer")
    }
}
impl std::error::Error for Outer {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// 値を `Display` で出す末尾の誤りに、`depth` 段の包みをかぶせた連鎖。
struct Wrap(Option<Box<Wrap>>, SecretString);
impl fmt::Debug for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wrap")
    }
}
impl fmt::Display for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.1.expose())
    }
}
impl std::error::Error for Wrap {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.as_deref().map(|w| w as _)
    }
}

/// 整形に失敗する `Display`。
struct BadFmt;
impl fmt::Display for BadFmt {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        Err(fmt::Error)
    }
}

fn scan_samples(
    samples: ErrorSamples,
    secret: &str,
) -> fandhe_auth_it_harness::secret_scan::CheckedScan {
    let stage = StageLabel::new("prod").unwrap();
    let mut reg = ValueRegistry::new();
    reg.record_bytes(RegistryKind::RefreshToken, &stage, secret.as_bytes())
        .unwrap();
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::ErrorSample],
        registry_path: None,
    };
    checked_scan(&reg, &plan, &[samples.into_surface()], &builtin_control())
}

/// 値を含む誤りを 1 本流した見本の走査結果。
fn error_scan(
    make: impl Fn(&str) -> Outer,
    secret: &str,
) -> fandhe_auth_it_harness::secret_scan::CheckedScan {
    let mut samples = ErrorSamples::new();
    samples.push_error(&make(secret));
    scan_samples(samples, secret)
}

fn runtime_secret() -> String {
    let h = std::collections::hash_map::RandomState::new();
    use std::hash::{BuildHasher, Hasher};
    let mut s = String::new();
    for i in 0..4u64 {
        let mut x = h.build_hasher();
        x.write_u64(i);
        s.push_str(&format!("{:016x}", x.finish()));
    }
    s
}

#[test]
fn secr26_error_sample_display_leak_is_detected() {
    // source() の 2 段目の Display に出る形。
    let c = error_scan(
        |s| Outer(Inner(SecretString::new(s.to_owned()))),
        &runtime_secret(),
    );
    assert!(c.controls.passed(), "controls did not pass");
    assert!(c.main.exit_code() == 1, "leak was not reported as 1");
    assert!(c.main.count_by_form(Form::Raw) > 0, "no raw match");
}

#[test]
fn secr26_error_chain_over_limit_is_unscannable() {
    // 17 段目にだけ値がある連鎖は、打ち切りを検査不能（2）として伝える。
    let secret = runtime_secret();
    let mut e = Wrap(None, SecretString::new(format!("leaf {secret}")));
    for _ in 0..16 {
        e = Wrap(Some(Box::new(e)), SecretString::new("layer".to_owned()));
    }
    let mut samples = ErrorSamples::new();
    samples.push_error(&e);
    assert!(samples.is_incomplete(), "truncation was not recorded");
    let c = scan_samples(samples, &secret);
    assert!(
        c.main.exit_code() == 2,
        "truncated chain was not unscannable"
    );
}

#[test]
fn secr26_failed_format_is_unscannable() {
    let mut samples = ErrorSamples::new();
    samples.push_display(&BadFmt);
    samples.push_display(&"ok");
    assert!(samples.is_incomplete(), "format failure was not recorded");
    let c = scan_samples(samples, &runtime_secret());
    assert!(
        c.main.exit_code() == 2,
        "format failure was not unscannable"
    );
}

#[test]
fn secr26_error_sample_clean_chain_is_zero() {
    assert!(
        error_scan(
            |_| Outer(Inner(SecretString::new("masked".to_owned()))),
            &runtime_secret()
        )
        .main
        .exit_code()
            == 0
    );
}

#[test]
fn secr26_error_sample_secret_string_debug_does_not_leak() {
    let s = runtime_secret();
    let secret = SecretString::new(s.clone());
    #[derive(Debug)]
    #[allow(dead_code)]
    struct Holder(SecretString);
    let mut samples = ErrorSamples::new();
    samples.push_debug(&Holder(secret));
    let stage = StageLabel::new("prod").unwrap();
    let mut reg = ValueRegistry::new();
    reg.record_bytes(RegistryKind::RefreshToken, &stage, s.as_bytes())
        .unwrap();
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::ErrorSample],
        registry_path: None,
    };
    let c = checked_scan(&reg, &plan, &[samples.into_surface()], &builtin_control());
    assert!(c.exit_code() == 0, "redacted debug was not clean");
}

#[test]
fn secr23_empty_surfaces_are_unscannable_not_passing() {
    let stage = StageLabel::new("prod").unwrap();
    let mut reg = ValueRegistry::new();
    reg.record_bytes(
        RegistryKind::RefreshToken,
        &stage,
        runtime_secret().as_bytes(),
    )
    .unwrap();
    let plan = ScanPlan {
        expected_stages: vec![stage.clone()],
        expected_surfaces: vec![SurfaceKind::Log],
        registry_path: None,
    };
    let empty_log = LogCapture::new().into_surfaces();
    assert!(empty_log.len() == 4, "four surfaces expected");
    let c = checked_scan(&reg, &plan, &empty_log, &builtin_control());
    assert!(c.exit_code() == 2, "empty log was not unscannable");
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::ErrorSample],
        registry_path: None,
    };
    let c = checked_scan(
        &reg,
        &plan,
        &[ErrorSamples::new().into_surface()],
        &builtin_control(),
    );
    assert!(c.exit_code() == 2, "empty samples were not unscannable");
}

#[test]
fn secr11_debug_of_collectors_shows_no_content() {
    let cap = LogCapture::new();
    let mut b = cap.buffer(LogPath::Stdout);
    let secret = runtime_secret();
    b.write_all(secret.as_bytes()).unwrap();
    let mut samples = ErrorSamples::new();
    samples.push_display(&secret);
    for d in [format!("{cap:?}"), format!("{b:?}"), format!("{samples:?}")] {
        assert!(!d.contains(&secret), "debug showed content");
    }
    assert!(cap.empty_paths() == vec!["stderr", "tracing", "log"]);
}

fn rp_config() -> RpStubConfig {
    let t = |s: &str| StubValue::test(s.to_owned());
    RpStubConfig {
        client_id: t("collect-client.test"),
        public_host: t("collect-host.example.test"),
        jwks_uri: t("https://collect-host.example.test/jwks"),
        logout_receiver_uri: t("https://collect-host.example.test/logout"),
        jwks_max_age: StubValue::test(Duration::from_secs(1)),
        jwks_fetch_min_interval: StubValue::test(Duration::from_secs(2)),
        jwks_cache_max: StubValue::test(Duration::from_secs(3)),
        jwks_stale_max: StubValue::test(Duration::from_secs(6)),
        assertion_max_lifetime: StubValue::test(Duration::from_secs(300)),
        feed_fetch_min_interval: StubValue::test(Duration::from_secs(5)),
        heartbeat_loss_threshold: StubValue::test(Duration::from_secs(10)),
    }
}

/// 〔仮想〕stub だけの試し実行の後に誤りの見本を集め、道具へ渡す（発行者を起動した運用の試験ではない）。
#[test]
fn task518_collect_after_stub_run_scans_clean() {
    let cap = LogCapture::new();
    let tracing_buf = cap.buffer(LogPath::Tracing);
    let sub = tracing_subscriber::fmt()
        .with_writer(move || tracing_buf.clone())
        .with_ansi(false)
        .finish();
    let mut samples = ErrorSamples::new();
    tracing::subscriber::with_default(sub, || {
        let cfg = HarnessConfig::new()
            .with(Box::new(RpStubComponent::new(rp_config())))
            .with(Box::new(RpStubComponent::new(rp_config())));
        let err = Harness::start(cfg).err().expect("duplicate is rejected");
        assert!(err.kind() == HarnessErrorKind::Duplicate);
        assert!(err.component() == ComponentKind::RpStub);
        samples.push_error(&err);
    });
    assert!(!samples.is_empty(), "no samples were collected");

    let stage = StageLabel::new("prod").unwrap();
    let mut reg = ValueRegistry::new();
    reg.record_bytes(
        RegistryKind::RefreshToken,
        &stage,
        runtime_secret().as_bytes(),
    )
    .unwrap();
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::ErrorSample],
        registry_path: None,
    };
    let c = checked_scan(&reg, &plan, &[samples.into_surface()], &builtin_control());
    assert!(c.exit_code() == 0, "error samples were not clean");

    // 本番の経路は今は何も出さないので、ログの経路は空のまま（検査不能。0 件の合格にしない）。
    assert!(
        cap.empty_paths().contains(&"tracing"),
        "tracing was not empty"
    );
}
