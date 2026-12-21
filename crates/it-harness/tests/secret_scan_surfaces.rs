//! TASK-518 (4/6): 実行の中で作った登録簿の値を、集めた各面に掛ける走査（SECR-23・SECR-26・AAUD-30・AAUD-31）。
//! 走査は `checked_scan` だけを使う。値は実行時の乱数と生成した鍵で、assert には件数・終了コード・種類だけを渡す。
//! 〔仮想〕stub だけの実行で、発行者を起動した運用の試験ではない。合格は確定ではない（ACPT-7）。
//! 6 種の面は同時に揃わない（`Audit` は adapter-pg の試験、`DbDump` は TASK-510）。欠けは既知として完全一致で固定する。
#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, Once};
use std::time::Duration;

use fandhe_auth_console_stub::config::{AgentCredentialConfig, ConsoleStubConfig};
use fandhe_auth_console_stub::config::{CredentialFaultConfig, DeliveryFaultConfig};
use fandhe_auth_console_stub::credential::{
    CredentialScript, ExchangeOutcome, IssuedCredential, IssuedTokenType, RevokeAnswer,
    ScriptedCredentialPorts, StartAnswer, TokenAnswer, TokenTypeHint,
};
use fandhe_auth_console_stub::delivery::{
    AgentCredentialScript, DeliveryContext, DeliveryDecision, DeliveryPorts, DeliveryScript,
    HostValidityRequest, ScriptedDeliveryPorts, ValidityAnswer, ValidityRequest, ValidityTarget,
};
use fandhe_auth_console_stub::fault::{FaultInjectingCredentialPorts, FaultInjectingDeliveryPorts};
use fandhe_auth_console_stub::introspection::{
    AuthorityRequirement, IntrospectionHttpResponse, IntrospectionRequest, TransportFailure,
};
use fandhe_auth_console_stub::record::RecordingDeliveryPorts;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CaptureBuffer, CheckedScan, ErrorSamples, LogCapture, LogPath, ReceivedRecorder, RecordSamples,
    ScanPlan, Surface, SurfaceKind, Unscannable, builtin_control, checked_scan,
    collect_console_session, collect_console_store, collect_rp_session,
};
use fandhe_auth_it_harness::{
    ConsoleStubComponent, Harness, HarnessConfig, RpStubComponent, VersionInfo,
};
use fandhe_auth_rp_stub::assertion::{
    AssertionRequest, AssertionSigningKey, AssertionTarget, RpAssertionCaller,
};
use fandhe_auth_rp_stub::config::{RpStubConfig, StubValue};
use fandhe_auth_rp_stub::feed::{ChangeFeedPort, FeedResponse};
use fandhe_auth_secret::SecretString;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

const ALL_KINDS: [SurfaceKind; 6] = [
    SurfaceKind::Log,
    SurfaceKind::ErrorSample,
    SurfaceKind::Audit,
    SurfaceKind::DbDump,
    SurfaceKind::ResultFile,
    SurfaceKind::StubStore,
];

/// `log` のロガーはプロセスに 1 つなので、試験を直列にして受け口を差し替える。
static SERIAL: Mutex<()> = Mutex::new(());
static LOG_BUF: Mutex<Option<CaptureBuffer>> = Mutex::new(None);
static LOG_ONCE: Once = Once::new();
static SEQ: AtomicU64 = AtomicU64::new(0);

struct Sink;

impl log::Log for Sink {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, r: &log::Record<'_>) {
        if let Some(b) = LOG_BUF.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let mut b = b.clone();
            let _ = writeln!(b, "{} {} {}", r.level(), r.target(), r.args());
        }
    }
    fn flush(&self) {}
}

static SINK: Sink = Sink;

fn runtime_value() -> String {
    use std::hash::{BuildHasher, Hasher};
    let h = std::collections::hash_map::RandomState::new();
    let mut s = String::new();
    for i in 0..4u64 {
        let mut x = h.build_hasher();
        x.write_u64(i);
        s.push_str(&format!("{:016x}", x.finish()));
    }
    s
}

fn der_tlv(b: &[u8]) -> (u8, &[u8], &[u8]) {
    let (len, hdr) = match b[1] {
        n if n < 0x80 => (n as usize, 2),
        0x81 => (b[2] as usize, 3),
        0x82 => (((b[2] as usize) << 8) | b[3] as usize, 4),
        _ => panic!("unsupported DER length form"),
    };
    (b[0], &b[hdr..hdr + len], &b[hdr + len..])
}

/// 実行の中で作った秘密値（SECR-30）。鍵のバイト列は 16 進にして `SecretString` で持ち、`expose` は使う直前だけ。
/// assertion は実行が実際に送った値を `Collected` で回収する（ここでは作らない）。
struct Material {
    pkcs8_hex: SecretString,
    scalar_hex: SecretString,
    value: SecretString,
}

/// 配送ごとの agent token の数。PoC の規模（47,333 件）は要件の値ではないので合わせない。
const DELIVERIES: usize = 32;

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// PKCS#8 { INTEGER, SEQUENCE, OCTET STRING { ECPrivateKey { INTEGER 1, OCTET STRING d, .. } } } から `d` を取る。
fn scalar_of(pkcs8: &[u8]) -> Vec<u8> {
    let (t, outer, _) = der_tlv(pkcs8);
    assert!(t == 0x30, "unexpected PKCS#8 form");
    let (_, _, outer) = der_tlv(outer);
    let (_, _, outer) = der_tlv(outer);
    let (t, inner, _) = der_tlv(outer);
    assert!(t == 0x04, "unexpected private key form");
    let (_, ec, _) = der_tlv(inner);
    let (_, _, ec) = der_tlv(ec);
    let (t, d, _) = der_tlv(ec);
    assert!(t == 0x04 && d.len() == 32, "unexpected scalar form");
    d.to_vec()
}

fn material() -> Material {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("generate")
            .as_ref()
            .to_vec();
    Material {
        scalar_hex: SecretString::new(to_hex(&scalar_of(&pkcs8))),
        pkcs8_hex: SecretString::new(to_hex(&pkcs8)),
        value: SecretString::new(runtime_value()),
    }
}

fn target() -> AssertionTarget {
    AssertionTarget {
        issuer: "https://auth.example.test".to_owned(),
    }
}

fn rp_config() -> RpStubConfig {
    let t = |s: &str| StubValue::test(s.to_owned());
    RpStubConfig {
        client_id: t("surf-client.test"),
        public_host: t("surf-host.example.test"),
        jwks_uri: t("https://surf-host.example.test/jwks"),
        logout_receiver_uri: t("https://surf-host.example.test/logout"),
        jwks_max_age: StubValue::test(Duration::from_secs(1)),
        jwks_fetch_min_interval: StubValue::test(Duration::from_secs(2)),
        jwks_cache_max: StubValue::test(Duration::from_secs(3)),
        jwks_stale_max: StubValue::test(Duration::from_secs(6)),
        assertion_max_lifetime: StubValue::test(Duration::from_secs(300)),
        feed_fetch_min_interval: StubValue::test(Duration::from_secs(5)),
        heartbeat_loss_threshold: StubValue::test(Duration::from_secs(10)),
    }
}

fn console_config() -> (ConsoleStubConfig, AgentCredentialConfig) {
    (
        ConsoleStubConfig {
            issuer: "https://auth.example.test".to_owned(),
            audience: "aud-for-test".to_owned(),
            client_id: "surf-console.test".to_owned(),
            introspection_endpoint: "https://console.example.test/introspect".to_owned(),
            validity_endpoint: "https://console.example.test/validity".to_owned(),
            delivery_window_max: Duration::from_secs(30),
        },
        AgentCredentialConfig {
            client_id: "surf-console.test".to_owned(),
            device_authorization_endpoint: "https://console.example.test/device".to_owned(),
            token_endpoint: "https://console.example.test/token".to_owned(),
            revocation_endpoint: "https://console.example.test/revoke".to_owned(),
            registration_revocation_endpoint: "https://console.example.test/rr".to_owned(),
        },
    )
}

/// 実際に送る要求の `client_assertion` を秘密値の型で回収する（AAUD-30）。
struct OnePort {
    items: Vec<serde_json::Value>,
    assertions: Vec<SecretString>,
}

impl ChangeFeedPort for OnePort {
    fn fetch(&mut self, request: &AssertionRequest) -> FeedResponse {
        if let Some(a) = request.param("client_assertion") {
            self.assertions.push(SecretString::new(a.to_owned()));
        }
        FeedResponse::Items {
            items: std::mem::take(&mut self.items),
            next_cursor: Some("cursor-1".to_owned()),
        }
    }
}

fn scratch_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("task518-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

/// 実行 1 回分の面。`planted` の種類にだけ登録した値を 1 つ植える（`None` は植えない構成）。
/// `db_dump` は `TASK-510` の出力を受ける口の代わり（植えるときだけ渡す）。
struct Collected {
    surfaces: Vec<Surface>,
    dirs: Vec<PathBuf>,
    result_dir: PathBuf,
    assertions: Vec<SecretString>,
    /// console の stub に通した借りた値（agent token・失効させる token・`device_code`・proof）。
    console_values: Vec<(RegistryKind, SecretString)>,
}

/// ① の本文の余分な欄に値を 1 つ足す（console の保存先の植え込み）。
struct Planting<P> {
    inner: P,
    note: Option<SecretString>,
}

impl<P: DeliveryPorts> DeliveryPorts for Planting<P> {
    fn introspect(
        &mut self,
        request: &IntrospectionRequest,
        token: &str,
    ) -> Result<IntrospectionHttpResponse, TransportFailure> {
        let mut r = self.inner.introspect(request, token)?;
        if let Some(n) = &self.note {
            let mut v: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
            v["note"] = serde_json::Value::String(n.expose().to_owned());
            r.body = v.to_string().into_bytes();
        }
        Ok(r)
    }
    fn query_validity(&mut self, r: &ValidityRequest) -> Result<ValidityAnswer, TransportFailure> {
        self.inner.query_validity(r)
    }
    fn query_host(&mut self, r: &HostValidityRequest) -> Result<ValidityAnswer, TransportFailure> {
        self.inner.query_host(r)
    }
}

fn collect(m: &Material, planted: Option<SurfaceKind>) -> Collected {
    collect_with(m, planted, false)
}

fn collect_with(m: &Material, planted: Option<SurfaceKind>, console_plant: bool) -> Collected {
    LOG_ONCE.call_once(|| {
        log::set_logger(&SINK).expect("first logger");
        log::set_max_level(log::LevelFilter::Info);
    });
    let plant = |k: SurfaceKind| planted == Some(k);
    let cap = LogCapture::new();
    *LOG_BUF.lock().unwrap_or_else(|e| e.into_inner()) = Some(cap.buffer(LogPath::LogCrate));
    let tb = cap.buffer(LogPath::Tracing);
    let sub = tracing_subscriber::fmt()
        .with_writer(move || tb.clone())
        .with_ansi(false)
        .finish();
    let result_dir = scratch_dir("result");
    let mut dirs = vec![result_dir.clone()];
    let mut errs = ErrorSamples::new();
    let mut store = RecordSamples::stub_store();
    let mut db_surface = None;
    let mut assertions: Vec<SecretString> = Vec::new();
    let mut console_values: Vec<(RegistryKind, SecretString)> = Vec::new();

    tracing::subscriber::with_default(sub, || {
        let (cc, ac) = console_config();
        let rp_comp = RpStubComponent::new(rp_config());
        let co_comp = ConsoleStubComponent::new(cc, ac);
        let rp = rp_comp.handle();
        let co = co_comp.handle();
        let running = Harness::start(
            HarnessConfig::new()
                .with(Box::new(rp_comp))
                .with(Box::new(co_comp)),
        )
        .expect("start");

        let note = if plant(SurfaceKind::StubStore) {
            m.value.expose().to_owned()
        } else {
            "plain".to_owned()
        };
        rp.with(|s| {
            let cfg = s.config().clone();
            let key =
                AssertionSigningKey::from_pkcs8("kid-surfaces", &from_hex(m.pkcs8_hex.expose()))
                    .expect("key");
            let caller = RpAssertionCaller::new(&cfg, target(), key);
            let mut port = OnePort {
                items: vec![serde_json::json!({"jti": "feed-jti-1", "note": note})],
                assertions: Vec::new(),
            };
            s.feed
                .fetch(&caller, &mut port, "assertion-jti", 100)
                .expect("fetch");
            assertions.append(&mut port.assertions);
        })
        .expect("running");
        // 運用の 1 回: 開始 → 交換 → 配送の確認を N 回 → 失効。値は全て実行時の乱数で、stub は借りるだけ。
        let (dlog, dinj, cinj, received) = co
            .with(|c| {
                let proof = runtime_value();
                let device_code = runtime_value();
                let revoked = runtime_value();
                let script = CredentialScript {
                    start: StartAnswer::Started {
                        expires_in: 600,
                        interval: 5,
                    },
                    token: TokenAnswer::Issued(IssuedCredential {
                        token_type: IssuedTokenType::DPoP,
                        expires_in: 300,
                        scope: vec!["agent".to_owned()],
                        refresh_issued: false,
                        cnf_jkt: Some("jkt-1".to_owned()),
                    }),
                    revoke_token: RevokeAnswer::Revoked { status: 200 },
                    revoke_registration: RevokeAnswer::Revoked { status: 200 },
                };
                let mut cred = ReceivedRecorder::new(FaultInjectingCredentialPorts::new(
                    ScriptedCredentialPorts::new(script),
                    CredentialFaultConfig::baseline(),
                    |_: Duration| {},
                ));
                c.credential
                    .start("agent", Some(&proof), &mut cred)
                    .expect("start");
                let out = c
                    .credential
                    .exchange(&device_code, Some(&proof), &mut cred)
                    .expect("exchange");
                assert!(matches!(out, ExchangeOutcome::Issued(_)), "not issued");
                c.credential
                    .revoke_token(
                        &revoked,
                        TokenTypeHint::AccessToken,
                        Some(&proof),
                        &mut cred,
                    )
                    .expect("revoke token");
                c.credential
                    .revoke_registration("registration-1", &mut cred)
                    .expect("revoke registration");

                let ctx = DeliveryContext {
                    requirement: AuthorityRequirement {
                        required_scope: "agent".to_owned(),
                        bound_jkt: Some("jkt-1".to_owned()),
                    },
                    decider: ValidityTarget::Session {
                        sid: "decider-sid".to_owned(),
                    },
                    delegation_ref: "delegation-1".to_owned(),
                };
                let mut deliv = RecordingDeliveryPorts::new(ReceivedRecorder::new(
                    FaultInjectingDeliveryPorts::new(
                        Planting {
                            inner: ScriptedDeliveryPorts::new(DeliveryScript {
                                agent: AgentCredentialScript::Active {
                                    scope: "agent".to_owned(),
                                    jkt: Some("jkt-1".to_owned()),
                                    exp: 2000,
                                },
                                decider: ValidityAnswer::Valid,
                                host: ValidityAnswer::Valid,
                            }),
                            note: console_plant.then(|| SecretString::new(m.value.expose())),
                        },
                        DeliveryFaultConfig::baseline(),
                        |_: Duration| {},
                    ),
                ));
                let mut tokens = Vec::new();
                for _ in 0..DELIVERIES {
                    let token = runtime_value();
                    let d = c
                        .delivery
                        .check(&token, &ctx, 1000, &mut deliv)
                        .expect("check");
                    assert!(
                        matches!(d, DeliveryDecision::Delivered { .. }),
                        "not delivered"
                    );
                    tokens.push(token);
                }
                let dlog = deliv.log().clone();
                let dinj = deliv.inner().inner().log().clone();
                let cinj = cred.inner().log().clone();
                let received = vec![deliv.into_inner().into_received(), cred.into_received()];
                for t in tokens {
                    console_values.push((RegistryKind::AccessToken, SecretString::new(t)));
                }
                console_values.push((RegistryKind::AccessToken, SecretString::new(revoked)));
                console_values.push((RegistryKind::DeviceCode, SecretString::new(device_code)));
                console_values.push((RegistryKind::SessionValue, SecretString::new(proof)));
                (dlog, dinj, cinj, received)
            })
            .expect("running");
        assert!(collect_rp_session(&rp, &mut store), "rp not collected");
        assert!(
            collect_console_session(&co, &mut store),
            "console not collected"
        );
        assert!(
            collect_console_store(&co, &dlog, &[&dinj, &cinj], received, &mut store),
            "console store not collected"
        );

        // 実行で実際に返る誤り（二重の部品・空の登録簿の書き出し）。
        let dup = HarnessConfig::new()
            .with(Box::new(RpStubComponent::new(rp_config())))
            .with(Box::new(RpStubComponent::new(rp_config())));
        errs.push_error(&Harness::start(dup).err().expect("duplicate is rejected"));
        let empty = ValueRegistry::new()
            .write_new(&std::env::temp_dir(), &[result_dir.as_path()])
            .expect_err("empty registry is rejected");
        errs.push_error(&empty);
        if plant(SurfaceKind::ErrorSample) {
            errs.push_display(&format!("failed with {}", m.value.expose()));
        }

        let record = running
            .run_record(VersionInfo::detect().expect("version"))
            .expect("record")
            .with_rp_stub_record(&rp.provisional_record().expect("rp record"))
            .expect("rp record")
            .with_console_contract(&co.contract_record().expect("console record"))
            .expect("console record");
        record.write_new(&result_dir).expect("write record");
        if plant(SurfaceKind::ResultFile) {
            std::fs::write(result_dir.join("extra.txt"), m.value.expose()).expect("extra");
        }
        if plant(SurfaceKind::Log) {
            tracing::info!("value={}", m.value.expose());
            log::info!("value={}", m.value.expose());
        }
        if plant(SurfaceKind::DbDump) {
            let d = scratch_dir("dump");
            let p = d.join("dump.sql");
            std::fs::write(&p, format!("-- {}\n", m.value.expose())).expect("dump");
            db_surface = Some(Surface::file(SurfaceKind::DbDump, p));
            dirs.push(d);
        }
        running.stop().expect("stop");
    });
    *LOG_BUF.lock().unwrap_or_else(|e| e.into_inner()) = None;

    let mut surfaces = cap.into_surfaces();
    surfaces.push(errs.into_surface());
    surfaces.push(store.into_surface());
    surfaces.push(Surface::dir(SurfaceKind::ResultFile, &result_dir));
    surfaces.extend(db_surface);
    Collected {
        surfaces,
        dirs,
        result_dir,
        assertions,
        console_values,
    }
}

/// `post_scan` と同じ形: 登録簿を外に書いて読み戻し、6 種すべてを期待して `checked_scan` に通す。
fn scan(m: &Material, c: &Collected) -> CheckedScan {
    let stage = StageLabel::new("task518-stub-run").unwrap();
    let mut reg = ValueRegistry::new();
    // 実行が実際に送った assertion を回収して、走査の前に登録する（AAUD-30）。
    assert!(!c.assertions.is_empty(), "no assertion was collected");
    for (kind, bytes) in [
        (
            RegistryKind::SigningKeyPkcs8,
            from_hex(m.pkcs8_hex.expose()),
        ),
        (
            RegistryKind::SigningKeyScalar,
            from_hex(m.scalar_hex.expose()),
        ),
        (
            RegistryKind::SessionValue,
            m.value.expose().as_bytes().to_vec(),
        ),
    ] {
        reg.record_bytes(kind, &stage, &bytes).unwrap();
    }
    assert!(
        !c.console_values.is_empty(),
        "no console value was collected"
    );
    for (kind, v) in &c.console_values {
        reg.record_bytes(*kind, &stage, v.expose().as_bytes())
            .unwrap();
    }
    for a in &c.assertions {
        reg.record_bytes(RegistryKind::ClientAssertion, &stage, a.expose().as_bytes())
            .unwrap();
    }
    let file = reg
        .write_new(&std::env::temp_dir(), &[c.result_dir.as_path()])
        .unwrap();
    let read = ValueRegistry::read_from(file.path()).unwrap();
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: ALL_KINDS.to_vec(),
        registry_path: Some(file.path().to_path_buf()),
    };
    let out = checked_scan(&read, &plan, &c.surfaces, &builtin_control());
    file.close().unwrap();
    out
}

fn matches_for(c: &CheckedScan, kind: SurfaceKind) -> usize {
    let d: usize = c
        .main
        .detections
        .iter()
        .filter(|d| d.surface_kind == kind)
        .map(|d| d.matches)
        .sum();
    let j: usize = c
        .main
        .jwt
        .iter()
        .filter(|j| j.surface_kind == kind)
        .map(|j| j.matches)
        .sum();
    d + j
}

fn cleanup(c: Collected) {
    drop(c.surfaces);
    for d in c.dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// 一致 0 件（JWT の形を含む）。検査不能は既知の欠けと完全に一致する。終了コードは 2 で、合格とは書かない。
#[test]
fn secr23_task518_surfaces_scan_with_run_registry() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let m = material();
    let c = collect(&m, None);
    let out = scan(&m, &c);

    assert!(out.controls.passed(), "controls did not pass");
    assert!(out.main.total_matches() == 0, "registered value was found");
    for k in ALL_KINDS {
        assert!(matches_for(&out, k) == 0, "match in a surface kind");
    }
    // 既知の欠け: `Audit`（adapter-pg の試験）・`DbDump`（TASK-510）の種類なし 2 件と、
    // 本番の経路が何も出さない 4 つのログの経路（stdout・stderr・tracing・log）の空。
    let known: BTreeMap<Unscannable, usize> = [
        (Unscannable::MissingSurfaceKind, 2),
        (Unscannable::SurfaceEmpty, 4),
    ]
    .into_iter()
    .collect();
    assert!(out.main.unscannable == known, "unscannable set changed");
    assert!(out.exit_code() == 2, "unscannable was hidden");
    cleanup(c);
}

/// 登録した値を種類ごとに 1 つ植えると、その種類だけで当たる（0 件が見落としでないことの根拠）。
#[test]
fn secr23_task518_planted_value_is_found_per_kind() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let m = material();
    for kind in [
        SurfaceKind::Log,
        SurfaceKind::ErrorSample,
        SurfaceKind::StubStore,
        SurfaceKind::ResultFile,
        SurfaceKind::DbDump,
    ] {
        let c = collect(&m, Some(kind));
        let out = scan(&m, &c);
        assert!(out.controls.passed(), "controls did not pass");
        assert!(out.exit_code() == 1, "planted value was not reported");
        assert!(matches_for(&out, kind) > 0, "planted kind had no match");
        for other in ALL_KINDS.into_iter().filter(|k| *k != kind) {
            assert!(matches_for(&out, other) == 0, "match in another kind");
        }
        cleanup(c);
    }
}

/// console の stub の保存先（受けた本文）に登録した値を植えると、`StubStore` だけで当たる。
/// RP のフィードの植え込みは console の経路を通らないので、console の 0 件が見落としでない根拠はこちら。
#[test]
fn secr26_task518_console_store_planted_value_is_found() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let m = material();
    let c = collect_with(&m, None, true);
    let out = scan(&m, &c);
    assert!(out.controls.passed(), "controls did not pass");
    assert!(out.exit_code() == 1, "planted value was not reported");
    assert!(
        matches_for(&out, SurfaceKind::StubStore) > 0,
        "planted console value had no match"
    );
    for other in ALL_KINDS
        .into_iter()
        .filter(|k| *k != SurfaceKind::StubStore)
    {
        assert!(matches_for(&out, other) == 0, "match in another kind");
    }
    cleanup(c);
}
