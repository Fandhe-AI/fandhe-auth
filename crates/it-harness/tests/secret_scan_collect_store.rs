//! TASK-518 (3/6): 監査の応答と受け口の stub の記録の収集の試験（SECR-23・SECR-26・AAUD-30・AAUD-31）。
//! 値は実行時の乱数で、assert には一致の有無・件数・終了コードだけを渡す。合格は確定ではない（ACPT-7）。
#![cfg(unix)]

use std::time::Duration;

use fandhe_auth_console_stub::config::{AgentCredentialConfig, ConsoleStubConfig};
use fandhe_auth_console_stub::credential::{
    CredentialScript, IssuedCredential, IssuedTokenType, OAuthErrorCode, RevokeAnswer,
    ScriptedCredentialPorts, StartAnswer, TokenAnswer,
};
use fandhe_auth_console_stub::delivery::{
    AgentCredentialScript, DeliveryContext, DeliveryPorts, DeliveryScript, ScriptedDeliveryPorts,
    ValidityAnswer, ValidityTarget,
};
use fandhe_auth_console_stub::introspection::{
    AuthorityRequirement, IntrospectionHttpResponse, IntrospectionRequest,
};
use fandhe_auth_console_stub::record::RecordingDeliveryPorts;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    Emission, Form, PowerControl, Received, ReceivedRecorder, RecordSamples, ScanPlan, Surface,
    SurfaceKind, builtin_control, checked_scan, collect_console_session, collect_console_store,
    collect_rp_session, route_control, run_controls,
};
use fandhe_auth_it_harness::{
    ConsoleStubComponent, ConsoleStubHandle, Harness, HarnessConfig, RpStubComponent, RpStubHandle,
};
use fandhe_auth_rp_stub::assertion::{
    AssertionRequest, AssertionSigningKey, AssertionTarget, CallOutcome, CallRecord,
    CalledEndpoint, RpAssertionCaller,
};
use fandhe_auth_rp_stub::config::{RpStubConfig, StubValue};
use fandhe_auth_rp_stub::feed::{ChangeFeedFetcher, ChangeFeedPort, FeedResponse};
use fandhe_auth_rp_stub::logout::LogoutReceipt;
use fandhe_auth_rp_stub::presentation::ReceivedIdentity;
use fandhe_auth_secret::SecretString;

fn passes(c: &PowerControl) {
    let r = run_controls(c);
    assert!(r.raw_detected() == (1, 1), "raw was not detected 1/1");
    assert!(r.variants_detected() == (3, 3), "variants were not 3/3");
    assert!(
        r.negatives_clean() == (2, 2),
        "negatives were not clean 2/2"
    );
    assert!(r.passed(), "control did not pass");
}

/// 経路の対照の中身を文字列にする。`Leak` は復元した行、ほかは値を持たない行。
fn text(e: &Emission<'_>) -> String {
    match e {
        Emission::Leak(_) => {
            String::from_utf8_lossy(&e.leak_line().expect("leak line")).into_owned()
        }
        Emission::Silent => "nothing to see".to_owned(),
        Emission::Redacted(s) => format!("value={s:?}"),
    }
}

fn stub_surface(f: impl FnOnce(&mut RecordSamples, &str)) -> impl FnOnce(Emission<'_>) -> Surface {
    |e| {
        let mut s = RecordSamples::stub_store();
        f(&mut s, &text(&e));
        s.into_control_surface()
    }
}

fn logout(jti: &str, sub: &str) -> LogoutReceipt {
    LogoutReceipt {
        iss: "iss.test".to_owned(),
        sub: sub.to_owned(),
        aud: vec!["aud.test".to_owned()],
        iat: 1,
        exp: 2,
        jti: jti.to_owned(),
        sid: Some("sid.test".to_owned()),
        pairs: vec![],
        duplicate: false,
    }
}

fn identity(sub: &str) -> ReceivedIdentity {
    ReceivedIdentity {
        iss: "iss.test".to_owned(),
        sub: sub.to_owned(),
        aud: vec!["aud.test".to_owned()],
        iat: 1,
        exp: 2,
        jti: "jti.test".to_owned(),
        sid: "sid.test".to_owned(),
        client_id: "client.test".to_owned(),
        scope: "scope".to_owned(),
        auth_time: None,
        acr: None,
        amr: None,
        auth_event_id: None,
    }
}

#[test]
fn secr23_logout_receipt_route_control() {
    passes(&route_control(|e| {
        stub_surface(|s, t| s.push_logout_receipts(&[logout(t, "sub.test")]))(e)
    }));
    passes(&route_control(|e| {
        stub_surface(|s, t| s.push_logout_receipts(&[logout("jti.test", t)]))(e)
    }));
}

#[test]
fn secr23_identity_route_control() {
    passes(&route_control(|e| {
        stub_surface(|s, t| s.push_identities(&[identity(t)]))(e)
    }));
}

#[test]
fn secr23_assertion_call_jti_route_control() {
    passes(&route_control(|e| {
        stub_surface(|s, t| {
            s.push_assertion_calls(&[CallRecord {
                endpoint: CalledEndpoint::Token,
                jti: Some(t.to_owned()),
                outcome: CallOutcome::Accepted,
            }]);
        })(e)
    }));
}

struct OnePort {
    items: Vec<serde_json::Value>,
    cursor: Option<String>,
}

impl ChangeFeedPort for OnePort {
    fn fetch(&mut self, _request: &AssertionRequest) -> FeedResponse {
        FeedResponse::Items {
            items: std::mem::take(&mut self.items),
            next_cursor: self.cursor.take(),
        }
    }
}

fn feed_with(item: serde_json::Value, cursor: Option<String>) -> ChangeFeedFetcher {
    let cfg = rp_config();
    let caller = RpAssertionCaller::new(
        &cfg,
        AssertionTarget {
            issuer: "https://auth.example.test".to_owned(),
        },
        AssertionSigningKey::generate("kid-test").expect("key"),
    );
    let mut feed = ChangeFeedFetcher::new(&cfg);
    let mut port = OnePort {
        items: vec![item],
        cursor,
    };
    feed.fetch(&caller, &mut port, "assertion-jti", 100)
        .expect("fetch");
    feed
}

#[test]
fn secr23_feed_claim_value_and_cursor_route_control() {
    // claims の値・カーソルはどちらも（jti は claims にも入るので 1 行の対照にならず、ここでは数えない） `Debug` が伏せる欄。欄を明示して書き出す。
    passes(&route_control(|e| {
        stub_surface(|s, t| {
            s.push_feed(&feed_with(
                serde_json::json!({"jti": "j1", "note": t}),
                None,
            ));
        })(e)
    }));
    passes(&route_control(|e| {
        stub_surface(|s, t| {
            s.push_feed(&feed_with(
                serde_json::json!({"jti": "j1"}),
                Some(t.to_owned()),
            ));
        })(e)
    }));
}

#[test]
fn secr23_debug_only_collection_of_feed_misses_the_value() {
    // 対照（記録用）。`Debug` だけで集めると値が 0 件になる。欄を明示して書き出す理由。
    let secret = runtime_secret();
    let feed = feed_with(serde_json::json!({"jti": secret, "note": secret}), None);
    let mut s = RecordSamples::stub_store();
    for e in feed.entries() {
        s.push_debug("entry", e);
    }
    assert!(!s.is_empty(), "nothing was collected");
    assert!(
        scan_one(s.into_surface(), &secret) == 0,
        "debug-only collection found the value"
    );
}

#[test]
fn secr26_audit_route_control() {
    passes(&route_control(|e| {
        let mut s = RecordSamples::audit();
        s.push_field("audit_row", &text(&e));
        s.into_control_surface()
    }));
}

#[test]
fn secr26_empty_and_incomplete_collectors_are_unscannable() {
    let secret = runtime_secret();
    for kind in [SurfaceKind::Audit, SurfaceKind::StubStore] {
        let samples = if kind == SurfaceKind::Audit {
            RecordSamples::audit()
        } else {
            RecordSamples::stub_store()
        };
        assert!(
            scan_exit(samples.into_surface(), kind, &secret) == 2,
            "empty collector was not unscannable"
        );
        let mut s = if kind == SurfaceKind::Audit {
            RecordSamples::audit()
        } else {
            RecordSamples::stub_store()
        };
        s.push_field("row", "no secret here");
        s.mark_incomplete();
        assert!(s.is_incomplete());
        assert!(
            scan_exit(s.into_surface(), kind, &secret) == 2,
            "incomplete collector was not unscannable"
        );
    }
}

#[test]
fn secr11_debug_of_record_samples_shows_no_content() {
    let secret = runtime_secret();
    let mut s = RecordSamples::audit();
    s.push_field("row", &secret);
    s.push_debug("n", &1u32);
    s.push_bytes("raw", secret.as_bytes());
    let d = format!("{s:?}");
    assert!(!d.contains(&secret), "debug showed content");
    assert!(s.len() == 3);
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

fn registry(secret: &str) -> (ValueRegistry, StageLabel) {
    let stage = StageLabel::new("prod").unwrap();
    let mut reg = ValueRegistry::new();
    reg.record_bytes(RegistryKind::RefreshToken, &stage, secret.as_bytes())
        .unwrap();
    (reg, stage)
}

fn scan_exit(surface: Surface, kind: SurfaceKind, secret: &str) -> i32 {
    let (reg, stage) = registry(secret);
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![kind],
        registry_path: None,
    };
    checked_scan(&reg, &plan, &[surface], &builtin_control()).exit_code()
}

/// 生の形の一致件数。
fn scan_one(surface: Surface, secret: &str) -> usize {
    let (reg, stage) = registry(secret);
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::StubStore],
        registry_path: None,
    };
    let c = checked_scan(&reg, &plan, &[surface], &builtin_control());
    c.main.count_by_form(Form::Raw)
}

fn rp_config() -> RpStubConfig {
    let t = |s: &str| StubValue::test(s.to_owned());
    RpStubConfig {
        client_id: t("store-client.test"),
        public_host: t("store-host.example.test"),
        jwks_uri: t("https://store-host.example.test/jwks"),
        logout_receiver_uri: t("https://store-host.example.test/logout"),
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
            client_id: "console-client.test".to_owned(),
            introspection_endpoint: "https://console.example.test/introspect".to_owned(),
            validity_endpoint: "https://console.example.test/validity".to_owned(),
            delivery_window_max: Duration::from_secs(30),
        },
        AgentCredentialConfig {
            client_id: "console-client.test".to_owned(),
            device_authorization_endpoint: "https://console.example.test/device".to_owned(),
            token_endpoint: "https://console.example.test/token".to_owned(),
            revocation_endpoint: "https://console.example.test/revoke".to_owned(),
            registration_revocation_endpoint: "https://console.example.test/rr".to_owned(),
        },
    )
}

#[test]
fn secr23_not_running_stubs_collect_nothing_and_are_unscannable() {
    let secret = runtime_secret();
    let rp = RpStubHandle::default();
    let mut s = RecordSamples::stub_store();
    assert!(!collect_rp_session(&rp, &mut s));
    assert!(s.is_incomplete());
    assert!(scan_exit(s.into_surface(), SurfaceKind::StubStore, &secret) == 2);

    let co = ConsoleStubHandle::default();
    let mut s = RecordSamples::stub_store();
    assert!(!collect_console_session(&co, &mut s));
    assert!(scan_exit(s.into_surface(), SurfaceKind::StubStore, &secret) == 2);
}

/// 〔仮想〕stub だけの試し実行。発行者を起動した運用の試験ではない。
#[test]
fn task518_running_stubs_are_collected_and_scan_clean() {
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

    // フィードに値を持つ記録（取り込んだ項目・カーソル・取得の記録）を入れる。入れないと検査不能になる。
    rp.with(|s| {
        let cfg = s.config().clone();
        let caller = RpAssertionCaller::new(
            &cfg,
            AssertionTarget {
                issuer: "https://auth.example.test".to_owned(),
            },
            AssertionSigningKey::generate("kid-test").expect("key"),
        );
        let mut port = OnePort {
            items: vec![serde_json::json!({"jti": "feed-jti-1", "note": "plain"})],
            cursor: Some("cursor-1".to_owned()),
        };
        s.feed
            .fetch(&caller, &mut port, "assertion-jti", 100)
            .expect("fetch");
    })
    .expect("running");
    rp.with(|s| {
        s.heartbeat.receive(
            &fandhe_auth_rp_stub::heartbeat::Heartbeat {
                instance: "instance-a".to_owned(),
                db: None,
                pending: Some(3),
            },
            10,
        );
    })
    .expect("running");

    let mut s = RecordSamples::stub_store();
    co.with(|c| {
        let mut ports = ScriptedCredentialPorts::new(CredentialScript {
            start: StartAnswer::Started {
                expires_in: 600,
                interval: 5,
            },
            token: TokenAnswer::Rejected {
                status: 400,
                error: OAuthErrorCode::AuthorizationPending,
            },
            revoke_token: RevokeAnswer::Revoked { status: 200 },
            revoke_registration: RevokeAnswer::Revoked { status: 200 },
        });
        c.credential
            .start("agent", None, &mut ports)
            .expect("start");
    })
    .expect("running");

    let mut empty = RecordSamples::stub_store();
    let fresh = ConsoleStubHandle::default();
    assert!(!collect_console_session(&fresh, &mut empty));
    assert!(empty.is_incomplete());

    assert!(collect_rp_session(&rp, &mut s));
    assert!(collect_console_session(&co, &mut s));
    assert!(!s.is_empty(), "nothing was collected");
    assert!(!s.is_incomplete());

    let secret = runtime_secret();
    assert!(
        scan_exit(s.into_surface(), SurfaceKind::StubStore, &secret) == 0,
        "stub store was not clean"
    );
    running.stop().expect("stop");
    let mut after = RecordSamples::stub_store();
    assert!(
        !collect_rp_session(&rp, &mut after),
        "stopped stub collected"
    );
}

/// AAUD-30・AAUD-31: 値を持たない生存確認だけでフィードが空の RP は、検査不能になる。
#[test]
fn aaud30_heartbeat_only_rp_with_empty_feed_is_unscannable() {
    let rp_comp = RpStubComponent::new(rp_config());
    let rp = rp_comp.handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(rp_comp))).expect("start");
    rp.with(|s| {
        s.heartbeat.receive(
            &fandhe_auth_rp_stub::heartbeat::Heartbeat {
                instance: "instance-a".to_owned(),
                db: None,
                pending: Some(3),
            },
            10,
        );
    })
    .expect("running");

    let secret = runtime_secret();
    let mut s = RecordSamples::stub_store();
    assert!(
        !collect_rp_session(&rp, &mut s),
        "heartbeat-only RP was accepted"
    );
    assert!(s.is_incomplete());
    assert!(!s.is_empty(), "heartbeat lines should still be collected");
    assert!(
        scan_exit(s.into_surface(), SurfaceKind::StubStore, &secret) == 2,
        "heartbeat-only RP was not unscannable"
    );
    running.stop().expect("stop");
}

/// SECR-23: JSON のオブジェクトのキー（claims の最上位と入れ子）は、エスケープで形が変わるときだけ
/// エスケープした形の行が 1 行増える。変わらないキーは増えない。
#[test]
fn secr23_feed_object_keys_are_collected_in_escaped_form() {
    let lines = |item: serde_json::Value| {
        let mut s = RecordSamples::stub_store();
        s.push_feed(&feed_with(item, None));
        s.len()
    };
    let plain = lines(serde_json::json!({"jti": "j1", "ab": {"cd": "v"}}));
    let top = lines(serde_json::json!({"jti": "j1", "a\"b": {"cd": "v"}}));
    let nested = lines(serde_json::json!({"jti": "j1", "ab": {"c\\d": "v"}}));
    assert!(top == plain + 1, "top-level key escaped form missing");
    assert!(nested == plain + 1, "nested key escaped form missing");
}

/// AAUD-30・AAUD-31: 起動済みでも記録が空の RP は、収集先に別の記録があっても検査不能になる。
#[test]
fn aaud30_empty_running_rp_is_unscannable_even_if_other_records_exist() {
    let rp_comp = RpStubComponent::new(rp_config());
    let rp = rp_comp.handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(rp_comp))).expect("start");

    let secret = runtime_secret();
    let mut s = RecordSamples::stub_store();
    // 別の面から集めた記録が既にある収集先（console の記録の役）。
    s.push_field("console.call.kind", "start");
    assert!(!s.is_empty());
    assert!(
        !collect_rp_session(&rp, &mut s),
        "empty RP record was accepted"
    );
    assert!(s.is_incomplete());
    assert!(
        scan_exit(s.into_surface(), SurfaceKind::StubStore, &secret) == 2,
        "empty RP record was not unscannable"
    );
    running.stop().expect("stop");
}

#[test]
fn secr23_audit_with_registered_value_is_found_and_other_registry_is_clean() {
    let secret = runtime_secret();
    let other = runtime_secret();
    let mut s = RecordSamples::audit();
    s.push_field("audit_row", &format!("{{\"client\":\"{secret}\"}}"));
    let (reg, stage) = registry(&secret);
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::Audit],
        registry_path: None,
    };
    let c = checked_scan(&reg, &plan, &[s.into_surface()], &builtin_control());
    assert!(c.main.exit_code() == 1, "leak was not reported");
    let mut s = RecordSamples::audit();
    s.push_field("audit_row", &format!("{{\"client\":\"{secret}\"}}"));
    assert!(scan_exit(s.into_surface(), SurfaceKind::Audit, &other) == 0);
}

/// 固定の本文を返す ① の口。②③ は有効。本文のバイト列は 16 進にして `SecretString` で持ち、
/// `expose` は返す直前だけ（SECR-10・SECR-29・SECR-30。`Debug` は実装しない）。
struct FixedBody(SecretString);

fn hex_encode(bytes: &[u8]) -> SecretString {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("write to String");
    }
    SecretString::new(s)
}

fn hex_decode(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
        .collect()
}

impl DeliveryPorts for FixedBody {
    fn introspect(
        &mut self,
        _r: &IntrospectionRequest,
        _t: &str,
    ) -> Result<IntrospectionHttpResponse, fandhe_auth_console_stub::introspection::TransportFailure>
    {
        Ok(IntrospectionHttpResponse {
            status: 200,
            body: hex_decode(self.0.expose()),
        })
    }
    fn query_validity(
        &mut self,
        _r: &fandhe_auth_console_stub::delivery::ValidityRequest,
    ) -> Result<ValidityAnswer, fandhe_auth_console_stub::introspection::TransportFailure> {
        Ok(ValidityAnswer::Valid)
    }
    fn query_host(
        &mut self,
        _r: &fandhe_auth_console_stub::delivery::HostValidityRequest,
    ) -> Result<ValidityAnswer, fandhe_auth_console_stub::introspection::TransportFailure> {
        Ok(ValidityAnswer::Valid)
    }
}

fn introspection_request() -> IntrospectionRequest {
    IntrospectionRequest {
        endpoint: "https://console.example.test/introspect".to_owned(),
        client_id: "c.test".to_owned(),
        token_type_hint: "access_token",
    }
}

fn issued_script(scope: &str, jkt: &str) -> CredentialScript {
    CredentialScript {
        start: StartAnswer::Started {
            expires_in: 600,
            interval: 5,
        },
        token: TokenAnswer::Issued(IssuedCredential {
            token_type: IssuedTokenType::DPoP,
            expires_in: 300,
            scope: vec![scope.to_owned()],
            refresh_issued: false,
            cnf_jkt: Some(jkt.to_owned()),
        }),
        revoke_token: RevokeAnswer::Revoked { status: 200 },
        revoke_registration: RevokeAnswer::Revoked { status: 200 },
    }
}

fn token_request() -> fandhe_auth_console_stub::credential::DeviceTokenRequest {
    fandhe_auth_console_stub::credential::DeviceTokenRequest {
        endpoint: "https://console.example.test/token".to_owned(),
        client_id: "c.test".to_owned(),
        grant_type: fandhe_auth_console_stub::credential::DEVICE_CODE_GRANT_TYPE,
    }
}

fn introspect_through(body: Vec<u8>) -> ReceivedRecorder<FixedBody> {
    let mut rec = ReceivedRecorder::new(FixedBody(hex_encode(&body)));
    rec.introspect(&introspection_request(), "borrowed-token")
        .expect("introspect");
    rec
}

fn control_surface(r: Received) -> Surface {
    let mut s = RecordSamples::stub_store();
    s.append(r.into_samples());
    s.into_control_surface()
}

#[test]
fn secr26_console_introspection_body_route_control() {
    passes(&route_control(|e| {
        let t = text(&e);
        control_surface(
            introspect_through(format!("{{\"note\":\"{t}\"}}").into_bytes()).into_received(),
        )
    }));
}

#[test]
fn secr26_console_issued_credential_route_control() {
    for in_scope in [true, false] {
        passes(&route_control(|e| {
            let t = text(&e);
            let (scope, jkt) = if in_scope {
                (t.as_str(), "j")
            } else {
                ("s", t.as_str())
            };
            let mut rec =
                ReceivedRecorder::new(ScriptedCredentialPorts::new(issued_script(scope, jkt)));
            fandhe_auth_console_stub::credential::CredentialPorts::token(
                &mut rec,
                &token_request(),
                "borrowed-device-code",
                None,
            )
            .expect("token");
            control_surface(rec.into_received())
        }));
    }
}

#[test]
fn secr26_console_config_route_control() {
    passes(&route_control(|e| {
        let t = text(&e);
        let (mut c, a) = console_config();
        c.audience = t;
        let mut s = RecordSamples::stub_store();
        s.push_console_config(&c, &a);
        s.into_control_surface()
    }));
}

#[test]
fn secr23_debug_only_collection_of_console_body_misses_the_value() {
    let secret = runtime_secret();
    let resp = IntrospectionHttpResponse {
        status: 200,
        body: format!("{{\"note\":\"{secret}\"}}").into_bytes(),
    };
    let mut s = RecordSamples::stub_store();
    s.push_debug("resp", &resp);
    assert!(!s.is_empty(), "nothing was collected");
    assert!(
        scan_one(s.into_surface(), &secret) == 0,
        "debug-only collection found the value"
    );
}

#[test]
fn secr11_debug_of_received_recorder_shows_no_content() {
    let secret = runtime_secret();
    let rec = introspect_through(secret.clone().into_bytes());
    assert!(
        !format!("{rec:?}").contains(&secret),
        "recorder debug showed content"
    );
    let r = rec.into_received();
    assert!(
        !format!("{r:?}").contains(&secret),
        "received debug showed content"
    );
    assert!(r.value_rows() == 1);
}

#[test]
fn secr26_console_store_without_content_is_unscannable() {
    let secret = runtime_secret();
    let mut delivered = RecordingDeliveryPorts::new(ScriptedDeliveryPorts::new(DeliveryScript {
        agent: AgentCredentialScript::Inactive,
        decider: ValidityAnswer::Valid,
        host: ValidityAnswer::Valid,
    }));
    let (cc, ac) = console_config();
    let co_comp = ConsoleStubComponent::new(cc.clone(), ac);
    let co = co_comp.handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(co_comp))).expect("start");
    let ctx = DeliveryContext {
        requirement: AuthorityRequirement {
            required_scope: "agent".to_owned(),
            bound_jkt: None,
        },
        decider: ValidityTarget::Session {
            sid: "sid".to_owned(),
        },
        delegation_ref: "ref".to_owned(),
    };
    let empty_log = delivered.log().clone();

    // 配送を 1 回も呼んでいない。
    let mut out = RecordSamples::stub_store();
    let rows = introspect_through(b"{}".to_vec()).into_received();
    assert!(!collect_console_store(
        &co,
        &empty_log,
        &[],
        vec![rows],
        &mut out
    ));
    assert!(out.is_incomplete());
    assert!(scan_exit(out.into_surface(), SurfaceKind::StubStore, &secret) == 2);

    co.with(|c| c.delivery.check("borrowed-token", &ctx, 1, &mut delivered))
        .expect("running")
        .expect("check");

    // 値を持ちうる受信の行が無い。
    let mut out = RecordSamples::stub_store();
    let none = ReceivedRecorder::new(FixedBody(hex_encode(&[]))).into_received();
    assert!(!collect_console_store(
        &co,
        delivered.log(),
        &[],
        vec![none],
        &mut out
    ));
    assert!(scan_exit(out.into_surface(), SurfaceKind::StubStore, &secret) == 2);

    // 揃えば集まる。
    let mut out = RecordSamples::stub_store();
    let rows = introspect_through(b"{}".to_vec()).into_received();
    assert!(collect_console_store(
        &co,
        delivered.log(),
        &[],
        vec![rows],
        &mut out
    ));
    assert!(!out.is_incomplete());
    assert!(scan_exit(out.into_surface(), SurfaceKind::StubStore, &secret) == 0);

    // 起動していない。
    running.stop().expect("stop");
    let mut out = RecordSamples::stub_store();
    let rows = introspect_through(b"{}".to_vec()).into_received();
    assert!(!collect_console_store(
        &co,
        delivered.log(),
        &[],
        vec![rows],
        &mut out
    ));
    assert!(out.is_incomplete());
}
