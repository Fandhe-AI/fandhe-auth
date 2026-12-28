//! 組込み先が自分の Plugin に契約テストを流し、通ったものだけを登録する形（〔仮想〕〔モック〕。確定に数えない）。

use std::collections::BTreeSet;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalIdentityKey, ExternalSubject,
};
use fandhe_auth_core::external_login::{
    ConnectionId, PluginError, PluginId, ReauthRequirement, RegisteredConnection,
};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry,
};
use fandhe_auth_core::secret_provider::ConnectionSecrets;
use fandhe_auth_db_tests::contract::plugin::{CodeChallengeSource, ReauthenticationParameter};
use fandhe_auth_db_tests::contract::plugin::{
    IdpAnswer, IdpBody, IdpClaim, IdpIdentifier, IdpSignature, PluginFlow, PluginOutcome,
    PluginUnderTest,
};
use fandhe_auth_db_tests::suite::{self, PluginReport};
use fandhe_auth_secret::SecretString;
use fandhe_auth_third_party_host::plugin::{
    ALGORITHM, HostFlow, HostPlugin, KEY_ID, MAX_RESPONSE_BYTES, TOKEN_URL,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct UnderTest {
    plugin: HostPlugin,
    /// 壊した版: 失敗を握りつぶして固定の本人を返す。
    broken: bool,
}

fn under_test(broken: bool) -> UnderTest {
    UnderTest {
        plugin: HostPlugin::new(PluginId::new("third-party-oidc").expect("id")),
        broken,
    }
}

fn host_flow(flow: &PluginFlow) -> HostFlow<'_> {
    HostFlow {
        connection: flow.connection(),
        secrets: flow.secrets(),
        issuer: flow.issuer(),
        client_id: flow.client_id(),
        state: flow.state(),
        nonce: flow.nonce(),
        code_challenge: flow.code_challenge(),
        code_verifier: flow.code_verifier(),
        code: flow.code(),
        now_ms: flow.now_ms(),
        reauth: flow.reauth(),
        authorization_endpoint: flow.authorization_endpoint(),
        redirect_uri: flow.redirect_uri(),
    }
}

// 試験専用の S256（`ring` の SHA-256。パディングなしの base64url）。
impl CodeChallengeSource for UnderTest {
    fn code_challenge(&self, code_verifier: &SecretString) -> SecretString {
        const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let bytes = code_verifier.expose().as_bytes();
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let mut out = String::new();
        for chunk in digest.as_ref().chunks(3) {
            let mut block = [0; 3];
            block[..chunk.len()].copy_from_slice(chunk);
            let bits = u32::from_be_bytes([0, block[0], block[1], block[2]]);
            for i in 0..=chunk.len() {
                out.push(char::from(URL[(bits >> (18 - 6 * i)) as usize & 63]));
            }
        }
        SecretString::new(out)
    }
}

impl PluginUnderTest for UnderTest {
    fn descriptor(&self) -> PluginDescriptor {
        self.plugin.descriptor()
    }

    fn destinations(&self, _: &PluginFlow) -> Vec<String> {
        vec![TOKEN_URL.to_string()]
    }

    fn token_destination(&self, _: &PluginFlow) -> String {
        TOKEN_URL.to_string()
    }

    fn issued_to_destination(&self, _: &PluginFlow) -> Option<String> {
        None
    }

    fn reauthentication_parameter(&self) -> Option<ReauthenticationParameter> {
        None
    }

    fn identifier(&self, n: u32) -> IdpIdentifier {
        IdpIdentifier::Text(format!("subject-{n}"))
    }

    fn max_response_bytes(&self) -> usize {
        MAX_RESPONSE_BYTES
    }

    fn begin(&self, flow: &PluginFlow) -> Result<SecretString, PluginError> {
        self.plugin.begin(&host_flow(flow))
    }

    async fn complete<H: OutboundHttp>(
        &self,
        flow: &PluginFlow,
        http: &ConnectionOutbound<'_, H>,
    ) -> Result<PluginOutcome, PluginError> {
        match self.plugin.complete(&host_flow(flow), http).await {
            Ok((identity, evidence)) => Ok(PluginOutcome::new(identity, evidence)),
            Err(_) if self.broken => Ok(PluginOutcome::new(
                ExternalIdentityKey::new(
                    flow.connection().connection_id().clone(),
                    AssertionIssuer::new(flow.issuer()).map_err(|_| PluginError::Issuer)?,
                    ExternalSubject::new("unverified").map_err(|_| PluginError::Claim)?,
                ),
                AuthEvidence::new(EvidenceKind::Oidc),
            )),
            Err(error) => Err(error),
        }
    }

    fn encode(&self, _: &OutboundRequest, answer: &IdpAnswer) -> OutboundResponse {
        use IdpSignature as S;
        // 状態ごとに違う印と `kid` を出す。潰すと一式が不合格にする。鍵と `kid` は接続ごとに違う。
        let own = format!("{KEY_ID}-{}", answer.key_set());
        let signer = format!("{KEY_ID}-{}", answer.signing_key_set());
        let (alg, kid, signature) = match answer.signature() {
            S::Valid => (ALGORITHM, signer.as_str(), "valid"),
            S::Tampered => (ALGORITHM, signer.as_str(), "tampered"),
            S::Unsigned => ("none", signer.as_str(), ""),
            S::DisallowedAlgorithm => ("RS512", signer.as_str(), "valid"),
            S::OtherConnectionKey => (ALGORITHM, signer.as_str(), "valid"),
            S::UnknownKid => (ALGORITHM, "unknown", "valid"),
            S::KeyTypeMismatch => ("HS256", signer.as_str(), "hmac-with-public-key"),
            // 旧い鍵の署名は、入れ替え前の正しい署名と同じ。
            S::RotatedOutKey => (ALGORITHM, signer.as_str(), "valid"),
        };
        // 提供元が今公開している鍵。入れ替えた後は旧い鍵が無い。
        let published = match answer.signature() {
            S::RotatedOutKey => "key-2",
            _ => own.as_str(),
        };
        let mut lines = vec![
            format!("alg: {alg}"),
            format!("kid: {kid}"),
            format!("published-kid: {published}"),
            format!("signature: {signature}"),
            format!("email: {}", answer.email()),
            format!("access_token: {}", answer.access_token().expose()),
        ];
        let mut claim = |claim, name: &str, value: String| match answer.body() {
            IdpBody::WrongType(c) if c == claim => lines.push(format!("{name} (typed): {value}")),
            IdpBody::Duplicate(c) if c == claim => {
                lines.push(format!("{name}: {value}"));
                lines.push(format!("{name}: {value}"));
            }
            IdpBody::InvalidText if claim == IdpClaim::Subject => {
                lines.push(format!("{name}: {value}\\uD800"));
            }
            _ => lines.push(format!("{name}: {value}")),
        };
        if let Some(iss) = answer.issuer() {
            claim(IdpClaim::Issuer, "iss", iss.to_string());
        }
        if let Some(nonce) = answer.nonce() {
            claim(IdpClaim::Nonce, "nonce", nonce.expose().to_string());
        }
        if let Some(exp) = answer.expires_at_ms() {
            claim(IdpClaim::Expiry, "exp", exp.to_string());
        }
        if let Some(subject) = answer.subject() {
            claim(IdpClaim::Subject, "sub", subject.to_string());
        }
        if !answer.audiences().is_empty() {
            let joined = answer.audiences().join(", ");
            claim(IdpClaim::Audience, "aud", joined);
        }
        if let Some(azp) = answer.authorized_party() {
            claim(IdpClaim::AuthorizedParty, "azp", azp.to_string());
        }
        if let Some(t) = answer.issued_at_ms() {
            claim(IdpClaim::IssuedAt, "iat", t.to_string());
        }
        if let Some(t) = answer.not_before_ms() {
            claim(IdpClaim::NotBefore, "nbf", t.to_string());
        }
        match answer.body() {
            IdpBody::Unparsable => lines.push("not-a-pair".to_string()),
            IdpBody::Oversized => {
                lines.push(format!("pad: {}", "x".repeat(MAX_RESPONSE_BYTES)));
            }
            _ => {}
        }
        OutboundResponse::new(200, Vec::new(), SecretString::new(lines.join("\n")))
    }
}

/// 契約テストに通り、報告が登録するものと合う Plugin だけを登録する（`PLG-22`・`PLG-44` の組込み先の形）。
/// `core_version` は組込み先が登録先と決めた本体の版で、報告の値を渡さない。
fn register_if_clean(
    registry: &mut PluginRegistry,
    report: &PluginReport,
    descriptor: PluginDescriptor,
    core_version: &str,
) -> bool {
    let check = || report.assert_clean_for(&descriptor, core_version);
    if catch_unwind(AssertUnwindSafe(check)).is_err() {
        return false;
    }
    registry.register(descriptor).is_ok()
}

fn report_of(broken: bool) -> PluginReport {
    block_on(suite::plugin_report("third-party", || under_test(broken)))
}

/// この組込み先が登録先と決めた本体の版（workspace の版と同じ）。
const HOST_CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[test]
fn a_third_party_plugin_runs_the_entry_and_is_registered() {
    block_on(suite::plugin("third-party", || under_test(false)));
    let report = report_of(false);
    assert_eq!(report.plugin_id().as_str(), "third-party-oidc");
    assert_eq!(report.method(), ExternalAuthMethod::Oidc);
    assert_eq!(report.contract_version(), PluginContractVersion::CURRENT);
    assert_eq!(report.core_version(), HOST_CORE_VERSION);
    let mut registry = PluginRegistry::new();
    let descriptor = under_test(false).descriptor();
    assert!(register_if_clean(
        &mut registry,
        &report,
        descriptor,
        HOST_CORE_VERSION
    ));
    assert_eq!(registry.len(), 1);
}

#[test]
fn a_broken_plugin_does_not_reach_the_registry() {
    let mut registry = PluginRegistry::new();
    let descriptor = under_test(true).descriptor();
    let report = report_of(true);
    assert!(!register_if_clean(
        &mut registry,
        &report,
        descriptor,
        HOST_CORE_VERSION
    ));
    assert!(registry.is_empty());
}

#[test]
fn a_report_that_does_not_match_does_not_reach_the_registry() {
    let report = report_of(false);
    let own = under_test(false).descriptor();
    let descriptor = |id: &str, method, version| {
        let id = PluginId::new(id).expect("id");
        PluginDescriptor::new(id, method, version, BTreeSet::new())
    };
    let id = own.plugin_id().as_str();
    let (method, version) = (own.method(), own.contract_version());
    let next = PluginContractVersion::new(version.major(), version.minor() + 1);
    let mismatches = [
        (
            "plugin_id",
            descriptor("other-plugin", method, version),
            HOST_CORE_VERSION,
        ),
        (
            "method",
            descriptor(id, ExternalAuthMethod::OAuth, version),
            HOST_CORE_VERSION,
        ),
        // この版は本体の登録の口も拒むので、下で照合の失敗の文も見る。
        (
            "contract_version",
            descriptor(id, method, next),
            HOST_CORE_VERSION,
        ),
        ("core_version", own.clone(), "0.0.0"),
    ];
    for (field, descriptor, core_version) in mismatches {
        let check = || report.assert_clean_for(&descriptor, core_version);
        let panic = catch_unwind(AssertUnwindSafe(check)).expect_err(field);
        let why = panic.downcast_ref::<String>().expect("message");
        assert!(why.ends_with(&format!("mismatched=[\"{field}\"]")), "{why}");
        let mut registry = PluginRegistry::new();
        assert!(
            !register_if_clean(&mut registry, &report, descriptor, core_version),
            "{field}"
        );
        assert!(registry.is_empty(), "{field}");
    }
}

/// 送った要求を覚えて、失敗を返す。
#[derive(Default)]
struct Capture(Mutex<Vec<SecretString>>);

impl OutboundHttp for Capture {
    async fn send(&self, request: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let body = request.body().expect("body").clone();
        self.0.lock().expect("lock").push(body);
        Err(OutboundError::Unavailable)
    }
}

/// `application/x-www-form-urlencoded` として読む（`+` は空白）。
fn form(text: &str) -> Vec<(String, String)> {
    let decode = |value: &str| {
        let mut bytes = value.bytes();
        let mut out = Vec::new();
        while let Some(b) = bytes.next() {
            out.push(match b {
                b'+' => b' ',
                b'%' => {
                    let hex = [bytes.next().expect("hex"), bytes.next().expect("hex")];
                    let hex = std::str::from_utf8(&hex).expect("ascii");
                    u8::from_str_radix(hex, 16).expect("hex")
                }
                other => other,
            });
        }
        String::from_utf8(out).expect("utf-8")
    };
    text.split('&')
        .map(|pair| pair.split_once('=').expect("pair"))
        .map(|(n, v)| (decode(n), decode(v)))
        .collect()
}

/// クエリと本文の値は、区切りの記号を含んでも崩れない。値は試験用の印。
#[test]
fn values_with_delimiters_survive_the_query_and_the_form() {
    let marked = |kind: &str| format!("{kind} &x=+%23#?/");
    let id = PluginId::new("third-party-oidc").expect("id");
    let connection_id = ConnectionId::new("conn-encoding").expect("id");
    let connection = RegisteredConnection::new(connection_id.clone(), id.clone());
    let secrets = ConnectionSecrets::new(connection_id.clone(), SecretString::new(marked("cs")));
    let [state, nonce, challenge, verifier, code] =
        ["st", "nc", "cc", "cv", "grant"].map(|kind| SecretString::new(marked(kind)));
    let client_id = marked("client");
    let flow = HostFlow {
        connection: &connection,
        secrets: &secrets,
        issuer: "https://idp.invalid",
        client_id: &client_id,
        state: &state,
        nonce: &nonce,
        code_challenge: &challenge,
        code_verifier: &verifier,
        code: &code,
        now_ms: 0,
        reauth: ReauthRequirement::NotRequired,
        authorization_endpoint: "https://idp.invalid/authorize",
        redirect_uri: "https://app.invalid/callback?a=1&b=2",
    };
    let plugin = HostPlugin::new(id);
    let value = |found: &[(String, String)], name: &str| {
        let mut values = found.iter().filter(|(n, _)| n == name);
        let first = values.next().map(|(_, v)| v.clone());
        first.filter(|_| values.next().is_none())
    };

    let url = plugin.begin(&flow).expect("url");
    let (_, query) = url.expose().split_once('?').expect("query");
    let query = form(query);
    assert_eq!(query.len(), 8);
    for (name, kind) in [
        ("client_id", "client"),
        ("state", "st"),
        ("nonce", "nc"),
        ("code_challenge", "cc"),
    ] {
        assert!(value(&query, name) == Some(marked(kind)), "{name}");
    }

    let scope = OutboundAllowlist::new(connection_id, vec![TOKEN_URL.to_string()]).expect("scope");
    let http = Capture::default();
    let sent = block_on(plugin.complete(&flow, &ConnectionOutbound::new(&scope, &http)));
    assert!(matches!(sent, Err(PluginError::IdpUnavailable)));
    let bodies = http.0.into_inner().expect("lock");
    assert_eq!(bodies.len(), 1);
    let body = form(bodies[0].expose());
    assert_eq!(body.len(), 5);
    for (name, kind) in [
        ("client_id", "client"),
        ("code", "grant"),
        ("code_verifier", "cv"),
    ] {
        assert!(value(&body, name) == Some(marked(kind)), "{name}");
    }
}
