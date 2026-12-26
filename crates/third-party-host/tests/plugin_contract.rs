//! 組込み先が自分の Plugin に契約テストを流し、通ったものだけを登録する形（〔仮想〕〔モック〕。確定に数えない）。

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalIdentityKey, ExternalSubject,
};
use fandhe_auth_core::external_login::{PluginError, PluginId};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundHttp, OutboundRequest, OutboundResponse,
};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry,
};
use fandhe_auth_db_tests::contract::plugin::ReauthenticationParameter;
use fandhe_auth_db_tests::contract::plugin::{
    IdpAnswer, IdpBody, IdpClaim, IdpIdentifier, IdpSignature, PluginFlow, PluginOutcome,
    PluginUnderTest,
};
use fandhe_auth_db_tests::suite;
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

impl PluginUnderTest for UnderTest {
    fn descriptor(&self) -> PluginDescriptor {
        self.plugin.descriptor()
    }

    fn destinations(&self) -> Vec<String> {
        vec![TOKEN_URL.to_string()]
    }

    fn token_destination(&self) -> String {
        TOKEN_URL.to_string()
    }

    fn issued_to_destination(&self) -> Option<String> {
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
        // 状態ごとに違う印と `kid` を出す。潰すと一式が不合格にする。
        let (alg, kid, signature) = match answer.signature() {
            S::Valid => (ALGORITHM, KEY_ID, "valid"),
            S::Tampered => (ALGORITHM, KEY_ID, "tampered"),
            S::Unsigned => ("none", KEY_ID, ""),
            S::DisallowedAlgorithm => ("RS512", KEY_ID, "valid"),
            S::OtherConnectionKey => (ALGORITHM, "other-connection", "valid"),
            S::UnknownKid => (ALGORITHM, "unknown", "valid"),
            S::KeyTypeMismatch => ("HS256", KEY_ID, "hmac-with-public-key"),
            // 旧い鍵の署名は、入れ替え前の正しい署名と同じ。
            S::RotatedOutKey => (ALGORITHM, KEY_ID, "valid"),
        };
        // 提供元が今公開している鍵。入れ替えた後は旧い鍵が無い。
        let published = match answer.signature() {
            S::RotatedOutKey => "key-2",
            _ => KEY_ID,
        };
        let mut lines = vec![
            format!("alg: {alg}"),
            format!("kid: {kid}"),
            format!("published-kid: {published}"),
            format!("signature: {signature}"),
            format!("email: {}", answer.email()),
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

/// 契約テストに通った Plugin だけを登録する（`PLG-22` の組込み先の責務の形。版の照合は含まない）。
fn register_if_clean(registry: &mut PluginRegistry, broken: bool) -> bool {
    let report = block_on(suite::plugin_report("third-party", || under_test(broken)));
    if catch_unwind(AssertUnwindSafe(|| report.assert_clean())).is_err() {
        return false;
    }
    registry.register(under_test(broken).descriptor()).is_ok()
}

#[test]
fn a_third_party_plugin_runs_the_entry_and_is_registered() {
    block_on(suite::plugin("third-party", || under_test(false)));
    let report = block_on(suite::plugin_report("third-party", || under_test(false)));
    assert_eq!(report.plugin_id().as_str(), "third-party-oidc");
    assert_eq!(report.method(), ExternalAuthMethod::Oidc);
    assert_eq!(report.contract_version(), PluginContractVersion::CURRENT);
    assert_eq!(report.core_version(), env!("CARGO_PKG_VERSION"));
    let mut registry = PluginRegistry::new();
    assert!(register_if_clean(&mut registry, false));
    assert_eq!(registry.len(), 1);
}

#[test]
fn a_broken_plugin_does_not_reach_the_registry() {
    let mut registry = PluginRegistry::new();
    assert!(!register_if_clean(&mut registry, true));
    assert!(registry.is_empty());
}
