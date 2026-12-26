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
use fandhe_auth_db_tests::contract::plugin::{
    IdpAnswer, IdpBody, IdpSignature, PluginFlow, PluginOutcome, PluginUnderTest,
};
use fandhe_auth_db_tests::suite;
use fandhe_auth_secret::SecretString;
use fandhe_auth_third_party_host::plugin::{HostFlow, HostPlugin, TOKEN_URL};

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
    }
}

impl PluginUnderTest for UnderTest {
    fn descriptor(&self) -> PluginDescriptor {
        self.plugin.descriptor()
    }

    fn destinations(&self) -> Vec<String> {
        vec![TOKEN_URL.to_string()]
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
        let signature = match answer.signature() {
            IdpSignature::Valid => "valid",
            IdpSignature::Tampered
            | IdpSignature::Unsigned
            | IdpSignature::DisallowedAlgorithm
            | IdpSignature::OtherConnectionKey => "invalid",
        };
        let mut lines = vec![
            format!("signature: {signature}"),
            format!("iss: {}", answer.issuer()),
        ];
        lines.extend(answer.audiences().iter().map(|a| format!("aud: {a}")));
        lines.extend(answer.authorized_party().map(|a| format!("azp: {a}")));
        lines.extend(answer.nonce().map(|n| format!("nonce: {}", n.expose())));
        lines.extend(answer.expires_at_ms().map(|t| format!("exp: {t}")));
        lines.extend(answer.issued_at_ms().map(|t| format!("iat: {t}")));
        if let Some(subject) = answer.subject() {
            match answer.body() {
                IdpBody::SubjectWrongType => lines.push("sub-number: 7".to_string()),
                IdpBody::DuplicateSubject => {
                    lines.push(format!("sub: {subject}"));
                    lines.push("sub: another".to_string());
                }
                IdpBody::WellFormed | IdpBody::Unparsable => {
                    lines.push(format!("sub: {subject}"));
                }
            }
        }
        if answer.body() == IdpBody::Unparsable {
            lines.push("not-a-pair".to_string());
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
