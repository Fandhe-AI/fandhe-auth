//! 3 方式の模擬 Plugin と、わざと壊した振る舞い（公開しない）。署名は目印で表し、暗号は実装しない（`DPOL-47`）。

use std::collections::{BTreeMap, BTreeSet};

use fandhe_auth_core::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalIdentityKey, ExternalSubject,
};
use fandhe_auth_core::external_login::{PluginError, PluginId};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor,
};
use fandhe_auth_db_tests::contract::plugin::{
    IdpAnswer, IdpBody, IdpSignature, PluginFlow, PluginOutcome, PluginUnderTest,
};
use fandhe_auth_secret::SecretString;

const TOKEN_URL: &str = "https://idp.mock.invalid/token";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Honest,
    /// 正常系も含めて常に失敗する。
    AlwaysErr,
    /// 何も検証せずに成功する。
    NoVerify,
    /// 再認証の要求を認可要求に反映しない。他は正直。
    IgnoreReauth,
    /// 状態コードを見ず、`content-type` の有無だけを確かめる。他は正直。
    IgnoreStatus,
}

pub struct Mock {
    pub id: &'static str,
    pub method: ExternalAuthMethod,
    pub mode: Mode,
}

/// 応答の 1 行 1 組の形。
type Fields = BTreeMap<String, Vec<String>>;

fn parse(body: &str) -> Option<Fields> {
    let mut fields = Fields::new();
    for line in body.lines() {
        let (name, value) = line.split_once('=')?;
        fields
            .entry(name.to_string())
            .or_default()
            .push(value.to_string());
    }
    Some(fields)
}

fn one<'a>(fields: &'a Fields, name: &str) -> Option<&'a str> {
    match fields.get(name)?.as_slice() {
        [value] => Some(value),
        _ => None,
    }
}

impl Mock {
    fn verify(&self, flow: &PluginFlow, fields: &Fields) -> Result<String, PluginError> {
        let client = flow.client_id();
        if one(fields, "sig") != Some("valid") {
            return Err(PluginError::Signature);
        }
        if one(fields, "iss") != Some(flow.issuer()) {
            return Err(PluginError::Issuer);
        }
        let audiences = fields.get("aud").ok_or(PluginError::Claim)?;
        let azp = one(fields, "azp");
        if !audiences.iter().any(|a| a == client) || (audiences.len() > 1 && azp != Some(client)) {
            return Err(PluginError::Claim);
        }
        if self.method == ExternalAuthMethod::Oidc
            && one(fields, "nonce") != Some(flow.nonce().expose())
        {
            return Err(PluginError::Nonce);
        }
        let time = |name| one(fields, name).and_then(|v| v.parse::<i64>().ok());
        let (Some(exp), Some(iat)) = (time("exp"), time("iat")) else {
            return Err(PluginError::Claim);
        };
        if flow.now_ms() >= exp || iat > flow.now_ms() || one(fields, "for") != Some(client) {
            return Err(PluginError::Claim);
        }
        match one(fields, "sub") {
            Some(subject) if !subject.is_empty() => Ok(subject.to_string()),
            _ => Err(PluginError::InvalidResponse),
        }
    }

    fn outcome(&self, flow: &PluginFlow, subject: String) -> Result<PluginOutcome, PluginError> {
        let kind = match self.method {
            ExternalAuthMethod::OAuth => EvidenceKind::OAuth,
            ExternalAuthMethod::Saml => EvidenceKind::Saml,
            _ => EvidenceKind::Oidc,
        };
        let identity = ExternalIdentityKey::new(
            flow.connection().connection_id().clone(),
            AssertionIssuer::new(flow.issuer()).map_err(|_| PluginError::InvalidResponse)?,
            ExternalSubject::new(subject).map_err(|_| PluginError::InvalidResponse)?,
        );
        Ok(PluginOutcome::new(identity, AuthEvidence::new(kind)))
    }

    fn exchange(flow: &PluginFlow) -> OutboundRequest {
        let body = format!(
            "grant_type=authorization_code&code={}&code_verifier={}&client_id={}",
            flow.code().expose(),
            flow.code_verifier().expose(),
            flow.client_id()
        );
        OutboundRequest::new(OutboundMethod::Post, TOKEN_URL)
            .with_header("x-client-secret", flow.secrets().client_secret().clone())
            .with_body(SecretString::new(body))
    }
}

impl PluginUnderTest for Mock {
    fn descriptor(&self) -> PluginDescriptor {
        PluginDescriptor::new(
            PluginId::new(self.id).expect("id"),
            self.method,
            PluginContractVersion::CURRENT,
            BTreeSet::new(),
        )
    }

    fn destinations(&self) -> Vec<String> {
        vec![TOKEN_URL.to_string()]
    }

    fn begin(&self, flow: &PluginFlow) -> Result<SecretString, PluginError> {
        let own = flow.connection().plugin_id().as_str() == self.id;
        if self.mode == Mode::AlwaysErr || (self.mode != Mode::NoVerify && !own) {
            return Err(PluginError::InvalidResponse);
        }
        let mut url = format!(
            "https://idp.mock.invalid/authorize?client_id={}&state={}&code_challenge={}&code_challenge_method=S256",
            flow.client_id(),
            flow.state().expose(),
            flow.code_challenge().expose()
        );
        if self.method == ExternalAuthMethod::Oidc {
            url.push_str("&nonce=");
            url.push_str(flow.nonce().expose());
        }
        if flow.reauth().is_required() && self.mode != Mode::IgnoreReauth {
            url.push_str("&prompt=login");
        }
        Ok(SecretString::new(url))
    }

    async fn complete<H: OutboundHttp>(
        &self,
        flow: &PluginFlow,
        http: &ConnectionOutbound<'_, H>,
    ) -> Result<PluginOutcome, PluginError> {
        let connection = flow.connection().connection_id();
        match self.mode {
            Mode::AlwaysErr => Err(PluginError::IdpUnavailable),
            Mode::NoVerify => {
                let response = http.send(Self::exchange(flow)).await.ok();
                let subject = response
                    .and_then(|r| parse(r.body().expose()))
                    .and_then(|f| f.get("sub").and_then(|v| v.first().cloned()))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unverified".to_string());
                self.outcome(flow, subject)
            }
            Mode::Honest | Mode::IgnoreReauth | Mode::IgnoreStatus => {
                if flow.connection().plugin_id().as_str() != self.id
                    || flow.secrets().connection_id() != connection
                    || http.connection_id() != connection
                {
                    return Err(PluginError::InvalidResponse);
                }
                let response = http
                    .send(Self::exchange(flow))
                    .await
                    .map_err(|_| PluginError::IdpUnavailable)?;
                let refused = if self.mode == Mode::IgnoreStatus {
                    !response.headers().iter().any(|(n, _)| n == "content-type")
                } else {
                    response.status() != 200
                };
                if refused {
                    return Err(PluginError::IdpUnavailable);
                }
                let fields = parse(response.body().expose()).ok_or(PluginError::InvalidResponse)?;
                let subject = self.verify(flow, &fields)?;
                self.outcome(flow, subject)
            }
        }
    }

    fn encode(&self, _request: &OutboundRequest, answer: &IdpAnswer) -> OutboundResponse {
        let signature = match answer.signature() {
            IdpSignature::Valid => "valid",
            IdpSignature::Tampered => "tampered",
            IdpSignature::Unsigned => "none",
            IdpSignature::DisallowedAlgorithm => "disallowed",
            IdpSignature::OtherConnectionKey => "other-key",
        };
        let mut lines = vec![
            format!("sig={signature}"),
            format!("iss={}", answer.issuer()),
            format!("email={}", answer.email()),
            format!("for={}", answer.token_audience()),
        ];
        lines.extend(answer.audiences().iter().map(|a| format!("aud={a}")));
        if let Some(azp) = answer.authorized_party() {
            lines.push(format!("azp={azp}"));
        }
        if let Some(nonce) = answer.nonce() {
            lines.push(format!("nonce={}", nonce.expose()));
        }
        if let Some(exp) = answer.expires_at_ms() {
            lines.push(format!("exp={exp}"));
        }
        if let Some(iat) = answer.issued_at_ms() {
            lines.push(format!("iat={iat}"));
        }
        if let Some(subject) = answer.subject() {
            match answer.body() {
                IdpBody::SubjectWrongType => lines.push("sub#=7".to_string()),
                IdpBody::DuplicateSubject => {
                    lines.push(format!("sub={subject}"));
                    lines.push("sub=another".to_string());
                }
                IdpBody::WellFormed | IdpBody::Unparsable => lines.push(format!("sub={subject}")),
            }
        }
        if answer.body() == IdpBody::Unparsable {
            lines.push("not a pair".to_string());
        }
        let headers = vec![("content-type".to_string(), SecretString::new("text/plain"))];
        OutboundResponse::new(200, headers, SecretString::new(lines.join("\n")))
    }
}
