//! 第三者が書いた OIDC 型の Plugin に見立てた実装（仮称）。本体の公開 API だけを使う。
//!
//! 本番の Plugin の trait は未決なので固有メソッドだけを持つ。署名は目印の確認で、暗号は実装しない（`DPOL-47`）。

use std::collections::BTreeSet;

use fandhe_auth_core::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalIdentityKey, ExternalSubject,
};
use fandhe_auth_core::external_login::{
    PluginError, PluginId, ReauthRequirement, RegisteredConnection,
};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundHttp, OutboundMethod, OutboundRequest,
};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor,
};
use fandhe_auth_core::secret_provider::ConnectionSecrets;
use fandhe_auth_secret::SecretString;

/// トークンの宛先。
pub const TOKEN_URL: &str = "https://idp.third-party.invalid/token";

/// この Plugin が受ける当該の接続と流れの値（`PLG-20`）。
pub struct HostFlow<'a> {
    pub connection: &'a RegisteredConnection,
    pub secrets: &'a ConnectionSecrets,
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub state: &'a SecretString,
    pub nonce: &'a SecretString,
    pub code_challenge: &'a SecretString,
    pub code_verifier: &'a SecretString,
    pub code: &'a SecretString,
    pub now_ms: i64,
    pub reauth: ReauthRequirement,
}

/// 中身を出さない（`SECR-23`）。
impl std::fmt::Debug for HostFlow<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostFlow(..)")
    }
}

/// OIDC 型の Plugin。状態を持たない。
#[derive(Debug, Clone)]
pub struct HostPlugin {
    id: PluginId,
}

/// 応答の `name: value` の行のうち、`name` がちょうど 1 件のときの値。
fn one<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let mut found = all(body, name);
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn all<'a>(body: &'a str, name: &str) -> impl Iterator<Item = &'a str> {
    body.lines()
        .filter_map(|line| line.split_once(": "))
        .filter(move |(key, _)| *key == name)
        .map(|(_, value)| value)
}

impl HostPlugin {
    #[must_use]
    pub fn new(id: PluginId) -> Self {
        Self { id }
    }

    #[must_use]
    pub fn descriptor(&self) -> PluginDescriptor {
        PluginDescriptor::new(
            self.id.clone(),
            ExternalAuthMethod::Oidc,
            PluginContractVersion::CURRENT,
            BTreeSet::new(),
        )
    }

    /// 認可要求の URL。
    ///
    /// # Errors
    /// 接続がこの Plugin のものでないとき。
    pub fn begin(&self, flow: &HostFlow<'_>) -> Result<SecretString, PluginError> {
        if flow.connection.plugin_id() != &self.id {
            return Err(PluginError::InvalidResponse);
        }
        let prompt = if flow.reauth.is_required() {
            "&prompt=login"
        } else {
            ""
        };
        Ok(SecretString::new(format!(
            "https://idp.third-party.invalid/authorize?client_id={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256{prompt}",
            flow.client_id,
            flow.state.expose(),
            flow.nonce.expose(),
            flow.code_challenge.expose(),
        )))
    }

    /// コードを交換して応答を検証する。接続の取り違えは何も送らずに拒否する。
    ///
    /// # Errors
    /// 通信か検証に失敗したとき。
    pub async fn complete<H: OutboundHttp>(
        &self,
        flow: &HostFlow<'_>,
        http: &ConnectionOutbound<'_, H>,
    ) -> Result<(ExternalIdentityKey, AuthEvidence), PluginError> {
        let connection = flow.connection.connection_id();
        if flow.connection.plugin_id() != &self.id
            || flow.secrets.connection_id() != connection
            || http.connection_id() != connection
        {
            return Err(PluginError::InvalidResponse);
        }
        let form = format!(
            "grant_type=authorization_code&code={}&code_verifier={}&client_id={}",
            flow.code.expose(),
            flow.code_verifier.expose(),
            flow.client_id
        );
        let request = OutboundRequest::new(OutboundMethod::Post, TOKEN_URL)
            .with_header("x-client-secret", flow.secrets.client_secret().clone())
            .with_body(SecretString::new(form));
        let response = http
            .send(request)
            .await
            .map_err(|_| PluginError::IdpUnavailable)?;
        if response.status() != 200 {
            return Err(PluginError::IdpUnavailable);
        }
        let body = response.body().expose();
        if body.lines().any(|line| !line.contains(": ")) {
            return Err(PluginError::InvalidResponse);
        }
        verify(flow, body)?;
        let subject = one(body, "sub").ok_or(PluginError::InvalidResponse)?;
        let identity = ExternalIdentityKey::new(
            connection.clone(),
            AssertionIssuer::new(flow.issuer).map_err(|_| PluginError::InvalidResponse)?,
            ExternalSubject::new(subject).map_err(|_| PluginError::InvalidResponse)?,
        );
        Ok((identity, AuthEvidence::new(EvidenceKind::Oidc)))
    }
}

fn verify(flow: &HostFlow<'_>, body: &str) -> Result<(), PluginError> {
    if one(body, "signature") != Some("valid") {
        return Err(PluginError::Signature);
    }
    if one(body, "iss") != Some(flow.issuer) {
        return Err(PluginError::Issuer);
    }
    if one(body, "nonce") != Some(flow.nonce.expose()) {
        return Err(PluginError::Nonce);
    }
    let client = flow.client_id;
    let several = all(body, "aud").count() > 1;
    if !all(body, "aud").any(|a| a == client) || (several && one(body, "azp") != Some(client)) {
        return Err(PluginError::Claim);
    }
    let time = |name| one(body, name).and_then(|v| v.parse::<i64>().ok());
    match (time("exp"), time("iat")) {
        (Some(exp), Some(iat)) if flow.now_ms < exp && iat <= flow.now_ms => Ok(()),
        _ => Err(PluginError::Claim),
    }
}
