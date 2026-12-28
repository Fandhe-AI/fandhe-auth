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

/// 署名の鍵の `kid`。模擬の提供元は、今公開している鍵の `kid` を応答の `published-kid` に毎回載せ、
/// この Plugin は鍵を保持しない。
pub const KEY_ID: &str = "key-1";

/// 受ける署名の方式（接続の許可リストの役）。
pub const ALGORITHM: &str = "ES256";

/// 受ける応答の本文の上限（バイト）。この見本の設定で、要件の値ではない。
pub const MAX_RESPONSE_BYTES: usize = 8192;

/// 応答に現れてよい名前。ほかがあれば、型違いや重複したキーとして拒否する。
const KNOWN: [&str; 15] = [
    "access_token",
    "alg",
    "kid",
    "published-kid",
    "signature",
    "iss",
    "aud",
    "azp",
    "nonce",
    "exp",
    "iat",
    "nbf",
    "sub",
    "email",
    "pad",
];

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
    pub authorization_endpoint: &'a str,
    pub redirect_uri: &'a str,
}

/// 中身を出さない（`SECR-23`）。
impl std::fmt::Debug for HostFlow<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostFlow(..)")
    }
}

/// `application/x-www-form-urlencoded` の値の形にする。
fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'-' | b'.' | b'_' | b'~' => char::from(b).to_string(),
            b if b.is_ascii_alphanumeric() => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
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
            "{}?response_type=code&scope=openid&client_id={}&redirect_uri={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256{prompt}",
            flow.authorization_endpoint,
            encoded(flow.client_id),
            encoded(flow.redirect_uri),
            encoded(flow.state.expose()),
            encoded(flow.nonce.expose()),
            encoded(flow.code_challenge.expose()),
        )))
    }

    /// コードを交換して応答を検証する。接続の取り違えは何も送らずに拒否する。
    ///
    /// `http` は 1 つだけなので、JWKS の取得の打ち切りは口の実装の側で分ける
    /// （[`OutboundHttp`] の義務 3）。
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
            "grant_type=authorization_code&redirect_uri={}&code={}&code_verifier={}&client_id={}",
            encoded(flow.redirect_uri),
            encoded(flow.code.expose()),
            encoded(flow.code_verifier.expose()),
            encoded(flow.client_id)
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
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(PluginError::InvalidResponse);
        }
        let known = |line: &str| {
            line.split_once(": ")
                .is_some_and(|(n, _)| KNOWN.contains(&n))
        };
        if !body.lines().all(known) {
            return Err(PluginError::InvalidResponse);
        }
        verify(flow, body)?;
        let subject = one(body, "sub")
            .filter(|s| !s.contains("\\u"))
            .ok_or(PluginError::InvalidResponse)?;
        let identity = ExternalIdentityKey::new(
            connection.clone(),
            AssertionIssuer::new(flow.issuer).map_err(|_| PluginError::InvalidResponse)?,
            ExternalSubject::new(subject).map_err(|_| PluginError::InvalidResponse)?,
        );
        Ok((identity, AuthEvidence::new(EvidenceKind::Oidc)))
    }
}

fn verify(flow: &HostFlow<'_>, body: &str) -> Result<(), PluginError> {
    // 方式は接続の許可で固定し、応答の `alg` から選ばない（`none`・許可外・鍵の種別の取り違えを拒む）。
    if one(body, "alg") != Some(ALGORITHM) {
        return Err(PluginError::Signature);
    }
    // 未知の `kid` と別の接続の鍵は、別の鍵へ倒さず拒否する（`PLG-8`）。
    // 本番は鍵を接続の `jwks_uri` から取る。応答の中の値を信頼しない（`PLG-8`）。
    let published = one(body, "published-kid");
    if published.is_none() || one(body, "kid") != published {
        return Err(PluginError::Signature);
    }
    // 改竄は署名の検証で拒む（目印の確認）。
    if one(body, "signature") != Some("valid") {
        return Err(PluginError::Signature);
    }
    if one(body, "iss") != Some(flow.issuer) {
        return Err(PluginError::Issuer);
    }
    if one(body, "nonce") != Some(flow.nonce.expose()) {
        return Err(PluginError::Nonce);
    }
    // `aud` は `, ` で区切った 1 行で受ける。同じ名前の行が 2 つあれば重複したキーとして拒否する。
    let client = flow.client_id;
    let audiences = one(body, "aud").ok_or(PluginError::Claim)?;
    let several = audiences.split(", ").count() > 1;
    if !audiences.split(", ").any(|a| a == client)
        || (several && one(body, "azp") != Some(client))
        || (all(body, "azp").count() > 1)
    {
        return Err(PluginError::Claim);
    }
    let time = |name| one(body, name).and_then(|v| v.parse::<i64>().ok());
    if all(body, "nbf").next().is_some() && time("nbf").is_none_or(|nbf| nbf > flow.now_ms) {
        return Err(PluginError::Claim);
    }
    match (time("exp"), time("iat")) {
        (Some(exp), Some(iat)) if flow.now_ms < exp && iat <= flow.now_ms => Ok(()),
        _ => Err(PluginError::Claim),
    }
}
