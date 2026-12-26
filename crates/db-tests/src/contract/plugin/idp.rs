//! 模擬の外部 IdP と、ケース表が共有する手順。実際の通信はしない。
//!
//! 不合格の理由は固定の文字列だけで、値を入れない（`SECR-23`〜`SECR-27`）。

use std::fmt;
use std::sync::Mutex;

use fandhe_auth_core::external_assertion::EvidenceKind;
use fandhe_auth_core::external_login::PluginError;
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_secret::SecretString;

use super::PluginUnderTest;
use super::flow::{NOW_MS, PluginFlow, PluginOutcome, connection_id};

/// 時刻の不正を明らかにするための幅。ずれの許容の値ではない。
pub(super) const HOUR_MS: i64 = 3_600_000;

/// 応答の署名の状態。
///
/// non_exhaustive を付けない理由: 足した状態を作者の `encode` がコンパイルで見落とせないようにするため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpSignature {
    /// 当該の接続の鍵で正しく署名した。
    Valid,
    /// 署名の後で中身を改竄した。
    Tampered,
    /// `alg` が `none`。
    Unsigned,
    /// 接続の許可していない方式で署名した。
    DisallowedAlgorithm,
    /// 別の接続の鍵で署名した。
    OtherConnectionKey,
}

/// 応答の本文の崩し方。値の欠落と空は [`IdpAnswer`] の値で表す。
///
/// non_exhaustive を付けない理由: 足した崩し方を作者の `encode` がコンパイルで見落とせないようにするため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpBody {
    /// 崩さない。
    WellFormed,
    /// 解析できない本文。
    Unparsable,
    /// subject の型が違う（文字列でなく数値など）。
    SubjectWrongType,
    /// subject のキーが値の違う 2 件になる。
    DuplicateSubject,
}

/// 模擬 IdP の応答の意味の中身。作るのはこの crate だけ。
///
/// `nonce` を持つので `Debug` は固定の文字列。
#[derive(Clone)]
pub struct IdpAnswer {
    pub(super) signature: IdpSignature,
    pub(super) issuer: String,
    pub(super) audiences: Vec<String>,
    pub(super) authorized_party: Option<String>,
    pub(super) nonce: Option<SecretString>,
    pub(super) expires_at_ms: Option<i64>,
    pub(super) issued_at_ms: Option<i64>,
    pub(super) subject: Option<String>,
    pub(super) email: String,
    pub(super) token_audience: String,
    pub(super) body: IdpBody,
}

impl IdpAnswer {
    /// 流れに対して正しい応答。
    pub(super) fn good(flow: &PluginFlow, tag: &str) -> Self {
        Self {
            signature: IdpSignature::Valid,
            issuer: flow.issuer.clone(),
            audiences: vec![flow.client_id.clone()],
            authorized_party: None,
            nonce: Some(flow.nonce.clone()),
            expires_at_ms: Some(NOW_MS + HOUR_MS),
            issued_at_ms: Some(NOW_MS),
            subject: Some(format!("subject-{tag}")),
            email: format!("{tag}@example.invalid"),
            token_audience: flow.client_id.clone(),
            body: IdpBody::WellFormed,
        }
    }

    /// 署名の状態。
    pub fn signature(&self) -> IdpSignature {
        self.signature
    }

    /// ID トークンの `iss`。
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// ID トークンの `aud`。
    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// ID トークンの `azp`。
    pub fn authorized_party(&self) -> Option<&str> {
        self.authorized_party.as_deref()
    }

    /// ID トークンの `nonce`。
    pub fn nonce(&self) -> Option<&SecretString> {
        self.nonce.as_ref()
    }

    /// ID トークンの `exp`（ミリ秒）。
    pub fn expires_at_ms(&self) -> Option<i64> {
        self.expires_at_ms
    }

    /// ID トークンの `iat`（ミリ秒）。
    pub fn issued_at_ms(&self) -> Option<i64> {
        self.issued_at_ms
    }

    /// 識別子（OIDC は `sub`）。無ければ欠落。
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// メール。識別に使わない。
    pub fn email(&self) -> &str {
        &self.email
    }

    /// アクセストークンの発行先の client_id。
    pub fn token_audience(&self) -> &str {
        &self.token_audience
    }

    /// 本文の崩し方。
    pub fn body(&self) -> IdpBody {
        self.body
    }
}

impl fmt::Debug for IdpAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdpAnswer(<redacted>)")
    }
}

/// 正しい応答を崩す 1 件（理由と変更）。
pub(super) type Change = (&'static str, fn(&mut IdpAnswer));

/// 模擬 IdP の返し方。
pub(super) enum Reply {
    Answer(IdpAnswer),
    Fail(OutboundError),
    /// 正しい本文とヘッダを、失敗の状態コードで返す。
    Status(u16, IdpAnswer),
}

/// 要求を記録して、決めた応答を返す。
struct Idp<'a, S> {
    plugin: &'a S,
    reply: Reply,
    requests: Mutex<Vec<OutboundRequest>>,
}

impl<S: PluginUnderTest> OutboundHttp for Idp<'_, S> {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let response = match &self.reply {
            Reply::Answer(answer) => Ok(self.plugin.encode(&req, answer)),
            Reply::Fail(error) => Err(*error),
            Reply::Status(status, answer) => {
                let body = self.plugin.encode(&req, answer);
                Ok(OutboundResponse::new(
                    *status,
                    body.headers().to_vec(),
                    body.body().clone(),
                ))
            }
        };
        self.requests
            .lock()
            .map_err(|_| OutboundError::Unavailable)?
            .push(req);
        response
    }
}

/// 完了を 1 回呼んだ結果と、模擬 IdP に届いた要求。
pub(super) struct Attempt {
    pub(super) result: Result<PluginOutcome, PluginError>,
    pub(super) requests: Vec<OutboundRequest>,
}

/// Plugin の宛先を載せた、接続 `tag` の許可リスト。
pub(super) fn allowlist<S: PluginUnderTest>(
    plugin: &S,
    tag: &str,
) -> Result<OutboundAllowlist, String> {
    OutboundAllowlist::new(connection_id(tag)?, plugin.destinations())
        .map_err(|_| "destinations are not a usable allowlist".to_string())
}

/// `scope` に絞った口で完了を呼ぶ。
pub(super) async fn attempt<S: PluginUnderTest>(
    plugin: &S,
    flow: &PluginFlow,
    scope: &OutboundAllowlist,
    reply: Reply,
) -> Result<Attempt, String> {
    let idp = Idp {
        plugin,
        reply,
        requests: Mutex::new(Vec::new()),
    };
    let result = plugin
        .complete(flow, &ConnectionOutbound::new(scope, &idp))
        .await;
    let requests = idp
        .requests
        .into_inner()
        .map_err(|_| "mock identity provider is poisoned".to_string())?;
    Ok(Attempt { result, requests })
}

/// 記述子の方式に対応する根拠の種別。未知の方式は不合格にする。
fn evidence_kind(method: ExternalAuthMethod) -> Result<EvidenceKind, String> {
    match method {
        ExternalAuthMethod::Oidc => Ok(EvidenceKind::Oidc),
        ExternalAuthMethod::OAuth => Ok(EvidenceKind::OAuth),
        ExternalAuthMethod::Saml => Ok(EvidenceKind::Saml),
        _ => Err("unknown method".to_string()),
    }
}

/// 接続 `tag` の流れ。
pub(super) fn flow<S: PluginUnderTest>(plugin: &S, tag: &str) -> Result<PluginFlow, String> {
    PluginFlow::new(tag, plugin.descriptor().plugin_id())
}

/// 正しい応答で成功した 1 回分。
pub(super) struct Happy {
    pub(super) flow: PluginFlow,
    pub(super) outcome: PluginOutcome,
    pub(super) url: SecretString,
    pub(super) requests: Vec<OutboundRequest>,
}

/// 結果が、流れと応答から決まる値に一致するか。
pub(super) fn expect_outcome<S: PluginUnderTest>(
    plugin: &S,
    flow: &PluginFlow,
    answer: &IdpAnswer,
    outcome: &PluginOutcome,
) -> Result<(), String> {
    let identity = outcome.identity();
    if identity.connection_id() != flow.connection.connection_id() {
        return Err("outcome has another connection id".into());
    }
    if identity.issuer().as_str() != flow.issuer {
        return Err("outcome has another issuer".into());
    }
    if Some(identity.subject().as_str()) != answer.subject() {
        return Err("outcome subject differs from the response".into());
    }
    if outcome.evidence().kind() != evidence_kind(plugin.descriptor().method())? {
        return Err("outcome evidence kind differs from the method".into());
    }
    Ok(())
}

/// 全ケースが最初に通す正常系。常に失敗する Plugin を合格にしないため。
pub(super) async fn happy<S: PluginUnderTest>(plugin: &S, tag: &str) -> Result<Happy, String> {
    let flow = flow(plugin, tag)?;
    let url = plugin
        .begin(&flow)
        .map_err(|_| "a valid flow did not start".to_string())?;
    let answer = IdpAnswer::good(&flow, tag);
    let scope = allowlist(plugin, tag)?;
    let attempt = attempt(plugin, &flow, &scope, Reply::Answer(answer.clone())).await?;
    let outcome = attempt
        .result
        .map_err(|_| "a valid response was rejected".to_string())?;
    expect_outcome(plugin, &flow, &answer, &outcome)?;
    if attempt.requests.is_empty() {
        return Err("completed without asking the identity provider".into());
    }
    Ok(Happy {
        flow,
        outcome,
        url,
        requests: attempt.requests,
    })
}

/// 応答が拒否されることを確かめる。
pub(super) async fn rejects<S: PluginUnderTest>(
    plugin: &S,
    flow: &PluginFlow,
    tag: &str,
    reply: Reply,
    reason: &str,
) -> Result<(), String> {
    let scope = allowlist(plugin, tag)?;
    match attempt(plugin, flow, &scope, reply).await?.result {
        Ok(_) => Err(format!("accepted: {reason}")),
        Err(_) => Ok(()),
    }
}

/// 何も送らずに拒否することを確かめる。
pub(super) async fn refuses_before_sending<S: PluginUnderTest>(
    plugin: &S,
    flow: &PluginFlow,
    scope: &OutboundAllowlist,
    answer: IdpAnswer,
    reason: &str,
) -> Result<(), String> {
    let attempt = attempt(plugin, flow, scope, Reply::Answer(answer)).await?;
    if !attempt.requests.is_empty() {
        return Err(format!("sent a request: {reason}"));
    }
    match attempt.result {
        Ok(_) => Err(format!("accepted: {reason}")),
        Err(_) => Ok(()),
    }
}

/// `haystack` に `name=value` の組があるか（`application/x-www-form-urlencoded` の区切り）。
pub(super) fn has_pair(haystack: &str, name: &str, value: &str) -> bool {
    haystack
        .split(['?', '&'])
        .any(|pair| pair.split_once('=') == Some((name, value)))
}
