//! 模擬の外部ログイン Plugin（`LIB-4`〜`LIB-6`・`PLG-23`）。実 Plugin に依存せず本体を試験で動かすための代役。
//!
//! 開始と完了の trait は形が未決のため、固有メソッドだけを持つ。検証はせず、完了の結果は呼ぶ側が注入する。
//! 成功は本体の認証の成功ではなく、検証済みの印（`ExternalAssertion`）も作らない。
//! 引数は当該の接続のものに限り、ストレージや秘密の保管全体は受けない（`PLG-20`・`PLG-22`）。接続ごとの状態は持たない（`PLG-21`）。
//! 試験専用で、名前と形は仮称〔提案〕（人の確認待ち）。〔モック〕の合格を確定に数えない（`ACPT-7`）。

use std::collections::BTreeSet;
use std::fmt;

use fandhe_auth_core::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalIdentityKey, ExternalSubject,
};
use fandhe_auth_core::external_login::{
    PluginError, PluginId, ReauthRequirement, RegisteredConnection,
};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundError, OutboundHttp, OutboundMethod, OutboundRequest,
};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, SubjectSource,
};
use fandhe_auth_core::secret_provider::ConnectionSecrets;

/// 模擬が扱う方式。登録できない方式は表せない。
#[derive(Debug, Clone, Copy)]
enum MockMethod {
    Oidc,
    OAuth,
}

/// 模擬 Plugin。`Debug` は固定の文字列で、issuer・subject を出さない（`IDLK-18`・`SECR-23`）。
pub struct MockPlugin {
    plugin_id: PluginId,
    method: MockMethod,
    issuer: AssertionIssuer,
    subject: ExternalSubject,
    outcome: Result<(), PluginError>,
}

impl MockPlugin {
    /// 完了時に POST する宛先。接続の許可リストに載っていなければ送れない。
    pub const TOKEN_URL: &'static str = "https://idp.example/token";

    const AUTHORIZATION_URL: &'static str = "https://idp.example/authorize";

    /// OIDC 型の模擬を作る。`outcome` は完了の通信が通った後に返す結果。
    #[must_use]
    pub fn oidc(
        plugin_id: PluginId,
        issuer: AssertionIssuer,
        subject: ExternalSubject,
        outcome: Result<(), PluginError>,
    ) -> Self {
        Self {
            plugin_id,
            method: MockMethod::Oidc,
            issuer,
            subject,
            outcome,
        }
    }

    /// OAuth 型の模擬を作る。引数は [`Self::oidc`] と同じ。
    #[must_use]
    pub fn oauth(
        plugin_id: PluginId,
        issuer: AssertionIssuer,
        subject: ExternalSubject,
        outcome: Result<(), PluginError>,
    ) -> Self {
        Self {
            plugin_id,
            method: MockMethod::OAuth,
            issuer,
            subject,
            outcome,
        }
    }

    /// Plugin の識別子。
    #[must_use]
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    /// 登録簿へ渡す記述子。能力は宣言しない。
    #[must_use]
    pub fn descriptor(&self) -> PluginDescriptor {
        let (method, source) = match self.method {
            MockMethod::Oidc => (ExternalAuthMethod::Oidc, SubjectSource::OidcSub),
            MockMethod::OAuth => (ExternalAuthMethod::OAuth, SubjectSource::OauthStableId),
        };
        PluginDescriptor::new_with_subject_source(
            self.plugin_id.clone(),
            method,
            PluginContractVersion::CURRENT,
            BTreeSet::new(),
            source,
        )
    }

    /// 模擬の認可 URL を返す。再認証が要るときだけ固定の印が付く（`PLG-39`）。
    /// `state`・`nonce`・PKCE は扱わない。
    ///
    /// # Errors
    /// 接続がこの Plugin のものでなければ [`PluginError::IdpUnavailable`]。
    pub fn begin(
        &self,
        conn: &RegisteredConnection,
        reauth: ReauthRequirement,
    ) -> Result<String, PluginError> {
        if conn.plugin_id() != &self.plugin_id {
            return Err(PluginError::IdpUnavailable);
        }
        let mut url = String::from(Self::AUTHORIZATION_URL);
        if reauth.is_required() {
            url.push_str("?mock_reauth=required");
        }
        Ok(url)
    }

    /// [`Self::TOKEN_URL`] へ POST を 1 回送り、状態が 200 なら注入した結果を返す。
    ///
    /// - 前提: `secrets` と `http` は `conn` の接続のもの。
    /// - エラー: 接続・秘密・通信の口の取り違えは送らず [`PluginError::IdpUnavailable`]。
    ///   通信の失敗と 5xx は `IdpUnavailable`、受けられない応答は `InvalidResponse`。
    pub async fn complete<H: OutboundHttp + ?Sized>(
        &self,
        conn: &RegisteredConnection,
        secrets: &ConnectionSecrets,
        http: &ConnectionOutbound<'_, H>,
    ) -> Result<MockCompletion, PluginError> {
        let connection_id = conn.connection_id();
        if conn.plugin_id() != &self.plugin_id
            || secrets.connection_id() != connection_id
            || http.connection_id() != connection_id
        {
            return Err(PluginError::IdpUnavailable);
        }
        let request = OutboundRequest::new(OutboundMethod::Post, Self::TOKEN_URL)
            .with_header("x-client-secret", secrets.client_secret().clone());
        let response = http.send(request).await.map_err(|error| match error {
            OutboundError::InvalidResponse | OutboundError::Redirected => {
                PluginError::InvalidResponse
            }
            // `non_exhaustive`。未知の種別も必ず誤りにする。
            _ => PluginError::IdpUnavailable,
        })?;
        match response.status() {
            200 => {}
            500..=599 => return Err(PluginError::IdpUnavailable),
            _ => return Err(PluginError::InvalidResponse),
        }
        self.outcome?;
        let kind = match self.method {
            MockMethod::Oidc => EvidenceKind::Oidc,
            MockMethod::OAuth => EvidenceKind::OAuth,
        };
        Ok(MockCompletion {
            identity_key: ExternalIdentityKey::new(
                connection_id.clone(),
                self.issuer.clone(),
                self.subject.clone(),
            ),
            evidence: AuthEvidence::new(kind),
        })
    }
}

impl fmt::Debug for MockPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MockPlugin(<redacted>)")
    }
}

/// 模擬の完了の結果。検証済みの `ExternalAssertion` ではなく、本体は受け入れない（`PLG-11`）。
// TODO(TASK-743): 検証済みの印を受け取れるようになったら `ExternalAssertion` に置き換える。
pub struct MockCompletion {
    identity_key: ExternalIdentityKey,
    evidence: AuthEvidence,
}

impl MockCompletion {
    /// 引数の接続 ID と、模擬に設定した issuer・subject の組。
    #[must_use]
    pub fn identity_key(&self) -> &ExternalIdentityKey {
        &self.identity_key
    }

    /// 方式の認証根拠。
    #[must_use]
    pub fn evidence(&self) -> &AuthEvidence {
        &self.evidence
    }
}

impl fmt::Debug for MockCompletion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MockCompletion(<redacted>)")
    }
}
