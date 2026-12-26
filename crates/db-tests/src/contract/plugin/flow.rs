//! 1 回の流れの入力と、その結果の型。

use std::fmt;

use fandhe_auth_core::external_assertion::{AuthEvidence, ExternalIdentityKey};
use fandhe_auth_core::external_login::{
    ConnectionId, PluginId, ReauthRequirement, RegisteredConnection,
};
use fandhe_auth_core::secret_provider::ConnectionSecrets;
use fandhe_auth_secret::SecretString;

/// 試験の時刻（ミリ秒）。要件の値ではない。
pub(super) const NOW_MS: i64 = 1_800_000_000_000;

/// 当該の接続と流れの値。作るのはこの crate だけで、値は接続ごとに違う試験用の印。
///
/// `Debug` は固定の文字列（`SECR-11`・`SECR-23`）。
pub struct PluginFlow {
    pub(super) connection: RegisteredConnection,
    pub(super) secrets: ConnectionSecrets,
    pub(super) issuer: String,
    pub(super) client_id: String,
    pub(super) state: SecretString,
    pub(super) nonce: SecretString,
    pub(super) code_challenge: SecretString,
    pub(super) code_verifier: SecretString,
    pub(super) code: SecretString,
    pub(super) reauth: ReauthRequirement,
}

/// 接続 ID は空にならない形で組み立てる。
pub(super) fn connection_id(tag: &str) -> Result<ConnectionId, String> {
    ConnectionId::new(format!("conn-{tag}")).map_err(|_| "connection id rejected".to_string())
}

fn marker(kind: &str, tag: &str) -> SecretString {
    SecretString::new(format!("{kind}-marker-{tag}"))
}

impl PluginFlow {
    pub(super) fn new(tag: &str, plugin_id: &PluginId) -> Result<Self, String> {
        let connection_id = connection_id(tag)?;
        Ok(Self {
            connection: RegisteredConnection::new(connection_id.clone(), plugin_id.clone()),
            secrets: ConnectionSecrets::new(connection_id, marker("cs", tag)),
            issuer: format!("https://{tag}.idp.invalid"),
            client_id: format!("client-{tag}"),
            state: marker("st", tag),
            nonce: marker("nc", tag),
            code_challenge: marker("cc", tag),
            code_verifier: marker("cv", tag),
            code: marker("grant", tag),
            reauth: ReauthRequirement::NotRequired,
        })
    }

    /// 固定した接続。
    pub fn connection(&self) -> &RegisteredConnection {
        &self.connection
    }

    /// 接続の秘密。接続が違えば使わない。
    pub fn secrets(&self) -> &ConnectionSecrets {
        &self.secrets
    }

    /// 接続に登録した issuer（OAuth は名前空間）。結果の issuer はこの値にする。
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// 接続に登録した client_id。
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// 流れの `state`。
    pub fn state(&self) -> &SecretString {
        &self.state
    }

    /// 流れの `nonce`。
    pub fn nonce(&self) -> &SecretString {
        &self.nonce
    }

    /// 認可要求に載せる `code_challenge`（方式は S256）。
    pub fn code_challenge(&self) -> &SecretString {
        &self.code_challenge
    }

    /// コード交換に載せる `code_verifier`。
    pub fn code_verifier(&self) -> &SecretString {
        &self.code_verifier
    }

    /// コールバックで受けた認可コード。
    pub fn code(&self) -> &SecretString {
        &self.code
    }

    /// 現在時刻（ミリ秒）。
    pub fn now_ms(&self) -> i64 {
        NOW_MS
    }

    /// 再認証の要求。
    pub fn reauth(&self) -> ReauthRequirement {
        self.reauth
    }
}

impl fmt::Debug for PluginFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PluginFlow(<redacted>)")
    }
}

/// Plugin の完了の結果。検証済みの `ExternalAssertion` ではない（`PLG-11`）。
#[derive(Debug, Clone)]
pub struct PluginOutcome {
    identity: ExternalIdentityKey,
    evidence: AuthEvidence,
}

impl PluginOutcome {
    /// 外部 Identity の組と認証根拠から作る。
    #[must_use]
    pub fn new(identity: ExternalIdentityKey, evidence: AuthEvidence) -> Self {
        Self { identity, evidence }
    }

    /// 外部 Identity の組。
    pub fn identity(&self) -> &ExternalIdentityKey {
        &self.identity
    }

    /// 認証根拠。
    pub fn evidence(&self) -> &AuthEvidence {
        &self.evidence
    }
}
