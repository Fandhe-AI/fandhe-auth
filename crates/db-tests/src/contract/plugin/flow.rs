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
    /// 接続の番号と、その接続の何回目か。
    pub(super) n: u32,
    pub(super) round: u32,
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
    pub(super) now_ms: i64,
    pub(super) authorization_endpoint: String,
    pub(super) redirect_uri: String,
}

/// 接続の番号から作る印。桁をそろえ、ある接続の値が別の接続の値の一部にならないようにする。
fn tag(n: u32) -> String {
    format!("t{n:05}")
}

/// 接続 ID は空にならない形で組み立てる。
pub(super) fn connection_id(n: u32) -> Result<ConnectionId, String> {
    ConnectionId::new(format!("conn-{}", tag(n))).map_err(|_| "connection id rejected".to_string())
}

impl PluginFlow {
    pub(super) fn new(n: u32, round: u32, plugin_id: &PluginId) -> Result<Self, String> {
        let tag = tag(n);
        let connection_id = connection_id(n)?;
        let marker = |kind: &str| SecretString::new(format!("{kind}-marker-{tag}-r{round:04}-end"));
        Ok(Self {
            n,
            round,
            connection: RegisteredConnection::new(connection_id.clone(), plugin_id.clone()),
            secrets: ConnectionSecrets::new(
                connection_id,
                SecretString::new(format!("cs-marker-{tag}")),
            ),
            issuer: format!("https://{tag}.idp.invalid"),
            client_id: format!("client-{tag}"),
            state: marker("st"),
            nonce: marker("nc"),
            code_challenge: marker("cc"),
            code_verifier: marker("cv"),
            code: marker("grant"),
            reauth: ReauthRequirement::NotRequired,
            now_ms: NOW_MS,
            authorization_endpoint: format!("https://{tag}.idp.invalid/authorize"),
            redirect_uri: format!("https://app.invalid/callback/{tag}"),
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

    /// 現在時刻（ミリ秒）。期限の判定はこの値で行う（`HOST-1`）。
    pub fn now_ms(&self) -> i64 {
        self.now_ms
    }

    /// 接続に登録した認可の口（https。クエリは無い）。
    pub fn authorization_endpoint(&self) -> &str {
        &self.authorization_endpoint
    }

    /// 接続に登録した `redirect_uri`。
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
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

/// OAuth の Plugin が、再認証の要求で認可要求に足す引数の宣言（`PLG-39`。名前は仮称で人の確認待ち）。
/// 名前と値が提供元で再認証を意味するか、宣言が正しいかは、試験では分からず人が見る。意味の無い引数を
/// 宣言すると、再認証の要求を無視する Plugin も合格する（いつも付ける形も、再認証のときだけ付ける形も）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReauthenticationParameter {
    name: String,
    value: String,
    always: bool,
}

impl ReauthenticationParameter {
    /// 引数の名前と値から作る。`always` は、再認証の要求が無い流れにも同じ引数を付けるとき `true`。
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>, always: bool) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            always,
        }
    }

    /// 引数の名前。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 引数の値。
    pub fn value(&self) -> &str {
        &self.value
    }

    /// 再認証の要求が無い流れにも付けるか。
    pub fn always(&self) -> bool {
        self.always
    }
}

/// 外部 IdP が返す識別子の値と型。作者が接続の番号ごとに違う値を宣言する（`PLG-15`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdpIdentifier {
    /// 文字列の識別子（OIDC の `sub` など）。
    Text(String),
    /// 数値の識別子。結果の subject は 10 進の文字列にする。
    Number(u64),
}

impl IdpIdentifier {
    pub(super) fn value(&self) -> String {
        match self {
            Self::Text(value) => value.clone(),
            Self::Number(value) => value.to_string(),
        }
    }
}
