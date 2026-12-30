//! 外部ログインの開始の順序（仮称 `start_external_login`。`TASK-722`・`TASK-739`。`HOST-5`・`PLG-1`・`PLG-3`）。
//!
//! 役割: 次の順に流し、前の段が失敗したら後の段へ進まない（fail-closed）。
//!
//! 1. 接続の固定（`pin_begin_flow`）
//! 2. 固定した接続の登録値を引く（接続の有無・Plugin の識別子・方式。`evidence_match`）。渡された口の申告する記述子も
//!    登録した記述子と全部の欄で照らす
//! 3. 接続が有効かを読む（`connection_status`）
//! 4. 接続の秘密の確かめ（`connection_secrets`）
//! 5. Plugin が認可要求の URL を作る（[`PluginBeginPort`]）
//! 6. 本体が URL を照合する（`authorization_url`。`scope` は登録の範囲内だけ。`D-2026-12-27-1` の (3)(g)(c)）
//! 7. 状態を丸ごと暗号化して保存
//!
//! 外向きは理由によらず `BeginError` の 1 種類（`THRT-25`）。URL は照合を通った型
//! （[`VerifiedAuthorizationUrl`]）でだけ返し、呼び出し側が `state`・`nonce` を渡す引数は置かない。
//!
//! 限界:
//! - 口の記述子は Plugin の申告で、渡された口の実体が固定した `plugin_id` の Plugin であることは確かめられない。
//! - 口が返らない・遅いときの打ち切りは持たない。呼び出し側が future を捨てれば待ちは終わるが、制御を返さずに
//!   実行スレッドを塞ぐ実装は打ち切れない（#8216）。
//! - 接続の状態は呼んだ時点で 1 回だけ読む。秘密の取得と Plugin の応答を待つ間に無効にした接続でも、保存と
//!   送り出しまで進みうる。
//!   止めるのは完了の側である（`PLG-40`）。
//!
//! 境界: I/O は渡された口だけで行い、時刻・再試行・ログを持たない（`DPOL-1`）。`pub(crate)`。期限の上限は決まって検査に入ったが（#7894）、公開の形は 2026-12-29 に答えが出た。公開は #8216 が受ける（TODO(TASK-726): #8216）。
//! 名前・形は仮称で人の確認待ち。この module があることは `HOST-5`・`PLG-6` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publication (TODO(TASK-726): #8216); only tests call this"
    )
)]

use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::authorization_url::{
    ExpectedAuthorizationRequest, VerifiedAuthorizationUrl, check_authorization_url,
};
use super::connection_registry::ConnectionRegistry;
use super::connection_secrets::require_secrets_for_begin;
use super::connection_status::{
    ConnectionInactive, ConnectionStatusLookup, read_connection_active,
};
use super::connection_validate::{MethodConfig, ValidConnection};
use super::evidence_match::{declared_port, registered_connection};
use super::flow_store::{FlowStateStore, StateKeyPort, store_flow_state};
use super::flow_ttl::FlowExpiry;
use super::nonce::IssuedNonce;
use super::pkce::CodeChallenge;
use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, PluginError, StateToken,
    pin_begin_flow,
};
use crate::plugin_registry::{PluginDescriptor, PluginRegistry};
use crate::secret_provider::SecretProvider;

/// Plugin が認可要求の URL を作るときに受け取る値（仮称。`PLG-20`）。作るのはこの module だけ。
///
/// 固定した接続の設定と、この開始で本体が発行した値だけを持つ。`code_verifier`・接続の秘密・`FlowState`・
/// 通信の口・時刻は持たない。
pub(crate) struct BeginInput<'a> {
    connection: &'a ValidConnection,
    state: &'a StateToken,
    nonce: Option<&'a IssuedNonce>,
    code_challenge: &'a CodeChallenge,
}

impl<'a> BeginInput<'a> {
    /// 固定した接続の登録値。
    pub(crate) fn connection(&self) -> &'a ValidConnection {
        self.connection
    }

    /// URL の `state` に載せる値。
    pub(crate) fn state(&self) -> &'a StateToken {
        self.state
    }

    /// URL の `nonce` に載せる値。OIDC だけ `Some`。`None` なら URL に `nonce` を載せない。
    pub(crate) fn nonce(&self) -> Option<&'a IssuedNonce> {
        self.nonce
    }

    /// URL の `code_challenge` と方式に載せる値。
    pub(crate) fn code_challenge(&self) -> &'a CodeChallenge {
        self.code_challenge
    }
}

/// Plugin の開始を呼ぶ口（仮称）。Plugin の trait の公開は #8216。
///
/// - 戻り値: 認可要求の URL。本体が照合し、合わなければ開始を拒否する。失敗は [`PluginError`] で返す。
/// - `state`・`nonce` と URL はログ・誤りに出さない（`SECR-11`・`D-2026-12-24-7` の (3)(d)）。
pub(crate) trait PluginBeginPort: Sync {
    /// この口の Plugin の記述子。本体は固定した `plugin_id` の登録した記述子と全部の欄で照らし、違えば開始を拒否する。
    /// 通信せず、同じ値を返す。
    fn descriptor(&self) -> &PluginDescriptor;

    fn begin(
        &self,
        input: &BeginInput<'_>,
    ) -> impl Future<Output = Result<SecretString, PluginError>> + Send;
}

/// 開始の全体が使う口の束ね。
pub(crate) struct StartPorts<'a, P, S, B> {
    pub(crate) begin: BeginPorts<'a>,
    pub(crate) status: &'a dyn ConnectionStatusLookup,
    pub(crate) secrets: &'a P,
    pub(crate) plugin: &'a B,
    pub(crate) keys: &'a dyn StateKeyPort,
    pub(crate) store: &'a S,
}

/// 開始の結果。照合を通った URL と、保存した流れ。
#[derive(Debug)]
pub(crate) struct StartedExternalLogin {
    outcome: BeginOutcome,
    authorization_url: VerifiedAuthorizationUrl,
}

impl StartedExternalLogin {
    /// 開始の値。
    pub(crate) fn outcome(&self) -> &BeginOutcome {
        &self.outcome
    }

    /// 利用者を送り出す先。
    pub(crate) fn into_authorization_url(self) -> VerifiedAuthorizationUrl {
        self.authorization_url
    }
}

/// 外部ログインを開始する。`Ok` を得るまで IdP へリダイレクトしない。
///
/// - 前提: `connections` と `plugins` は完了の入口と同じ登録簿を渡す。
/// - 接続の固定・登録値・有効の確かめは呼んだ時点で行い、秘密の確かめ以降は poll で進む。
/// - エラー: どの段の拒否も `BeginError`。拒否した開始は状態を保存しない。
// `async fn` にしない: `Sync` を求めない口（`Sha256Port` など）を future に持ち込まない。
pub(crate) fn start_external_login<'a, P, S, B>(
    request: &BeginRequest,
    connections: &'a ConnectionRegistry,
    plugins: &PluginRegistry,
    expiry: FlowExpiry,
    ports: StartPorts<'a, P, S, B>,
) -> impl Future<Output = Result<StartedExternalLogin, BeginError>> + Send + use<'a, P, S, B>
where
    P: SecretProvider,
    S: FlowStateStore,
    B: PluginBeginPort,
{
    let StartPorts {
        begin,
        status,
        secrets,
        plugin,
        keys,
        store,
    } = ports;
    let cipher = begin.cipher;
    let begun = pin_begin_flow(request, connections, plugins, expiry, begin).and_then(|outcome| {
        let connection =
            usable_connection(&outcome, connections, plugins, plugin.descriptor(), status)?;
        Ok((outcome, connection))
    });
    async move {
        let (outcome, connection) = begun?;
        let verified = require_secrets_for_begin(&outcome, secrets).await?;
        let authorization_url = verified_authorization_url(connection, &outcome, plugin).await?;
        store_flow_state(&verified, keys, cipher, store).await?;
        Ok(StartedExternalLogin {
            outcome,
            authorization_url,
        })
    }
}

fn rejected(reason: BeginRejectReason) -> BeginError {
    BeginError { reason }
}

/// 固定した流れの接続の登録値を引き、口の申告が合い、有効なものだけを返す。
fn usable_connection<'c>(
    outcome: &BeginOutcome,
    connections: &'c ConnectionRegistry,
    plugins: &PluginRegistry,
    declared: &PluginDescriptor,
    status: &dyn ConnectionStatusLookup,
) -> Result<&'c ValidConnection, BeginError> {
    let mismatch = |_| rejected(BeginRejectReason::RegistrationMismatch);
    let connection = registered_connection(
        outcome.flow_state().connection_id(),
        outcome.flow_state().plugin_id(),
        connections,
        plugins,
    )
    .map_err(mismatch)?;
    declared_port(declared, outcome.flow_state().plugin_id(), plugins).map_err(mismatch)?;
    read_connection_active(outcome.flow_state().connection_id(), status).map_err(|e| {
        rejected(match e {
            ConnectionInactive::Unknown => BeginRejectReason::ConnectionUnknown,
            ConnectionInactive::Disabled => BeginRejectReason::ConnectionDisabled,
            ConnectionInactive::Unavailable => BeginRejectReason::ConnectionStatusUnavailable,
        })
    })?;
    Ok(connection)
}

/// Plugin に URL を作らせ、照合を通ったものだけを返す。
async fn verified_authorization_url(
    connection: &ValidConnection,
    outcome: &BeginOutcome,
    plugin: &impl PluginBeginPort,
) -> Result<VerifiedAuthorizationUrl, BeginError> {
    // 期待値を組めない接続では Plugin を呼ばない。
    let expected = expected_request(connection, outcome)
        .ok_or_else(|| rejected(BeginRejectReason::RegistrationMismatch))?;
    let input = BeginInput {
        connection,
        state: outcome.state(),
        nonce: outcome.nonce(),
        code_challenge: outcome.code_challenge(),
    };
    let url = plugin
        .begin(&input)
        .await
        .map_err(|_| rejected(BeginRejectReason::PluginRejected))?;
    check_authorization_url(&url, &expected)
        .map_err(|_| rejected(BeginRejectReason::AuthorizationUrlRejected))
}

/// 照合の期待値を、登録済みの接続とこの開始の結果だけから作る。本番でこの期待値を作る唯一の場所。
fn expected_request<'a>(
    connection: &'a ValidConnection,
    outcome: &'a BeginOutcome,
) -> Option<ExpectedAuthorizationRequest<'a>> {
    let (endpoint, client_id, redirect_uri, allowed_scopes) = match connection.method_config() {
        MethodConfig::Oidc { config, .. } => (
            &config.authorization_endpoint,
            &config.client_id,
            &config.redirect_uri,
            &config.allowed_scopes,
        ),
        MethodConfig::OAuth { config, .. } => (
            &config.authorization_endpoint,
            &config.client_id,
            &config.redirect_uri,
            &config.allowed_scopes,
        ),
        MethodConfig::Saml(_) => return None,
    };
    Some(ExpectedAuthorizationRequest::new(
        endpoint.as_deref()?,
        client_id.as_deref()?,
        redirect_uri.as_deref()?,
        allowed_scopes,
        outcome,
    ))
}
