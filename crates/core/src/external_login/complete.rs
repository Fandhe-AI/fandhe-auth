//! 外部ログインの完了の入口（仮称 `complete_external_login`。`TASK-746`。`PLG-40`・`PLG-1`・`PLG-3`・`PLG-32`・`HOST-5`）。
//!
//! 役割: 完了の検査を次の順に流し、前の段が拒否したら後の段の口を呼ばない（fail-closed）。
//!
//! 1. 消費（`flow_store`）
//! 2. ブラウザとの結び付け（`binding`）
//! 3. 接続・目的（`completion_target`）。目的はログインだけを通す
//! 4. 接続の状態（`connection_status`）
//! 5. 登録簿と記述子（接続の有無・Plugin の識別子・方式。`evidence_match`）。渡された口の申告する記述子も登録した記述子と全部の欄で照らす
//! 6. 接続の秘密の取得（`connection_secrets`）
//! 7. `code_verifier` の復号（`pkce_exchange`。`PLG-6`）
//! 8. Plugin の検証（[`PluginVerifyPort`]）
//! 9. 根拠の照合（`evidence_match`。5 の照合もここで重ねて行う）
//! 10. 照合の印を呼び出し元の続きへ渡す
//!
//! 契約:
//! - どの段の拒否も `CompleteError` の 1 種類。消費の後で失敗しても `state` は消費済みのまま。
//! - 検証の印 [`VerificationScope`] は、本番では接続が有効だと確かめた印からしか作れない（`PLG-40`）。
//! - 秘密と `code_verifier` は検証の呼び出しの間だけ持つ（`HOST-6`・`PLG-6`）。
//! - コード交換の印を照合に渡さないので、OAuth 2.0 の結果は `EvidenceMissing` で拒否する（#7788 で開ける）。
//! - 連結の流れは、開始したセッションの本人との一致の確認がまだ無いので拒否する（#5522 で開ける）。
//!   step-up の流れは、結果の検査がまだ無いので拒否する（#7171 で開ける）。
//!
//! 限界:
//! - 口の記述子は Plugin の申告で、渡された口の実体が固定した `plugin_id` の Plugin であることは確かめられない。
//! - Plugin が受け取った `code_verifier` を認可コードの交換に使うかは本体から見えない（照らすのは外部 IdP。交換の公開の型は #7788）。
//! - 認証の強さは流していないので、結果（`AcceptedLogin`）に外部の強さは載らない。強さを載せるときは
//!   `oidc_strength`・`saml_strength` の判定を通す（#8018）。
//!
//! 流していないもの: 認証の強さ・step-up の結果の検査・別の処理の `state` の照合（#7169）・本人と連結の作成
//! （引き当ては `linked_login`）。
//! `pub(crate)` で、crate の外から呼べない。
//!
//! I/O は渡された口だけで行い、時刻は引数で受ける（`DPOL-1`・`DPOL-3`）。名前・形は仮称で人の確認待ち。
//! この module があることは `PLG-40`・`PLG-6` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the Plugin trait calls it (#7788); called by `linked_login`, which only tests call"
    )
)]

use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::binding::{BrowserBindingPort, BrowserBindingVerified, verify_browser_binding};
use super::complete_error::CompleteRejectReason;
use super::completion_target::verify_completion_target;
use super::connection_registry::ConnectionRegistry;
use super::connection_secrets::secrets_for_complete;
use super::connection_status::{
    ConnectionActiveVerified, ConnectionStatusLookup, verify_connection_active,
};
use super::evidence_match::{
    EvidenceMatched, declared_port, registered_connection, verify_evidence,
};
use super::flow_store::{FlowStateStore, StateKeyPort, consume_flow_state};
use super::nonce::NonceDigestPort;
use super::pkce::{CodeVerifier, CodeVerifierCipherPort};
use super::pkce_exchange::open_code_verifier;
use super::{BrowserBinding, CompleteError, ConnectionId, FlowPurpose, PluginError};
use crate::external_assertion::{ExternalAssertion, VerificationScope};
use crate::plugin_registry::{PluginDescriptor, PluginRegistry};
use crate::secret_provider::{ConnectionSecrets, SecretProvider};

/// Plugin の検証を呼ぶ口（仮称）。Plugin の trait ができたら置き換える（#7788）。
///
/// - 前提: コールバックの認可コードなどは実装が持つ。接続と流れは `active` の固定した値を使う（`PLG-1`）。
///   認可コードの交換には、渡された `verifier` を必ず使う（`PLG-6`）。
/// - 戻り値: 検証を終えた結果。`scope` が無いと作れない（`PLG-11`）。失敗は [`PluginError`] で返す。
/// - 秘密と `verifier` は保持・ログ出力しない（`HOST-6`・`PLG-6`・`SECR-23`）。
pub(crate) trait PluginVerifyPort: Sync {
    /// この口の Plugin の記述子。本体は固定した `plugin_id` の登録した記述子と全部の欄で照らし、違えば [`Self::verify`] を呼ばない。
    /// 通信せず、同じ値を返す。
    fn descriptor(&self) -> &PluginDescriptor;

    fn verify(
        &self,
        scope: &VerificationScope,
        active: &ConnectionActiveVerified<'_>,
        secrets: &ConnectionSecrets,
        verifier: &CodeVerifier,
    ) -> impl Future<Output = Result<ExternalAssertion, PluginError>> + Send;
}

/// コールバックから受けた値と、呼んだ時点の時刻。
pub(crate) struct CompleteRequest<'a> {
    pub(crate) state: &'a SecretString,
    pub(crate) binding: Option<&'a BrowserBinding>,
    pub(crate) callback_connection: &'a ConnectionId,
    pub(crate) purpose: FlowPurpose,
    /// UTC のミリ秒（`AUDB-16`）。
    pub(crate) now_ms: i64,
}

/// 完了の全体が使う口の束ね。`connections` と `plugins` は開始と同じ登録簿を渡す。
pub(crate) struct CompletePorts<'a, S, P, V> {
    pub(crate) keys: &'a dyn StateKeyPort,
    pub(crate) store: &'a S,
    pub(crate) binding: &'a dyn BrowserBindingPort,
    pub(crate) status: &'a dyn ConnectionStatusLookup,
    pub(crate) secrets: &'a P,
    pub(crate) cipher: &'a dyn CodeVerifierCipherPort,
    pub(crate) plugin: &'a V,
    pub(crate) nonce: &'a dyn NonceDigestPort,
    pub(crate) connections: &'a ConnectionRegistry,
    pub(crate) plugins: &'a PluginRegistry,
}

/// 外部ログインの完了を流す。
///
/// - 前提: `finish` はこの入口が流す検査を全て通ったときだけ、照合の印を受けて 1 回呼ばれる（流していないものは
///   module の説明）。本人の引き当てなどは印の内側のここで行い、印の外で引き当てない。
///   引き当ての誤りを本人なしに畳まない（`AcceptedLogin::new`）。
/// - 戻り値: `finish` の戻り値。
/// - エラー: どの段の拒否も [`CompleteError`]。
pub(crate) async fn complete_external_login<S, P, V, F, T>(
    request: CompleteRequest<'_>,
    ports: CompletePorts<'_, S, P, V>,
    finish: F,
) -> Result<T, CompleteError>
where
    S: FlowStateStore,
    P: SecretProvider,
    V: PluginVerifyPort,
    // `AsyncFnOnce` は戻りの future の `Send` を境界に書けない。`Send` は呼び出し側の具体の型で推論される。
    F: AsyncFnOnce(&EvidenceMatched<'_, '_>) -> Result<T, CompleteError>,
{
    let flow = consume_flow_state(request.state, request.now_ms, ports.keys, ports.store).await?;
    let bound = verify_browser_binding(&flow, request.binding, ports.binding)?;
    let target = verify_completion_target(&bound, request.callback_connection, request.purpose)?;
    // 許可の一覧。目的が増えても拒否に倒れる。連結は #5522、step-up は #7171 で開ける。
    if !matches!(request.purpose, FlowPurpose::Login) {
        return Err(CompleteError::new(CompleteRejectReason::PurposeMismatch));
    }
    let active = verify_connection_active(&target, ports.status)?;
    // 登録簿と記述子が合わない流れには、秘密を引かず Plugin も呼ばない。
    registered_connection(bound.flow_state(), ports.connections, ports.plugins)?;
    // 渡された口の申告が登録した記述子と違えば、秘密の取得・復号・検証の前に拒否する（`PLG-1`）。
    declared_port(ports.plugin.descriptor(), bound.flow_state(), ports.plugins)?;
    let assertion =
        verify_with_plugin(&bound, &active, ports.secrets, ports.cipher, ports.plugin).await?;
    let matched = verify_evidence(
        &bound,
        &active,
        // コード交換の印は渡さない（交換は未結線。#7788）。OAuth 2.0 はここで拒否になる。印は Plugin の結果と
        // 同じ 1 回の呼び出しから得るまで渡さない。
        None,
        ports.nonce,
        ports.connections,
        ports.plugins,
        &assertion,
    )?;
    finish(&matched).await
}

/// 秘密の取得・`code_verifier` の復号・Plugin の検証。戻り値を結果だけにして、秘密と `CodeVerifier` が
/// 照合と `finish` の間に残らないようにする（`HOST-6`・`PLG-6`）。型は試験で固定する。
/// 前提は `bound` と `active` が同じ `FlowState` の印であること。違えば秘密を引く前に `FlowMismatch` で拒否する。
pub(super) async fn verify_with_plugin<P, V>(
    bound: &BrowserBindingVerified<'_>,
    active: &ConnectionActiveVerified<'_>,
    secrets: &P,
    cipher: &dyn CodeVerifierCipherPort,
    plugin: &V,
) -> Result<ExternalAssertion, CompleteError>
where
    P: SecretProvider,
    V: PluginVerifyPort,
{
    // 別の流れの接続の状態の確認を流用させない。
    if !core::ptr::eq(active.flow_state(), bound.flow_state()) {
        return Err(CompleteError::new(CompleteRejectReason::FlowMismatch));
    }
    let secrets = secrets_for_complete(active, secrets).await?;
    let verifier = open_code_verifier(bound, cipher)?;
    let scope = VerificationScope::for_active(active);
    plugin
        .verify(&scope, active, &secrets, &verifier)
        .await
        .map_err(|_| CompleteError::new(CompleteRejectReason::PluginRejected))
}
