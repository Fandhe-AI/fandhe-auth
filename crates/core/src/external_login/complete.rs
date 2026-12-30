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
//! 8. Plugin の完了（[`PluginCompletePort`]。コードの交換と検証を 1 回の呼び出しで行う）
//! 9. 根拠の照合（`evidence_match`。5 の照合もここで重ねて行う）
//! 10. 照合の印を呼び出し元の続きへ渡す
//!
//! 契約:
//! - どの段の拒否も `CompleteError` の 1 種類。消費の後で失敗しても `state` は消費済みのまま。
//! - 検証の印 [`VerificationScope`] は、本番では接続が有効だと確かめた印からしか作れない（`PLG-40`）。
//! - 秘密と `code_verifier` は検証の呼び出しの間だけ持つ（`HOST-6`・`PLG-6`）。
//! - 交換の印は、Plugin の完了の呼び出しの中で、交換用の口から登録した `token_endpoint` への POST が成功の応答を得て、
//!   その呼び出しが結果を返したときだけ作る。無ければ OIDC・OAuth 2.0 とも拒否し、別の呼び出しの結果も拒否する。
//! - 連結の流れは、開始したセッションの本人との一致の確認がまだ無いので拒否する（#5522 で開ける）。
//!   step-up の流れは、結果の検査がまだ無いので拒否する（#7171 で開ける）。
//!
//! 限界:
//! - 口の記述子は Plugin の申告で、渡された口の実体が固定した `plugin_id` の Plugin であることは確かめられない。
//! - 本体が見るのは交換の宛先・メソッド・応答の状態だけで、送った認可コードと `code_verifier` が正しいかは見えない
//!   （照らすのは外部 IdP）。成功の状態で本文が誤りの応答もありうる。
//! - 認証の強さは流していないので、結果（`AcceptedLogin`）に外部の強さは載らない。強さを載せるときは
//!   `oidc_strength`・`saml_strength` の判定を通す（#8018）。
//!
//! 流していないもの: 認証の強さ・step-up の結果の検査・別の処理の `state` の照合（#7169）・本人と連結の作成
//! （引き当ては `linked_login`）。
//! 通信の口は 2 つとも絞る前のものを受け、登録した接続（[`ValidConnection`]）の許可リストで本体が絞ってから Plugin に
//! 渡す（`HOST-8`・`PLG-20`）。呼び出し側が作った許可リストは受けない。
//! `pub(crate)` で、crate の外から呼べない。公開の形は 2026-12-29 に答えが出た。公開は #8217 が受ける。
//!
//! I/O は渡された口だけで行い、時刻は引数で受ける（`DPOL-1`・`DPOL-3`）。名前・形は仮称で人の確認待ち。
//! この module があることは `PLG-40`・`PLG-6` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publication (#8217); called by `linked_login`, which only tests call"
    )
)]

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};

use fandhe_auth_secret::SecretString;

use super::binding::{BrowserBindingPort, BrowserBindingVerified, verify_browser_binding};
use super::complete_error::CompleteRejectReason;
use super::completion_target::verify_completion_target;
use super::connection_registry::ConnectionRegistry;
use super::connection_secrets::secrets_for_complete;
use super::connection_status::{
    ConnectionActiveVerified, ConnectionStatusLookup, verify_connection_active,
};
use super::connection_validate::ValidConnection;
use super::evidence_match::{
    EvidenceMatched, declared_port, registered_connection, verify_evidence,
};
use super::flow_seal::FlowCipherPort;
use super::flow_store::{FlowStateStore, StateKeyPort, consume_flow_state};
use super::nonce::{NonceCheck, NonceDigestPort};
use super::pkce::CodeVerifier;
use super::pkce_exchange::{CodeExchangeAccepted, open_code_verifier};
use super::{BrowserBinding, CompleteError, ConnectionId, FlowId, FlowPurpose, PluginError};
use crate::external_assertion::{ExternalAssertion, VerificationScope};
use crate::outbound_http::{
    ConnectionOutbound, OutboundError, OutboundHttp, OutboundMethod, OutboundRequest,
    OutboundResponse,
};
use crate::plugin_registry::{PluginDescriptor, PluginRegistry};
use crate::ports::Clock;
use crate::secret_provider::{ConnectionSecrets, SecretProvider};

/// 交換の応答を記録する口（仮称。`PLG-6`）。組込み先の実装を包み、登録した `token_endpoint` への POST が成功（2xx）の
/// 応答を得たかを記録する。[`ConnectionOutbound`] の内側に置くので、許可リストを通った要求だけが届き、Plugin は
/// この口と記録に触れない（`ConnectionOutbound` は内側を取り出す口を持たない）。作るのはこの module だけ。
///
/// - 宛先は登録の検査に通した文字列と完全一致で照らす。同じ宛先を指す別の書き方では記録しない。
/// - 限界: 送った中身（認可コード・`code_verifier`）が正しいかは見ない。2xx でも本文が誤りの応答はありうる。
pub(crate) struct TokenExchangeRecorder<'a, H: ?Sized> {
    inner: &'a H,
    token_endpoint: Option<&'a str>,
    answered: AtomicBool,
}

impl<H: OutboundHttp + ?Sized> OutboundHttp for TokenExchangeRecorder<'_, H> {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let to_token_endpoint =
            req.method() == OutboundMethod::Post && self.token_endpoint == Some(req.url());
        let response = self.inner.send(req).await?;
        if to_token_endpoint && (200..=299).contains(&response.status()) {
            self.answered.store(true, Ordering::Release);
        }
        Ok(response)
    }
}

/// Plugin が受ける、流れの束縛（仮称。`PLG-20`）。当該の流れの値だけを持つ。
pub(crate) struct FlowBinding<'a> {
    flow_id: &'a FlowId,
    purpose: FlowPurpose,
    nonce: Option<NonceCheck<'a>>,
}

impl<'a> FlowBinding<'a> {
    /// 処理 ID。
    pub(crate) fn flow_id(&self) -> &'a FlowId {
        self.flow_id
    }

    /// 流れの目的。
    pub(crate) fn purpose(&self) -> FlowPurpose {
        self.purpose
    }

    /// `nonce` の照合の口。OIDC の流れだけ `Some`。
    pub(crate) fn nonce_check(&self) -> Option<&NonceCheck<'a>> {
        self.nonce.as_ref()
    }
}

/// Plugin の完了の入力（仮称。`PLG-20`）。作るのはこの module だけ。
///
/// 固定した接続の設定・秘密・許可リストで絞った通信の口 2 つ・時計・認可コード・`code_verifier`・流れの束縛と、
/// 結果を作るための印を持つ。`FlowState`・保存の口・秘密の提供の口は持たない。`Debug` を実装しない。
pub(crate) struct CompleteInput<'a, H: ?Sized, J: ?Sized> {
    connection: &'a ValidConnection,
    flow: FlowBinding<'a>,
    secrets: &'a ConnectionSecrets,
    http: ConnectionOutbound<'a, TokenExchangeRecorder<'a, H>>,
    key_http: ConnectionOutbound<'a, J>,
    clock: &'a dyn Clock,
    code: &'a SecretString,
    verifier: &'a CodeVerifier,
    scope: &'a VerificationScope,
}

impl<'a, H: ?Sized, J: ?Sized> CompleteInput<'a, H, J> {
    /// 固定した接続の登録値。
    pub(crate) fn connection(&self) -> &'a ValidConnection {
        self.connection
    }

    /// 流れの束縛。
    pub(crate) fn flow(&self) -> &FlowBinding<'a> {
        &self.flow
    }

    /// 当該の接続の秘密。
    pub(crate) fn secrets(&self) -> &'a ConnectionSecrets {
        self.secrets
    }

    /// コード交換などに使う通信の口。コードの交換はこの口で送る（送らなければ結果を受け付けない）。
    pub(crate) fn http(&self) -> &ConnectionOutbound<'a, TokenExchangeRecorder<'a, H>> {
        &self.http
    }

    /// 公開鍵の取得に使う通信の口。同じ実装を 2 回渡されたかは見分けられない。
    pub(crate) fn key_http(&self) -> &ConnectionOutbound<'a, J> {
        &self.key_http
    }

    /// 時計。検証の直前に読む。
    pub(crate) fn clock(&self) -> &'a dyn Clock {
        self.clock
    }

    /// コールバックで受けた認可コード。
    pub(crate) fn code(&self) -> &'a SecretString {
        self.code
    }

    /// この流れの `code_verifier`。コードの交換にだけ使う（`PLG-6`）。
    pub(crate) fn verifier(&self) -> &'a CodeVerifier {
        self.verifier
    }

    /// 結果（`ExternalAssertion`）を作るための印。この呼び出しの結果にだけ使える。
    pub(crate) fn scope(&self) -> &'a VerificationScope {
        self.scope
    }
}

/// Plugin の完了を呼ぶ口（仮称）。Plugin の trait の公開は #8216。
///
/// - 前提: 認可コードの交換と、交換で得たものの検証を、この 1 回の呼び出しの中で行う。交換には入力の `code` と
///   `verifier` を必ず使う（`PLG-6`）。交換は入力の `http` で登録した `token_endpoint` へ POST し、成功の応答を
///   得てから返る。得ていなければ本体が拒否する。結果は入力の `scope` で作る。別の呼び出しの結果も拒否する。
/// - 戻り値: 検証を終えた結果の申告（`PLG-11`）。失敗は [`PluginError`] で返す。
/// - 秘密・認可コード・`verifier` は保持・ログ出力しない（`HOST-6`・`PLG-6`・`SECR-23`）。
pub(crate) trait PluginCompletePort: Sync {
    /// この口の Plugin の記述子。本体は固定した `plugin_id` の登録した記述子と全部の欄で照らし、違えば
    /// [`Self::complete`] を呼ばない。通信せず、同じ値を返す。
    fn descriptor(&self) -> &PluginDescriptor;

    fn complete<H: OutboundHttp + ?Sized, J: OutboundHttp + ?Sized>(
        &self,
        input: CompleteInput<'_, H, J>,
    ) -> impl Future<Output = Result<ExternalAssertion, PluginError>> + Send;
}

/// コールバックから受けた値と、呼んだ時点の時刻。
pub(crate) struct CompleteRequest<'a> {
    pub(crate) state: &'a SecretString,
    pub(crate) binding: Option<&'a BrowserBinding>,
    pub(crate) callback_connection: &'a ConnectionId,
    pub(crate) purpose: FlowPurpose,
    /// コールバックで受けた認可コード。
    pub(crate) code: &'a SecretString,
    /// UTC のミリ秒（`AUDB-16`）。
    pub(crate) now_ms: i64,
}

/// 完了の全体が使う口の束ね。`connections` と `plugins` は開始と同じ登録簿を渡す。
pub(crate) struct CompletePorts<'a, S, P, V, H: ?Sized, J: ?Sized> {
    pub(crate) keys: &'a dyn StateKeyPort,
    pub(crate) store: &'a S,
    pub(crate) binding: &'a dyn BrowserBindingPort,
    pub(crate) status: &'a dyn ConnectionStatusLookup,
    pub(crate) secrets: &'a P,
    pub(crate) cipher: &'a dyn FlowCipherPort,
    pub(crate) plugin: &'a V,
    /// コード交換などに使う通信の口。本体が接続の許可リストで絞ってから渡す。
    pub(crate) http: &'a H,
    /// 公開鍵の取得に使う通信の口。
    pub(crate) key_http: &'a J,
    pub(crate) clock: &'a dyn Clock,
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
pub(crate) async fn complete_external_login<S, P, V, H, J, F, T>(
    request: CompleteRequest<'_>,
    ports: CompletePorts<'_, S, P, V, H, J>,
    finish: F,
) -> Result<T, CompleteError>
where
    S: FlowStateStore,
    P: SecretProvider,
    V: PluginCompletePort,
    H: OutboundHttp + ?Sized,
    J: OutboundHttp + ?Sized,
    // `AsyncFnOnce` は戻りの future の `Send` を境界に書けない。`Send` は呼び出し側の具体の型で推論される。
    F: AsyncFnOnce(&EvidenceMatched<'_, '_>) -> Result<T, CompleteError>,
{
    let flow = consume_flow_state(
        request.state,
        request.now_ms,
        ports.keys,
        ports.cipher,
        ports.store,
    )
    .await?;
    let bound = verify_browser_binding(&flow, request.binding, ports.binding)?;
    let target = verify_completion_target(&bound, request.callback_connection, request.purpose)?;
    // 許可の一覧。目的が増えても拒否に倒れる。連結は #5522、step-up は #7171 で開ける。
    if !matches!(request.purpose, FlowPurpose::Login) {
        return Err(CompleteError::new(CompleteRejectReason::PurposeMismatch));
    }
    let active = verify_connection_active(&target, ports.status)?;
    // 登録簿と記述子が合わない流れには、秘密を引かず Plugin も呼ばない。
    let connection = registered_connection(
        bound.flow_state().connection_id(),
        bound.flow_state().plugin_id(),
        ports.connections,
        ports.plugins,
    )?;
    // 渡された口の申告が登録した記述子と違えば、秘密の取得・復号・検証の前に拒否する（`PLG-1`）。
    declared_port(
        ports.plugin.descriptor(),
        connection.plugin_id(),
        ports.plugins,
    )?;
    let (assertion, exchanged) =
        complete_with_plugin(&bound, &active, connection, request.code, &ports).await?;
    let matched = verify_evidence(
        &bound,
        &active,
        &exchanged,
        ports.nonce,
        ports.connections,
        ports.plugins,
        &assertion,
    )?;
    finish(&matched).await
}

/// 秘密の取得・`code_verifier` の復号・Plugin の完了。戻り値を結果と交換の印だけにして、秘密と `CodeVerifier` が
/// 照合と `finish` の間に残らないようにする（`HOST-6`・`PLG-6`）。型は試験で固定する。
/// 前提は `bound` と `active` が同じ `FlowState` の印であること。違えば秘密を引く前に `FlowMismatch` で拒否する。
/// 結果と交換の印は、同じ 1 回の呼び出しからだけ作る。
pub(super) async fn complete_with_plugin<'a, S, P, V, H, J>(
    bound: &BrowserBindingVerified<'a>,
    active: &ConnectionActiveVerified<'_>,
    connection: &ValidConnection,
    code: &SecretString,
    ports: &CompletePorts<'_, S, P, V, H, J>,
) -> Result<(ExternalAssertion, CodeExchangeAccepted<'a>), CompleteError>
where
    S: FlowStateStore,
    P: SecretProvider,
    V: PluginCompletePort,
    H: OutboundHttp + ?Sized,
    J: OutboundHttp + ?Sized,
{
    // 別の流れの接続の状態の確認を流用させない。
    if !core::ptr::eq(active.flow_state(), bound.flow_state()) {
        return Err(CompleteError::new(CompleteRejectReason::FlowMismatch));
    }
    let state = bound.flow_state();
    // 流れが固定した接続でない登録値で、秘密の取得・Plugin の呼び出しをしない（`PLG-1`）。
    // 以後の秘密の取得と復号は、この検査済みの接続の値を使う。
    if connection.connection_id() != state.connection_id()
        || connection.plugin_id() != state.plugin_id()
    {
        return Err(CompleteError::new(CompleteRejectReason::ConnectionMismatch));
    }
    // 許可リストを持たない方式（SAML）は、この完了の口を持たない。
    let allowlist = connection
        .allowlist()
        .ok_or_else(|| CompleteError::new(CompleteRejectReason::DescriptorMethodMismatch))?;
    let secrets = secrets_for_complete(active, connection, ports.secrets).await?;
    let verifier = open_code_verifier(bound, connection, ports.cipher)?;
    let scope = VerificationScope::for_active(active);
    // 呼び出しごとに作るので、前の呼び出しの記録は残らない。
    let recorder = TokenExchangeRecorder {
        inner: ports.http,
        token_endpoint: connection.token_endpoint(),
        answered: AtomicBool::new(false),
    };
    let input = CompleteInput {
        connection,
        flow: FlowBinding {
            flow_id: state.flow_id(),
            purpose: state.purpose(),
            nonce: state
                .nonce_digest()
                .map(|stored| NonceCheck::new(ports.nonce, stored)),
        },
        secrets: &secrets,
        http: ConnectionOutbound::new(allowlist, &recorder),
        key_http: ConnectionOutbound::new(allowlist, ports.key_http),
        clock: ports.clock,
        code,
        verifier: &verifier,
        scope: &scope,
    };
    let assertion = ports
        .plugin
        .complete(input)
        .await
        .map_err(|_| CompleteError::new(CompleteRejectReason::PluginRejected))?;
    // この呼び出しで交換の応答を得ていなければ、交換の印を作らない。
    if !recorder.answered.load(Ordering::Acquire) {
        return Err(CompleteError::new(CompleteRejectReason::EvidenceMissing));
    }
    // 別の呼び出しで作った結果は、この呼び出しの交換の印と組にならない（照合が拒否する）。
    let exchanged = CodeExchangeAccepted::from_call(bound, &scope);
    Ok((assertion, exchanged))
}
