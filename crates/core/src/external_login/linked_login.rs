//! 外部ログインの完了と、連結された本人の引き当て（仮称 `complete_linked_login`。`PLG-19`・`PLG-40`・`IDLK-2`）。
//!
//! 役割: 完了の入口（`complete`）の検査を全て通った結果だけから鍵を作り、本人を引き当てる。連結が無ければ
//! 本人なしを返すだけで、本人・連結・セッション・最初の passkey の登録の許可は作らない。
//!
//! 契約: 受ける保存の口は [`IdentityLinkStore`] だけで、呼ぶのは読み取りの `find_linked_principal` だけ。
//! 引き当ての誤りは本人なしに畳まず拒否する（`AUDB-28`）。利用許可は判定しない（`PLG-18`）。
//!
//! 状態: crate 内だけ。名前・置き場は仮称で人の確認待ち（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the Plugin trait calls it (#7788); only tests call this"
    )
)]

use super::CompleteError;
use super::accepted_login::AcceptedLogin;
use super::complete::{CompletePorts, CompleteRequest, PluginVerifyPort, complete_external_login};
use super::complete_error::CompleteRejectReason;
use super::evidence_match::EvidenceMatched;
use super::flow_store::FlowStateStore;
use crate::db_contract::IdentityLinkStore;
use crate::secret_provider::SecretProvider;

/// 外部ログインの完了を流し、連結された本人を引き当てる。
///
/// - 戻り値: 本人または本人なし。`Linked` は連結があることだけを表し、ログインの成立や利用許可ではない。
///   停止・無効な本人の拒否は未実装なので、このままセッションの確立につながない。
/// - エラー: 入口の拒否か引き当ての失敗。どちらも [`CompleteError`]。`state` は消費済みのまま（`PLG-3`）。
// TODO(TASK-267): 本人の状態の型ができたら、停止・無効な本人を拒否する（`IDLK-11`）。
pub(crate) async fn complete_linked_login<S, P, V, L>(
    request: CompleteRequest<'_>,
    ports: CompletePorts<'_, S, P, V>,
    links: &L,
) -> Result<AcceptedLogin, CompleteError>
where
    S: FlowStateStore,
    P: SecretProvider,
    V: PluginVerifyPort,
    L: IdentityLinkStore,
{
    complete_external_login(request, ports, async move |matched| {
        find_user(matched, links).await
    })
    .await
}

/// 照合の印が無いと呼べないように、この module の外へ出さない（`PLG-40`）。
async fn find_user<L: IdentityLinkStore>(
    matched: &EvidenceMatched<'_, '_>,
    links: &L,
) -> Result<AcceptedLogin, CompleteError> {
    // 鍵は接続 ID・issuer・subject だけ（`IDLK-1`）。
    let key = matched.assertion().identity_key();
    // 失敗の種別は運ばず、再試行もしない（`AUDB-28`・`AUDB-30`）。
    let linked = links
        .find_linked_principal(&key)
        .await
        .map_err(|_| CompleteError::new(CompleteRejectReason::DependencyUnavailable))?;
    Ok(AcceptedLogin::new(matched, linked))
}
