//! 外部ログインの完了と、連結された本人の引き当て（仮称 `complete_linked_login`。`PLG-19`・`PLG-40`・`IDLK-2`）。
//!
//! 役割: 完了の入口（`complete`）の検査を全て通った結果だけから鍵を作り、本人を引き当てる。連結が無ければ
//! 本人なしを返すだけで、本人・連結・セッション・最初の passkey の登録の許可は作らない。
//!
//! 前提: 結果は、crate の中でもセッションの確立につなげない。停止した本人の拒否がまだ無い（#2327・#2328 が入るまで）。
//!
//! 契約: 受ける保存の口は [`IdentityLinkStore`] だけで、呼ぶのは読み取りの `find_linked_principal` だけ。
//! 引き当ての誤りは本人なしに畳まず拒否する（`AUDB-28`）。利用許可は判定しない（`PLG-18`）。
//!
//! 使い方: `docs/records/task-735-usage.md`。
//!
//! 状態: crate 内だけ。名前・置き場は仮称で人の確認待ち。この module があることは `PLG-19`・`PLG-40` を満たしたことを
//! 意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publication (#8217); do not wire before suspended principals are rejected (TASK-267); only tests call this"
    )
)]

use super::CompleteError;
use super::accepted_login::AcceptedLogin;
use super::complete::{
    CompletePorts, CompleteRequest, PluginCompletePort, complete_external_login,
};
use super::complete_error::CompleteRejectReason;
use super::evidence_match::EvidenceMatched;
use super::flow_store::FlowStateStore;
use crate::db_contract::IdentityLinkStore;
use crate::outbound_http::OutboundHttp;
use crate::secret_provider::SecretProvider;

/// 外部ログインの完了を流し、連結された本人を引き当てる。
///
/// - 戻り値: 本人または本人なし。`Linked` は連結があることだけを表し、ログインの成立や利用許可ではない。
///   停止・無効な本人の拒否は未実装なので、このままセッションの確立につながない。
/// - エラー: 入口の拒否か引き当ての失敗。どちらも [`CompleteError`]。`state` は消費済みのまま（`PLG-3`）。
// TODO(TASK-267): 停止・無効な本人を拒否する（`IDLK-11`）。入るまで、この結果を crate の外へ出さず、セッションの
// 確立にもつなげない。ここで見るだけでは確立までの間の停止を見逃すので、確立の操作の中でも見る（`LIFE-51`）。
pub(crate) async fn complete_linked_login<S, P, V, H, J, L>(
    request: CompleteRequest<'_>,
    ports: CompletePorts<'_, S, P, V, H, J>,
    links: &L,
) -> Result<AcceptedLogin, CompleteError>
where
    S: FlowStateStore,
    P: SecretProvider,
    V: PluginCompletePort,
    H: OutboundHttp + ?Sized,
    J: OutboundHttp + ?Sized,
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
