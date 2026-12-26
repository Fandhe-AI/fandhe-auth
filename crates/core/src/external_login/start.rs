//! 外部ログインの開始の順序（仮称 `start_external_login`。`TASK-722`。`HOST-5`・`PLG-1`・`PLG-3`）。
//!
//! 役割: 接続の固定 → 秘密の確かめ → 状態の保存の順に流し、前の段が失敗したら後の段へ進まない（fail-closed）。
//! 外向きは理由によらず `BeginError` の 1 種類（`THRT-25`）。
//!
//! 境界: I/O は渡された口だけで行い、時刻・再試行・ログを持たない（`DPOL-1`）。`pub(crate)`。期限の上限は決まって検査に入ったが（#7894）、公開するかは決まっていない（TODO(TASK-726): 公開する形の案は #7917）。
//! 名前・形は仮称で人の確認待ち。この module があることは `HOST-5` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private while publication is undecided (TODO(TASK-726): #7917); only tests call this"
    )
)]

use std::future::Future;

use super::connection_secrets::require_secrets_for_begin;
use super::flow_store::{FlowStateStore, StateKeyPort, store_flow_state};
use super::flow_ttl::FlowExpiry;
use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRequest, ConnectionLookup, FlowId,
    begin_external_login,
};
use crate::plugin_registry::PluginRegistry;
use crate::secret_provider::SecretProvider;

/// 開始の全体が使う口の束ね。
pub(crate) struct StartPorts<'a, P, S> {
    pub(crate) begin: BeginPorts<'a>,
    pub(crate) secrets: &'a P,
    pub(crate) keys: &'a dyn StateKeyPort,
    pub(crate) store: &'a S,
}

/// 外部ログインを開始する。`Ok` を得るまで IdP へリダイレクトしない。
///
/// - 接続の固定は呼んだ時点で行い、秘密の確かめと保存は poll で進む。
/// - エラー: 固定の拒否・秘密を使えない・保存できないは全て `BeginError`。
// `async fn` にしない: `Sync` を求めない口（`ConnectionLookup`・`Sha256Port`）を future に持ち込まない。
pub(crate) fn start_external_login<'a, C, P, S>(
    request: &BeginRequest,
    connections: &C,
    plugins: &PluginRegistry,
    flow_id: FlowId,
    expiry: FlowExpiry,
    ports: StartPorts<'a, P, S>,
) -> impl Future<Output = Result<BeginOutcome, BeginError>> + Send + use<'a, C, P, S>
where
    C: ConnectionLookup,
    P: SecretProvider,
    S: FlowStateStore,
{
    let StartPorts {
        begin,
        secrets,
        keys,
        store,
    } = ports;
    let begun = begin_external_login(request, connections, plugins, flow_id, expiry, begin);
    async move {
        let outcome = begun?;
        let verified = require_secrets_for_begin(&outcome, secrets).await?;
        store_flow_state(&verified, keys, store).await?;
        Ok(outcome)
    }
}
