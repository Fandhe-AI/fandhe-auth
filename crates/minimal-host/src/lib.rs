//! 最小の組込み先・ストレージ契約のメモリ実装（代替アダプター）・模擬 Plugin の置き場の crate（TASK-716）。
//! 試験専用・dev 専用で、本番のビルドには入らない。
//!
//! 役割: 組込み先を使わずに本体を試験で動かすための部品（`LIB-4`〜`LIB-7`）を 1 か所に置く。
//! 呼び出し元は試験（試験ビルド）だけ。TASK-7・TASK-10 の本体側の受け皿でもある。
//! 設定の検査を通ったときだけ組み立てる起動・停止の骨組み（`host`）・進行中の流れを数えて待つ停止（`drain`）・ポートの代替実装（`ports`）・メモリ実装（`memory_store`）・
//! 模擬 Plugin（`mock_plugin`）・読み取り口を core の時計にする [`SourceClock`]・core の型を外に出さないセッション認証の口（`session_call`）・試験専用の外向き HTTP クライアントと契約テストの入口（`outbound`）・
//! ローカルのディレクトリに保存する台帳と復元の世代の開発・検証用の実装（[`LocalDirLedger`]・[`LocalDirGenerationStore`]。本番の保存先に使わない）を置く。
//!
//! 範囲外: 後続の段の中身、組込み先の実行（HTTP の受付・DB の実装）。
//!
//! 依存の向き: 本番の crate・Plugin からは依存されない（`LIB-2`・`LIB-4`）。この crate から依存してよいのは
//! 本体の公開 API へ一方向だけで、実 Plugin・stub・組込み先の crate には依存しない（この crate の方針。2026-12-01 の利用者の決定）。
//! この crate に依存するのは、試験専用の it-harness と、load-harness・adapter-pg の試験の依存だけ（`D-2026-12-25-3` の (3)(h)）。
//! 向きは `scripts/check-crate-deps.sh`（`make crate-deps`）が推移の到達も含めて守る（`LIB-6`）。
//! 段階 1 のリリースのメンバーではない（`LIB-14`・`LIB-15`）。名前・置き場は仮称で、人が確定する。
//!
//! 安全: 検証を外す意味の分岐・feature を作らない（`DPOL-28`・`DPOL-30`〜`32`）。誤りの値に秘密値を載せない。
//! 〔仮想〕の合格を確定に数えない（`ACPT-7`）。

#![forbid(unsafe_code)]

mod drain;
mod host;
mod local_dir;
mod memory_store;
mod mock_plugin;
mod outbound;
#[cfg(test)]
mod port_concurrency_tests;
#[cfg(test)]
mod port_contract_tests;
mod ports;
mod session_call;
mod source_clock;

// 試験専用の crate が core への辺を足さずに組み立てと模擬 Plugin の登録をするための型だけ（#7886）。
// ポートの代替実装へ `Err` を注入する誤りの型は再公開していない。
pub use fandhe_auth_core::auth_config::AuthConfig;
pub use fandhe_auth_core::external_assertion::{AssertionIssuer, ExternalSubject};
pub use fandhe_auth_core::external_login::{PluginError, PluginId};
pub use fandhe_auth_core::host_authorizer::Decision;
pub use host::{AcceptedFlow, HostBuildError, HostError, HostState, MinimalHost};
pub use local_dir::{LocalDirGenerationStore, LocalDirLedger};
pub use memory_store::MemoryStore;
pub use memory_store::auth_code::{ExchangeInjection, IssuedCounts, RecordCounts};
pub use memory_store::issuance::IssuanceInjection;
pub use memory_store::recovery::{RecoveryStartInjection, ReissueInjection};
pub use memory_store::redemption::{RedeemInjection, RedemptionEffects};
pub use memory_store::refresh::{RefreshReuseEffects, RotateInjection};
pub use memory_store::reinvitation::ReinvitationInjection;
pub use memory_store::session_failure::{SessionOperation, SessionStoreFailure};
pub use memory_store::session_value::{SessionRotateInjection, SessionWriteInjection};
pub use memory_store::signing::SwitchInjection;
pub use mock_plugin::{MockCompletion, MockPlugin};
pub use outbound::{
    INITIAL_TIME_LIMIT, OUTBOUND_PROXY_VARIABLES, OutboundCase, OutboundClientError,
    OutboundReport, OutboundSettings, OutboundViolation, PLUGIN_OUTBOUND_CONTRACT_URL,
    PluginOutboundCase, PluginOutboundReport, PluginOutboundSettings, PluginOutboundViolation,
    RedirectTally, StalledPeerReport, StalledPeerViolation, TestOutboundClient,
    TestPluginOutboundClient, TestUnscopedOutboundClient, assert_outbound_contract,
    assert_plugin_outbound_contract, assert_stalled_peer_contract, run_outbound_contract,
    run_plugin_outbound_contract, run_stalled_peer_contract,
};
pub use ports::{
    FixedAuthorizer, FixedClock, FixedHttp, FixedRng, HostPorts, MemorySink, StubSecrets,
};
pub use session_call::{SessionCall, SessionCallError, SessionCallOutcome};
pub use source_clock::SourceClock;
