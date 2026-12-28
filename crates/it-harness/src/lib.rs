//! 結合試験のハーネスの枠を置く crate（TASK-10）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 最小の組込み先（TASK-716）・DB（dev/postgres。TASK-5）・RP の stub（TASK-7）・console の stub
//! （TASK-8）をつなぐ本体の結合試験で、構成要素の起動と停止の入口を 1 か所にそろえる。呼び出し元は
//! 結合試験（試験ビルド）だけで、構成要素の実体は [`Component`] を実装して置く。
//!
//! 範囲外: 複数インスタンス・前段のリバースプロキシ・TLS の終端を含む統合の試験は組込み先の担当で、
//! ここには置かない。E2E（TASK-11）・計測と負荷（TASK-12）も別のハーネスで、区別のため `it-` を付けた。
//!
//! 依存の向き: 本体・Plugin からは依存しない（LIB-2・LIB-4）。試験専用の load-harness だけが試験（dev）で依存する
//! （TASK-12 5/10。許可表の行は人の確認待ち）。段階 1 のリリースのメンバーではない
//! （LIB-14・LIB-15）。名前・置き場は仮称で、人が確定する。
//!
//! 安全: 検証を外す意味の分岐・feature は作らない（DPOL-30〜32）。誤りの値に秘密値・接続文字列を載せない
//! （SECR-11・SECR-23）。stub の合格を実物の合格に数えない（A-2026-10-28-9・ACPT-7）。
//!
//! 最小の組込み先の構成要素は [`host`]（TASK-716。同じプロセス・保存先は型で選ぶ。既定はメモリ）。
//! 時計のずれを Host の時刻の源に結ぶ口は [`HostClock`]（TASK-716・#7887）。
//! 実行の記録（版・構成・日時）は [`record`]、障害注入の種類と記録の形式は [`fault`]（TASK-13。インスタンスの停止は Unix 限定）、
//! 2 サービスの SSO の構成は [`sso`]（TASK-662。発行者の実体は未起動。#1020）。
//! 追記専用の保存先への転送の差し替え口と本体は [`transfer`]（TASK-482。AAUD-11）。
//! 実行時に生成した秘密値の登録簿（走査の針の元）は [`scan_registry`]（TASK-500 2/6。AAUD-30。書き出しは Unix 限定）。
//! 登録簿の値の変種を面に掛ける走査は [`secret_scan`]（TASK-500 3/6。AAUD-30・AAUD-31。面の読み込みは Unix 限定）。
//! 走査の検出力の対照は [`secret_scan`] の `checked_scan`・`run_controls`（TASK-500 4/6。AAUD-31）。
//! ログの経路別の捕獲と誤りの応答の見本の収集は [`secret_scan`] の `collect`（TASK-518 2/6。SECR-23・SECR-26）。
//! 監査の応答と stub の記録の収集は [`secret_scan`] の `collect_store`（TASK-518 3/6。SECR-23・SECR-26）。
//! console の stub の保存先（受けた答え・配送の記録・注入の記録）の収集は [`secret_scan`] の `collect_console`（TASK-518 5/6。SECR-23・SECR-26）。
//! 認証 DB 全体のダンプの面は [`secret_scan`] の `collect_db_dump`（TASK-510 1/8。SECR-6）。後処理では `stop_with` から呼ぶ。
//! 認証 DB の論理バックアップとリストアは [`BackupHandle`]（TASK-510 5/8。SECR-6・SECR-24）。
//! 使い方と構成の下書きは `docs/harness/integration.md`、手順どおりのサンプルは `tests/sample.rs`。

#![forbid(unsafe_code)]

pub mod component;
pub mod console_stub;
pub mod database;
pub mod fault;
pub mod harness;
pub mod host;
mod host_clock;
pub mod record;
pub mod rp_stub;
pub mod scan_registry;
pub mod secret_scan;
pub mod sso;
pub mod transfer;

pub use component::{Component, ComponentKind};
pub use console_stub::{ConsoleStubComponent, ConsoleStubHandle, ConsoleStubSession};
pub use database::{
    BackupHandle, Database, DatabaseConfig, DatabaseEndpoint, DumpError, DumpHandle, EndpointHandle,
};
pub use fault::{FaultCategory, FaultKind, FaultRecord, FaultTimeline, RunMode};
pub use harness::{
    CompositionEntry, CompositionRecord, Harness, HarnessConfig, HarnessError, HarnessErrorKind,
    RunningHarness,
};
pub use host::{HostComponent, HostHandle};
pub use host_clock::HostClock;
pub use record::{RecordError, RunRecord, UtcTimestamp, VersionInfo};
pub use rp_stub::{RpStubComponent, RpStubHandle, RpStubSession};
pub use sso::{
    IdentitySource, IssuerInstance, ServiceClient, SsoCompositionError, SsoCompositionErrorKind,
    TwoServiceSso,
};
