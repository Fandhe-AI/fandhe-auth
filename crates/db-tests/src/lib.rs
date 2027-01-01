//! 契約テストの crate。ストレージ契約（AUDB）・外部ログイン Plugin（PLG）・依存ポート（HOST-24）の契約テストの本体と、
//! 依存ポートの模擬の部品（`mock`）を置く。
//!
//! 組込み先が自分のストレージ実装に対して `dev-dependencies` で流せる形で提供する
//! （LIB-11・LIB-12、DPOL-37）。
//!
//! 依存しないもの: PostgreSQL の実装・`sqlx`・DB ドライバ。SQL・ロック・SQLSTATE を持たず、
//! 契約の操作を呼んで結果を確かめるだけにする（DPOL-37・AUDB-3）。非同期ランタイム・
//! HTTP サーバー側の枠組みも持たない（LIB-2）。
//!
//! 変異の試験は、既定で無効の feature か別 crate に閉じ、環境変数だけで有効になる経路を
//! 作らない（DPOL-31・AUDB-4）。メモリ実装は試験用で、本番のビルドの依存に現れない（LIB-6）。
//! 変異の検知の枠は当面 `tests/mutation/` の中だけに置く（TASK-585。公開の形は TASK-718 で人が決める）。
//! メモリ実装の置き場は `crates/minimal-host`（名前は仮称）。契約 trait は core の `db_contract` にある（TASK-584）。
//!
//! 期待を緩めて試験を通さない（AUDB-6・AUDB-69）。
//!
//! - `contract`: 契約テストの本体。領域ごとの契約 trait を境界にしたケース表（ケースがあるのは auth_code・credential・device_request・recovery_code・audit の追記（`append_cases`）・写しの照合（`audit::copy::copy_cases`）・revocation の outbox の貸出（`outbox_lease_cases`）・session の接続 ID の失効（`connection_revocation_cases`・`lineage_revocation_cases`・2 回呼びの記録の `connection_revocation_record_cases`）・signing_key・webauthn_state・identity_link（`cases`・`summary::summary_cases`）・enrollment（`cases`）・墓標の台帳（`tombstone_ledger::cases`・`ledger_application::cases`・`ledger_settlement::cases`）だけで、ほかは 0 件。名前は仮称）。
//! - `mock`: 固定の時計・乱数・秘密（試験の部品。仮称）。
//! - `runner`: 契約テストを複数の DB 実装で流す道具（TASK-9）。ケースの形は非同期（仮称）。
//! - `suite`: 契約ごとに全部の表を流す入口と、その報告（組込み先が使う。仮称）。
//!
//! `client` の保存の口の契約ケースは [`contract::session_token_store`] と [`suite::session_token_store`]。
//! ログアウトの保存の口は、別の入口 [`suite::session_logout_store`] も流す。

#![forbid(unsafe_code)]

pub mod contract;
pub mod mock;
pub mod runner;
pub mod suite;

// 語と汎用 CRUD の trait の走査は `scripts/check-db-contract.sh`（`make db-contract`・`make check`）。
// TODO(TASK-718): 契約を壊す変異の一覧と、入口に対する検知を置く（#5235〜#5236）。
