//! credential 登録の PostgreSQL 参照実装（試験専用。TASK-587 2/4。AUDB-8）。
//!
//! 本番のビルドには含めない。本番の DB 実装と migration は組込み先の担当で、ここでは作らない
//! （DPOL-38・LIB-14）。名前・置き場は仮称で、人の確認待ち。
//! この実装の合格は組込み先の実装の合格に数えず、AUDB-8 の確定にもならない（ACPT-7）。

#![forbid(unsafe_code)]

mod credential;

pub use credential::{PgCredentialStore, install_schema};
