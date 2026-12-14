//! credential 登録の PostgreSQL 参照実装（試験専用。TASK-587 2/4。AUDB-8）。
//!
//! 復旧コードの 1 コード 1 行の保存と消費も同じ crate に置く（TASK-590 2/4。AUDB-12）。
//!
//! 本番のビルドには含めない。本番の DB 実装と migration は組込み先の担当で、ここでは作らない
//! （DPOL-38・LIB-14）。名前・置き場は仮称で、人の確認待ち。
//! この実装の合格は組込み先の実装の合格に数えず、AUDB-8 の確定にもならない（ACPT-7）。

#![forbid(unsafe_code)]

mod credential;
mod recovery_code;

pub use credential::{PgCredentialStore, install_schema};
pub use recovery_code::{
    PgRecoveryCodeStore, consume_recovery_code_in, install_recovery_code_schema,
};
