//! 領域「外部ログインの接続の登録」の契約 trait（TASK-800 2/6。AUDB-83）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-83 を満たしたことにはならず、
//! 満たすかは組込み先のストレージ実装と契約テスト（`fandhe-auth-db-tests`）で確かめる。置き場は `split`（実装は組込み先）。
//!
//! - `put` は 1 操作で完結し、読んでから書く 2 呼び出しに割らない（AUDB-2・AUDB-3）。
//! - 同じ ID・同じ内容の再 `put` は状態を変えない。同じ ID で内容が異なる `put` は `Q-2026-11-02-13` で未決のため、契約に置かない。
//! - `list` は保存した全件を返す。順序は約束しない。

use std::future::Future;

use super::StoreError;
use crate::external_login::ExternalRegistration;

/// 接続の登録の保存（仮称）。
pub trait ExternalStore: Send + Sync {
    /// 登録を 1 件保存する。同じ ID・同じ内容の再保存は状態を変えない。
    fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 保存した登録を全件返す（順序は不定）。
    fn list_connection_registrations(
        &self,
    ) -> impl Future<Output = Result<Vec<ExternalRegistration>, StoreError>> + Send;
}
