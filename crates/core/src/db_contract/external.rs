//! 領域「外部ログインの接続の登録」の契約 trait（TASK-800 2/6。AUDB-83）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。型を置いただけで AUDB-83 を満たしたことにはならず、
//! 満たすかは組込み先のストレージ実装と契約テスト（`fandhe-auth-db-tests`）で確かめる。置き場は `split`（実装は組込み先）。
//!
//! - `put` は 1 操作で完結し、読んでから書く 2 呼び出しに割らない（AUDB-2・AUDB-3）。
//! - 同じ ID・同じ内容の再 `put` は状態を変えない。
//! - 同じ ID で内容が違う `put` は、**1 回の操作で全体を置き換える**（`D-2026-12-29-2` の (3)(c)）。古い内容と新しい内容が
//!   混ざった状態を残さない（並行の `list` にも、古い全体か新しい全体だけが見える。後半は契約テストの読み）。
//! - 登録の後に変えてはならない項目の拒否は、この口ではしない。登録簿の検査（保存の前の
//!   [`ConnectionRegistry::validate`](crate::external_login::ConnectionRegistry::validate) と、読み直しの
//!   [`load_next`](crate::external_login::ConnectionRegistry::load_next)）で行う。
//! - 代償: 2 人が同時に保存すると後の方が残り、先の人は気付けない。検査を通さずに保存すると、次の読み直しで全体が
//!   拒否される。
//! - `list` は保存した全件を、全ての欄を保って返す。順序は約束しない。返すのは未検査の値である。
//! - 切り詰めずに保存する。登録の検査は、URL と `client_id` を 8,192 バイトまで、`allowed_scopes` を空白でつないだ全長で
//!   8,192 バイトまで通す。`allowed_scopes` と `code_challenge_methods` の並びは順を保つ。接続 ID と Plugin の ID の長さの
//!   上限は未決（#8247）。

use std::future::Future;

use super::StoreError;
use crate::external_login::ExternalRegistration;

/// 接続の登録の保存（仮称）。
pub trait ExternalStore: Send + Sync {
    /// 登録を 1 件保存する。同じ ID・同じ内容の再保存は状態を変えない。同じ ID で内容が違えば、1 回の操作で全体を
    /// 置き換える（module の説明）。
    /// 接続 ID は完全一致で比べる（大文字小文字・空白・Unicode の正規化をそろえない。先頭だけで比べない）。
    fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 保存した登録を全件返す（順序は不定）。
    fn list_connection_registrations(
        &self,
    ) -> impl Future<Output = Result<Vec<ExternalRegistration>, StoreError>> + Send;
}
