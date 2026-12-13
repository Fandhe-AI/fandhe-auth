//! 領域「credential」の契約 trait（TASK-584 2/8。AUDB-1）。
//!
//! 名前は仮称で人の確認待ち。操作は後続の段（TASK-587・TASK-606）で足す。
//! passkey 等の一部は任意の別 crate へ移る予定（B-store、`D-2026-12-03-20`）。`LIB-15` の判定の記録までは今の置き場で扱う。

// TODO(TASK-587): credentialの操作を足す（原子的な操作の名前は領域の意味で付ける）。
/// credentialの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 登録は 1 操作で、全体で一意・1 本人だけに属することを守る（AUDB-8）。
pub trait CredentialStore: Send + Sync {}
