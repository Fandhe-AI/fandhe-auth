//! 領域「WebAuthn の state」の契約 trait（TASK-584 2/8。AUDB-1）。
//!
//! 名前は仮称で人の確認待ち。操作は後続の段（TASK-588）で足す。
//! passkey の一部は任意の別 crate へ移る予定（B-store、`D-2026-12-03-20`）。`LIB-15` の判定の記録までは今の置き場で扱う。

// TODO(TASK-588): WebAuthn の stateの操作を足す（原子的な操作の名前は領域の意味で付ける）。
/// WebAuthn の stateの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 消費は期限の判定を含む 1 つの条件付きの更新で、成功はちょうど 1 件（AUDB-9・AUDB-16）。
pub trait WebauthnStateStore: Send + Sync {}
