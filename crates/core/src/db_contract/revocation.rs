//! 領域「失効と送信 outbox」の契約 trait（TASK-584 2/8。AUDB-1）。
//!
//! 名前は仮称で人の確認待ち。操作は後続の段（TASK-602・TASK-599）で足す。
//! 1 領域として 1 つの trait にする。04 の仮称 `OutboxStore` の操作もここへ足す。

// TODO(TASK-602): 失効と送信 outboxの操作を足す（原子的な操作の名前は領域の意味で付ける）。
/// 失効と送信 outboxの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
pub trait RevocationStore: Send + Sync {}
