//! 領域「本人」の契約 trait（TASK-584 2/8。AUDB-1）。
//!
//! 名前は仮称で人の確認待ち。操作は後続の段（TASK-592）で足す。
//! 04 の仮称 `UserStateStore`（lifecycle）との関係は未決。

// TODO(TASK-592): 本人の操作を足す（原子的な操作の名前は領域の意味で付ける）。
/// 本人の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
pub trait PrincipalStore: Send + Sync {}
