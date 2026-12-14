//! 領域「本人」の契約 trait（TASK-584 2/8。AUDB-1）。
//!
//! 名前は仮称で人の確認待ち。本人の作成は招待の消費の 1 操作の中で行う（`InvitationStore::redeem_invitation`。AUDB-14）。
//! 04 の仮称 `UserStateStore`（lifecycle）との関係は未決。

use std::fmt;

/// 本人の識別子（不透明なバイト列。仮称。表現・置き場・名前は人の確認待ち）。
///
/// 空は作れない。`Debug` は値を出さない（SECR-23）。UUID などの形は前提にしない。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PrincipalId(Vec<u8>);

impl PrincipalId {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalId(..)")
    }
}

/// 本人の永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 招待の消費・本人の作成・最初の credential の登録は 1 つの操作にする（AUDB-14）。置き場は `InvitationStore`（TASK-592 1/4）で、本人を単独で作る操作はこの trait に置かない。
pub trait PrincipalStore: Send + Sync {}
