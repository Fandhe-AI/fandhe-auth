//! 検査済みの接続だけを受ける登録の口（仮称 `ConnectionRegistry`。`PLG-42`・`D-2026-11-21-9` の (4)(g)）。
//!
//! 役割: [`ValidConnection`] を登録し、開始の入口が引く [`ConnectionLookup`] を満たす。
//! 契約: 同じ接続 ID の 2 重登録は拒否して集合を変えない。上書き・削除の口は置かない。
//! メモリ上だけの登録簿で、保存・I/O・ログは持たない（`DPOL-1`）。公開の登録の API はまだ無い。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no public registration entry exists yet (TASK-743); only tests call these"
    )
)]

use super::connection_validate::ValidConnection;
use super::{ConnectionId, ConnectionLookup, RegisteredConnection};

/// 登録の失敗。値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionRegisterError {
    /// 同じ接続 ID が登録済み。
    DuplicateConnectionId,
}

/// 接続の登録簿。
pub(crate) struct ConnectionRegistry {
    connections: Vec<ValidConnection>,
}

impl ConnectionRegistry {
    pub(crate) fn new() -> Self {
        Self {
            connections: Vec::new(),
        }
    }

    /// 検査済みの接続を足す。重複なら何も変えない。
    pub(crate) fn register(
        &mut self,
        connection: ValidConnection,
    ) -> Result<(), ConnectionRegisterError> {
        if self.connection(connection.connection_id()).is_some() {
            return Err(ConnectionRegisterError::DuplicateConnectionId);
        }
        self.connections.push(connection);
        Ok(())
    }

    /// 登録した接続を ID の完全一致で引く。照合の期待値はここから取る（`PLG-1`・`PLG-42`）。
    pub(super) fn connection(&self, id: &ConnectionId) -> Option<&ValidConnection> {
        self.connections.iter().find(|c| c.connection_id() == id)
    }

    /// 登録の件数。
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.connections.len()
    }
}

impl ConnectionLookup for ConnectionRegistry {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        self.connection(id)
            .map(|c| RegisteredConnection::new(c.connection_id().clone(), c.plugin_id().clone()))
    }
}
