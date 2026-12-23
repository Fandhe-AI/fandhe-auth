//! API Key／PAT の照合を通った結果の型（`AMTH-23` の型の分離だけ）。
//!
//! 人の本人の結果（`AuthenticatedSession`）とは別の独立した型で、共通の列挙子にも変換にもしない。
//! 作れるのは受理の分岐（`from_accepted`）だけで、scope の再判定を通った値（`CurrentScope`）と期限内の時刻が要る。
//! 持ち主の `PrincipalId` を返す読み取りは置かない。`&PrincipalId` を受ける人の操作へ渡せてしまうため。
//! 持ち主の渡し方は未決（`Q-2026-10-30-17`）。
//! 名前・置き場は仮称（spec の `Principal::ApiKey` とずれる）で人の確認待ち。確定を意味しない（`LIB-15`・`ACPT-7`）。

use core::fmt;

use super::scope::CurrentScope;
use super::store::{ApiKeyId, ApiKeyScope};
use crate::db_contract::PrincipalId;

/// 照合を通った API Key の結果。`Clone`・`Default`・`Display`・変換を持たない。
pub(crate) struct ApiKeyPrincipal {
    key_id: ApiKeyId,
    owner: PrincipalId,
    scope: ApiKeyScope,
}

impl ApiKeyPrincipal {
    /// 再判定を通った行と scope の組から作る。呼ぶのは照合の受理の分岐だけ（`audit::verify_api_key_recorded`）。
    ///
    /// - 前提: `now_ms` は再判定の後に読んだ時刻。
    /// - エラー: 再判定を待つ間に期限が切れていれば作らず、記録に使うキーの内部 ID を返す（`AMTH-19`）。
    pub(super) fn from_accepted(current: CurrentScope, now_ms: i64) -> Result<Self, ApiKeyId> {
        let (record, scope) = current.into_parts();
        let unexpired = record.is_unexpired_at(now_ms);
        let (key_id, owner) = record.into_parts();
        if !unexpired {
            return Err(key_id);
        }
        Ok(Self {
            key_id,
            owner,
            scope,
        })
    }

    pub(crate) fn key_id(&self) -> &ApiKeyId {
        &self.key_id
    }

    /// この呼び出しで要るとして再判定した scope だけを返す（キーの持つ scope の全部ではない）。
    pub(crate) fn scope(&self) -> &ApiKeyScope {
        &self.scope
    }

    /// 持ち主かどうかの比較だけ。識別子そのものは返さない。
    pub(crate) fn is_owned_by(&self, p: &PrincipalId) -> bool {
        &self.owner == p
    }
}

// AAUD-42・SECR-23: 内部 ID・持ち主・scope を出さない固定の文字列。
impl fmt::Debug for ApiKeyPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyPrincipal(..)")
    }
}
