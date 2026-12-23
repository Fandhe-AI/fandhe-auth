//! 提示された値の照合（`AMTH-17`・`AMTH-18`）。形とチェックサムを先に確かめ、鍵なし SHA-256 のハッシュで引き、
//! 返った行の保存済みのハッシュと提示のハッシュを定数時間で比べる（`ct_eq`）。
//!
//! 比較の時間差は測っていない（コードの読みだけ）。許容値は測って決める持ち越しで、追跡先は `TASK-766`（#5660）。
//! この段の成功は受理ではない。scope の再判定は呼び出し元（`audit::verify_api_key_recorded`）が通す。最後の使用の記録は呼ばない（`AMTH-20`）。

use core::fmt;

use super::scope::ScopeRefusal;
use super::store::{ApiKeyRecord, ApiKeyStore};
use super::{ApiKeyFormatError, ApiKeyPrefix, checked_hash};
use crate::db_contract::StoreError;
use crate::dpop::thumbprint::Sha256Port;

/// 照合の失敗。値・長さ・位置・ハッシュを持たない。外向きは `fold` で `ApiKeyRejected` に畳む（`THRT-25`・`AMTH-18`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApiKeyVerifyError {
    /// 形・チェックサムの誤り。引き当てはしていない（`AMTH-18`）。
    Format(ApiKeyFormatError),
    /// 未知・失効・期限切れ・ハッシュの不一致。区別しない。
    NotAccepted,
    /// 成否不明を含むストアの誤り。受理として扱わない（`AUDB-28`）。
    Store(StoreError),
    /// scope が足りない（`AMTH-19`）。`verify_api_key` は返さず、再判定の段で作る。
    Scope(ScopeRefusal),
}

impl fmt::Display for ApiKeyVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Format(_) => "malformed api key",
            Self::NotAccepted => "api key not accepted",
            Self::Store(_) => "api key store failure",
            Self::Scope(_) => "api key scope not permitted",
        })
    }
}

/// 提示された値を照合し、受理した行を返す。誤りがあればストアを引かない／受理しない（fail-closed）。
///
/// # Errors
///
/// 形の誤りは `Format`、ストアの誤りは `Store`、それ以外の拒否は `NotAccepted`。
pub(crate) async fn verify_api_key<S: ApiKeyStore>(
    store: &S,
    raw: &str,
    prefix: &ApiKeyPrefix,
    sha: &dyn Sha256Port,
    now_ms: i64,
) -> Result<ApiKeyRecord, ApiKeyVerifyError> {
    let hash = checked_hash(raw, prefix, sha).map_err(ApiKeyVerifyError::Format)?;
    let record = store
        .lookup_api_key(&hash, now_ms)
        .await
        .map_err(ApiKeyVerifyError::Store)?
        .ok_or(ApiKeyVerifyError::NotAccepted)?;
    // 期限・失効は引き当て側の責務だが、欠陥のあるストアが期限切れ・失効済みの行を返しても受理しない（多層防御）。
    // 失効の状態そのものを偽るストアは防げず、契約テスト（`store_contract_tests`）の責務。
    if !record.is_revoked() && now_ms < record.expires_at_ms() && record.matches(&hash) {
        Ok(record)
    } else {
        Err(ApiKeyVerifyError::NotAccepted)
    }
}
