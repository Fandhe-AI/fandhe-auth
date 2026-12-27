//! ログアウトの口。手元の記録の失効の後に、Provider の refresh の失効を求める（TASK-325。#8052）。
//!
//! 排他は取らず、世代の一致も条件にしない（進行中の更新を待たない）。型・関数の名前は仮称。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::session_refresh::{RefreshRevocationFailed, RefreshRevocationPort, SessionTokenStore};

/// ログアウトで記録を失効させる保存の口。
///
/// 実装が守る条件（型では保証できない）:
/// - 記録の失効・世代の加算・送信前の印の消去・refresh の取り出しを、1 つの原子的な操作で行う
///   （取り出しを分けると、間に成立した更新の新しい refresh を取り逃す）。
/// - 排他も世代の一致も条件にしない。印があっても成立し、保存中の refresh を返す。
/// - 記録が無ければ `Ok(None)`。失効済みで refresh が残っていれば返してよい。世代は戻さない。
/// - `Err` は確定したかが分からない失敗。呼び出し側は同じ key でもう一度ログアウトを呼ぶ。
///   確定していて呼び直しが `Ok(None)` だと、Provider へ一度も出ず refresh が有効なまま残りうる。
pub trait SessionLogoutStore<K: ?Sized>: SessionTokenStore<K> {
    /// 記録を失効させ、失効の直前に保存していた refresh を返す。
    fn revoke_session(
        &self,
        key: &K,
    ) -> impl Future<Output = Result<Option<SecretString>, Self::Error>>;
}

/// ログアウトが成立したときの、Provider の側の失効の結果。
#[must_use = "Provider の失効に失敗すると refresh が有効なまま残りうる"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderRevocation {
    /// 渡した refresh の失効を Provider が成功と答えた。系列の全体が失効したとは限らない。
    /// 渡すのは記録の失効の時点の値で、進行中の更新が先に消費していることがある。消費済みの値で系列を
    /// 失効しない Provider では、更新が `StoreFailed`・`SupersededUnrevoked` で終わる場合や途中で
    /// 捨てられた場合に、新しい refresh が有効なまま残りうる。
    Accepted,
    /// 渡す refresh が無く、Provider へ出していない。Provider の側で失効済みという意味ではない。
    /// `RecordNotRevoked` の後の呼び直しでこれなら、refresh が有効なまま残りうる。
    NotSent,
    /// Provider の失効に失敗した。記録は失効のまま。refresh は有効なまま残りうる。
    Failed(RefreshRevocationFailed),
}

/// ログアウトの失敗。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionLogoutError {
    /// 手元の記録の失効を確かめられなかった。Provider へは出していない。
    RecordNotRevoked,
}

impl fmt::Display for SessionLogoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SessionLogoutError::RecordNotRevoked => "session record could not be revoked",
        })
    }
}

impl std::error::Error for SessionLogoutError {}

/// セッションの key でログアウトする口。`Debug` は実装しない。
pub struct SessionLogout<S, R> {
    store: S,
    port: R,
}

impl<S, R> SessionLogout<S, R> {
    /// 保存の口と Provider の失効の口から作る。
    pub fn new(store: S, port: R) -> Self {
        SessionLogout { store, port }
    }

    /// `key` の記録を失効させ、その後に Provider の refresh の失効を 1 回求める。
    ///
    /// - 前提: key が本人のものかは組込み先が確かめる。future は最後まで走らせる（捨てると Provider の失効が出ないことがある）。
    /// - 戻り値: `Ok` はログアウト成立。どの結果も系列の失効は保証しない（[`ProviderRevocation`]）。
    /// - 誤り: 記録の失効の失敗。口の誤りの内容は返さない。失効が確定していることもある（[`ProviderRevocation::NotSent`]）。
    /// - 世代を条件にした失効（`Rejected`・`Unresolved` の後）の代わりにしない。無条件に失効させる。
    pub async fn logout<K>(&self, key: &K) -> Result<ProviderRevocation, SessionLogoutError>
    where
        K: ?Sized,
        S: SessionLogoutStore<K>,
        R: RefreshRevocationPort,
    {
        let refresh = self
            .store
            .revoke_session(key)
            .await
            .map_err(|_| SessionLogoutError::RecordNotRevoked)?;
        let Some(refresh) = refresh else {
            return Ok(ProviderRevocation::NotSent);
        };
        Ok(match self.port.revoke_refresh(&refresh).await {
            Ok(()) => ProviderRevocation::Accepted,
            Err(failed) => ProviderRevocation::Failed(failed),
        })
    }
}
