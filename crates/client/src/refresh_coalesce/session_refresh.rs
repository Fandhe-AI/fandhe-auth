//! セッションの key で呼ぶ更新の入口（OCL-56・AUDB-20・AUDB-19）。
//!
//! 「排他を取る → 保存中の refresh を読む → Provider へ 1 回出す → 保存する → 排他を解放する」の順を固定し、
//! 直列化は [`SharedRefreshCoalescer`] を使う。排他の無い版と、束ね・排他を外す設定は置かない。
//! 保存と Provider への送信の実装は持たず（この crate は通信しない）、組込み先が口を実装する。

use std::fmt;
use std::future::Future;
use std::hash::Hash;

use fandhe_auth_secret::SecretString;

use super::CoalesceError;
use super::shared::{SessionLock, SharedRefresh, SharedRefreshCoalescer};

/// 更新で得た新しいトークンの組。`Debug` は固定の文字列で、値を出さない（SECR-11）。
pub struct RenewedTokens {
    access_token: SecretString,
    refresh_token: SecretString,
}

impl RenewedTokens {
    /// 新しいアクセストークンと refresh から組を作る。
    pub fn new(access_token: SecretString, refresh_token: SecretString) -> Self {
        RenewedTokens {
            access_token,
            refresh_token,
        }
    }

    /// 新しいアクセストークン。
    pub fn access_token(&self) -> &SecretString {
        &self.access_token
    }

    /// 新しい refresh。
    pub fn refresh_token(&self) -> &SecretString {
        &self.refresh_token
    }
}

impl fmt::Debug for RenewedTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RenewedTokens([REDACTED])")
    }
}

/// 更新が読み書きする共有の記録。排他と世代の契約は [`SessionLock`] を引き継ぐ。
pub trait SessionTokenStore<K: ?Sized>: SessionLock<K> {
    /// 保存中の refresh を読む。排他を取った後にだけ呼ばれる。保存が無ければ `None`。
    fn load_refresh(
        &self,
        key: &K,
    ) -> impl Future<Output = Result<Option<SecretString>, Self::Error>>;

    /// 新しい組を保存し、同じ原子性で世代を進める。排他を持つ間に呼ばれる。
    fn store_renewed(
        &self,
        key: &K,
        tokens: &RenewedTokens,
    ) -> impl Future<Output = Result<(), Self::Error>>;
}

/// Provider への更新が成功しなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefreshRequestFailed {
    /// Provider が拒否した。
    Rejected,
    /// 結果が分からない（通信の失敗・時間切れ等）。Provider で回転した可能性を含む。
    Unavailable,
}

/// Provider へ更新を 1 回出す口。既定の実装は置かない（HOST-23）。
///
/// 実装が守る条件（型では保証できない）:
/// - 値は本文で送り、URL に載せない。TLS を検証し、リダイレクトを追わない。
/// - 有限の時間で返す。内部で同じ値を出し直さない（AUDB-19）。
/// - 値を保持も記録もしない。
pub trait RefreshRequestPort {
    /// 提示した refresh で更新を 1 回求め、新しい組を返す。
    fn request_refresh(
        &self,
        refresh: &SecretString,
    ) -> impl Future<Output = Result<RenewedTokens, RefreshRequestFailed>>;
}

/// 更新の入口の誤り。内部で再試行しない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionRefreshError {
    /// 束ね・排他の失敗。
    Coalesce(CoalesceError),
    /// 保存中の refresh を読めなかった。Provider へは出していない。
    LoadFailed,
    /// 保存中の refresh が無い。Provider へは出していない。
    NoStoredRefresh,
    /// Provider が拒否した。
    Rejected,
    /// Provider の結果が分からない。回転済みなら、古い値の再提示で系列が失効しうる（AUDB-19）。
    Unavailable,
    /// 回転は済んだが新しい値を保存できず失った。古い値の再提示で系列が失効しうる（AUDB-19）。
    StoreFailed,
}

impl fmt::Display for SessionRefreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SessionRefreshError::Coalesce(_) => "refresh coordination failed",
            SessionRefreshError::LoadFailed => "stored refresh token could not be read",
            SessionRefreshError::NoStoredRefresh => "no stored refresh token",
            SessionRefreshError::Rejected => "refresh request was rejected",
            SessionRefreshError::Unavailable => "refresh request outcome is unknown",
            SessionRefreshError::StoreFailed => "renewed tokens could not be stored",
        })
    }
}

impl std::error::Error for SessionRefreshError {}

/// セッションの key で更新を求める入口。インスタンス内で束ね、インスタンスをまたいで排他する。
///
/// - 前提: key はセッションごとに一意の非秘密の識別子。呼び出し元の本人のものかは組込み先が確かめる。
/// - 戻り値と誤りは [`SessionRefresher::run`]。`Debug` は実装しない。
pub struct SessionRefresher<K, S, P> {
    coalescer: SharedRefreshCoalescer<K, Result<SecretString, SessionRefreshError>, S>,
    port: P,
}

impl<K, S, P> SessionRefresher<K, S, P> {
    /// 保存の口と Provider の口から入口を作る。
    ///
    /// `store` は取り出せないので、`observed` は同じ記録を指す別のハンドルの [`SessionLock::generation`] で読む。
    pub fn new(store: S, port: P) -> Self {
        SessionRefresher {
            coalescer: SharedRefreshCoalescer::new(store),
            port,
        }
    }
}

impl<K, S, P> SessionRefresher<K, S, P>
where
    K: Eq + Hash + Clone,
    S: SessionTokenStore<K>,
    P: RefreshRequestPort,
{
    /// `key` のセッションの refresh を更新し、新しいアクセストークンを返す。
    ///
    /// - 前提: `observed` は要否の判断時の世代。future は捨てず完了させる（保存前に捨てると新しい値を失う）。
    /// - 戻り値: [`SharedRefresh::RenewedElsewhere`] なら記録を読み直す。値が無ければ更新できていない。
    /// - 誤り: 口の誤りの内容は返さない。同じインスタンスの後続も先頭と同じ誤りを受ける。
    /// - 失敗後: `Rejected`・`Unavailable`・`StoreFailed` では世代が進まない。
    ///   排他を待つ他のインスタンスは同じ refresh を再び出す（回転済みなら系列が失効しうる。AUDB-19）。
    pub async fn run(
        &self,
        key: K,
        observed: u64,
    ) -> Result<SharedRefresh<SecretString>, SessionRefreshError> {
        let store = self.coalescer.lock();
        let port = &self.port;
        let lead_key = key.clone();
        let shared = self
            .coalescer
            .run(key, observed, move || async move {
                renew(store, port, &lead_key).await
            })
            .await
            .map_err(SessionRefreshError::Coalesce)?;
        match shared {
            SharedRefresh::Renewed(result) => result.map(SharedRefresh::Renewed),
            SharedRefresh::RenewedElsewhere => Ok(SharedRefresh::RenewedElsewhere),
        }
    }
}

// 排他を持つ間に呼ぶ。新しい refresh は保存の口にだけ渡す。
async fn renew<K, S, P>(store: &S, port: &P, key: &K) -> Result<SecretString, SessionRefreshError>
where
    S: SessionTokenStore<K>,
    P: RefreshRequestPort,
{
    let stored = store
        .load_refresh(key)
        .await
        .map_err(|_| SessionRefreshError::LoadFailed)?
        .ok_or(SessionRefreshError::NoStoredRefresh)?;
    let tokens = port.request_refresh(&stored).await.map_err(|e| match e {
        RefreshRequestFailed::Rejected => SessionRefreshError::Rejected,
        RefreshRequestFailed::Unavailable => SessionRefreshError::Unavailable,
    })?;
    store
        .store_renewed(key, &tokens)
        .await
        .map_err(|_| SessionRefreshError::StoreFailed)?;
    Ok(tokens.access_token)
}
