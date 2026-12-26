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

/// 世代を指定した読み取りの結果。値を持つため `Debug` は実装しない。
#[non_exhaustive]
pub enum StoredRefresh {
    /// 記録が有効で世代が一致し、保存中の refresh がある。
    Current(SecretString),
    /// 記録が無いか、失効・ログアウト済み。世代によらずこれを返す。
    Missing,
    /// 記録は有効だが、世代が渡した値と違う。
    Superseded,
}

/// 条件つき保存の結果。保存の口の失敗（[`SessionLock::Error`]）とは別の型で返す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreRenewed {
    /// 条件が成り立ち、保存して世代を 1 進めた。
    Stored,
    /// 記録が無いか、失効・ログアウト済みか、世代が違うため、何も書かなかった。
    Superseded,
}

/// 更新が読み書きする共有の記録。排他と世代の契約は [`SessionLock`] を引き継ぐ。
///
/// 実装が守る条件（型では保証できない）:
/// - 失効・ログアウトしたセッションの記録では、どの世代を渡しても、読み取りは
///   [`StoredRefresh::Missing`]、保存は [`StoreRenewed::Superseded`] を返す。印を付けて
///   refresh を残す作りでも同じ。
/// - 失効で消すときも世代を進め、同じ key を再び使うなら前の世代に戻さない。
/// - [`SessionLock::generation`] は、排他の取得と同じ最新の記録を読む（遅れた複製を読まない）。
/// - 失効させる側は排他を取らないことがあり、貸出の期限も切れうる。読み取りと保存は、排他を
///   持つことを条件の代わりにせず、それぞれ 1 つの原子的な操作で記録を確かめる。
/// - ログアウトさせる側は、Provider の側の系列も失効させる。この記録を消すだけでは、進行中の更新が
///   Provider から得た組は Provider の側で無効にならない。
pub trait SessionTokenStore<K: ?Sized>: SessionLock<K> {
    /// 保存中の refresh を読む。排他を取った後にだけ呼ばれる。
    ///
    /// refresh・失効の有無・世代を 1 つの原子的な読み取りで見る。世代が `observed` と違う記録の
    /// refresh は返さない（別の更新が書いた値を消費して捨てると、系列が失効しうる。AUDB-19）。
    fn load_refresh(
        &self,
        key: &K,
        observed: u64,
    ) -> impl Future<Output = Result<StoredRefresh, Self::Error>>;

    /// 記録が有効で、その世代が `observed` と等しいときだけ、新しい組を保存して世代を 1 進める。
    /// 排他を持つ間に呼ばれる。`observed` は、更新の判断に使い、排他を取った時点の世代と
    /// 一致を確かめた値。
    ///
    /// 実装が守る条件（型では保証できない）:
    /// - 記録の有無・失効と世代の確認・保存・世代の加算を、1 つの原子的な操作で行う。
    /// - 条件が成り立たなければ何も書かず、消された記録を作り直さずに
    ///   [`StoreRenewed::Superseded`] を返す。
    /// - 条件を確かめられない失敗は `Err` にする。
    fn store_renewed(
        &self,
        key: &K,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> impl Future<Output = Result<StoreRenewed, Self::Error>>;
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
    /// 保存中の記録（refresh・世代）を読めなかった。Provider へは出していない。
    LoadFailed,
    /// 保存中の refresh が無い（記録が無いか、失効・ログアウト済み）。Provider へは出していない。
    NoStoredRefresh,
    /// Provider が拒否した。
    Rejected,
    /// Provider の結果が分からない。回転済みなら、古い値の再提示で系列が失効しうる（AUDB-19）。
    Unavailable,
    /// 回転は済んだが、保存の口が失敗を返した。保存できたかは分からない（できた場合を含む）ので、
    /// 記録を読み直す。保存できていなければ、古い値の再提示で系列が失効しうる（AUDB-19）。
    StoreFailed,
    /// Provider への更新の間に記録が失効・消去されたか書き換えられ、保存しなかった。
    ///
    /// Provider 側の回転は済んでおり、得た新しい組は捨てる（アクセストークンも返さない）。捨てた
    /// アクセストークンは期限まで、捨てた refresh は系列が失効されていなければ、Provider 側で有効な
    /// まま残りうる。ログアウトさせる側が Provider の系列も失効させることが前提
    /// （[`SessionTokenStore`]）。呼び出し側は記録を読み直す。
    Superseded,
}

impl fmt::Display for SessionRefreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SessionRefreshError::Coalesce(_) => "refresh coordination failed",
            SessionRefreshError::LoadFailed => "stored session record could not be read",
            SessionRefreshError::NoStoredRefresh => "no stored refresh token",
            SessionRefreshError::Rejected => "refresh request was rejected",
            SessionRefreshError::Unavailable => "refresh request outcome is unknown",
            SessionRefreshError::StoreFailed => "storing renewed tokens failed; outcome is unknown",
            SessionRefreshError::Superseded => {
                "session record changed during refresh; renewed tokens were discarded"
            }
        })
    }
}

impl std::error::Error for SessionRefreshError {}

/// セッションの key で更新を求める入口。インスタンス内で束ね、インスタンスをまたいで排他する。
///
/// - 前提: key はセッションごとに一意の非秘密の識別子。呼び出し元の本人のものかは組込み先が確かめる。
/// - 戻り値と誤りは [`SessionRefresher::run`]。`Debug` は実装しない。
pub struct SessionRefresher<K, S, P> {
    coalescer: SharedRefreshCoalescer<K, Result<Option<SecretString>, SessionRefreshError>, S>,
    port: P,
}

impl<K, S, P> SessionRefresher<K, S, P> {
    /// 保存の口と Provider の口から入口を作る。
    ///
    /// `observed` に渡す世代は [`SessionRefresher::generation`] で読む。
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
    /// 排他を取らずに、`key` の記録の今の世代を読む。
    ///
    /// - 前提: 更新が要ると判断するときに、判断の材料と一緒に読み、[`SessionRefresher::run`] の
    ///   `observed` に渡す。
    /// - 誤り: 読めなければ [`SessionRefreshError::LoadFailed`]。口の誤りの内容は返さない。
    pub async fn generation(&self, key: &K) -> Result<u64, SessionRefreshError> {
        self.coalescer
            .lock()
            .generation(key)
            .await
            .map_err(|_| SessionRefreshError::LoadFailed)
    }

    /// `key` のセッションの refresh を更新し、新しいアクセストークンを返す。
    ///
    /// - 前提: `observed` は要否の判断時の世代。future は捨てず完了させる（保存前に捨てると新しい値を失う）。
    /// - 戻り値: [`SharedRefresh::RenewedElsewhere`] なら Provider へは出していないので記録を読み直す。
    ///   排他の取得時か読み取り時に世代が違えばこれになり、他の更新のほか失効・書き換えの場合を含む
    ///   （更新の成功もセッションの有効も意味しない）。読み直すときは失効の有無も確かめ、失効・
    ///   ログアウト済みなら残っている値を使わない。値が無ければ更新できていない。
    /// - 呼び直し: 回数を限る。この入口は内部で繰り返さない。
    /// - 誤り: 口の誤りの内容は返さない。同じインスタンスの後続も先頭と同じ誤りを受ける。
    /// - 失敗後: `Rejected`・`Unavailable` では入口は保存を呼ばず、世代を進めない。`StoreFailed` では
    ///   世代が進んだか分からない。世代が進んでいなければ、排他を待つ他のインスタンスは同じ refresh を
    ///   再び出す（回転済みなら系列が失効しうる。AUDB-19）。
    /// - `Superseded`: 保存の条件が成り立たなかった。アクセストークンは返さない。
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
                renew(store, port, &lead_key, observed).await
            })
            .await
            .map_err(SessionRefreshError::Coalesce)?;
        match shared {
            SharedRefresh::Renewed(result) => result.map(|access| {
                // `None` は読み取りの時点で世代が違い、Provider へ出していない。
                access.map_or(SharedRefresh::RenewedElsewhere, SharedRefresh::Renewed)
            }),
            SharedRefresh::RenewedElsewhere => Ok(SharedRefresh::RenewedElsewhere),
        }
    }
}

// 排他を持つ間に呼ぶ。新しい refresh は保存の口にだけ渡す。`None` は Provider へ出さずに終えた印。
async fn renew<K, S, P>(
    store: &S,
    port: &P,
    key: &K,
    observed: u64,
) -> Result<Option<SecretString>, SessionRefreshError>
where
    S: SessionTokenStore<K>,
    P: RefreshRequestPort,
{
    let loaded = store
        .load_refresh(key, observed)
        .await
        .map_err(|_| SessionRefreshError::LoadFailed)?;
    let stored = match loaded {
        StoredRefresh::Current(refresh) => refresh,
        StoredRefresh::Missing => return Err(SessionRefreshError::NoStoredRefresh),
        StoredRefresh::Superseded => return Ok(None),
    };
    let tokens = port.request_refresh(&stored).await.map_err(|e| match e {
        RefreshRequestFailed::Rejected => SessionRefreshError::Rejected,
        RefreshRequestFailed::Unavailable => SessionRefreshError::Unavailable,
    })?;
    let outcome = store
        .store_renewed(key, observed, &tokens)
        .await
        .map_err(|_| SessionRefreshError::StoreFailed)?;
    match outcome {
        StoreRenewed::Stored => Ok(Some(tokens.access_token)),
        StoreRenewed::Superseded => Err(SessionRefreshError::Superseded),
    }
}
