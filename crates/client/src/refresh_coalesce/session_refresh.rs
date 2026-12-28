//! セッションの key で呼ぶ更新の入口（OCL-56・AUDB-20・AUDB-19）。
//!
//! 「排他を取る → 送信前の印を置いて保存中の refresh を読む → Provider へ 1 回出す → 保存する →
//! （保存が不成立なら新しい refresh を失効する） → 排他を解放する」の順を固定し、
//! 直列化は [`SharedRefreshCoalescer`] を使う。排他の無い版と、束ね・排他を外す設定は置かない。
//! 保存と Provider への送信の実装は持たず（この crate は通信しない）、組込み先が口を実装する。

use std::fmt;
use std::future::Future;
use std::hash::Hash;

use fandhe_auth_secret::SecretString;

use super::CoalesceError;
use super::shared::{SessionLock, SharedRefresh, SharedRefreshCoalescer};

mod relogin;
mod revocation;

pub use relogin::ReloginNeed;
pub use revocation::{RefreshRevocationFailed, RefreshRevocationPort};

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

/// 送信前の印の番号。どの送信が置いた印かを区別する（秘密値ではない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendMark(u64);

impl SendMark {
    /// 保存の口が振る番号から作る。同じ key では、解けた印の番号も使い直さない。
    pub fn new(number: u64) -> Self {
        SendMark(number)
    }

    /// 番号。
    pub fn number(self) -> u64 {
        self.0
    }
}

/// 送信の開始（[`SessionTokenStore::begin_refresh`]）の結果。値を持つため `Debug` は実装しない。
#[non_exhaustive]
pub enum StoredRefresh {
    /// 記録が有効で世代が一致し、印が無かったので、印を置いた。
    Current {
        /// 保存中の refresh。
        refresh: SecretString,
        /// この呼び出しが置いた印。
        mark: SendMark,
    },
    /// 記録が無いか、失効・ログアウト済み。世代によらずこれを返す。
    Missing,
    /// 記録は有効だが、世代が渡した値と違う。
    Superseded,
    /// 記録は有効で世代も一致するが、印がある（前の送信の結果が分かっていない）。
    Unresolved,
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
/// - 送信前の印は、全インスタンスが見る共有の記録に持つ。印が解けるのは、世代を進める書き換え
///   （保存の成立・失効・再ログイン）と [`SessionTokenStore::release_mark`] だけで、世代を進める
///   書き換えは同じ原子的な操作で印を消す。時間の経過や排他の解放では解かない。
/// - 読み取り・保存・印の解放は、有限の時間で結果（成功か失敗）を返す。保存は 1 回の更新で 2 回呼ばれうるので、
///   貸出の期限（[`SessionLock`]）はその 2 回分と失効の口の時間を含める。
/// - ログアウトさせる側は、Provider の側の系列も失効させる。この記録を消すだけでは、進行中の更新が
///   Provider から得た組は Provider の側で無効にならない。記録の失効と保存中の refresh の失効の要求を
///   まとめた口は [`SessionLogout`](super::session_logout::SessionLogout)（系列の失効は保証しない）。
pub trait SessionTokenStore<K: ?Sized>: SessionLock<K> {
    /// 保存中の refresh を読み、送信前の印を置く。排他を取った後、送信の前にだけ呼ばれる。
    ///
    /// 失効の有無・世代・印を確かめ、印を置いて refresh を返すまでを 1 つの原子的な操作で行う
    /// （読み取りと印を分けると、間に貸出の期限切れが入り、2 者が同じ値を出しうる）。判定の順は
    /// [`StoredRefresh::Missing`]、[`StoredRefresh::Superseded`]、[`StoredRefresh::Unresolved`] で、
    /// どれでもないときだけ [`StoredRefresh::Current`] を返す。世代が違う記録の refresh は返さない
    /// （別の更新が書いた値を消費して捨てると、系列が失効しうる。AUDB-19）。`Err` のときは印が
    /// 残っていてもよい。
    fn begin_refresh(
        &self,
        key: &K,
        observed: u64,
    ) -> impl Future<Output = Result<StoredRefresh, Self::Error>>;

    /// 印を解く。送信した refresh が消費されていないと分かったときにだけ呼ばれる
    /// （[`RefreshRequestFailed::NotConsumed`]）。
    ///
    /// 記録の世代が `observed` と等しく、今の印が `mark` のときだけ、1 つの原子的な操作で解く。
    /// 違えば何も変えない（遅れた解放や二重の解放が、後から置かれた印を消さない）。`refresh` と
    /// 世代は変えない。解けなければ印が残り、以後は Provider へ出さない。
    fn release_mark(
        &self,
        key: &K,
        observed: u64,
        mark: SendMark,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    /// 記録が有効で、その世代が `observed` と等しいときだけ、新しい組を保存して世代を 1 進め、印を
    /// 消す（印があっても成立する）。排他を持つ間に呼ばれる。`observed` は、更新の判断に使い、排他を取った時点の世代と
    /// 一致を確かめた値。
    ///
    /// 実装が守る条件（型では保証できない）:
    /// - 記録の有無・失効と世代の確認・保存・世代の加算・印の消去を、1 つの原子的な操作で行う。
    /// - 条件が成り立たなければ何も書かず、消された記録を作り直さずに
    ///   [`StoreRenewed::Superseded`] を返す。
    /// - 条件を確かめられない失敗は `Err` にする。保存の層が内部で送り直した後の不成立も `Err` にする
    ///   （`Superseded` を返すと、保存済みかもしれない refresh が失効される）。
    /// - `Err` の後に、排他を持ったまま同じ引数でもう 1 回呼ばれうる。1 回目が確定していれば
    ///   条件が成り立たず、何も書かない（遅れて確定する場合も、書くのはどちらか 1 回だけ）。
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
    /// 提示した refresh 自体が無効だと Provider が答えた場合（`invalid_grant`）だけ。429・5xx・
    /// `invalid_client`（試行の制限の発動中、クライアント認証の誤りを含む。THRT-21）はここに入れない。
    Rejected,
    /// 提示した refresh が消費されていないと分かる失敗。該当は、その Provider がその応答を refresh の
    /// 消費より前に返すと確かめてあり、かつ経路（プロキシ・HTTP クライアント）が要求を自動で送り直さ
    /// ないと確かめた場合だけ。確かめていなければ [`RefreshRequestFailed::Unavailable`] にする。
    /// 例は、接続を確立できず 1 バイトも送っていない場合と、`invalid_client`・429（クライアント認証と
    /// 制限の判定が消費より前の Provider）。応答の種類だけでは決まらない。
    NotConsumed,
    /// 上以外の失敗。結果が分からない（5xx・時間切れ・切断・読めない応答等。Provider で回転した可能性を
    /// 含む）場合と、消費より前に返ると確かめていない応答。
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

/// 更新の入口の誤り。入口は Provider への送信を繰り返さない。
/// 再ログインが要るかの種類は [`SessionRefreshError::relogin_need`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionRefreshError {
    /// 束ね・排他の失敗。
    Coalesce(CoalesceError),
    /// 保存中の記録（refresh・世代）を読めなかった。Provider へは出していない。送信の開始で失敗した
    /// 場合は印が残りうる（次は [`SessionRefreshError::Unresolved`] になる）。
    LoadFailed,
    /// 保存中の refresh が無い（記録が無いか、失効・ログアウト済み）。Provider へは出していない。
    NoStoredRefresh,
    /// Provider が、提示した refresh 自体を無効と答えた（`invalid_grant`）。
    /// [`SessionRefresher::run`] に渡した世代の refresh についてだけ返る。呼び出し側は、記録の世代が
    /// [`SessionRefresher::run`] に渡した `observed` と一致するときだけ、1 つの原子的な操作で記録を
    /// 失効させ（別の更新が書いた記録を消さない）、Provider の系列も失効させてから（[`ReloginNeed`]）
    /// 再ログインへ進む。同じ世代で呼び直さない。
    /// 印は残るので、失効させるまで同じ世代は [`SessionRefreshError::Unresolved`] になる。
    Rejected,
    /// 送った refresh は消費されていない（[`RefreshRequestFailed::NotConsumed`]）。記録を失効させない。
    /// 回数を限って呼び直せる。印の解放に失敗していれば、呼び直しは
    /// [`SessionRefreshError::Unresolved`] になる。
    NotConsumed,
    /// Provider の結果が分からない。印が残り、この世代の refresh はもう出さない（呼び直しは
    /// [`SessionRefreshError::Unresolved`]）。呼び出し側がすることは `Unresolved` と同じ。
    Unavailable,
    /// 印がある（前の送信の結果が分かっていない）。Provider へは出していない。呼び出し側は記録を
    /// 読み直す。別の送信が進行中のこともある（保存が成立すれば世代が進む）。続くときは回数を限って
    /// 打ち切り、記録の世代が `observed` と一致する場合だけ原子的に失効させ、Provider の系列も
    /// 失効させてから再ログインへ進む。読み直すときは失効の有無も確かめ、失効・ログアウト済みなら
    /// 残っている値を使わない。
    Unresolved,
    /// 回転は済んだが、保存の口が失敗を返し、同じ条件の 1 回のやり直しでも保存を確かめられなかった。
    /// 保存できたかは分からない（1 回目が確定していた場合・後から確定する場合を含み、やり直しの前の
    /// 失効・書き換えもこれになる）ので、記録を読み直す。読み直すときは失効の有無も確かめ、失効・
    /// ログアウト済みなら残っている値を使わない。保存できていなければ印が残り、この世代の refresh は
    /// もう出さない（呼び直しは [`SessionRefreshError::Unresolved`]）。
    StoreFailed,
    /// Provider への更新の間に記録が失効・消去されたか書き換えられ、保存しなかった。
    ///
    /// 得た新しい組は返さず、捨てた refresh の失効は [`RefreshRevocationPort`] が成功を答えた。捨てた
    /// アクセストークンは期限まで有効なまま残りうる。呼び出し側は記録を読み直す。読み直すときは
    /// 失効の有無も確かめ、失効・ログアウト済みなら残っている値を使わない。
    Superseded,
    /// [`SessionRefreshError::Superseded`] と同じく保存しなかったが、捨てた refresh の失効を確かめ
    /// られず、Provider で有効なまま残りうる。
    ///
    /// 呼び出し側は値を受け取らないので再試行できない。数えて知らせ、必要なら Provider の系列を
    /// 失効させる。記録の扱いは `Superseded` と同じ。
    SupersededUnrevoked,
}

impl fmt::Display for SessionRefreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SessionRefreshError::Coalesce(_) => "refresh coordination failed",
            SessionRefreshError::LoadFailed => "stored session record could not be read",
            SessionRefreshError::NoStoredRefresh => "no stored refresh token",
            SessionRefreshError::Rejected => "refresh request was rejected",
            SessionRefreshError::NotConsumed => {
                "refresh request failed before the token was consumed"
            }
            SessionRefreshError::Unresolved => "a previous refresh request is unresolved",
            SessionRefreshError::Unavailable => {
                "refresh request did not succeed; outcome may be unknown"
            }
            SessionRefreshError::StoreFailed => "storing renewed tokens failed; outcome is unknown",
            SessionRefreshError::Superseded => {
                "session record changed during refresh; renewed tokens were discarded"
            }
            SessionRefreshError::SupersededUnrevoked => {
                "session record changed during refresh; revoking the discarded refresh token is unconfirmed"
            }
        })
    }
}

impl std::error::Error for SessionRefreshError {}

/// 束ねで共有する結果。先頭の `observed` と、先頭の更新の結果（`None` は Provider へ出さずに終えた印）。
type Led = (u64, Result<Option<SecretString>, SessionRefreshError>);

/// セッションの key で更新を求める入口。インスタンス内で束ね、インスタンスをまたいで排他する。
///
/// - 前提: key はセッションごとに一意の非秘密の識別子。呼び出し元の本人のものかは組込み先が確かめる。
/// - 戻り値と誤りは [`SessionRefresher::run`]。`Debug` は実装しない。
pub struct SessionRefresher<K, S, P> {
    coalescer: SharedRefreshCoalescer<K, Led, S>,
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
    P: RefreshRequestPort + RefreshRevocationPort,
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
    /// - 前提: `observed` は要否の判断時の世代。返る future は、要求の寿命から切り離した処理で
    ///   最後まで走らせる。途中で捨てると印が残り再ログインになり、失効も行われないことがある。
    /// - 戻り値: [`SharedRefresh::RenewedElsewhere`] なら自分の世代の refresh は Provider へ出して
    ///   いないので記録を読み直す。排他の取得時か読み取り時に世代が違う場合と、束ねた先頭の世代が
    ///   違う場合がこれになり、他の更新のほか失効・書き換えの場合を含む
    ///   （更新の成功もセッションの有効も意味しない）。読み直すときは失効の有無も確かめ、失効・
    ///   ログアウト済みなら残っている値を使わない。値が無ければ更新できていない。
    /// - 呼び直し: 回数を限る。この入口は Provider への送信を繰り返さない。
    /// - 束ね: 同じインスタンスで先頭と同じ `observed` を渡した後続は、先頭と同じ結果を受ける。違う
    ///   `observed` の後続には、先頭の成功・誤りの種類によらず [`SharedRefresh::RenewedElsewhere`] を
    ///   返し、先頭のアクセストークンは渡さない。束ね・排他の失敗（`Coalesce`）は世代によらず返る。
    /// - 誤り: 口の誤りの内容は返さない。
    /// - 保存の口が失敗を返したら、排他を持ったまま同じ条件でもう 1 回だけ保存する。Provider へは
    ///   出し直さない。
    /// - 送信前の印: 送る前に置き、消費されうる送信は世代ごとに 1 回にする。印が解けるのは保存の成立・
    ///   `NotConsumed` の解放・失効と再ログインだけ。`Rejected`・`Unavailable`・保存の失敗・送信の
    ///   開始より後の future の破棄では残り、後の要求は Provider へ出さず `Unresolved` になる
    ///   （実際は回転していなくても再ログインになる）。
    /// - `Superseded`・`SupersededUnrevoked`: 保存が不成立。新しい refresh の失効を 1 回だけ求める。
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
                // この closure は先頭だけが呼ぶので、添える値は先頭の世代になる。
                (observed, renew(store, port, &lead_key, observed).await)
            })
            .await
            .map_err(SessionRefreshError::Coalesce)?;
        match shared {
            // 先頭の結果は先頭の世代のもの。間に失効や再ログインがあると、違う世代の後続に
            // 前の記録のトークンや誤りが渡るので、種類によらず捨てる。
            SharedRefresh::Renewed((led, _)) if led != observed => {
                Ok(SharedRefresh::RenewedElsewhere)
            }
            SharedRefresh::Renewed((_, result)) => result.map(|access| {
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
    P: RefreshRequestPort + RefreshRevocationPort,
{
    let loaded = store
        .begin_refresh(key, observed)
        .await
        .map_err(|_| SessionRefreshError::LoadFailed)?;
    let (refresh, mark) = match loaded {
        StoredRefresh::Current { refresh, mark } => (refresh, mark),
        StoredRefresh::Missing => return Err(SessionRefreshError::NoStoredRefresh),
        StoredRefresh::Superseded => return Ok(None),
        StoredRefresh::Unresolved => return Err(SessionRefreshError::Unresolved),
    };
    let tokens = match port.request_refresh(&refresh).await {
        Ok(tokens) => tokens,
        Err(RefreshRequestFailed::Rejected) => return Err(SessionRefreshError::Rejected),
        Err(RefreshRequestFailed::Unavailable) => return Err(SessionRefreshError::Unavailable),
        Err(RefreshRequestFailed::NotConsumed) => {
            // 解放に失敗したら印が残り、出さない側に倒れる。呼び出し側へ返す理由は変えない。
            let _ = store.release_mark(key, observed, mark).await;
            return Err(SessionRefreshError::NotConsumed);
        }
    };
    let outcome = match store.store_renewed(key, observed, &tokens).await {
        Ok(outcome) => outcome,
        // 回転済みの組を失わないため、排他を持ったまま 1 回だけやり直す。世代の条件があるので
        // 二重には書かれない。不成立は 1 回目の確定と区別できないので、失敗のままにする。
        Err(_) => match store.store_renewed(key, observed, &tokens).await {
            Ok(StoreRenewed::Stored) => StoreRenewed::Stored,
            Ok(StoreRenewed::Superseded) | Err(_) => {
                return Err(SessionRefreshError::StoreFailed);
            }
        },
    };
    match outcome {
        StoreRenewed::Stored => Ok(Some(tokens.access_token)),
        // 書いていないと確定したときだけ失効する。`StoreFailed` は保存が確定しうるので失効しない。
        StoreRenewed::Superseded => match port.revoke_refresh(tokens.refresh_token()).await {
            Ok(()) => Err(SessionRefreshError::Superseded),
            Err(_) => Err(SessionRefreshError::SupersededUnrevoked),
        },
    }
}
