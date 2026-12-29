//! 複数インスタンスにまたがる更新の排他の契約と、束ねとの結び付け（OCL-56・AUDB-20・AUDB-19）。
//!
//! 1 プロセス内の束ねだけでは、インスタンスごとに先頭が 1 件ずつ Provider へ出て系列が失効する。
//! 共有の記録の排他と、要求に結び付けた世代の比較で、インスタンスをまたいでも Provider へ出すのを 1 件にする。
//! 排他の実装（DB・共有キャッシュ）は組込み先のストレージが満たす条件で、この crate は作らない
//! （D-2026-10-17-32 の (1)、LIB-16）。束ねを外す設定・feature・環境変数は置かない。

use std::future::Future;
use std::hash::Hash;

use super::{CoalesceError, SessionRefreshCoalescer};

/// インスタンスをまたぐ、セッション単位の排他の契約。組込み先のストレージが満たす。
///
/// 満たす条件:
/// - 同じ key について、全インスタンスを通して同時に持てる排他は 1 つだけ。
/// - 世代は、保存中の refresh を書き換える（失効で消す場合を含む）たびに、書き換えと同じ原子性で
///   進む。進んだ世代は排他の解放より前に見える。
/// - 世代は減らない。開始・保存・解放・失効・再ログインのどの呼び出しも、`Err` を返すときを含めて、
///   世代を前の値へ戻さない。
/// - 更新の入口で使う記録の追加の条件は [`SessionTokenStore`](super::session_refresh::SessionTokenStore) が持つ。
/// - `Guard` の drop で解放する。プロセスが落ちたときの貸出の期限は組込み先が決める。期限は更新 1 回の
///   所要（更新の入口では 2 回分の保存と、失効の口の時間を含む）より長くする。短いと 2 者が同時に持ち、`AUDB-19` の系列の失効を招く。
/// - key はセッションごとに一意の非秘密の識別子にする。秘密値を使わず、key・結果をログ・誤りに出さない。
pub trait SessionLock<K: ?Sized> {
    /// 排他を持つ間だけ生かす印。drop（取り消し・panic の巻き戻しを含む）で解放する。
    type Guard;
    /// 排他・世代の読み取りの失敗。内容は呼び出し側へ出さない。
    type Error;

    /// 排他を取らずに、共有の記録の今の世代を読む。呼び出し側は、更新が要ると判断した時点の
    /// 保存中の refresh と同時にこれを読み、`run` の `observed` に渡す。
    fn generation(&self, key: &K) -> impl Future<Output = Result<u64, Self::Error>>;

    /// `key` の排他を取り、取った時点の世代と一緒に返す。
    fn acquire(&self, key: &K) -> impl Future<Output = Result<(Self::Guard, u64), Self::Error>>;
}

/// 共有の排他つきの更新の結果。
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SharedRefresh<T> {
    /// 自インスタンスの先頭が更新した結果（同じインスタンスの後続は複製を受け取る）。
    Renewed(T),
    /// 世代が違ったため、自分の世代の refresh は Provider へ出していない。他の更新のほか、失効・
    /// 書き換えの場合を含む。
    /// 更新の成功もセッションの有効も意味しない。呼び出し側は共有の記録を読み直す。
    RenewedElsewhere,
}

/// 1 プロセス内の束ねと、インスタンスをまたぐ排他を、順序を固定して合成する。
///
/// - 前提: 保存中の refresh は `run` に渡す `lead` の中（排他を取った後）で読む。`observed` は、
///   更新が要ると判断した時点の世代で、排他を取った後に読んだ世代と比べる。排他の中で読み直した
///   世代を基準にすると、他が保存した後・解放前に来た要求が重複して更新する（OCL-56・AUDB-20）。
///   `lead` の読み取りと保存は、記録が有効（失効・ログアウト済みでない）で世代が `observed` と
///   等しいときだけ行う。読み取りと保存は、それぞれ 1 つの原子的な操作で行う。通常は
///   [`SessionRefresher`](super::session_refresh::SessionRefresher) を使う（送信前の印も置く）。直接
///   使う場合も、送信の前に共有の記録へ印を原子的に置き、結果不明・保存失敗では解かない。
/// - 戻り値: 先頭は `lead` の結果、後続はその複製。排他を取った時点の世代が `observed` と違えば
///   [`SharedRefresh::RenewedElsewhere`]（`lead` は呼ばない）。
/// - 誤り: 排他の取得に失敗したら [`CoalesceError::SharedLockFailed`]。`lead` は呼ばず、
///   排他なしで交換に落とさず、内部で再試行しない。先頭も同じインスタンスの後続も同じ誤りを受ける。
/// - key・結果を `Debug`・誤りに出さない。`Debug` は実装しない。
pub struct SharedRefreshCoalescer<K, T, L> {
    inner: SessionRefreshCoalescer<K, Result<SharedRefresh<T>, CoalesceError>>,
    lock: L,
}

impl<K, T, L> SharedRefreshCoalescer<K, T, L> {
    pub fn new(lock: L) -> Self {
        SharedRefreshCoalescer {
            inner: SessionRefreshCoalescer::new(),
            lock,
        }
    }

    /// 合成した入口が、`lead` の中で同じ共有の記録を読み書きするための口。
    pub(super) fn lock(&self) -> &L {
        &self.lock
    }
}

impl<K, T, L> SharedRefreshCoalescer<K, T, L>
where
    K: Eq + Hash + Clone,
    T: Clone,
    L: SessionLock<K>,
{
    /// `key` の更新を、インスタンス内で束ね、インスタンスをまたいで排他して実行する。
    /// `observed` は、この更新が要ると判断した時点で読んだ世代。
    pub async fn run<F, Fut>(
        &self,
        key: K,
        observed: u64,
        lead: F,
    ) -> Result<SharedRefresh<T>, CoalesceError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        let lock = &self.lock;
        let lock_key = key.clone();
        self.inner
            .run(key, || async move {
                let Ok((guard, held)) = lock.acquire(&lock_key).await else {
                    return Err(CoalesceError::SharedLockFailed);
                };
                // 判断した後に世代が変わっていれば（他の更新・失効・書き換え）、`lead` を呼ばない。
                if held != observed {
                    drop(guard);
                    return Ok(SharedRefresh::RenewedElsewhere);
                }
                let value = lead().await;
                drop(guard);
                Ok(SharedRefresh::Renewed(value))
            })
            .await
            .and_then(|shared| shared)
    }
}
