//! 領域「credential」の契約テストの本体（TASK-587）。
//!
//! 同時登録のケース（ADB-1・AUDB-8）は戻り値だけで判定する。行数の確認は参照実装の試験が持つ。
//! 実際の複数接続の並行は実装側（接続プール）が担い、ここは future を同時に poll して出す。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    CredentialId, CredentialStore, NewCredential, PrincipalId, Rejection, StoreError,
};
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

/// 同じ credential ID に同時に出す登録の本数（本人ごとに 1 本。128 人分は u8 に収まる）。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;
/// このケースの ID の先頭に置く印。ほかのケースと衝突させない。
const ID_TAG: u8 = 0xA1;

type StoreFuture<'a> = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;
type Slot<'a, T> = (Pin<Box<dyn Future<Output = T> + Send + 'a>>, Option<T>);

/// ランタイムを持たない join。表の順に poll し、全部終わったら結果を順に返す。
fn join_all<'a, T: Send + 'a>(
    futs: Vec<Pin<Box<dyn Future<Output = T> + Send + 'a>>>,
) -> impl Future<Output = Vec<T>> + Send + 'a {
    let mut slots: Vec<Slot<'a, T>> = futs.into_iter().map(|f| (f, None)).collect();
    std::future::poll_fn(move |cx| {
        let mut pending = false;
        for (fut, out) in slots.iter_mut() {
            if out.is_none() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(v) => *out = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(slots.iter_mut().filter_map(|(_, o)| o.take()).collect())
        }
    })
}

/// credentialの契約のケース表。
pub fn cases<S: CredentialStore>() -> Vec<Case<S>> {
    vec![Case {
        id: "ADB-1",
        run: concurrent_registration::<S>,
    }]
}

/// 本人 ID（16 バイトを `n` で埋める）から本人を作る。
fn principal(n: usize) -> Option<PrincipalId> {
    PrincipalId::new(vec![(n + 1) as u8; 16])
}

/// 同じ credential ID を、`first..first + PARALLEL` 番目の別々の本人から同時に登録し、
/// (成功の件数, 「登録済み」の件数) を返す。
async fn register_from_distinct_principals<S: CredentialStore>(
    store: &S,
    credential_id: &CredentialId,
    first: usize,
) -> Result<(usize, usize), &'static str> {
    let mut news = Vec::with_capacity(PARALLEL);
    for k in first..first + PARALLEL {
        let p = principal(k).ok_or("principal id")?;
        news.push(NewCredential::new(p, credential_id.clone()));
    }
    register_all(store, &news).await
}

/// 同じ credential ID を、同じ 1 人の本人から 64 本同時に登録し、(成功の件数, 「登録済み」の件数) を返す。
async fn register_from_same_principal<S: CredentialStore>(
    store: &S,
    credential_id: &CredentialId,
) -> Result<(usize, usize), &'static str> {
    let p = principal(0).ok_or("principal id")?;
    let news: Vec<NewCredential> = (0..PARALLEL)
        .map(|_| NewCredential::new(p.clone(), credential_id.clone()))
        .collect();
    register_all(store, &news).await
}

async fn register_all<S: CredentialStore>(
    store: &S,
    news: &[NewCredential],
) -> Result<(usize, usize), &'static str> {
    let futs: Vec<StoreFuture<'_>> = news
        .iter()
        .map(|new| -> StoreFuture<'_> { Box::pin(store.register_credential(new)) })
        .collect();
    let results = join_all(futs).await;
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let dup = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered))))
        .count();
    Ok((ok, dup))
}

/// ADB-1（AUDB-8）: 各試行で次の 3 段を行う。
/// (i) 同じ credential ID を 64 の別々の本人から同時に登録し、成功がちょうど 1 件、残りは全て「登録済み」。
/// (ii) 登録後に、同じ ID を (i) と別の 64 の本人から同時に登録し、成功 0 件、全て「登録済み」
/// （別の本人への付け替え・上書きが 0）。
/// (iii) 別の credential ID を同じ 1 人の本人から 64 本同時に登録し、成功がちょうど 1 件、残りは全て「登録済み」。
/// これを 100 回行う。
/// `Retryable`・`Unknown`・ほかの拒否は「登録済み」に数えず不合格にする（AUDB-6・AUDB-28・AUDB-30）。
/// 行数と所有者の確認は参照実装の試験が持つ。
fn concurrent_registration<S: CredentialStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let mut id = vec![ID_TAG; 32];
            id[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
            let credential_id = CredentialId::new(id).ok_or("credential id")?;
            let (ok, dup) = register_from_distinct_principals(store, &credential_id, 0).await?;
            if ok != 1 || dup != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_registered={dup} of {PARALLEL}"
                ));
            }
            let (ok, dup) =
                register_from_distinct_principals(store, &credential_id, PARALLEL).await?;
            if ok != 0 || dup != PARALLEL {
                return Err(format!(
                    "attempt {attempt} after registration: success={ok} already_registered={dup} of {PARALLEL}"
                ));
            }
            let mut same = vec![ID_TAG ^ 0xFF; 32];
            same[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
            let same_id = CredentialId::new(same).ok_or("credential id")?;
            let (ok, dup) = register_from_same_principal(store, &same_id).await?;
            if ok != 1 || dup != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt} same principal: success={ok} already_registered={dup} of {PARALLEL}"
                ));
            }
        }
        Ok(())
    })
}
