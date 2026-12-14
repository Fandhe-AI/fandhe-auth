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

/// 同じ credential ID に同時に出す登録の本数。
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

/// ADB-1（AUDB-8）: 同じ credential ID を 64 本で同時に登録する試行を 100 回行い、
/// 各試行で成功がちょうど 1 件、残りは全て「登録済み」であること。
/// `Retryable`・`Unknown`・ほかの拒否は「残り」に数えず不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn concurrent_registration<S: CredentialStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let principal = PrincipalId::new(vec![1u8; 16]).ok_or("principal id")?;
        for attempt in 0..ATTEMPTS {
            let mut id = vec![ID_TAG; 32];
            id[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
            let credential_id = CredentialId::new(id).ok_or("credential id")?;
            let new = NewCredential::new(principal.clone(), credential_id);
            let futs: Vec<StoreFuture<'_>> = (0..PARALLEL)
                .map(|_| -> StoreFuture<'_> { Box::pin(store.register_credential(&new)) })
                .collect();
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let dup = results
                .iter()
                .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered))))
                .count();
            if ok != 1 || dup != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_registered={dup} of {PARALLEL}"
                ));
            }
        }
        Ok(())
    })
}
