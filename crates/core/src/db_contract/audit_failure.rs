//! 失敗の監査を業務の単位の後に書く口（TASK-601 1/4。AUDB-26）。
//!
//! 名前・型・操作の形はすべて仮称で人の確認待ち（ACPT-7）。3 種の種類と書き手は crate 内の `audit_writer` に置いた（#859）。契約テストは `fandhe-auth-db-tests` の `contract::audit::failure_cases`（#860）。変異 M23-1 は同 crate の `tests/mutation/audit_failure_m23_1.rs`（#861）。
//! 口を置いただけで AUDB-26 を満たしたことにはならず、満たすかは DB ごとの実装（組込み先）と契約テストで確かめる。

use std::future::Future;

use super::{AuditStore, NewAuditEntry, StoreError};

/// [`append_failure_audit_after`] の結果。業務の結果と、追記の成否（追記しなかったときは `None`）を持つ。欄は private。
///
/// 追記の失敗を握りつぶさず呼び出し元へ返す。外向きの結果を変えるかは呼び出し元が決める（THRT-25）。
/// `T` が秘密値を含みうるので `Debug` は実装しない（SECR-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::FailureAudited;
/// let _ = FailureAudited { business: 1, audit: None };
/// ```
#[must_use]
pub struct FailureAudited<T> {
    business: T,
    audit: Option<Result<(), StoreError>>,
}

impl<T> FailureAudited<T> {
    /// 業務の結果と追記の成否に分ける。`None` は追記しなかったこと。
    pub fn into_parts(self) -> (T, Option<Result<(), StoreError>>) {
        (self.business, self.audit)
    }
}

/// 業務の単位が終わった後に、失敗の監査を別の単位で 1 件追記する（AUDB-26）。
///
/// 1. `business` を最後まで待つ。契約の各操作は単位（確定か巻き戻し）が終わってから解決するので、ここが「業務の単位が終わった後」。
/// 2. 結果全体を `classify` に渡す。業務の `Err` に限らず、期限切れ（`Ok`）や再利用の検知も記録できる。
/// 3. `Some` のときだけ [`AuditStore::append_audit_entry`] を 1 回呼ぶ。追記の future は業務の後に作るので、順序は作りで決まる。
///
/// 再試行しない。成否不明の [`StoreError::Unknown`] もそのまま返す（AUDB-28）。
/// 成功の監査・状態を変える操作の記録は、この口でなく操作と同じ単位で書く（AUDB-52・HOST-11）。
///
/// ```
/// use fandhe_auth_core::db_contract::{
///     append_failure_audit_after, AuditKind, AuditStore, NewAuditEntry, StoreError,
/// };
/// struct Unit;
/// impl AuditStore for Unit {
///     fn append_audit_entry(
///         &self,
///         _: &NewAuditEntry,
///     ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
///         std::future::ready(Ok(()))
///     }
/// }
/// async fn run() {
///     let kind = AuditKind::new("login_failed").unwrap();
///     let done = append_failure_audit_after(
///         &Unit,
///         std::future::ready(Err::<(), ()>(())),
///         |r| r.is_err().then(|| NewAuditEntry::new(kind, 1)),
///     )
///     .await;
///     let (business, audit) = done.into_parts();
///     assert!(business.is_err() && matches!(audit, Some(Ok(()))));
/// }
/// # let _ = run;
/// ```
pub async fn append_failure_audit_after<S, T, F, C>(
    store: &S,
    business: F,
    classify: C,
) -> FailureAudited<T>
where
    S: AuditStore,
    F: Future<Output = T> + Send,
    T: Send,
    C: FnOnce(&T) -> Option<NewAuditEntry> + Send,
{
    let business = business.await;
    let audit = match classify(&business) {
        Some(entry) => Some(store.append_audit_entry(&entry).await),
        None => None,
    };
    FailureAudited { business, audit }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::db_contract::{AuditKind, Rejection};

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    fn entry(at: i64) -> NewAuditEntry {
        NewAuditEntry::new(AuditKind::new("login_failed").unwrap(), at)
    }

    /// 模擬（〔モック〕。契約の充足の根拠にしない）。追記のとき業務の終了印を記録する。
    struct Mock {
        done: Arc<AtomicBool>,
        calls: AtomicUsize,
        seen: Mutex<Vec<NewAuditEntry>>,
        saw_done: AtomicBool,
        result: Result<(), StoreError>,
    }

    impl Mock {
        fn new(done: Arc<AtomicBool>, result: Result<(), StoreError>) -> Self {
            Self {
                done,
                calls: AtomicUsize::new(0),
                seen: Mutex::new(Vec::new()),
                saw_done: AtomicBool::new(false),
                result,
            }
        }
    }

    impl AuditStore for Mock {
        fn append_audit_entry(
            &self,
            e: &NewAuditEntry,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.saw_done
                .store(self.done.load(Ordering::SeqCst), Ordering::SeqCst);
            self.seen.lock().unwrap().push(e.clone());
            std::future::ready(self.result)
        }
    }

    /// 1 回 `Pending` を返してから終了印を立てて解決する業務。
    async fn business<T>(done: Arc<AtomicBool>, out: T) -> T {
        let mut first = true;
        std::future::poll_fn(|cx| {
            if first {
                first = false;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        done.store(true, Ordering::SeqCst);
        out
    }

    #[test]
    fn appends_only_after_business_finished() {
        let done = Arc::new(AtomicBool::new(false));
        let m = Mock::new(done.clone(), Ok(()));
        let f = append_failure_audit_after(&m, business(done.clone(), Err::<(), ()>(())), |_| {
            Some(entry(1))
        });
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(f.as_mut().poll(&mut cx).is_pending());
        assert_eq!(m.calls.load(Ordering::SeqCst), 0);
        assert!(f.as_mut().poll(&mut cx).is_ready());
        assert_eq!(m.calls.load(Ordering::SeqCst), 1);
        assert!(m.saw_done.load(Ordering::SeqCst));
    }

    #[test]
    fn none_means_no_append() {
        let m = Mock::new(Arc::new(AtomicBool::new(true)), Ok(()));
        let (out, audit) =
            block_on(append_failure_audit_after(&m, async { 7 }, |_| None)).into_parts();
        assert_eq!(out, 7);
        assert!(audit.is_none());
        assert_eq!(m.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn some_appends_exactly_once_with_same_entry() {
        let m = Mock::new(Arc::new(AtomicBool::new(true)), Ok(()));
        let (_, audit) = block_on(append_failure_audit_after(&m, async { 1 }, |_| {
            Some(entry(9))
        }))
        .into_parts();
        assert!(matches!(audit, Some(Ok(()))));
        assert_eq!(m.calls.load(Ordering::SeqCst), 1);
        assert_eq!(m.seen.lock().unwrap()[0], entry(9));
    }

    #[test]
    fn append_failure_is_returned_not_retried() {
        for err in [
            StoreError::Unknown,
            StoreError::Rejected(Rejection::Expired),
        ] {
            let m = Mock::new(Arc::new(AtomicBool::new(true)), Err(err));
            let (out, audit) = block_on(append_failure_audit_after(&m, async { "x" }, |_| {
                Some(entry(1))
            }))
            .into_parts();
            assert_eq!(out, "x");
            assert_eq!(audit, Some(Err(err)));
            assert_eq!(m.calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn classifies_whole_outcome_not_only_err() {
        // 期限切れの形（`Ok(None)`）と巻き戻しの形（`Err`）の両方を判定できる。
        for out in [Ok::<Option<u8>, ()>(None), Err(())] {
            let m = Mock::new(Arc::new(AtomicBool::new(true)), Ok(()));
            let (_, audit) = block_on(append_failure_audit_after(&m, async move { out }, |r| {
                matches!(r, Ok(None) | Err(_)).then(|| entry(2))
            }))
            .into_parts();
            assert!(matches!(audit, Some(Ok(()))));
        }
    }

    /// 単位の模擬: 捨てられた（巻き戻した）単位の追記は消える。
    struct Unit {
        committed: Mutex<Vec<i64>>,
        pending: Mutex<Vec<i64>>,
    }

    #[test]
    fn independent_append_outlives_discarded_business_unit() {
        let u = Unit {
            committed: Mutex::new(vec![]),
            pending: Mutex::new(vec![]),
        };
        // 業務の単位に相乗りした追記（M23-1 の形）は巻き戻しで消える。
        u.pending.lock().unwrap().push(1);
        u.pending.lock().unwrap().clear(); // 巻き戻し
        assert!(u.committed.lock().unwrap().is_empty());
        // 口を通した追記は、業務の単位が終わった後に別の単位で残る。
        struct Own<'a>(&'a Unit);
        impl AuditStore for Own<'_> {
            fn append_audit_entry(
                &self,
                e: &NewAuditEntry,
            ) -> impl Future<Output = Result<(), StoreError>> + Send {
                self.0.committed.lock().unwrap().push(e.at_ms());
                std::future::ready(Ok(()))
            }
        }
        let store = Own(&u);
        let (r, audit) = block_on(append_failure_audit_after(
            &store,
            async {
                u.pending.lock().unwrap().push(2);
                u.pending.lock().unwrap().clear(); // 業務が巻き戻る
                Err::<(), ()>(())
            },
            |r| r.is_err().then(|| entry(3)),
        ))
        .into_parts();
        assert!(r.is_err() && matches!(audit, Some(Ok(()))));
        assert_eq!(*u.committed.lock().unwrap(), vec![3]);
    }
}
