//! 失敗した試行 3 種の監査を業務の後に書く（TASK-601 2/4。AUDB-26・AAUD-3・AAUD-5）。
//!
//! 区分 B として種類と時刻（と任意の接続元）だけを書き、本人 ID・コード・credential は受けない
//! （HOST-10・HOST-13・SECR-23）。成功の記録はこの口で書かず、状態を変える操作と同じ単位で書く（HOST-11・AUDB-52）。
//! 各領域の結果から 3 種への当て方は呼び出し側が決める。拒否の種別は意味が重なる仮置きなので機械的に導かない。
//! `StoreError::Unknown`・`Retryable` はどの種にも当てない（業務が確定し成功の記録が同じ単位にある可能性があるため。
//! 安全側の仮置きで人の確認待ち）。refresh の再利用は同じ単位の失効の記録と二重に数えるおそれがあり、結線しない（未決）。
//! 名前はすべて仮称で人の確認待ち。〔モック〕の試験は AUDB-26 の充足の根拠にならない（ACPT-7・CG-2）。

use std::future::Future;

use super::{AuditEvent, AuditEventKind, AuditWriter};
use crate::db_contract::{AuditSource, AuditStore, FailureAudited, append_failure_audit_after};

/// 失敗した試行の 3 種。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailedAttempt {
    InvalidPasskey,
    ExpiredCode,
    ReuseDetected,
}

impl FailedAttempt {
    pub(crate) const fn event_kind(self) -> AuditEventKind {
        match self {
            Self::InvalidPasskey => AuditEventKind::FailedAttemptInvalidPasskey,
            Self::ExpiredCode => AuditEventKind::FailedAttemptExpiredCode,
            Self::ReuseDetected => AuditEventKind::FailedAttemptReuseDetected,
        }
    }
}

impl AuditEvent {
    /// 失敗した試行（区分 B。AAUD-3）。種類と時刻だけで作る。
    pub(crate) fn failed_attempt(attempt: FailedAttempt, at_ms: i64) -> Self {
        Self::new(attempt.event_kind(), at_ms)
    }
}

impl<S: AuditStore> AuditWriter<S> {
    /// 業務の単位が終わった後に、`classify` が `Some` を返した失敗を 1 件追記する（AUDB-26）。
    ///
    /// 再試行せず、追記の成否は戻り値で返す（AUDB-28・THRT-25）。成功には `None` を返す。
    /// 操作中のセッションを条件にする書き込みの拒否（`session_rejection` が `Some`）は `ReuseDetected` に当てない。
    pub(crate) async fn record_failed_attempt_after<T, F, C>(
        &self,
        business: F,
        at_ms: i64,
        source: Option<AuditSource>,
        classify: C,
    ) -> FailureAudited<T>
    where
        F: Future<Output = T> + Send,
        T: Send,
        C: FnOnce(&T) -> Option<FailedAttempt> + Send,
    {
        append_failure_audit_after(&self.store, business, move |t| {
            classify(t).map(|a| {
                let ev = AuditEvent::failed_attempt(a, at_ms);
                let ev = match source {
                    Some(s) => ev.with_source(s),
                    None => ev,
                };
                ev.entry().clone()
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_writer::test_support::block_on;
    use crate::db_contract::{NewAuditEntry, Rejection, StoreError};
    use crate::recovery_code_reissue::RecoveryCodeReissueError;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const ALL: [FailedAttempt; 3] = [
        FailedAttempt::InvalidPasskey,
        FailedAttempt::ExpiredCode,
        FailedAttempt::ReuseDetected,
    ];

    /// 模擬の DB（〔モック〕）。確定した行だけが `committed` に残る。
    #[derive(Clone)]
    struct Db {
        committed: Arc<Mutex<Vec<String>>>,
        appends: Arc<AtomicUsize>,
        finished: Arc<AtomicBool>,
        saw_finished: Arc<AtomicBool>,
        seen: Arc<Mutex<Vec<NewAuditEntry>>>,
        result: Result<(), StoreError>,
    }

    impl Db {
        fn new(result: Result<(), StoreError>) -> Self {
            Self {
                committed: Arc::default(),
                appends: Arc::default(),
                finished: Arc::default(),
                saw_finished: Arc::default(),
                seen: Arc::default(),
                result,
            }
        }

        /// 業務の単位。`commit` なら状態と成功の記録を確定し、そうでなければ巻き戻す。
        async fn unit(&self, commit: bool) {
            let pending = vec!["state".to_string(), "success_audit".to_string()];
            if commit {
                self.committed.lock().unwrap().extend(pending);
            }
            self.finished.store(true, Ordering::SeqCst);
        }

        fn count(&self, what: &str) -> usize {
            self.committed
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.as_str() == what)
                .count()
        }
    }

    impl AuditStore for Db {
        fn append_audit_entry(
            &self,
            e: &NewAuditEntry,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.appends.fetch_add(1, Ordering::SeqCst);
            self.saw_finished
                .store(self.finished.load(Ordering::SeqCst), Ordering::SeqCst);
            self.seen.lock().unwrap().push(e.clone());
            if self.result.is_ok() {
                self.committed
                    .lock()
                    .unwrap()
                    .push(e.kind().as_str().to_string());
            }
            std::future::ready(self.result)
        }
    }

    fn run(db: &Db, commit: bool, attempt: Option<FailedAttempt>) -> FailureAudited<bool> {
        let w = AuditWriter::new(db.clone());
        let d = db.clone();
        block_on(w.record_failed_attempt_after(
            async move {
                d.unit(commit).await;
                commit
            },
            5,
            None,
            move |_| attempt,
        ))
    }

    #[test]
    fn rolled_back_business_leaves_one_failure_record_per_kind() {
        // AUDB-26
        let mut codes = Vec::new();
        for a in ALL {
            let db = Db::new(Ok(()));
            let (ok, audit) = run(&db, false, Some(a)).into_parts();
            assert!(!ok && matches!(audit, Some(Ok(()))));
            assert_eq!(db.count("state") + db.count("success_audit"), 0);
            assert_eq!(db.committed.lock().unwrap().len(), 1);
            assert!(db.saw_finished.load(Ordering::SeqCst));
            codes.push(a.event_kind().code().as_str());
            assert_eq!(db.count(a.event_kind().code().as_str()), 1);
        }
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), 3);
    }

    #[test]
    fn success_records_stay_with_business_and_failures_add_none() {
        // HOST-11・AUDB-52: 成功 5・失敗 3 種 × 各 4。
        let db = Db::new(Ok(()));
        for _ in 0..5 {
            let (ok, audit) = run(&db, true, None).into_parts();
            assert!(ok && audit.is_none());
        }
        for a in ALL {
            for _ in 0..4 {
                let _ = run(&db, false, Some(a)).into_parts();
            }
        }
        assert_eq!(db.count("success_audit"), 5);
        assert_eq!(db.appends.load(Ordering::SeqCst), 12);
        let failures: usize = ALL
            .iter()
            .map(|a| db.count(a.event_kind().code().as_str()))
            .sum();
        assert_eq!(failures, 12);
        assert_eq!(db.committed.lock().unwrap().len(), 10 + 12);
    }

    #[test]
    fn none_appends_nothing() {
        // Unknown・Retryable に None を返す仮置きの形。
        let db = Db::new(Ok(()));
        let w = AuditWriter::new(db.clone());
        for e in [StoreError::Unknown, StoreError::Retryable] {
            let (r, audit) = block_on(w.record_failed_attempt_after(
                async move { Err::<(), _>(e) },
                1,
                None,
                |r| match r {
                    Err(StoreError::Rejected(Rejection::Expired)) => {
                        Some(FailedAttempt::ExpiredCode)
                    }
                    _ => None,
                },
            ))
            .into_parts();
            assert_eq!(r, Err(e));
            assert!(audit.is_none());
        }
        assert_eq!(db.appends.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn classify_maps_results_in_caller() {
        let db = Db::new(Ok(()));
        let w = AuditWriter::new(db.clone());
        for (r, want) in [
            (Rejection::Expired, FailedAttempt::ExpiredCode),
            (Rejection::AlreadyConsumed, FailedAttempt::ReuseDetected),
        ] {
            let _ = block_on(w.record_failed_attempt_after(
                async move { Err::<Option<()>, _>(StoreError::Rejected(r)) },
                1,
                None,
                |r| match r {
                    Err(StoreError::Rejected(Rejection::Expired)) => {
                        Some(FailedAttempt::ExpiredCode)
                    }
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => {
                        Some(FailedAttempt::ReuseDetected)
                    }
                    _ => None,
                },
            ));
            let seen = db.seen.lock().unwrap();
            assert_eq!(seen.last().unwrap().kind(), want.event_kind().code());
        }
    }

    #[test]
    fn a_refused_acting_write_is_not_recorded_as_reuse() {
        // SESS-38・THRT-25: 同じ使用済みの値でも、条件つきの書き込みの拒否は再利用の検知にしない。
        // 本番の分類は未配線で、下の分類は doc の約束の例示（docs/records/task-236-write-condition.md の 4.3）。
        type Written = Result<(), RecoveryCodeReissueError>;
        let db = Db::new(Ok(()));
        let w = AuditWriter::new(db.clone());
        let consumed = StoreError::Rejected(Rejection::AlreadyConsumed);
        let refused: Written = Err(RecoveryCodeReissueError::Reissue(consumed));
        let (_, audit) = block_on(w.record_failed_attempt_after(
            async move { refused },
            1,
            None,
            |r: &Written| match r {
                Err(e) if e.session_rejection().is_some() => None,
                Err(RecoveryCodeReissueError::Reissue(e)) if *e == consumed => {
                    Some(FailedAttempt::ReuseDetected)
                }
                _ => None,
            },
        ))
        .into_parts();
        assert!(audit.is_none());
        assert_eq!(db.appends.load(Ordering::SeqCst), 0);

        // 対照: コードの消費の使用済みは 1 件になる。
        let _ = block_on(w.record_failed_attempt_after(
            async move { Err::<(), _>(consumed) },
            1,
            None,
            |r| match r {
                Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => {
                    Some(FailedAttempt::ReuseDetected)
                }
                _ => None,
            },
        ));
        assert_eq!(db.appends.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn append_error_is_returned_once() {
        // AUDB-28・THRT-25
        for err in [
            StoreError::Unknown,
            StoreError::Rejected(Rejection::Expired),
        ] {
            let db = Db::new(Err(err));
            let (_, audit) = run(&db, false, Some(FailedAttempt::InvalidPasskey)).into_parts();
            assert_eq!(audit, Some(Err(err)));
            assert_eq!(db.appends.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn carries_only_kind_time_and_source() {
        // AAUD-3・HOST-13
        let db = Db::new(Ok(()));
        let w = AuditWriter::new(db.clone());
        let peer = "192.0.2.7".parse().unwrap();
        let _ = block_on(w.record_failed_attempt_after(
            async {},
            9,
            Some(AuditSource::new(peer, None)),
            |()| Some(FailedAttempt::InvalidPasskey),
        ));
        let seen = db.seen.lock().unwrap();
        let e = &seen[0];
        assert_eq!(e.source().map(|s| s.peer()), Some(peer));
        assert!(e.actor().is_none() && e.target().is_none() && e.detail().is_none());
        assert_eq!(e.at_ms(), 9);
    }
}
