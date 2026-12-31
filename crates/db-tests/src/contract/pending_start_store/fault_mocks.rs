//! 失敗を起こす 5 件の対照と、壊した模擬（試験専用。`D-2026-12-24-8`）。
//! 正しい模擬の保存先の外側に失敗を足す。行の鍵と値は比べない。模擬の合格は確定の根拠にしない（ACPT-7）。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fandhe_auth_client::pending_port::{
    PendingConsume, PendingPeek, PendingPut, PendingStartKey, PendingStartStore,
    PendingStoreFailed, SealedPending,
};

use super::mocks::{PendingMock, PendingMockRows, PendingMockStore};
use super::{
    EnvironmentFailed, LateCommit, PendingFault, PendingStartFaultEnvironment,
    PendingStartStoreEnvironment,
};
use crate::contract::session_token_store::{POLL_BOUND, Verdict, poll_advance};
use crate::suite::{PendingStartFaultReport, pending_fault_report};

/// 模擬の作り。欄が全て `None` の形が正しい模擬の 1 つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// 返事が無ければ `Err`。止めた更新は後から条件つきで書く。
    Plain,
    /// 返事が無ければ送り直して `AlreadyConsumed`。
    Retries,
    /// 止めた更新は、後から届いても保存先が断る。
    Fenced,
    /// 失敗した口は接続を捨て、以後ずっと `Err` を返す。
    StaysFailed,
    // 以下は壊した形。
    ValueWhenNotCommitted,
    MarksThenFailsBeforeCommit,
    ValueWhenReplyLost,
    NotFoundWhenReplyLost,
    ValueWhileHeld,
    WritesWhileHeld,
    LateWriteRevives,
    DisconnectedConsumeNotFound,
    DisconnectedConsumeUsed,
    DisconnectedConsumeExpired,
    DisconnectedConsumeValue,
    DisconnectedConsumeMarks,
    DisconnectedPeekNotFound,
    DisconnectedPeekPending,
    DisconnectedPeekUsed,
    DisconnectedPeekMarks,
    KeepsValueAfterFailedCommit,
    KeepsValueAfterLoss,
    KeepsPeekAfterLoss,
    LateWriteAloneRevives,
    /// 失敗した口が、以後は見つからないと答える。
    NotFoundAfterFailure,
    // 以下は環境の欠け（失敗が起きていない）。
    NeverInjects,
    BeforeForAfter,
    AfterForBefore,
    DropsHeldWrite,
    SentWithoutHolding,
    /// 送った後も、止めた更新が残っていると答える。
    HeldStaysReported,
    /// 送らずに `Sent` を返す（見つからない限界）。
    SentWithoutSending,
}

/// 保存先ごとの、止めた更新と欠陥の模擬の記録。
#[derive(Default)]
struct PendingFaultState {
    held: Option<(PendingStartKey, i64)>,
    /// 後から届いた更新が戻した値（欠陥の模擬）。
    revived: Option<SealedPending>,
    last: Option<SealedPending>,
    /// 止めた更新を 1 度は送った。
    sent: bool,
}

struct PendingFaultStore {
    shape: Shape,
    inner: PendingMockStore,
    state: Arc<Mutex<PendingFaultState>>,
    /// この口の次の呼び出しへの仕掛け。
    armed: Mutex<Option<PendingFault>>,
    /// 失敗した呼び出しの値を、この口が覚える（欠陥の模擬）。
    kept: Mutex<Option<SealedPending>>,
    /// この口で失敗を起こした。
    failed: Mutex<bool>,
}

fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn copy(key: &PendingStartKey) -> PendingStartKey {
    PendingStartKey::new(key.as_secret().clone())
}

impl PendingFaultStore {
    /// 保存先を変えずに読んだ値で、消費できたように返す。
    async fn unwritten(&self, key: &PendingStartKey) -> Result<PendingConsume, PendingStoreFailed> {
        Ok(match self.inner.peek(key).await? {
            PendingPeek::Pending(sealed) => PendingConsume::Consumed(sealed),
            _ => PendingConsume::AlreadyConsumed,
        })
    }

    /// 未使用の行の値を、この口に覚える。
    async fn keep(&self, key: &PendingStartKey) -> Result<(), PendingStoreFailed> {
        if let PendingPeek::Pending(sealed) = self.inner.peek(key).await? {
            *lock(&self.kept) = Some(sealed);
        }
        Ok(())
    }

    async fn faulty_consume(
        &self,
        fault: PendingFault,
        key: &PendingStartKey,
        now: i64,
    ) -> Result<PendingConsume, PendingStoreFailed> {
        use Shape::*;
        match fault {
            PendingFault::BeforeCommit => match self.shape {
                ValueWhenNotCommitted => self.unwritten(key).await,
                MarksThenFailsBeforeCommit => {
                    self.inner.consume_once(key, now).await?;
                    Err(PendingStoreFailed)
                }
                KeepsValueAfterFailedCommit => {
                    self.keep(key).await?;
                    Err(PendingStoreFailed)
                }
                _ => Err(PendingStoreFailed),
            },
            PendingFault::AfterCommit => {
                if matches!(self.shape, KeepsValueAfterLoss | KeepsPeekAfterLoss) {
                    self.keep(key).await?;
                }
                let committed = self.inner.consume_once(key, now).await?;
                match self.shape {
                    ValueWhenReplyLost => Ok(committed),
                    NotFoundWhenReplyLost => Ok(PendingConsume::NotFound),
                    Retries => self.inner.consume_once(key, now).await,
                    _ => Err(PendingStoreFailed),
                }
            }
            PendingFault::HeldCommit => {
                if self.shape != DropsHeldWrite {
                    lock(&self.state).held = Some((copy(key), now));
                }
                match self.shape {
                    ValueWhileHeld => self.unwritten(key).await,
                    WritesWhileHeld => {
                        self.inner.consume_once(key, now).await?;
                        Err(PendingStoreFailed)
                    }
                    _ => {
                        if matches!(self.shape, LateWriteRevives | LateWriteAloneRevives)
                            && let PendingPeek::Pending(sealed) = self.inner.peek(key).await?
                        {
                            lock(&self.state).last = Some(sealed);
                        }
                        Err(PendingStoreFailed)
                    }
                }
            }
            PendingFault::Disconnected => match self.shape {
                DisconnectedConsumeNotFound => Ok(PendingConsume::NotFound),
                DisconnectedConsumeUsed => Ok(PendingConsume::AlreadyConsumed),
                DisconnectedConsumeExpired => Ok(PendingConsume::Expired),
                DisconnectedConsumeValue => self.unwritten(key).await,
                DisconnectedConsumeMarks => {
                    self.inner.consume_once(key, now).await?;
                    Err(PendingStoreFailed)
                }
                _ => Err(PendingStoreFailed),
            },
        }
    }
}

impl PendingStartStore for PendingFaultStore {
    async fn put(
        &self,
        key: PendingStartKey,
        sealed: SealedPending,
        expires_at_unix_secs: i64,
    ) -> Result<PendingPut, PendingStoreFailed> {
        self.inner.put(key, sealed, expires_at_unix_secs).await
    }

    async fn peek(&self, key: &PendingStartKey) -> Result<PendingPeek, PendingStoreFailed> {
        if *lock(&self.failed) {
            match self.shape {
                Shape::StaysFailed => return Err(PendingStoreFailed),
                Shape::NotFoundAfterFailure => return Ok(PendingPeek::NotFound),
                _ => {}
            }
        }
        let disconnected = lock(&self.armed)
            .take_if(|fault| *fault == PendingFault::Disconnected)
            .is_some();
        if disconnected {
            *lock(&self.failed) = true;
        }
        if !disconnected {
            if self.shape == Shape::KeepsPeekAfterLoss
                && let Some(sealed) = lock(&self.kept).clone()
            {
                return Ok(PendingPeek::Pending(sealed));
            }
            return self.inner.peek(key).await;
        }
        match self.shape {
            Shape::DisconnectedPeekNotFound => Ok(PendingPeek::NotFound),
            Shape::DisconnectedPeekUsed => Ok(PendingPeek::Consumed),
            // 手元の写しから答える形。
            Shape::DisconnectedPeekPending => self.inner.peek(key).await,
            Shape::DisconnectedPeekMarks => {
                self.inner.consume_once(key, 0).await?;
                Err(PendingStoreFailed)
            }
            _ => Err(PendingStoreFailed),
        }
    }

    async fn consume_once(
        &self,
        key: &PendingStartKey,
        now_unix_secs: i64,
    ) -> Result<PendingConsume, PendingStoreFailed> {
        if *lock(&self.failed) {
            match self.shape {
                Shape::StaysFailed => return Err(PendingStoreFailed),
                Shape::NotFoundAfterFailure => return Ok(PendingConsume::NotFound),
                _ => {}
            }
        }
        let armed = lock(&self.armed).take();
        if armed.is_some() {
            *lock(&self.failed) = true;
        }
        let revived = lock(&self.state).revived.take();
        if let Some(sealed) = revived {
            return Ok(PendingConsume::Consumed(sealed));
        }
        if matches!(
            self.shape,
            Shape::KeepsValueAfterFailedCommit | Shape::KeepsValueAfterLoss
        ) {
            let kept = lock(&self.kept).take();
            if let Some(sealed) = kept {
                return Ok(PendingConsume::Consumed(sealed));
            }
        }
        match armed {
            Some(fault) => self.faulty_consume(fault, key, now_unix_secs).await,
            None => self.inner.consume_once(key, now_unix_secs).await,
        }
    }

    async fn purge_expired(&self, now_unix_secs: i64) -> Result<u64, PendingStoreFailed> {
        self.inner.purge_expired(now_unix_secs).await
    }
}

struct PendingFaultMock {
    shape: Shape,
    inner: PendingMock,
}

impl PendingFaultMock {
    fn new(shape: Shape) -> Self {
        PendingFaultMock {
            shape,
            inner: PendingMock::correct(),
        }
    }
}

/// 保存先の行と、口をまたいで共有する記録。
#[derive(Clone)]
struct PendingFaultRecords {
    rows: Arc<Mutex<PendingMockRows>>,
    state: Arc<Mutex<PendingFaultState>>,
}

impl PendingStartStoreEnvironment for PendingFaultMock {
    type Records = PendingFaultRecords;
    type Store = PendingFaultStore;

    async fn new_records(&self) -> Result<Self::Records, EnvironmentFailed> {
        Ok(PendingFaultRecords {
            rows: self.inner.new_records().await?,
            state: Arc::default(),
        })
    }

    async fn open(&self, records: &Self::Records) -> Result<PendingFaultStore, EnvironmentFailed> {
        Ok(PendingFaultStore {
            shape: self.shape,
            inner: self.inner.open(&records.rows).await?,
            state: Arc::clone(&records.state),
            armed: Mutex::default(),
            kept: Mutex::default(),
            failed: Mutex::default(),
        })
    }

    fn now_unix_secs(&self) -> i64 {
        self.inner.now_unix_secs()
    }
}

impl PendingStartFaultEnvironment for PendingFaultMock {
    async fn fail_next(
        &self,
        store: &PendingFaultStore,
        fault: PendingFault,
    ) -> Result<(), EnvironmentFailed> {
        use PendingFault::{AfterCommit, BeforeCommit};
        let fault = match (self.shape, fault) {
            (Shape::NeverInjects, _) => return Ok(()),
            (Shape::BeforeForAfter, AfterCommit) => BeforeCommit,
            (Shape::AfterForBefore, BeforeCommit) => AfterCommit,
            (_, fault) => fault,
        };
        *lock(&store.armed) = Some(fault);
        Ok(())
    }

    async fn commit_held(
        &self,
        store: &PendingFaultStore,
    ) -> Result<LateCommit, EnvironmentFailed> {
        if self.shape == Shape::SentWithoutHolding {
            return Ok(LateCommit::Sent);
        }
        let held = lock(&store.state).held.take();
        let Some((key, now)) = held else {
            let stale = self.shape == Shape::HeldStaysReported && lock(&store.state).sent;
            return Ok(if stale {
                LateCommit::Sent
            } else {
                LateCommit::NothingHeld
            });
        };
        lock(&store.state).sent = true;
        match self.shape {
            Shape::Fenced | Shape::SentWithoutSending => {}
            _ => {
                let written = store
                    .inner
                    .consume_once(&key, now)
                    .await
                    .map_err(|PendingStoreFailed| EnvironmentFailed)?;
                let used = match self.shape {
                    // 止めた更新が単独で効いた時だけ戻す。
                    Shape::LateWriteAloneRevives => matches!(written, PendingConsume::Consumed(_)),
                    _ => matches!(written, PendingConsume::AlreadyConsumed),
                };
                let mut state = lock(&store.state);
                let last = state.last.take();
                if used {
                    state.revived = last;
                }
            }
        }
        Ok(LateCommit::Sent)
    }
}

fn report(shape: Shape) -> PendingStartFaultReport {
    pending_fault_report(
        "mock",
        &PendingFaultMock::new(shape),
        &poll_advance,
        POLL_BOUND,
        false,
    )
}

fn failing(report: &PendingStartFaultReport) -> Vec<&'static str> {
    report
        .outcomes()
        .iter()
        .filter(|(_, verdict)| *verdict != Verdict::Passed)
        .map(|&(name, _)| name)
        .collect()
}

#[test]
fn correct_fault_stores_pass_every_case() {
    for (shape, observed) in [
        (Shape::Plain, true),
        (Shape::Retries, true),
        (Shape::Fenced, false),
        (Shape::StaysFailed, true),
    ] {
        let report = report(shape);
        report.assert_clean();
        assert_eq!((report.executed(), report.failed()), (5, 0), "{shape:?}");
        assert_eq!(report.late_write_observed(), observed, "{shape:?}");
    }
}

/// 送らずに `Sent` を返す環境は合否では見つからない（限界）。報告の行だけが違う。
#[test]
fn an_environment_that_does_not_send_is_only_visible_in_the_report() {
    let report = report(Shape::SentWithoutSending);
    report.assert_clean();
    assert!(!report.late_write_observed());
    let text = report.to_string();
    assert!(text.contains("late write observed: false (information only, not a verdict"));
}

const BEFORE: &str = "fail before commit";
const LOST: &str = "reply lost";
const LATE: &str = "late commit";
const CONSUME: &str = "disconnected consume";
const PEEK: &str = "disconnected peek";

const BROKEN: &[(Shape, &[&str])] = &[
    (Shape::ValueWhenNotCommitted, &[BEFORE]),
    (Shape::MarksThenFailsBeforeCommit, &[BEFORE]),
    (Shape::ValueWhenReplyLost, &[LOST]),
    (Shape::NotFoundWhenReplyLost, &[LOST]),
    (Shape::ValueWhileHeld, &[LATE]),
    (Shape::WritesWhileHeld, &[LATE]),
    (Shape::LateWriteRevives, &[LATE]),
    (Shape::DisconnectedConsumeNotFound, &[CONSUME]),
    (Shape::DisconnectedConsumeUsed, &[CONSUME]),
    (Shape::DisconnectedConsumeExpired, &[CONSUME]),
    (Shape::DisconnectedConsumeValue, &[CONSUME]),
    (Shape::DisconnectedConsumeMarks, &[CONSUME]),
    (Shape::DisconnectedPeekNotFound, &[PEEK]),
    (Shape::DisconnectedPeekPending, &[PEEK]),
    (Shape::DisconnectedPeekUsed, &[PEEK]),
    (Shape::DisconnectedPeekMarks, &[PEEK]),
    (Shape::KeepsValueAfterFailedCommit, &[BEFORE]),
    (Shape::KeepsValueAfterLoss, &[LOST]),
    (Shape::KeepsPeekAfterLoss, &[LOST]),
    (Shape::LateWriteAloneRevives, &[LATE]),
    (Shape::NotFoundAfterFailure, &[BEFORE, LOST, LATE, CONSUME]),
    (Shape::NeverInjects, &[BEFORE, LOST, LATE, CONSUME, PEEK]),
    (Shape::BeforeForAfter, &[LOST]),
    (Shape::AfterForBefore, &[BEFORE]),
    (Shape::DropsHeldWrite, &[LATE]),
    (Shape::SentWithoutHolding, &[LATE]),
    (Shape::HeldStaysReported, &[LATE]),
];

#[test]
fn each_broken_fault_store_fails_exactly_its_cases() {
    let mismatches: Vec<_> = BROKEN
        .iter()
        .filter_map(|&(shape, expected)| {
            let actual = failing(&report(shape));
            (actual != expected).then_some((shape, actual))
        })
        .collect();
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn every_case_has_a_broken_store_of_its_own() {
    for case in [BEFORE, LOST, LATE, CONSUME, PEEK] {
        assert!(BROKEN.iter().any(|(_, failed)| *failed == [case]), "{case}");
    }
}

#[test]
fn an_unfinished_or_empty_fault_report_is_a_problem() {
    let slow = pending_fault_report(
        "mock",
        &PendingFaultMock::new(Shape::Plain),
        &|_, _| {},
        POLL_BOUND,
        false,
    );
    assert_eq!(slow.failed(), 5);
    assert!(std::panic::catch_unwind(|| slow.assert_clean()).is_err());
}
