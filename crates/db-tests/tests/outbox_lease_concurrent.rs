//! ADB-14（AUDB-22）の多送信者の送出ケースを、試験専用の偽の実装で確かめる（TASK-599 4/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。SIGKILL は #788、変異は #789。

use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore, StoreError,
    outbox_lease_expires_at_ms,
};
use fandhe_auth_db_tests::contract::revocation::{
    OutboxNoticeSeed, outbox_lease_cases, seed_outbox_notices, send_with_senders,
};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn run<S: RevocationStore + OutboxNoticeSeed>(make: impl Fn() -> S) -> Report {
    block_on(run_cases("fake", make, &outbox_lease_cases()))
}

struct Slot {
    id: OutboxEntryId,
    jti: OutboxJti,
    lease_expires_at_ms: Option<i64>,
    done: bool,
}

/// 完了の挙動だけを切り替えられる偽の実装。貸出は 1 回のロックの中で判定と付与を行う。
struct Fake {
    slots: Mutex<Vec<Slot>>,
    complete_marks_done: bool,
    lease_always_first: bool,
}

impl Fake {
    fn correct() -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
            complete_marks_done: true,
            lease_always_first: false,
        }
    }
    /// 完了が何もしない。期限切れの後も未完了のまま残る。
    fn noop_complete() -> Self {
        Self {
            complete_marks_done: false,
            ..Self::correct()
        }
    }
    /// 貸出が常に先頭を返し、完了済みでも貸し続ける。
    fn no_claim() -> Self {
        Self {
            lease_always_first: true,
            ..Self::correct()
        }
    }
}

impl OutboxNoticeSeed for Fake {
    fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.slots.lock().expect("lock").push(Slot {
            id: entry_id.clone(),
            jti: jti.clone(),
            lease_expires_at_ms: None,
            done: false,
        });
        std::future::ready(Ok(()))
    }
}

impl RevocationStore for Fake {
    fn lease_outbox_notice(
        &self,
        _sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        let mut slots = self.slots.lock().expect("lock");
        let exp = outbox_lease_expires_at_ms(now_ms, lease_ms);
        let found = slots.iter_mut().find(|s| {
            self.lease_always_first
                || (!s.done && s.lease_expires_at_ms.is_none_or(|e| e <= now_ms))
        });
        let out = match (found, exp) {
            (Some(s), Some(exp)) => {
                s.lease_expires_at_ms = Some(exp);
                Some(LeasedOutboxNotice::new(s.id.clone(), s.jti.clone(), exp))
            }
            _ => None,
        };
        std::future::ready(Ok(out))
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let mut slots = self.slots.lock().expect("lock");
        let hit = slots.iter_mut().find(|s| &s.id == entry_id && !s.done);
        let r = match hit {
            Some(s) => {
                s.done = self.complete_marks_done;
                true
            }
            None => false,
        };
        std::future::ready(Ok(r))
    }
}

/// 成否不明を返す。
struct Unknown;
impl OutboxNoticeSeed for Unknown {
    fn seed_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RevocationStore for Unknown {
    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

#[test]
fn correct_store_passes() {
    let r = run(Fake::correct);
    assert_eq!((r.executed(), r.failed()), (1, 0));
}

#[test]
fn tally_of_a_correct_store_has_no_loss_and_no_duplicate() {
    let store = Fake::correct();
    let lease = NonZeroU32::new(600_000).expect("nonzero");
    let tally = block_on(async {
        let seeded = seed_outbox_notices(&store, 0xB2, 500).await.expect("seed");
        send_with_senders(&[&store, &store], 8, 1_000, lease, &seeded).await
    });
    assert!(tally.is_clean(), "{tally:?}");
    assert_eq!(
        (tally.seeded(), tally.sent(), tally.distinct_jti()),
        (500, 500, 500)
    );
    assert_eq!(
        (tally.duplicate_sends(), tally.missing(), tally.leftover()),
        (0, 0, 0)
    );
}

#[test]
fn complete_that_does_nothing_is_detected() {
    // 完了されない件は期限切れの後も貸せる（leftover）。
    let r = run(Fake::noop_complete);
    assert_eq!((r.executed(), r.failed()), (1, 1));
}

#[test]
fn lease_that_repeats_one_notice_is_detected_and_terminates() {
    // 同じ件を返し続ける実装は、重複と上限超過で不合格になり、ループは止まる。
    let r = run(Fake::no_claim);
    assert_eq!((r.executed(), r.failed()), (1, 1));
}

#[test]
fn unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let r = run(|| Unknown);
    assert_eq!((r.executed(), r.failed()), (1, 1));
}
