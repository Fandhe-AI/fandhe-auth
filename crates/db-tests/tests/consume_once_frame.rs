//! 一度だけの消費の同時呼び出しの枠の自己試験（AUDB-15・ADB-7。TASK-593 1/8）。偽の store だけで流し、DB は使わない。

use fandhe_auth_core::db_contract::{Rejection, StoreError};
use fandhe_auth_db_tests::contract::consume_once::{
    CONNECTIONS_PER_PROCESS, ConsumeOnceTally, ConsumeOnceTarget, PROCESSES, race_consume_once,
};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// 状態を共有する偽の store（別インスタンスで別プロセスを代える）。
struct Fake {
    taken: Arc<AtomicBool>,
}

#[test]
fn targets_are_listed_and_round_trip() {
    assert_eq!(ConsumeOnceTarget::ALL.len(), 6);
    for (i, t) in ConsumeOnceTarget::ALL.iter().enumerate() {
        assert_eq!(ConsumeOnceTarget::from_label(t.label()), Some(*t));
        assert!(t.case_id().starts_with("ADB-7/"));
        for u in &ConsumeOnceTarget::ALL[i + 1..] {
            assert_ne!(t.label(), u.label());
        }
    }
    assert_eq!(ConsumeOnceTarget::from_label("nope"), None);
}

#[test]
fn counts_each_process_and_classifies() {
    let taken = Arc::new(AtomicBool::new(false));
    let a = Fake {
        taken: Arc::clone(&taken),
    };
    let b = Fake { taken };
    let t = block_on(race_consume_once(
        &[&a, &b],
        CONNECTIONS_PER_PROCESS,
        |s: &Fake, _, _| {
            Box::pin(async move {
                if s.taken.swap(true, Ordering::SeqCst) {
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                } else {
                    Ok(())
                }
            })
        },
    ));
    assert_eq!(t.calls_per_process(), &[32, 32]);
    assert_eq!(t.calls(), PROCESSES * CONNECTIONS_PER_PROCESS);
    assert_eq!((t.succeeded(), t.already_consumed()), (1, 63));
    assert_eq!((t.rejected(), t.failed()), (0, 0));
    assert!(t.every_process_called(PROCESSES, CONNECTIONS_PER_PROCESS));
}

#[test]
fn unknown_is_never_success() {
    let a = Fake {
        taken: Arc::default(),
    };
    let t = block_on(race_consume_once(&[&a, &a], 32, |_: &Fake, _, _| {
        Box::pin(async { Err(StoreError::Unknown) })
    }));
    assert_eq!((t.succeeded(), t.failed()), (0, 64));
}

#[test]
fn empty_input_is_not_a_pass() {
    let a = Fake {
        taken: Arc::default(),
    };
    let none: [&Fake; 0] = [];
    let t = block_on(race_consume_once(&none, 32, |_: &Fake, _, _| {
        Box::pin(async { Ok(()) })
    }));
    assert!(t.failed() >= 1 && !t.every_process_called(2, 32));
    let t = block_on(race_consume_once(&[&a], 0, |_: &Fake, _, _| {
        Box::pin(async { Ok(()) })
    }));
    assert!(t.failed() >= 1);
}

#[test]
fn missing_process_is_detected_and_tallies_merge() {
    let mut t = ConsumeOnceTally::for_process(0, 32, 1, 31, 0, 0);
    assert!(!t.every_process_called(2, 32));
    t.merge(&ConsumeOnceTally::for_process(1, 32, 0, 32, 0, 0));
    assert!(t.every_process_called(2, 32));
    assert_eq!(
        (t.succeeded(), t.already_consumed(), t.calls()),
        (1, 63, 64)
    );
}

#[test]
fn out_of_range_process_number_is_counted_as_failure_without_allocation() {
    // AUDB-6: 範囲外の番号は確保せず失敗に計上し、合格と読ませない。
    let t = ConsumeOnceTally::for_process(usize::MAX, 32, 1, 0, 0, 0);
    assert!(t.calls_per_process().is_empty());
    assert_eq!((t.succeeded(), t.failed()), (0, 1));
    assert!(!t.every_process_called(2, 32));
}
