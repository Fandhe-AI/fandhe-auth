//! 保存の口の契約の試験と、試験専用のメモリの保存〔モック〕。
//! プロセス内のロックは、プロセスをまたぐ原子性の証拠にならない（`ACPT-7`・`CG-2`）。

use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use super::super::request_values::{RandomFailed, RandomSource};
use super::super::tests::{FakeSha, FixedClock, starter};
use super::*;

/// 待たない future だけを駆動する。
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("pending"),
    }
}

/// 値がある行は未消費、`None` は消費済みの印。鍵は秘密値の型のまま持ち、探すときだけ取り出す。
type Rows = Vec<(PendingKey, Option<PendingAuthorization>)>;

fn position(rows: &Rows, key: &PendingKey) -> Option<usize> {
    rows.iter()
        .position(|(stored, _)| stored.0.expose() == key.0.expose())
}

#[derive(Default)]
pub(in super::super) struct MemoryPendingStore {
    rows: Mutex<Rows>,
    consumes: AtomicUsize,
}

impl MemoryPendingStore {
    pub(in super::super) fn consume_calls(&self) -> usize {
        self.consumes.load(Ordering::SeqCst)
    }
}

impl PendingAuthorizationStore for MemoryPendingStore {
    fn put(
        &self,
        key: PendingKey,
        pending: PendingAuthorization,
    ) -> impl Future<Output = Result<PutOutcome, PendingStoreFailed>> + Send {
        let outcome =
            self.rows
                .lock()
                .map_err(|_| PendingStoreFailed)
                .map(|mut rows| match position(&rows, &key) {
                    Some(_) => PutOutcome::AlreadyExists,
                    None => {
                        rows.push((key, Some(pending)));
                        PutOutcome::Stored
                    }
                });
        std::future::ready(outcome)
    }

    fn peek(
        &self,
        key: &PendingKey,
    ) -> impl Future<Output = Result<PeekOutcome, PendingStoreFailed>> + Send {
        let outcome = self
            .rows
            .lock()
            .map_err(|_| PendingStoreFailed)
            .map(|rows| match position(&rows, key).map(|i| &rows[i].1) {
                Some(Some(pending)) => PeekOutcome::Pending(pending.guard.clone()),
                Some(None) => PeekOutcome::Consumed,
                None => PeekOutcome::NotFound,
            });
        std::future::ready(outcome)
    }

    fn consume_once(
        &self,
        key: &PendingKey,
    ) -> impl Future<Output = Result<ConsumeOutcome, PendingStoreFailed>> + Send {
        self.consumes.fetch_add(1, Ordering::SeqCst);
        let outcome =
            self.rows
                .lock()
                .map_err(|_| PendingStoreFailed)
                .map(|mut rows| match position(&rows, key) {
                    Some(i) => match rows[i].1.take() {
                        Some(pending) => ConsumeOutcome::Consumed(Box::new(pending)),
                        None => ConsumeOutcome::AlreadyConsumed,
                    },
                    None => ConsumeOutcome::NotFound,
                });
        std::future::ready(outcome)
    }
}

struct Counting(AtomicUsize);

impl RandomSource for Counting {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomFailed> {
        let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        buf.fill(0);
        buf[..8].copy_from_slice(&(n as u64).to_be_bytes());
        Ok(())
    }
}

fn pending() -> PendingAuthorization {
    starter()
        .start(
            &Counting(AtomicUsize::new(0)),
            &FakeSha::default(),
            &FixedClock(Some(1_000)),
        )
        .unwrap()
        .pending
}

fn key(label: &str) -> PendingKey {
    let value = SecretString::new(format!("{label:0>32}"));
    PendingKey::derive(&value, &FakeSha::default())
}

#[test]
fn put_never_overwrites_a_pending_or_consumed_key() {
    let store = MemoryPendingStore::default();
    let put = || ready(store.put(key("a"), pending())).unwrap();
    assert_eq!(put(), PutOutcome::Stored);
    assert_eq!(put(), PutOutcome::AlreadyExists);
    let consumed = ready(store.consume_once(&key("a"))).unwrap();
    assert!(matches!(consumed, ConsumeOutcome::Consumed(_)));
    assert_eq!(put(), PutOutcome::AlreadyExists);
}

#[test]
fn peek_does_not_change_the_row_and_consume_leaves_only_a_mark() {
    let store = MemoryPendingStore::default();
    ready(store.put(key("a"), pending())).unwrap();
    for _ in 0..3 {
        let seen = ready(store.peek(&key("a"))).unwrap();
        assert!(matches!(seen, PeekOutcome::Pending(_)));
    }
    let first = ready(store.consume_once(&key("a"))).unwrap();
    assert!(matches!(first, ConsumeOutcome::Consumed(_)));
    let second = ready(store.consume_once(&key("a"))).unwrap();
    assert!(matches!(second, ConsumeOutcome::AlreadyConsumed));
    let seen = ready(store.peek(&key("a"))).unwrap();
    assert!(matches!(seen, PeekOutcome::Consumed));
    assert!(
        store
            .rows
            .lock()
            .unwrap()
            .iter()
            .all(|(_, row)| row.is_none())
    );
    let unknown = ready(store.peek(&key("b"))).unwrap();
    assert!(matches!(unknown, PeekOutcome::NotFound));
    let unknown = ready(store.consume_once(&key("b"))).unwrap();
    assert!(matches!(unknown, ConsumeOutcome::NotFound));
}

#[test]
fn a_poisoned_lock_is_a_failure() {
    let store = Arc::new(MemoryPendingStore::default());
    let poisoner = Arc::clone(&store);
    let joined = std::thread::spawn(move || {
        let _held = poisoner.rows.lock().unwrap();
        panic!("poison the lock");
    })
    .join();
    assert!(joined.is_err());
    assert!(ready(store.put(key("a"), pending())).is_err());
    assert!(ready(store.peek(&key("a"))).is_err());
    assert!(ready(store.consume_once(&key("a"))).is_err());
}

#[test]
fn debug_output_of_the_store_types_shows_no_values() {
    let row = pending();
    let shown = [
        format!("{:?}", key("a")),
        format!("{:?}", PeekOutcome::Pending(row.guard.clone())),
        format!("{:?}", row.guard),
        format!("{:?}", ConsumeOutcome::Consumed(Box::new(row))),
    ];
    assert_eq!(
        shown,
        [
            "PendingKey(<redacted>)",
            "PeekOutcome(<redacted>)",
            "CallbackGuard(<redacted>)",
            "ConsumeOutcome(<redacted>)",
        ]
    );
}
