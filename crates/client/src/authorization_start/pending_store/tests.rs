//! 保存の口の契約の試験と、試験専用のメモリの保存〔モック〕。
//! プロセス内のロックは、プロセスをまたぐ原子性の証拠にならない（`ACPT-7`・`CG-2`）。

use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use super::super::request_values::{RandomFailed, RandomSource, base64url};
use super::super::state_cookie::StateCookieName;
use super::super::tests::{FakeSha, FixedClock, starter};
use super::*;

/// 待たない future だけを駆動する。
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("pending"),
    }
}

/// 鍵・期限・中身。中身がある行は未消費、`None` は消費済みの印。鍵は秘密値の型のまま持ち、探すときだけ取り出す。
type Rows = Vec<(PendingKey, i64, Option<PendingAuthorization>)>;

fn position(rows: &Rows, key: &PendingKey) -> Option<usize> {
    rows.iter()
        .position(|(stored, ..)| stored.0.expose() == key.0.expose())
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

    /// 期限が過ぎた行を、未消費の値も消費済みの印も消す。
    fn purge_expired(&self, now: i64) {
        self.rows
            .lock()
            .unwrap()
            .retain(|(_, expires_at, _)| now < *expires_at);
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
                        rows.push((key, pending.expires_at_unix_secs(), Some(pending)));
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
            .map(|rows| match position(&rows, key).map(|i| &rows[i].2) {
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
                    Some(i) => match rows[i].2.take() {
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
            .all(|(.., row)| row.is_none())
    );
    let unknown = ready(store.peek(&key("b"))).unwrap();
    assert!(matches!(unknown, PeekOutcome::NotFound));
    let unknown = ready(store.consume_once(&key("b"))).unwrap();
    assert!(matches!(unknown, ConsumeOutcome::NotFound));
}

// OCL-49: 期限までは値も印も残り、期限ちょうどから消える。
#[test]
fn rows_and_marks_live_until_the_expiry() {
    let store = MemoryPendingStore::default();
    let row = pending();
    let expires_at = row.expires_at_unix_secs();
    assert_eq!(expires_at, 1_600);
    ready(store.put(key("a"), row)).unwrap();
    ready(store.put(key("b"), pending())).unwrap();
    ready(store.consume_once(&key("b"))).unwrap();
    let peek = |label| ready(store.peek(&key(label))).unwrap();
    store.purge_expired(expires_at - 1);
    assert!(matches!(peek("a"), PeekOutcome::Pending(_)));
    assert!(matches!(peek("b"), PeekOutcome::Consumed));
    store.purge_expired(expires_at);
    assert!(matches!(peek("a"), PeekOutcome::NotFound));
    assert!(matches!(peek("b"), PeekOutcome::NotFound));
    assert!(store.rows.lock().unwrap().is_empty());
}

// SECR-34: 鍵は用途の語を付けた SHA-256 の全体（base64url で 43 文字）で、`state` も Cookie の名前の値も含まない。
#[test]
fn secr34_the_key_is_a_full_digest_without_the_state() {
    let sha = FakeSha::default();
    for i in 0..100 {
        let state = SecretString::new(format!("{i:0>32}"));
        let derived = PendingKey::derive(&state, &sha);
        let shown = derived.0.expose();
        assert_eq!(shown.len(), 43, "i={i}");
        assert!(!shown.contains(state.expose()), "state in the key: i={i}");
        let name = StateCookieName::derive(&state, &sha);
        let tag = name.as_str().strip_prefix("__Host-fandhe-state-").unwrap();
        assert!(!shown.contains(tag), "cookie tag in the key: i={i}");
        let input = format!("fandhe-auth/client/state-store-key/v1{}", state.expose());
        let expected = base64url(&sha.digest(input.as_bytes()));
        assert!(shown == expected, "unexpected key: i={i}");
    }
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
