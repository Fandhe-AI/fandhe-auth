//! 保存の口の契約の試験と、試験専用のメモリの保存〔モック〕。
//! プロセス内のロックは、プロセスをまたぐ原子性の証拠にならない（`ACPT-7`・`CG-2`）。

use std::hash::{BuildHasher, Hasher, RandomState};
use std::pin::pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll, Waker};

use super::super::request_values::base64url;
use super::super::state_cookie::StateCookieName;
use super::super::tests::FakeSha;
use super::*;
use crate::pending_port::{
    PendingConsume, PendingContext, PendingPeek, PendingPut, PendingSealFailed, PendingSealPort,
    PendingStartStore, PendingStoreFailed, SealedPending,
};

/// 待たない future だけを駆動する。
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("pending"),
    }
}

/// 試験専用の偽の暗号の口〔モック〕。暗号の強さは持たない。
/// 鍵は実体ごとに `RandomState` で作り、改変と関連データの違いは検査値で見つける。
#[derive(Default)]
pub(in super::super) struct FakeSeal {
    key: RandomState,
    /// 壊れた実装の代わり。関連データを照らさない。
    ignores_context: bool,
}

impl FakeSeal {
    pub(in super::super) fn ignoring_context() -> Self {
        Self {
            ignores_context: true,
            ..Self::default()
        }
    }

    fn hash(&self, parts: &[&[u8]]) -> [u8; 8] {
        let mut hasher = self.key.build_hasher();
        for part in parts {
            hasher.write_usize(part.len());
            hasher.write(part);
        }
        hasher.finish().to_be_bytes()
    }

    fn xor(&self, context: &str, data: &[u8]) -> Vec<u8> {
        data.chunks(8)
            .zip(0u64..)
            .flat_map(|(chunk, i)| {
                let pad = self.hash(&[b"pad", context.as_bytes(), &i.to_be_bytes()]);
                chunk.iter().zip(pad).map(|(byte, pad)| byte ^ pad)
            })
            .collect()
    }

    fn bound<'a>(&self, context: &'a PendingContext) -> &'a str {
        if self.ignores_context {
            ""
        } else {
            context.as_secret().expose()
        }
    }

    fn tag(&self, context: &str, body: &str) -> String {
        hex(&self.hash(&[b"tag", context.as_bytes(), body.as_bytes()]))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl PendingSealPort for FakeSeal {
    fn seal(
        &self,
        context: &PendingContext,
        plaintext: &SecretString,
    ) -> Result<SealedPending, PendingSealFailed> {
        let context = self.bound(context);
        let body = hex(&self.xor(context, plaintext.expose().as_bytes()));
        let sealed = format!("{body}.{}", self.tag(context, &body));
        Ok(SealedPending::new(SecretString::new(sealed)))
    }

    fn open(
        &self,
        context: &PendingContext,
        sealed: &SealedPending,
    ) -> Result<SecretString, PendingSealFailed> {
        let context = self.bound(context);
        let (body, tag) = sealed
            .as_secret()
            .expose()
            .split_once('.')
            .ok_or(PendingSealFailed)?;
        if tag != self.tag(context, body) {
            return Err(PendingSealFailed);
        }
        let bytes = (0..body.len() / 2)
            .map(|i| u8::from_str_radix(&body[2 * i..2 * i + 2], 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| PendingSealFailed)?;
        String::from_utf8(self.xor(context, &bytes))
            .map(SecretString::new)
            .map_err(|_| PendingSealFailed)
    }
}

/// 開始と戻りで同じ鍵を使う、試験で共有する偽の暗号の口。
pub(in super::super) fn seal() -> &'static FakeSeal {
    static SEAL: LazyLock<FakeSeal> = LazyLock::new(FakeSeal::default);
    &SEAL
}

/// 鍵・期限・値。値がある行は未消費、`None` は消費済みの印。鍵は秘密値の型のまま持ち、探すときだけ取り出す。
type Rows = Vec<(PendingStartKey, i64, Option<SealedPending>)>;

fn position(rows: &Rows, key: &PendingStartKey) -> Option<usize> {
    rows.iter()
        .position(|(stored, ..)| stored.as_secret().expose() == key.as_secret().expose())
}

#[derive(Default)]
pub(in super::super) struct MemoryPendingStore {
    rows: Mutex<Rows>,
    consume_times: Mutex<Vec<i64>>,
}

impl MemoryPendingStore {
    pub(in super::super) fn consume_calls(&self) -> usize {
        self.consume_times.lock().unwrap().len()
    }

    /// 消費の口に渡された時刻。
    pub(in super::super) fn consume_times(&self) -> Vec<i64> {
        self.consume_times.lock().unwrap().clone()
    }

    /// 未消費の行の値（置いた順）。
    pub(in super::super) fn values(&self) -> Vec<SealedPending> {
        let rows = self.rows.lock().unwrap();
        rows.iter().filter_map(|row| row.2.clone()).collect()
    }

    /// 行の値を置き換える。保存先に書ける者の代わり。
    pub(in super::super) fn overwrite(&self, row: usize, sealed: SealedPending) {
        self.rows.lock().unwrap()[row].2 = Some(sealed);
    }

    /// 行の期限を置き換える。
    pub(in super::super) fn set_expiry(&self, row: usize, expires_at: i64) {
        self.rows.lock().unwrap()[row].1 = expires_at;
    }

    fn with_rows<T>(&self, f: impl FnOnce(&mut Rows) -> T) -> Result<T, PendingStoreFailed> {
        let mut rows = self.rows.lock().map_err(|_| PendingStoreFailed)?;
        Ok(f(&mut rows))
    }
}

impl PendingStartStore for MemoryPendingStore {
    fn put(
        &self,
        key: PendingStartKey,
        sealed: SealedPending,
        expires_at: i64,
    ) -> impl Future<Output = Result<PendingPut, PendingStoreFailed>> + Send {
        std::future::ready(self.with_rows(|rows| match position(rows, &key) {
            Some(_) => PendingPut::AlreadyExists,
            None => {
                rows.push((key, expires_at, Some(sealed)));
                PendingPut::Stored
            }
        }))
    }

    fn peek(
        &self,
        key: &PendingStartKey,
    ) -> impl Future<Output = Result<PendingPeek, PendingStoreFailed>> + Send {
        std::future::ready(
            self.with_rows(|rows| match position(rows, key).map(|i| &rows[i].2) {
                Some(Some(sealed)) => PendingPeek::Pending(sealed.clone()),
                Some(None) => PendingPeek::Consumed,
                None => PendingPeek::NotFound,
            }),
        )
    }

    fn consume_once(
        &self,
        key: &PendingStartKey,
        now: i64,
    ) -> impl Future<Output = Result<PendingConsume, PendingStoreFailed>> + Send {
        self.consume_times.lock().unwrap().push(now);
        std::future::ready(self.with_rows(|rows| {
            let Some(i) = position(rows, key) else {
                return PendingConsume::NotFound;
            };
            let expires_at = rows[i].1;
            match rows[i].2.take() {
                Some(_) if now >= expires_at => PendingConsume::Expired,
                Some(sealed) => PendingConsume::Consumed(sealed),
                None => PendingConsume::AlreadyConsumed,
            }
        }))
    }

    fn purge_expired(
        &self,
        now: i64,
    ) -> impl Future<Output = Result<u64, PendingStoreFailed>> + Send {
        std::future::ready(self.with_rows(|rows| {
            let before = rows.len();
            rows.retain(|(_, expires_at, _)| now < *expires_at);
            (before - rows.len()) as u64
        }))
    }
}

/// 保存の口から見た値。実行ごとに違う文字列にする。
fn value(label: &str) -> SealedPending {
    let value = format!("{label}-{}", std::process::id());
    SealedPending::new(SecretString::new(value))
}

fn key(label: &str) -> PendingStartKey {
    let value = SecretString::new(format!("{label:0>32}"));
    PendingStartKey::derive(&value, &FakeSha::default())
}

const EXPIRES_AT: i64 = 1_600;

fn put(store: &MemoryPendingStore, label: &str) -> PendingPut {
    ready(store.put(key(label), value(label), EXPIRES_AT)).unwrap()
}

fn peek(store: &MemoryPendingStore, label: &str) -> PendingPeek {
    ready(store.peek(&key(label))).unwrap()
}

fn consume(store: &MemoryPendingStore, label: &str, now: i64) -> PendingConsume {
    ready(store.consume_once(&key(label), now)).unwrap()
}

fn holds(sealed: &SealedPending, label: &str) -> bool {
    sealed.as_secret().expose() == value(label).as_secret().expose()
}

#[test]
fn put_never_overwrites_a_pending_or_consumed_key() {
    let store = MemoryPendingStore::default();
    assert_eq!(put(&store, "a"), PendingPut::Stored);
    let again = ready(store.put(key("a"), value("z"), EXPIRES_AT + 100)).unwrap();
    assert_eq!(again, PendingPut::AlreadyExists);
    assert!(matches!(peek(&store, "a"), PendingPeek::Pending(v) if holds(&v, "a")));
    let consumed = consume(&store, "a", 1_000);
    assert!(matches!(consumed, PendingConsume::Consumed(v) if holds(&v, "a")));
    assert_eq!(put(&store, "a"), PendingPut::AlreadyExists);
}

#[test]
fn peek_does_not_change_the_row_and_consume_leaves_only_a_mark() {
    let store = MemoryPendingStore::default();
    put(&store, "a");
    for _ in 0..3 {
        assert!(matches!(peek(&store, "a"), PendingPeek::Pending(v) if holds(&v, "a")));
    }
    let first = consume(&store, "a", 1_000);
    assert!(matches!(first, PendingConsume::Consumed(_)));
    let second = consume(&store, "a", 1_000);
    assert!(matches!(second, PendingConsume::AlreadyConsumed));
    assert!(matches!(peek(&store, "a"), PendingPeek::Consumed));
    assert!(store.values().is_empty());
    assert!(matches!(peek(&store, "b"), PendingPeek::NotFound));
    let unknown = consume(&store, "b", 1_000);
    assert!(matches!(unknown, PendingConsume::NotFound));
}

// `D-2026-12-30-2` の (3)(b): 期限ちょうどから値を返さず、使用済みにする。
#[test]
fn consume_from_the_expiry_returns_no_value_and_marks_the_row() {
    let store = MemoryPendingStore::default();
    put(&store, "before");
    let got = consume(&store, "before", EXPIRES_AT - 1);
    assert!(matches!(got, PendingConsume::Consumed(_)));
    for (label, now) in [
        ("at", EXPIRES_AT),
        ("after", EXPIRES_AT + 1),
        ("max", i64::MAX),
    ] {
        put(&store, label);
        let got = consume(&store, label, now);
        assert!(matches!(got, PendingConsume::Expired), "{label}");
        // 前の時刻を渡しても、値は戻らない。
        let again = consume(&store, label, 1_000);
        assert!(matches!(again, PendingConsume::AlreadyConsumed), "{label}");
        assert!(
            matches!(peek(&store, label), PendingPeek::Consumed),
            "{label}"
        );
    }
}

// OCL-49: 期限までは値も印も残り、期限ちょうどから消える。
#[test]
fn rows_and_marks_live_until_the_expiry() {
    let store = MemoryPendingStore::default();
    put(&store, "a");
    put(&store, "b");
    consume(&store, "b", 1_000);
    let purge = |now| ready(store.purge_expired(now)).unwrap();
    assert_eq!(purge(EXPIRES_AT - 1), 0);
    assert!(matches!(peek(&store, "a"), PendingPeek::Pending(_)));
    assert!(matches!(peek(&store, "b"), PendingPeek::Consumed));
    assert_eq!(put(&store, "b"), PendingPut::AlreadyExists);
    assert_eq!(purge(EXPIRES_AT), 2);
    assert!(matches!(peek(&store, "a"), PendingPeek::NotFound));
    assert!(matches!(peek(&store, "b"), PendingPeek::NotFound));
    assert!(store.rows.lock().unwrap().is_empty());
}

// SECR-34: 鍵は用途の語を付けた SHA-256 の全体（base64url で 43 文字）で、`state` も Cookie の名前の値も含まない。
#[test]
fn secr34_the_key_is_a_full_digest_without_the_state() {
    let sha = FakeSha::default();
    for i in 0..100 {
        let state = SecretString::new(format!("{i:0>32}"));
        let derived = PendingStartKey::derive(&state, &sha);
        let shown = derived.as_secret().expose();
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
    assert!(ready(store.put(key("a"), value("a"), EXPIRES_AT)).is_err());
    assert!(ready(store.peek(&key("a"))).is_err());
    assert!(ready(store.consume_once(&key("a"), 1_000)).is_err());
    assert!(ready(store.purge_expired(1_000)).is_err());
}

#[test]
fn debug_output_of_the_store_types_shows_no_values() {
    let shown = [
        format!("{:?}", key("a")),
        format!("{:?}", value("a")),
        format!("{:?}", PendingPeek::Pending(value("a"))),
        format!("{:?}", PendingConsume::Consumed(value("a"))),
    ];
    assert_eq!(
        shown,
        [
            "PendingStartKey(<redacted>)",
            "SealedPending(<redacted>)",
            "PendingPeek(<redacted>)",
            "PendingConsume(<redacted>)",
        ]
    );
}
