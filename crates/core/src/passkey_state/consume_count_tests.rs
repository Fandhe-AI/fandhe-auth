//! state の再消費と期限の境界を件数で数える試験（TASK-190 7/8。`PKEY-10`・`PKEY-11`・`AUDB-16`・`AUDB-28`・SECR-23）。
//! 時刻は引数で渡す。store は〔モック〕で、契約の充足の根拠にせず、確定の範囲も広げない。
//! 外へ返すコード（`state_invalid` / `login_failed`）は主張せず、内部の理由だけを数える。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use super::consume::{ConsumeStateError, StateInvalidReason, consume_state};
use super::issue::issue_state;
use crate::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStateStore,
};
use crate::passkey_state::{StateBinding, StateId};
use crate::ports::fixed::FixedRng;
use fandhe_auth_secret::SecretString;

const ISSUE_AT: i64 = 1_000;
const TTL: i64 = 5_000;
const EXP: i64 = ISSUE_AT + TTL;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 消費の呼び出し回数を数えるメモリ上の store。`check_expiry` が偽なら store は期限を見ない。
pub(super) struct CountStore {
    map: Mutex<HashMap<Vec<u8>, (WebauthnState, bool)>>,
    check_expiry: bool,
    consume_calls: AtomicUsize,
}

impl CountStore {
    pub(super) fn new(check_expiry: bool) -> Self {
        Self {
            map: Mutex::default(),
            check_expiry,
            consume_calls: AtomicUsize::new(0),
        }
    }
    pub(super) fn calls(&self) -> usize {
        self.consume_calls.load(Ordering::Relaxed)
    }
}

impl WebauthnStateStore for CountStore {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.map.lock().unwrap();
        let key = state.id().as_bytes().to_vec();
        let r = match m.entry(key) {
            Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Entry::Vacant(v) => {
                v.insert((state.clone(), false));
                Ok(())
            }
        };
        std::future::ready(r)
    }
    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        self.consume_calls.fetch_add(1, Ordering::Relaxed);
        let mut m = self.map.lock().unwrap();
        let r = match m.get_mut(id.as_bytes()) {
            None => Ok(None),
            Some((_, true)) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some((s, _)) if self.check_expiry && now_ms >= s.expires_at_ms() => {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            Some((s, consumed)) => {
                *consumed = true;
                Ok(Some(s.clone()))
            }
        };
        std::future::ready(r)
    }
}

/// 実行ごとに変わる試験用の値（秘密値の形の本体を固定文字列でコミットしない）。
fn random_text(tag: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}-{:016x}", h.finish())
}

/// 受理・理由別の拒否・その他の誤りの件数。
#[derive(Default, Debug, PartialEq, Eq)]
struct Tally {
    accepted: usize,
    not_found: usize,
    consumed: usize,
    expired: usize,
    other: usize,
}

impl Tally {
    fn add(&mut self, r: Result<impl Sized, ConsumeStateError>) {
        match r {
            Ok(_) => self.accepted += 1,
            Err(ConsumeStateError::StateInvalid(StateInvalidReason::NotFound)) => {
                self.not_found += 1;
            }
            Err(ConsumeStateError::StateInvalid(StateInvalidReason::AlreadyConsumed)) => {
                self.consumed += 1;
            }
            Err(ConsumeStateError::StateInvalid(StateInvalidReason::Expired)) => {
                self.expired += 1;
            }
            Err(_) => self.other += 1,
        }
    }
}

/// 1 つの rng から異なる ID の state を `n` 件発行する（衝突すれば store が拒否して落ちる）。
fn issue_many(store: &CountStore, rng: &FixedRng, n: usize) -> Vec<StateId> {
    (0..n)
        .map(|_| {
            block_on(issue_state(
                store,
                rng,
                &StateBinding::Login,
                &SecretString::new(random_text("body")),
                ISSUE_AT,
                TTL,
            ))
            .unwrap()
        })
        .collect()
}

/// 時刻 `now` で `n` 件を発行して 1 回ずつ消費した件数。
fn consume_fresh(store: &CountStore, rng: &FixedRng, n: usize, now: i64) -> Tally {
    let mut t = Tally::default();
    for id in issue_many(store, rng, n) {
        t.add(block_on(consume_state(store, &id, now)));
    }
    t
}

#[test]
fn pkey10_second_consume_rejected_100() {
    let store = CountStore::new(true);
    let ids = issue_many(&store, &FixedRng::new(11), 100);
    let mut first = Tally::default();
    let mut second = Tally::default();
    for id in &ids {
        first.add(block_on(consume_state(&store, id, ISSUE_AT + 1)));
    }
    for id in &ids {
        second.add(block_on(consume_state(&store, id, ISSUE_AT + 2)));
    }
    assert_eq!(first.accepted, 100);
    assert_eq!(
        first.other + first.consumed + first.expired + first.not_found,
        0
    );
    assert_eq!(
        second,
        Tally {
            consumed: 100,
            ..Tally::default()
        }
    );
    // 1 つの state の成功は 1 回で、再試行もしない（AUDB-28）。
    assert_eq!(first.accepted + second.accepted, 100);
    assert_eq!(store.calls(), 200);
}

fn boundary_counts(check_expiry: bool) {
    let store = CountStore::new(check_expiry);
    let rng = FixedRng::new(21);
    let before = consume_fresh(&store, &rng, 10, EXP - 1);
    let at = consume_fresh(&store, &rng, 50, EXP);
    let after = consume_fresh(&store, &rng, 50, EXP + 1);
    assert_eq!(
        before,
        Tally {
            accepted: 10,
            ..Tally::default()
        }
    );
    for t in [at, after] {
        assert_eq!(
            t,
            Tally {
                expired: 50,
                ..Tally::default()
            }
        );
    }
    // 各件 1 回の消費で、再試行しない（AUDB-28）。
    assert_eq!(store.calls(), 110);
}

#[test]
fn pkey11_expiry_boundary_counts() {
    boundary_counts(true);
}

#[test]
fn pkey11_core_rechecks_expiry_counts_when_store_ignores_it() {
    boundary_counts(false);
}
