//! デバイスコードの状態の遷移表の試験（TASK-591 1/4。AUDB-13・DGRT-10・DGRT-34）。
//!
//! 〔モック〕型の確認だけで、AUDB-13 の充足の根拠にならない。同時・交換・変異は後続の段で扱う。
//! 2/4 の操作は試験内のメモリの型（メモリの代替アダプター〔LIB-6〕ではない）で、遷移の契約の形が使えることだけを見る。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState as S, DeviceRequestStep as T, DeviceRequestStore,
    NewDeviceRequest, Rejection, StoreError,
};

/// 試験側に独立に書いた、許す遷移（今の状態, 種類, 次の状態）。
const ALLOWED: [(S, T, S); 5] = [
    (S::Pending, T::Approve, S::Approved),
    (S::Pending, T::Deny, S::Denied),
    (S::Pending, T::Expire, S::Expired),
    (S::Approved, T::Exchange, S::Exchanged),
    (S::Approved, T::Expire, S::Expired),
];

#[test]
fn table_matches_expected_for_all_20_pairs() {
    let mut allowed = 0;
    for s in S::ALL {
        for t in T::ALL {
            let expect = ALLOWED
                .iter()
                .find(|(a, b, _)| *a == s && *b == t)
                .map(|(_, _, n)| *n);
            assert_eq!(s.after(t), expect, "{s:?} {t:?}");
            allowed += usize::from(expect.is_some());
        }
    }
    assert_eq!(allowed, 5);
}

#[test]
fn terminal_states_have_no_outgoing() {
    for s in [S::Denied, S::Exchanged, S::Expired] {
        assert!(s.is_terminal());
        assert!(T::ALL.iter().all(|t| s.after(*t).is_none()), "{s:?}");
    }
    assert!(!S::Pending.is_terminal());
    assert!(!S::Approved.is_terminal());
}

#[test]
fn no_self_or_backward_transitions() {
    for s in S::ALL {
        for t in T::ALL {
            if let Some(n) = s.after(t) {
                assert_ne!(n, s, "self {s:?} {t:?}");
                // 逆向きの組が許されていない。
                assert!(
                    T::ALL.iter().all(|u| n.after(*u) != Some(s)),
                    "{s:?}->{n:?}"
                );
            }
        }
    }
}

#[test]
fn every_state_reaches_terminal_within_three_steps() {
    for s in S::ALL {
        let mut frontier = vec![s];
        for _ in 0..3 {
            frontier = frontier
                .iter()
                .flat_map(|x| T::ALL.iter().filter_map(|t| x.after(*t)))
                .collect();
        }
        // 3 歩後に残る状態は無い（閉路が無く、最長でも 2 歩で終端）。
        assert!(frontier.is_empty(), "{s:?}");
    }
}

#[test]
fn exchange_only_from_approved() {
    for s in S::ALL {
        let r = s.after(T::Exchange);
        assert_eq!(r, (s == S::Approved).then_some(S::Exchanged), "{s:?}");
    }
    let into_exchanged = ALLOWED
        .iter()
        .filter(|(_, _, n)| *n == S::Exchanged)
        .count();
    assert_eq!(into_exchanged, 1);
}

#[test]
fn all_lists_are_distinct_and_initial_is_pending() {
    for (i, a) in S::ALL.iter().enumerate() {
        assert!(S::ALL.iter().skip(i + 1).all(|b| a != b));
    }
    for (i, a) in T::ALL.iter().enumerate() {
        assert!(T::ALL.iter().skip(i + 1).all(|b| a != b));
    }
    assert_eq!(S::INITIAL, S::Pending);
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[derive(Default)]
struct Mem(Mutex<HashMap<Vec<u8>, (S, i64)>>);

impl Mem {
    fn step(&self, id: &DeviceRequestId, now_ms: i64, t: T) -> Result<(), StoreError> {
        let mut m = self.0.lock().unwrap();
        match m.get_mut(id.as_bytes()) {
            Some((s, exp)) if now_ms < *exp => match s.after(t) {
                Some(n) => {
                    *s = n;
                    Ok(())
                }
                None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            },
            Some((s, _)) if !s.is_terminal() => Err(StoreError::Rejected(Rejection::Expired)),
            _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        }
    }
}

impl DeviceRequestStore for Mem {
    fn start_device_request(
        &self,
        request: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.0.lock().unwrap();
        let r = match m.entry(request.id().as_bytes().to_vec()) {
            Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Entry::Vacant(e) => {
                e.insert((S::INITIAL, request.expires_at_ms()));
                Ok(())
            }
        };
        std::future::ready(r)
    }
    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &fandhe_auth_core::db_contract::UserCodeHmac,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 試験専用: この表では流さない。成否不明は失敗として扱う
        std::future::ready(Err(StoreError::Unknown))
    }
    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.step(id, now_ms, T::Approve))
    }
    fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.step(id, now_ms, T::Deny))
    }
    fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.step(id, now_ms, T::Exchange))
    }
    fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        let m = self.0.lock().unwrap();
        let r = m.get(id.as_bytes()).map(|(s, exp)| {
            if now_ms >= *exp && !s.is_terminal() {
                S::Expired
            } else {
                *s
            }
        });
        std::future::ready(Ok(r))
    }
}

const EXP: i64 = 1_000;
const ALREADY: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const EXPIRED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::Expired));

fn rid(b: u8) -> DeviceRequestId {
    DeviceRequestId::new(vec![b; 16]).expect("id")
}

fn run(m: &Mem, id: &DeviceRequestId, now: i64, t: T) -> Result<(), StoreError> {
    match t {
        T::Approve => block_on(m.approve_device_request(id, now)),
        T::Deny => block_on(m.deny_device_request(id, now)),
        T::Exchange => block_on(m.exchange_device_request(id, now)),
        T::Expire => unreachable!("no operation for expire"),
    }
}

/// 状態 `s` の要求を作る（Pending から許す遷移だけで進める）。
fn seeded(s: S) -> (Mem, DeviceRequestId) {
    let m = Mem::default();
    let id = rid(1);
    block_on(m.start_device_request(&NewDeviceRequest::new(id.clone(), EXP))).expect("start");
    match s {
        S::Pending => {}
        S::Approved => run(&m, &id, 0, T::Approve).expect("approve"),
        S::Denied => run(&m, &id, 0, T::Deny).expect("deny"),
        S::Exchanged => {
            run(&m, &id, 0, T::Approve).expect("approve");
            run(&m, &id, 0, T::Exchange).expect("exchange");
        }
        S::Expired => unreachable!("expiry is derived from time"),
    }
    (m, id)
}

#[test]
fn id_rejects_empty_and_debug_hides_value() {
    assert!(DeviceRequestId::new(vec![]).is_none());
    let id = DeviceRequestId::new(vec![0xAB, 0xCD]).expect("id");
    assert_eq!(format!("{id:?}"), "DeviceRequestId(..)");
    assert_eq!(id.as_bytes(), &[0xAB, 0xCD]);
}

#[test]
fn duplicate_start_is_rejected_and_does_not_overwrite() {
    let (m, id) = seeded(S::Approved);
    assert_eq!(
        block_on(m.start_device_request(&NewDeviceRequest::new(id.clone(), 5_000))),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(
        block_on(m.device_request_state(&id, 0)),
        Ok(Some(S::Approved))
    );
    assert_eq!(
        block_on(m.device_request_state(&id, 2_000)),
        Ok(Some(S::Expired))
    );
}

#[test]
fn only_allowed_pairs_succeed_and_rejects_change_nothing() {
    for s in [S::Pending, S::Approved, S::Denied, S::Exchanged] {
        for t in [T::Approve, T::Deny, T::Exchange] {
            let (m, id) = seeded(s);
            let r = run(&m, &id, 10, t);
            match s.after(t) {
                Some(n) => {
                    assert_eq!(r, Ok(()), "{s:?} {t:?}");
                    assert_eq!(block_on(m.device_request_state(&id, 10)), Ok(Some(n)));
                    // 同じ操作は 2 度目に成功しない（成功はちょうど 1 件）。
                    assert_ne!(run(&m, &id, 10, t), Ok(()), "{s:?} {t:?} twice");
                }
                None => {
                    assert_eq!(r, ALREADY, "{s:?} {t:?}");
                    assert_eq!(block_on(m.device_request_state(&id, 10)), Ok(Some(s)));
                }
            }
        }
    }
}

#[test]
fn expiry_boundary_is_exclusive_and_leaves_state_unchanged() {
    for t in [T::Approve, T::Deny] {
        let (m, id) = seeded(S::Pending);
        assert_eq!(run(&m, &id, EXP - 1, t), Ok(()), "{t:?} at exp-1");
        for now in [EXP, EXP + 1] {
            let (m, id) = seeded(S::Pending);
            assert_eq!(run(&m, &id, now, t), EXPIRED, "{t:?} at {now}");
            assert_eq!(
                block_on(m.device_request_state(&id, now)),
                Ok(Some(S::Expired))
            );
            assert_eq!(
                block_on(m.device_request_state(&id, EXP - 1)),
                Ok(Some(S::Pending))
            );
        }
    }
    let (m, id) = seeded(S::Approved);
    assert_eq!(run(&m, &id, EXP, T::Exchange), EXPIRED);
    assert_eq!(run(&m, &id, EXP - 1, T::Exchange), Ok(()));
}

#[test]
fn terminal_states_stay_terminal_after_expiry() {
    for s in [S::Denied, S::Exchanged] {
        let (m, id) = seeded(s);
        for t in [T::Approve, T::Deny, T::Exchange] {
            assert_eq!(run(&m, &id, EXP + 1, t), ALREADY, "{s:?} {t:?}");
        }
        assert_eq!(block_on(m.device_request_state(&id, EXP + 1)), Ok(Some(s)));
    }
}

#[test]
fn unknown_id_is_rejected_uniformly_and_reads_none() {
    let m = Mem::default();
    let id = rid(9);
    for t in [T::Approve, T::Deny, T::Exchange] {
        assert_eq!(run(&m, &id, 0, t), ALREADY);
    }
    assert_eq!(block_on(m.device_request_state(&id, 0)), Ok(None));
}

// SECR-13・SECR-30・SECR-32: `UserCodeHmac` の出力防止。`Debug`（通常・詳細）は固定の文字列で、値を出さない。
#[test]
fn user_code_hmac_debug_is_fixed_string() {
    use fandhe_auth_core::db_contract::UserCodeHmac;
    let h = UserCodeHmac::new([0xab; 32]);
    assert_eq!(format!("{h:?}"), "UserCodeHmac(..)");
    assert_eq!(format!("{h:#?}"), "UserCodeHmac(..)");
    // 取り出しは expose() だけで、値は往復する。
    assert_eq!(h.expose(), [0xab; 32]);
}

/// 実装の無さを、実装すると包括 impl と衝突して曖昧になりコンパイルが落ちる形で確かめる。
macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

// SECR-17・SECR-32: `UserCodeHmac` は出力・暗黙の取り出しの経路（`Serialize`・`Display`・`Deref`・`AsRef`・`Borrow`・`Hash`・`Into<[u8; 32]>`・`PartialEq`）を持たない。
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: serde::Serialize);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: core::ops::Deref);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: core::fmt::Display);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: AsRef<[u8]>);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: PartialEq);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: AsRef<str>);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: core::borrow::Borrow<str>);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: core::borrow::Borrow<[u8]>);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: core::hash::Hash);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: Into<[u8; 32]>);
assert_not_impl!(fandhe_auth_core::db_contract::UserCodeHmac: PartialEq<[u8; 32]>);
