//! TASK-588 1/4: WebAuthn の state の保存・消費の操作が crate の外から実装・呼び出せる（AUDB-9）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-9 の充足の根拠にならない。並列・境界・変異は #720・#721。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[derive(Default)]
struct Mem(Mutex<HashMap<Vec<u8>, (WebauthnState, bool)>>);

impl WebauthnStateStore for Mem {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.0.lock().unwrap();
        let r = match m.entry(state.id().as_bytes().to_vec()) {
            Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Entry::Vacant(e) => {
                e.insert((state.clone(), false));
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
        let mut m = self.0.lock().unwrap();
        let r = match m.get_mut(id.as_bytes()) {
            None => Ok(None),
            Some((_, true)) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some((s, _)) if now_ms >= s.expires_at_ms() => {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            Some((s, used)) => {
                *used = true;
                Ok(Some(s.clone()))
            }
        };
        std::future::ready(r)
    }
}

fn id(b: &[u8]) -> WebauthnStateId {
    WebauthnStateId::new(b.to_vec()).unwrap()
}
fn state(i: &[u8], exp: i64, p: &[u8]) -> WebauthnState {
    WebauthnState::new(id(i), exp, WebauthnStatePayload::new(p.to_vec()).unwrap())
}

#[test]
fn id_and_payload_reject_empty_and_keep_bytes() {
    assert!(WebauthnStateId::new(vec![]).is_none());
    assert!(WebauthnStatePayload::new(vec![]).is_none());
    assert_eq!(id(&[1, 2]).as_bytes(), &[1, 2]);
    let s = state(b"a", 5, &[7, 8]);
    assert_eq!(s.payload().expose(), vec![7, 8]);
    assert_eq!(s.expires_at_ms(), 5);
}

#[test]
fn debug_does_not_print_values() {
    let s = state(&[171, 205], 99, &[222, 173]);
    let out = format!("{s:?} {:?} {:?}", id(&[171]), s.payload());
    assert!(!out.contains("dead"), "{out}");
    for bad in ["171", "205", "222", "173", "0xab", "0xde", "["] {
        assert!(!out.contains(bad), "{out}");
    }
}

#[test]
fn second_issue_is_rejected_and_first_kept() {
    let s = Mem::default();
    assert_eq!(
        block_on(s.issue_webauthn_state(&state(b"a", 10, b"x"))),
        Ok(())
    );
    assert_eq!(
        block_on(s.issue_webauthn_state(&state(b"a", 99, b"y"))),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    let got = block_on(s.consume_webauthn_state(&id(b"a"), 0))
        .unwrap()
        .unwrap();
    assert_eq!(got.id().as_bytes(), b"a");
    assert_eq!(got.expires_at_ms(), 10);
    assert_eq!(got.payload().expose(), b"x".to_vec());
}

#[test]
fn consume_is_once_only() {
    let s = Mem::default();
    block_on(s.issue_webauthn_state(&state(b"a", 10, b"x"))).unwrap();
    assert!(
        block_on(s.consume_webauthn_state(&id(b"a"), 9))
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        block_on(s.consume_webauthn_state(&id(b"a"), 9)),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    ));
}

#[test]
fn expired_is_rejected_at_and_after_expiry() {
    let s = Mem::default();
    block_on(s.issue_webauthn_state(&state(b"a", 10, b"x"))).unwrap();
    assert!(matches!(
        block_on(s.consume_webauthn_state(&id(b"a"), 10)),
        Err(StoreError::Rejected(Rejection::Expired))
    ));
    for now_ms in [11, 1000, i64::MAX] {
        assert!(matches!(
            block_on(s.consume_webauthn_state(&id(b"a"), now_ms)),
            Err(StoreError::Rejected(Rejection::Expired))
        ));
    }
    // 期限切れは状態を変えない: 期限前の時刻ならまだ消費できる。
    assert!(
        block_on(s.consume_webauthn_state(&id(b"a"), 9))
            .unwrap()
            .is_some()
    );
}

#[test]
fn unknown_id_is_none() {
    let s = Mem::default();
    assert!(matches!(
        block_on(s.consume_webauthn_state(&id(b"z"), 0)),
        Ok(None)
    ));
}
