//! nonce の鍵の取得口の試験（AGCR-56・AGCR-25・SECR-11）。代替の口は形の確認用で、契約テストの本体ではない。

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Waker};

use fandhe_auth_secret::SecretString;

use super::nonce_key::{NonceKey, NonceKeyError, NonceKeyProvider};

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn assert_send<T: Send>(_: &T) {}

fn material(tag: &str) -> String {
    format!("{tag}-{}", "k".repeat(8))
}

struct Present;

impl NonceKeyProvider for Present {
    async fn current_key(&self) -> Result<NonceKey, NonceKeyError> {
        NonceKey::new(SecretString::new(material("p"))).ok_or(NonceKeyError::Missing)
    }
}

struct Failing(bool);

impl NonceKeyProvider for Failing {
    async fn current_key(&self) -> Result<NonceKey, NonceKeyError> {
        Err(if self.0 {
            NonceKeyError::Missing
        } else {
            NonceKeyError::Unavailable
        })
    }
}

#[test]
fn agcr_25_nonce_key_rejects_empty() {
    assert!(NonceKey::new(SecretString::new(String::new())).is_none());
    let v = material("a");
    let k = NonceKey::new(SecretString::new(v.clone())).expect("non-empty");
    assert_eq!(k.secret().expose(), v);
}

#[test]
fn agcr_27_nonce_key_debug_is_fixed() {
    let v = material("dbg");
    let k = NonceKey::new(SecretString::new(v.clone())).unwrap();
    for text in [format!("{k:?}"), format!("{k:#?}")] {
        assert_eq!(text, "NonceKey(..)");
        assert!(!text.contains(&v));
    }
    for e in [NonceKeyError::Missing, NonceKeyError::Unavailable] {
        assert_eq!(format!("{e:?}"), "NonceKeyError(..)");
    }
}

#[test]
fn agcr_56_nonce_key_provider_present_and_missing() {
    let f = Present.current_key();
    assert_send(&f);
    assert!(run(f).is_ok());
    assert!(matches!(
        run(Failing(true).current_key()),
        Err(NonceKeyError::Missing)
    ));
    assert!(matches!(
        run(Failing(false).current_key()),
        Err(NonceKeyError::Unavailable)
    ));
}

#[test]
fn host_23_provider_is_shared() {
    let p = Arc::new(Present);
    let q = Arc::clone(&p);
    let h = std::thread::spawn(move || run(q.current_key()).is_ok());
    assert!(run(p.current_key()).is_ok());
    assert!(h.join().unwrap());
}
