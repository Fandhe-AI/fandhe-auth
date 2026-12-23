//! TASK-609 3/8: 認可要求の保留の型の構築の境界と `Debug`、メモリの模擬での保存・取り出し・再開（AUDB-48・OPRV-17・OPRV-23・OPRV-24）。
//! 模擬はメモリ実装（TASK-716）でも DB の実装でもなく、合格は確定の根拠にしない（ACPT-7）。

use fandhe_auth_core::db_contract::*;
use fandhe_auth_secret::SecretString;
use std::collections::HashMap;
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;

fn key(b: u8) -> PendingAuthzKey {
    PendingAuthzKey::new(SecretString::new(format!("k-{b}-{}-pad", rand_tag()))).expect("key")
}

fn rand_tag() -> String {
    use std::hash::{BuildHasher, Hasher};
    format!(
        "{:016x}",
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    )
}

fn request(nonce: &str) -> PendingAuthzRequest {
    PendingAuthzRequest::new(
        AuthCodeClientId::new(vec![1]).expect("client"),
        AuthCodeRedirectUri::new("https://rp.example/cb".to_owned()).expect("uri"),
        PkceS256Challenge::new(&[7; 32]).expect("pkce"),
        AuthCodeScope::new(["openid".to_owned()]).expect("scope"),
        PendingAuthzNonce::new(SecretString::new(nonce)),
        PendingAuthzState::new(SecretString::new(format!("st-{nonce}"))),
        Some(60),
        PendingAuthzPrompt::new(["login".to_owned()]),
    )
}

#[test]
fn constructors_reject_empty_and_bad_ranges() {
    assert!(PendingAuthzKey::new(SecretString::new("")).is_none());
    let min = PENDING_AUTHZ_KEY_MIN_CHARS;
    assert!(PendingAuthzKey::new(SecretString::new("a".repeat(min - 1))).is_none());
    assert!(PendingAuthzKey::new(SecretString::new("a".repeat(min))).is_some());
    assert!(PendingAuthzNonce::new(SecretString::new("")).is_none());
    assert!(PendingAuthzState::new(SecretString::new("")).is_none());
    assert!(PendingAuthzPrompt::new(Vec::<String>::new()).is_none());
    assert!(PendingAuthzPrompt::new(["a b".to_owned()]).is_none());
    assert!(PendingAuthzPrompt::new([String::new()]).is_none());
    assert!(PendingAuthzPrompt::new(["a\"".to_owned()]).is_none());
    let r = request("n");
    assert!(NewPendingAuthz::new(key(1), r.clone(), 10, 10).is_none());
    assert!(NewPendingAuthz::new(key(1), r.clone(), 10, 9).is_none());
    assert!(NewPendingAuthz::new(key(1), r.clone(), 10, 11).is_some());
    assert!(HeldPendingAuthz::new(r.clone(), 10, 10).is_none());
    assert!(HeldPendingAuthz::new(r.clone(), 10, 9).is_none());
    assert!(HeldPendingAuthz::new(r, 10, 11).is_some());
}

// SECR-23: 認可の途中で持つ値は、整形出力を含む `Debug` に出ない。
#[test]
fn debug_never_shows_values() {
    let mark = |name: &str| format!("MARK-{name}-{}", rand_tag());
    let client = mark("client");
    let uri = format!("https://rp.example/{}", mark("uri"));
    let scope = mark("scope");
    let nonce = mark("nonce");
    let state = mark("state");
    let prompt = mark("prompt");
    let key = mark("key");
    let r = PendingAuthzRequest::new(
        AuthCodeClientId::new(client.clone().into_bytes()).expect("client"),
        AuthCodeRedirectUri::new(uri.clone()).expect("uri"),
        PkceS256Challenge::new(&[7; 32]).expect("pkce"),
        AuthCodeScope::new([scope.clone()]).expect("scope"),
        PendingAuthzNonce::new(SecretString::new(nonce.clone())),
        PendingAuthzState::new(SecretString::new(state.clone())),
        None,
        PendingAuthzPrompt::new([prompt.clone()]),
    );
    let k = PendingAuthzKey::new(SecretString::new(key.clone())).expect("key");
    // 陽性対照: 目印が実際に入力へ入っている。
    assert_eq!(r.client().as_bytes(), client.as_bytes());
    assert_eq!(r.redirect_uri().as_str(), uri);
    assert!(r.scope().iter().eq([scope.as_str()]));
    assert_eq!(r.nonce().map(|n| n.expose()), Some(nonce.as_str()));
    assert_eq!(r.state().map(|s| s.expose()), Some(state.as_str()));
    assert!(r.prompt().is_some_and(|p| p.iter().eq([prompt.as_str()])));
    assert_eq!(k.secret().expose(), key);

    let k_text = format!("{k:?}{k:#?}");
    let new = NewPendingAuthz::new(k, r.clone(), 1, 2).expect("new");
    let held = HeldPendingAuthz::new(r.clone(), 1, 2).expect("held");
    let all = format!(
        "{k_text}{r:?}{r:#?}{new:?}{new:#?}{held:?}{held:#?}{:?}{:?}{:?}",
        r.nonce(),
        r.state(),
        r.prompt()
    );
    // client は内部 ID が `Vec<u8>` の表示になる場合も検出する。
    let client_bytes = format!("{:?}", client.as_bytes());
    for secret in [
        &client,
        &client_bytes,
        &uri,
        &scope,
        &nonce,
        &state,
        &prompt,
        &key,
    ] {
        assert!(!all.contains(secret.as_str()), "{secret}");
    }
}

#[test]
fn capacity_cannot_be_zero() {
    assert_eq!(PendingAuthzCapacity::new(NonZeroU32::MIN).get(), 1);
    assert!(NonZeroU32::new(0).is_none());
}

/// 模擬: 保存・取り出し・再開・掃除を 1 つのロックの中で行う。
#[derive(Default)]
struct Mem(Mutex<HashMap<String, (HeldPendingAuthz, ())>>);

impl PendingAuthzStore for Mem {
    fn hold_pending_authz(
        &self,
        p: &NewPendingAuthz,
        cap: PendingAuthzCapacity,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.0.lock().expect("lock");
        let k = p.key().secret().expose().to_owned();
        let r = if m.contains_key(&k) {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        } else if m.len() as u64 >= u64::from(cap.get()) {
            Err(StoreError::Rejected(Rejection::CapacityReached))
        } else {
            m.insert(
                k,
                (
                    HeldPendingAuthz::new(
                        p.request().clone(),
                        p.created_at_ms(),
                        p.expires_at_ms(),
                    )
                    .expect("held"),
                    (),
                ),
            );
            Ok(())
        };
        ready(r)
    }

    fn find_pending_authz(
        &self,
        k: &PendingAuthzKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
        let m = self.0.lock().expect("lock");
        ready(match m.get(k.secret().expose()) {
            None => Ok(None),
            Some((h, _)) if now_ms >= h.expires_at_ms() => {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            Some((h, _)) => Ok(Some(h.clone())),
        })
    }

    fn resume_pending_authz(
        &self,
        k: &PendingAuthzKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
        let mut m = self.0.lock().expect("lock");
        let name = k.secret().expose();
        let r = match m.get(name) {
            None => Ok(None),
            Some((h, _)) if now_ms >= h.expires_at_ms() => {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            Some(_) => Ok(m.remove(name).map(|(h, _)| h)),
        };
        ready(r)
    }

    fn purge_expired_pending_authz(
        &self,
        now_ms: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        let mut m = self.0.lock().expect("lock");
        let before = m.len();
        m.retain(|_, (h, _)| h.expires_at_ms() > now_ms);
        ready(Ok((before - m.len()) as u64))
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[test]
fn hold_find_resume_once_and_capacity() {
    let s = Mem::default();
    let cap = PendingAuthzCapacity::new(NonZeroU32::new(2).expect("nz"));
    let mk = |b: u8| {
        let k = key(b);
        let name = k.secret().expose().to_owned();
        (
            NewPendingAuthz::new(k, request("n"), 100, 200).expect("new"),
            name,
        )
    };
    let (a, a_name) = mk(1);
    let (b, _) = mk(2);
    let (c, _) = mk(3);
    assert_eq!(block_on(s.hold_pending_authz(&a, cap)), Ok(()));
    assert_eq!(block_on(s.hold_pending_authz(&b, cap)), Ok(()));
    assert_eq!(
        block_on(s.hold_pending_authz(&c, cap)),
        Err(StoreError::Rejected(Rejection::CapacityReached))
    );
    let ak = PendingAuthzKey::new(SecretString::new(a_name)).expect("key");
    for _ in 0..3 {
        let h = block_on(s.find_pending_authz(&ak, 150))
            .expect("ok")
            .expect("some");
        assert_eq!(h.created_at_ms(), 100);
        assert_eq!(h.request().nonce().map(|n| n.expose().len()), Some(1));
    }
    assert_eq!(
        block_on(s.find_pending_authz(&ak, 200)).err(),
        Some(StoreError::Rejected(Rejection::Expired))
    );
    assert!(
        block_on(s.resume_pending_authz(&ak, 199))
            .expect("ok")
            .is_some()
    );
    assert!(
        block_on(s.resume_pending_authz(&ak, 199))
            .expect("ok")
            .is_none()
    );
    assert_eq!(block_on(s.purge_expired_pending_authz(200)), Ok(1));
}
