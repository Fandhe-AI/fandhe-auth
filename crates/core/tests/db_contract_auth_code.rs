//! TASK-589 1/8: 認可コードの発行・交換の操作が crate の外から実装・呼び出せる（AUDB-10・AUDB-11）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-10・AUDB-11 の充足の根拠にならない。
//! 競合・変異は `crates/db-tests`。

use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, Recorded, Rejection, SessionId, StoreError,
};
use fandhe_auth_secret::SecretString;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

struct Row {
    code: SecretString,
    grant: Vec<u8>,
    expires_at_ms: i64,
    consumed: bool,
    first_jti: Option<Vec<u8>>,
    jti_revoked: bool,
}

#[derive(Default)]
struct Model {
    rows: Mutex<Vec<Row>>,
    session_valid: Mutex<bool>,
}

impl AuthCodeStore for Model {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let dup = rows
            .iter()
            .any(|r| r.code.expose() == code.value().secret().expose());
        std::future::ready(if dup {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        } else {
            rows.push(Row {
                code: SecretString::new(code.value().secret().expose().to_owned()),
                grant: code.grant().as_bytes().to_vec(),
                expires_at_ms: code.expires_at_ms(),
                consumed: false,
                first_jti: None,
                jti_revoked: false,
            });
            Ok(())
        })
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrantId, StoreError>> + Send {
        let (issued, _records) = issued.into_parts();
        let session_valid = *self.session_valid.lock().unwrap();
        let mut rows = self.rows.lock().unwrap();
        let r = rows
            .iter_mut()
            .find(|r| r.code.expose() == code.secret().expose());
        std::future::ready(match r {
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some(r) if r.consumed => {
                r.jti_revoked = true;
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            }
            Some(r) if now_ms >= r.expires_at_ms || !session_valid => {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            Some(r) => {
                r.consumed = true;
                r.first_jti = Some(issued.access_jti().as_bytes().to_vec());
                Ok(AuthCodeGrantId::new(r.grant.clone()).unwrap())
            }
        })
    }
}

/// SECR-23: 模擬の秘密値は実行時に作り、ソースにリテラルを置かない。
fn gen_secret(tag: &str) -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}{:016x}", h.finish())
}

fn code_secret() -> &'static str {
    static V: OnceLock<String> = OnceLock::new();
    V.get_or_init(|| gen_secret("c"))
}

fn session_secret() -> &'static str {
    static V: OnceLock<String> = OnceLock::new();
    V.get_or_init(|| gen_secret("s"))
}

fn refresh_secret() -> &'static str {
    static V: OnceLock<String> = OnceLock::new();
    V.get_or_init(|| gen_secret("r"))
}

fn value() -> AuthCodeValue {
    AuthCodeValue::new(SecretString::new(code_secret().to_owned())).unwrap()
}

fn new_code(expires: i64) -> NewAuthCode {
    NewAuthCode::new(
        value(),
        AuthCodeGrantId::new(b"grant-1".to_vec()).unwrap(),
        SessionId::new(session_secret()).unwrap(),
        expires,
    )
}

fn rec(set: &IssuedTokenSet) -> Recorded<&IssuedTokenSet> {
    Recorded::new(set, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

fn issued() -> IssuedTokenSet {
    IssuedTokenSet::new(
        SecretString::new(refresh_secret().to_owned()),
        AccessTokenJti::new(b"jti-1".to_vec()).unwrap(),
        2_000,
        1_500,
    )
    .unwrap()
}

fn model() -> Model {
    let m = Model::default();
    *m.session_valid.lock().unwrap() = true;
    m
}

#[test]
fn empty_values_are_rejected() {
    assert!(AuthCodeValue::new(SecretString::new(String::new())).is_none());
    assert!(AuthCodeGrantId::new(Vec::new()).is_none());
    assert!(AccessTokenJti::new(Vec::new()).is_none());
    assert!(
        IssuedTokenSet::new(
            SecretString::new(String::new()),
            AccessTokenJti::new(vec![1]).unwrap(),
            1,
            1
        )
        .is_none()
    );
}

#[test]
fn debug_does_not_show_values() {
    let all = format!(
        "{:?}{:?}{:?}{:?}{:?}",
        value(),
        new_code(1_000),
        issued(),
        AuthCodeGrantId::new(b"grant-1".to_vec()).unwrap(),
        AccessTokenJti::new(b"jti-1".to_vec()).unwrap(),
    );
    for s in [
        code_secret(),
        session_secret(),
        refresh_secret(),
        "grant-1",
        "jti-1",
    ] {
        assert!(!all.contains(s));
    }
}

#[test]
fn second_exchange_is_rejected_and_revokes_first_jti() {
    let m = model();
    block_on(m.issue_auth_code(&new_code(1_000))).unwrap();
    let g = block_on(m.exchange_auth_code(&value(), 500, rec(&issued()))).unwrap();
    assert_eq!(g.as_bytes(), b"grant-1");
    let e = block_on(m.exchange_auth_code(&value(), 600, rec(&issued()))).unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::AlreadyConsumed));
    let rows = m.rows.lock().unwrap();
    assert_eq!(rows[0].first_jti.as_deref(), Some(&b"jti-1"[..]));
    assert!(rows[0].jti_revoked);
}

#[test]
fn expiry_boundary_is_expired_and_stays_unconsumed() {
    let m = model();
    block_on(m.issue_auth_code(&new_code(1_000))).unwrap();
    let e = block_on(m.exchange_auth_code(&value(), 1_000, rec(&issued()))).unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::Expired));
    assert!(!m.rows.lock().unwrap()[0].consumed);
}

#[test]
fn invalid_session_never_succeeds() {
    let m = model();
    block_on(m.issue_auth_code(&new_code(1_000))).unwrap();
    *m.session_valid.lock().unwrap() = false;
    let e = block_on(m.exchange_auth_code(&value(), 500, rec(&issued()))).unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::Expired));
    assert!(!m.rows.lock().unwrap()[0].consumed);
}

#[test]
fn reissuing_same_value_is_rejected() {
    let m = model();
    block_on(m.issue_auth_code(&new_code(1_000))).unwrap();
    let e = block_on(m.issue_auth_code(&new_code(9_000))).unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::AlreadyRegistered));
}
