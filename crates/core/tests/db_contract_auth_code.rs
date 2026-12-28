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
    AccessTokenJti, AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId,
    AuthCodeRedirectUri, AuthCodeScope, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, NewRefresh, PkceS256Challenge, Recorded, RefreshJti, Rejection, SessionId,
    StoreError,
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
    grant: AuthCodeGrant,
    expires_at_ms: i64,
    consumed: bool,
    first_jti: Option<Vec<u8>>,
    jti_revoked: bool,
    mismatched: bool,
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
                grant: code.grant().clone(),
                expires_at_ms: code.expires_at_ms(),
                consumed: false,
                first_jti: None,
                jti_revoked: false,
                mismatched: false,
            });
            Ok(())
        })
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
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
            Some(r) if !r.grant.matches(presented) => {
                r.consumed = true;
                r.mismatched = true;
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            }
            Some(r) => {
                r.consumed = true;
                r.first_jti = Some(issued.access_jti().as_bytes().to_vec());
                Ok(r.grant.clone())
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

fn client(tag: &[u8]) -> AuthCodeClientId {
    AuthCodeClientId::new(tag.to_vec()).unwrap()
}

fn redirect() -> AuthCodeRedirectUri {
    AuthCodeRedirectUri::new("https://rp.example/cb".to_owned()).unwrap()
}

fn pkce(b: u8) -> PkceS256Challenge {
    PkceS256Challenge::new(&[b; 32]).unwrap()
}

fn grant() -> AuthCodeGrant {
    AuthCodeGrant::new(
        AuthCodeGrantId::new(b"grant-1".to_vec()).unwrap(),
        client(b"client-1"),
        redirect(),
        pkce(7),
        AuthCodeScope::new(["openid".to_owned(), "email".to_owned()]).unwrap(),
        1_234,
    )
}

fn binding() -> AuthCodeBinding {
    AuthCodeBinding::new(client(b"client-1"), Some(redirect()), Some(pkce(7)))
}

fn new_code(expires: i64) -> NewAuthCode {
    NewAuthCode::new(
        value(),
        grant(),
        SessionId::new(session_secret()).unwrap(),
        expires,
    )
}

fn rec(set: &IssuedTokenSet) -> Recorded<&IssuedTokenSet> {
    Recorded::new(set, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

fn issued() -> IssuedTokenSet {
    IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new(b"rjti-1".to_vec()).expect("refresh jti"),
            SecretString::new(refresh_secret().to_owned()),
            2_000,
        )
        .expect("refresh"),
        AccessTokenJti::new(b"jti-1".to_vec()).unwrap(),
        1_500,
    )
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
        NewRefresh::new(
            RefreshJti::new(vec![1]).unwrap(),
            SecretString::new(String::new()),
            1
        )
        .is_none()
    );
}

#[test]
fn debug_does_not_show_values() {
    let all = format!(
        "{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}",
        value(),
        new_code(1_000),
        grant(),
        binding(),
        issued(),
        AuthCodeGrantId::new(b"grant-1".to_vec()).unwrap(),
        AccessTokenJti::new(b"jti-1".to_vec()).unwrap(),
        client(b"client-1"),
        redirect(),
        pkce(7),
        AuthCodeScope::new(["openid".to_owned(), "email".to_owned()]).unwrap(),
    );
    for s in [
        code_secret(),
        session_secret(),
        refresh_secret(),
        "grant-1",
        "jti-1",
        "client-1",
        "rp.example",
        "openid",
        "email",
    ] {
        assert!(!all.contains(s));
    }
}

#[test]
fn second_exchange_is_rejected_and_revokes_first_jti() {
    let m = model();
    block_on(m.issue_auth_code(&new_code(1_000))).unwrap();
    let g = block_on(m.exchange_auth_code(&value(), &binding(), 500, rec(&issued()))).unwrap();
    assert_eq!(g, grant());
    assert_eq!(g.id().as_bytes(), b"grant-1");
    assert_eq!(g.auth_time_ms(), 1_234);
    assert_eq!(g.scope().iter().collect::<Vec<_>>(), ["email", "openid"]);
    let e = block_on(m.exchange_auth_code(&value(), &binding(), 600, rec(&issued()))).unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::AlreadyConsumed));
    let rows = m.rows.lock().unwrap();
    assert_eq!(rows[0].first_jti.as_deref(), Some(&b"jti-1"[..]));
    assert!(rows[0].jti_revoked);
}

#[test]
fn expiry_boundary_is_expired_and_stays_unconsumed() {
    let m = model();
    block_on(m.issue_auth_code(&new_code(1_000))).unwrap();
    let e =
        block_on(m.exchange_auth_code(&value(), &binding(), 1_000, rec(&issued()))).unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::Expired));
    assert!(!m.rows.lock().unwrap()[0].consumed);
}

#[test]
fn invalid_session_never_succeeds() {
    let m = model();
    block_on(m.issue_auth_code(&new_code(1_000))).unwrap();
    *m.session_valid.lock().unwrap() = false;
    let e = block_on(m.exchange_auth_code(&value(), &binding(), 500, rec(&issued()))).unwrap_err();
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

#[test]
fn binding_types_reject_invalid_values() {
    assert!(AuthCodeClientId::new(Vec::new()).is_none());
    assert!(AuthCodeRedirectUri::new(String::new()).is_none());
    assert!(PkceS256Challenge::new(&[0; 31]).is_none());
    assert!(PkceS256Challenge::new(&[0; 33]).is_none());
    assert!(AuthCodeScope::new(Vec::<String>::new()).is_none());
    for bad in ["", "a b", "a\"b", "a\\b", "é"] {
        assert!(AuthCodeScope::new([bad.to_owned()]).is_none(), "{bad:?}");
    }
    let dup = AuthCodeScope::new(["a".to_owned(), "a".to_owned()]).unwrap();
    assert_eq!(dup.iter().count(), 1);
}

#[test]
fn matches_requires_all_three_and_none_is_mismatch() {
    let g = grant();
    assert!(g.matches(&binding()));
    let other_client = AuthCodeBinding::new(client(b"client-2"), Some(redirect()), Some(pkce(7)));
    let other_uri = AuthCodeRedirectUri::new("https://rp.example/cb/".to_owned()).unwrap();
    let other_redirect = AuthCodeBinding::new(client(b"client-1"), Some(other_uri), Some(pkce(7)));
    let other_pkce = AuthCodeBinding::new(client(b"client-1"), Some(redirect()), Some(pkce(8)));
    let no_redirect = AuthCodeBinding::new(client(b"client-1"), None, Some(pkce(7)));
    let no_pkce = AuthCodeBinding::new(client(b"client-1"), Some(redirect()), None);
    for b in [
        other_client,
        other_redirect,
        other_pkce,
        no_redirect,
        no_pkce,
    ] {
        assert!(!g.matches(&b));
    }
}

#[test]
fn mismatched_presentation_consumes_without_issuing_and_blocks_owner() {
    let m = model();
    block_on(m.issue_auth_code(&new_code(1_000))).unwrap();
    let wrong = AuthCodeBinding::new(client(b"client-2"), Some(redirect()), Some(pkce(7)));
    let e = block_on(m.exchange_auth_code(&value(), &wrong, 500, rec(&issued()))).unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::AlreadyConsumed));
    let e = block_on(m.exchange_auth_code(&value(), &binding(), 600, rec(&issued()))).unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::AlreadyConsumed));
    let rows = m.rows.lock().unwrap();
    assert!(rows[0].consumed && rows[0].mismatched);
    assert!(rows[0].first_jti.is_none());
}
