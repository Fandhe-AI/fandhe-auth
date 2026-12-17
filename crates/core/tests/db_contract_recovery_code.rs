//! TASK-590 1/4: 復旧コードの消費の操作が crate の外から実装・呼び出せる（AUDB-12）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-12・AUDB-54 の充足の根拠にならない。
//! 同時・遅延・変異は #734・#735、開始の 1 操作は TASK-621。

use std::collections::HashMap;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, RecoveryCodeId, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_secret::SecretString;

/// SECR-23: 模擬の秘密部は実行時に作り、ソースにリテラルを置かない。
/// 同じ実行の中では固定で、正しい値（good）と別の値（bad）を返す。
fn gen_secret(tag: &str) -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}{:016x}", h.finish())
}

fn good() -> &'static SecretString {
    static V: OnceLock<SecretString> = OnceLock::new();
    V.get_or_init(|| SecretString::new(gen_secret("g")))
}

fn bad() -> &'static SecretString {
    static V: OnceLock<SecretString> = OnceLock::new();
    V.get_or_init(|| SecretString::new(gen_secret("b")))
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

struct Row {
    owner: Vec<u8>,
    secret: SecretString,
    consumed: bool,
}

#[derive(Default)]
struct State {
    rows: HashMap<Vec<u8>, Row>,
    sessions: usize,
}

const REJECT: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));

fn consume_step(st: &mut State, c: &PresentedRecoveryCode) -> Result<(), StoreError> {
    match st.rows.get_mut(c.id().as_bytes()) {
        Some(r)
            if !r.consumed
                && r.owner == c.principal().as_bytes()
                && r.secret.expose() == c.secret().expose() =>
        {
            r.consumed = true;
            Ok(())
        }
        _ => REJECT,
    }
}

#[derive(Default)]
struct Mem(Mutex<State>);

impl Mem {
    fn seed(&self, owner: &[u8], id: &[u8], secret: &str) {
        self.0.lock().unwrap().rows.insert(
            id.to_vec(),
            Row {
                owner: owner.to_vec(),
                secret: SecretString::new(secret),
                consumed: false,
            },
        );
    }

    /// 試験の中だけの組み合わせ。消費と模擬の復旧セッションを同じ単位で行う（D-2026-12-12-14）。
    fn start_with_session(
        &self,
        c: &PresentedRecoveryCode,
        fail_after: bool,
    ) -> Result<(), StoreError> {
        let mut st = self.0.lock().unwrap();
        let snapshot: Vec<(Vec<u8>, bool)> = st
            .rows
            .iter()
            .map(|(k, r)| (k.clone(), r.consumed))
            .collect();
        consume_step(&mut st, c)?;
        if fail_after {
            for (k, was) in snapshot {
                st.rows.get_mut(&k).unwrap().consumed = was;
            }
            return Err(StoreError::Unknown);
        }
        st.sessions += 1;
        Ok(())
    }
}

impl RecoveryCodeStore for Mem {
    fn find_recovery_code_owner(
        &self,
        _id: &fandhe_auth_core::db_contract::RecoveryCodeId,
        _secret: &fandhe_auth_secret::SecretString,
    ) -> impl std::future::Future<
        Output = Result<Option<fandhe_auth_core::db_contract::PrincipalId>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_unused_recovery_codes(
        &self,
        _revocation: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn reissue_recovery_codes(
        &self,
        _reissue: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeReissue,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(consume_step(&mut self.0.lock().unwrap(), code))
    }
}

fn code(p: &[u8], id: &[u8], s: &str) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(
        PrincipalId::new(p.to_vec()).unwrap(),
        RecoveryCodeId::new(id.to_vec()).unwrap(),
        SecretString::new(s),
    )
    .unwrap()
}

fn store() -> Mem {
    let m = Mem::default();
    m.seed(b"p1", b"id1", good().expose());
    m
}

#[test]
fn empty_parts_are_rejected_and_bytes_kept() {
    assert!(RecoveryCodeId::new(vec![]).is_none());
    assert_eq!(RecoveryCodeId::new(vec![1, 2]).unwrap().as_bytes(), &[1, 2]);
    assert!(
        PresentedRecoveryCode::new(
            PrincipalId::new(vec![1]).unwrap(),
            RecoveryCodeId::new(vec![2]).unwrap(),
            SecretString::new(""),
        )
        .is_none()
    );
}

#[test]
fn debug_does_not_print_values() {
    let c = code(&[171], &[222, 173], good().expose());
    let s = format!("{c:?} {:#?} {:?}", c, c.id());
    for needle in ["171", "222", "173", good().expose(), "0xab", "9", "["] {
        assert!(!s.contains(needle), "{s}");
    }
}

#[test]
fn second_consumption_is_rejected() {
    let s = store();
    assert_eq!(
        block_on(s.consume_recovery_code(&code(b"p1", b"id1", good().expose()))),
        Ok(())
    );
    assert_eq!(
        block_on(s.consume_recovery_code(&code(b"p1", b"id1", good().expose()))),
        REJECT
    );
}

#[test]
fn wrong_secret_is_rejected_without_consuming() {
    let s = store();
    assert_eq!(
        block_on(s.consume_recovery_code(&code(b"p1", b"id1", bad().expose()))),
        REJECT
    );
    assert_eq!(
        block_on(s.consume_recovery_code(&code(b"p1", b"id1", good().expose()))),
        Ok(())
    );
}

#[test]
fn other_principal_is_rejected_and_owner_can_still_use() {
    let s = store();
    assert_eq!(
        block_on(s.consume_recovery_code(&code(b"p2", b"id1", good().expose()))),
        REJECT
    );
    assert_eq!(
        block_on(s.consume_recovery_code(&code(b"p1", b"id1", good().expose()))),
        Ok(())
    );
}

#[test]
fn unknown_id_is_rejected_uniformly() {
    let s = store();
    assert_eq!(
        block_on(s.consume_recovery_code(&code(b"p1", b"nope", good().expose()))),
        REJECT
    );
}

#[test]
fn consume_and_session_are_one_unit_in_the_mock() {
    let s = store();
    let c = code(b"p1", b"id1", good().expose());
    assert_eq!(s.start_with_session(&c, true), Err(StoreError::Unknown));
    assert_eq!(s.0.lock().unwrap().sessions, 0);
    assert_eq!(s.start_with_session(&c, false), Ok(()));
    assert_eq!(s.0.lock().unwrap().sessions, 1);
    assert_eq!(s.start_with_session(&c, false), REJECT);
    assert_eq!(s.0.lock().unwrap().sessions, 1);
}
