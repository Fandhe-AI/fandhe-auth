//! TASK-610 1/8: 復旧コードの所有者の取得・失効・再発行の形が crate の外から実装・呼び出せる（AUDB-49）。
//!
//! 〔モック〕。契約の形の確認だけで、AUDB-49 の充足の根拠にならない。PG 実装・同時性・変異は #839〜#841。

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, NewRecoveryCode,
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, Rejection, SessionId, StoreError,
};
use fandhe_auth_secret::SecretString;

/// SECR-23: 模擬の秘密部は実行時に作り、ソースにリテラルを置かない。
fn gen_secret(tag: &str) -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}{:016x}", h.finish())
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Unused,
    Consumed,
    Revoked,
}

struct Row {
    owner: Vec<u8>,
    id: Vec<u8>,
    secret: SecretString,
    state: State,
}

#[derive(Default)]
struct Inner {
    rows: Vec<Row>,
    kinds: Vec<Vec<ChangeKind>>,
}

#[derive(Default)]
struct Mem(Mutex<Inner>);

const REJECT: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);

impl RecoveryCodeStore for Mem {
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.0.lock().unwrap();
        let r = match g.rows.iter_mut().find(|r| {
            r.id == code.id().as_bytes()
                && r.owner == code.principal().as_bytes()
                && r.secret.expose() == code.secret().expose()
                && r.state == State::Unused
        }) {
            Some(r) => {
                r.state = State::Consumed;
                Ok(())
            }
            None => Err(REJECT),
        };
        std::future::ready(r)
    }

    fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let g = self.0.lock().unwrap();
        let owner = g
            .rows
            .iter()
            .find(|r| {
                r.id == id.as_bytes()
                    && r.secret.expose() == secret.expose()
                    && r.state == State::Unused
            })
            .map(|r| PrincipalId::new(r.owner.clone()).unwrap());
        std::future::ready(Ok(owner))
    }

    fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.0.lock().unwrap();
        let (rev, recs) = revocation.into_parts();
        let mut any = false;
        for r in g
            .rows
            .iter_mut()
            .filter(|r| r.owner == rev.principal().as_bytes() && r.state == State::Unused)
        {
            r.state = State::Revoked;
            any = true;
        }
        if any {
            g.kinds.push(recs.iter().map(|c| c.kind()).collect());
        }
        std::future::ready(Ok(()))
    }

    fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.0.lock().unwrap();
        let (re, recs) = reissue.into_parts();
        if re
            .codes()
            .iter()
            .any(|c| g.rows.iter().any(|r| r.id == c.id().as_bytes()))
        {
            return std::future::ready(Err(StoreError::Rejected(Rejection::AlreadyRegistered)));
        }
        for r in g
            .rows
            .iter_mut()
            .filter(|r| r.owner == re.principal().as_bytes() && r.state == State::Unused)
        {
            r.state = State::Revoked;
        }
        for c in re.codes() {
            g.rows.push(Row {
                owner: re.principal().as_bytes().to_vec(),
                id: c.id().as_bytes().to_vec(),
                secret: SecretString::new(c.secret().expose()),
                state: State::Unused,
            });
        }
        g.kinds.push(recs.iter().map(|c| c.kind()).collect());
        std::future::ready(Ok(()))
    }
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}

fn rid(b: &[u8]) -> RecoveryCodeId {
    RecoveryCodeId::new(b.to_vec()).unwrap()
}

/// 本人 `p` の操作中のセッション ID。実行時に決まり、同じ実行の中では同じ値（`SECR-26`・`SECR-27`）。
fn session_id(p: u8) -> SessionId {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    let key = KEY.get_or_init(RandomState::new);
    SessionId::new(format!("{:016x}", key.hash_one(p))).unwrap()
}

/// 本人 `p` の操作中のセッションの条件。
fn acting(p: u8, at: i64) -> ActingSessionCondition {
    ActingSessionCondition::new(AuthenticatedSession::new(session_id(p), pid(p)), at)
}

/// 本人 `p` に、識別部 `<prefix>0..n` の新しいコード n 本と、その秘密部を返す。
type Code = (Vec<u8>, SecretString);

fn dup(c: &Code) -> Code {
    (c.0.clone(), SecretString::new(c.1.expose()))
}

fn batch(prefix: &str, n: usize) -> Vec<Code> {
    (0..n)
        .map(|i| {
            (
                format!("{prefix}{i}").into_bytes(),
                SecretString::new(gen_secret(&format!("s{prefix}{i}"))),
            )
        })
        .collect()
}

fn reissue_of(p: u8, codes: &[Code], at: i64) -> Recorded<RecoveryCodeReissue> {
    let news = codes
        .iter()
        .map(|(i, s)| NewRecoveryCode::new(rid(i), SecretString::new(s.expose())).unwrap())
        .collect();
    Recorded::new(
        RecoveryCodeReissue::new(acting(p, at), news).unwrap(),
        ChangeKind::Revocation,
    )
    .with_kind(ChangeKind::Issuance)
}

fn presented(p: u8, id: &[u8], s: &str) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(pid(p), rid(id), SecretString::new(s)).unwrap()
}

fn consume(m: &Mem, p: u8, c: &Code) -> Result<(), StoreError> {
    block_on(m.consume_recovery_code(&presented(p, &c.0, c.1.expose())))
}

fn owner(m: &Mem, c: &Code) -> Option<PrincipalId> {
    block_on(m.find_recovery_code_owner(&rid(&c.0), &SecretString::new(c.1.expose()))).unwrap()
}

#[test]
fn new_types_reject_empty_and_duplicate() {
    let empty = NewRecoveryCode::new(rid(b"a"), SecretString::new(""));
    assert!(empty.is_none());
    assert!(RecoveryCodeReissue::new(acting(1, 0), Vec::new()).is_none());
    let dup = || NewRecoveryCode::new(rid(b"a"), SecretString::new(gen_secret("d"))).unwrap();
    assert!(RecoveryCodeReissue::new(acting(1, 0), vec![dup(), dup()]).is_none());
    assert!(RecoveryCodeReissue::new(acting(1, 0), vec![dup()]).is_some());
}

#[test]
fn debug_does_not_expose_values() {
    let secret = gen_secret("dbg");
    let n = NewRecoveryCode::new(rid(b"idbytes"), SecretString::new(secret.as_str())).unwrap();
    let r = RecoveryCodeReissue::new(acting(7, 1), vec![n]).unwrap();
    let rev = RecoveryCodeRevocation::new(pid(7), 1);
    for d in [
        format!("{:?}", r.codes()[0]),
        format!("{r:?}"),
        format!("{rev:?}"),
    ] {
        assert!(!d.contains(&secret) && !d.contains("idbytes"));
        assert!(!d.contains(session_id(7).expose()));
    }
}

// SESS-38: 本人と時刻は条件から読む。
#[test]
fn the_reissue_carries_the_acting_session() {
    let n = NewRecoveryCode::new(rid(b"a"), SecretString::new(gen_secret("c"))).unwrap();
    let r = RecoveryCodeReissue::new(acting(7, 9), vec![n]).unwrap();
    assert!(r.acting_session().session().expose() == session_id(7).expose());
    assert!(r.principal() == &pid(7) && r.acting_session().principal() == &pid(7));
    assert!(r.at_ms() == 9 && r.acting_session().at_ms() == 9);
}

// AUDB-49・LIFE-26・LIFE-28: 再発行で旧い未使用分も消費済み分も受理されず、新しい組は受理される。
#[test]
fn reissue_invalidates_old_codes_and_keeps_others() {
    let m = Mem::default();
    let old = batch("o", 8);
    block_on(m.reissue_recovery_codes(reissue_of(1, &old, 1))).unwrap();
    let other = batch("x", 2);
    block_on(m.reissue_recovery_codes(reissue_of(2, &other, 1))).unwrap();
    consume(&m, 1, &old[0]).unwrap();
    let new = batch("n", 8);
    block_on(m.reissue_recovery_codes(reissue_of(1, &new, 2))).unwrap();
    for c in &old {
        assert_eq!(consume(&m, 1, c), Err(REJECT));
        assert!(owner(&m, c).is_none());
    }
    consume(&m, 1, &new[0]).unwrap();
    consume(&m, 2, &other[0]).unwrap();
}

// AUDB-49・AUDB-2: 衝突は全か無か。旧いコードは使えるまま、記録も増えない。
#[test]
fn reissue_collision_changes_nothing() {
    let m = Mem::default();
    let old = batch("o", 3);
    block_on(m.reissue_recovery_codes(reissue_of(1, &old, 1))).unwrap();
    let before = m.0.lock().unwrap().kinds.len();
    let mut clash = batch("n", 2);
    clash.push(dup(&old[1]));
    let r = block_on(m.reissue_recovery_codes(reissue_of(1, &clash, 2)));
    assert_eq!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered)));
    let g = m.0.lock().unwrap();
    assert_eq!(g.rows.len(), 3);
    assert_eq!(g.kinds.len(), before);
    drop(g);
    consume(&m, 1, &old[0]).unwrap();
}

// HOST-11: 失効と発行の記録が同じ単位で渡る。
#[test]
fn reissue_passes_revocation_and_issuance_records() {
    let m = Mem::default();
    block_on(m.reissue_recovery_codes(reissue_of(1, &batch("o", 1), 1))).unwrap();
    let g = m.0.lock().unwrap();
    assert_eq!(
        g.kinds[0],
        vec![ChangeKind::Revocation, ChangeKind::Issuance]
    );
}

// LIFE-26: 失効の後は受理 0 件、別の本人は使えるまま。0 件の失効は記録を増やさない。
#[test]
fn revoke_unused_only_affects_the_principal() {
    let m = Mem::default();
    let a = batch("a", 3);
    let b = batch("b", 2);
    block_on(m.reissue_recovery_codes(reissue_of(1, &a, 1))).unwrap();
    block_on(m.reissue_recovery_codes(reissue_of(2, &b, 1))).unwrap();
    let rev = || {
        Recorded::new(
            RecoveryCodeRevocation::new(pid(1), 5),
            ChangeKind::Revocation,
        )
    };
    block_on(m.revoke_unused_recovery_codes(rev())).unwrap();
    let n = m.0.lock().unwrap().kinds.len();
    for c in &a {
        assert_eq!(consume(&m, 1, c), Err(REJECT));
    }
    consume(&m, 2, &b[0]).unwrap();
    block_on(m.revoke_unused_recovery_codes(rev())).unwrap();
    assert_eq!(m.0.lock().unwrap().kinds.len(), n);
}

// THRT-25・LIFE-24 の (3): 無い・不一致・消費済み・失効済みは全て None で、取得は状態を変えない。
#[test]
fn owner_lookup_is_uniform_and_read_only() {
    let m = Mem::default();
    let a = batch("a", 3);
    block_on(m.reissue_recovery_codes(reissue_of(1, &a, 1))).unwrap();
    assert_eq!(owner(&m, &a[0]).unwrap().as_bytes(), pid(1).as_bytes());
    let wrong = (a[0].0.clone(), SecretString::new(gen_secret("w")));
    let none = (b"zz".to_vec(), SecretString::new(a[0].1.expose()));
    consume(&m, 1, &a[1]).unwrap();
    assert!(owner(&m, &wrong).is_none());
    assert!(owner(&m, &none).is_none());
    assert!(owner(&m, &a[1]).is_none());
    block_on(m.revoke_unused_recovery_codes(Recorded::new(
        RecoveryCodeRevocation::new(pid(1), 2),
        ChangeKind::Revocation,
    )))
    .unwrap();
    assert!(owner(&m, &a[2]).is_none());
}

#[test]
fn owner_lookup_does_not_consume() {
    let m = Mem::default();
    let a = batch("a", 1);
    block_on(m.reissue_recovery_codes(reissue_of(1, &a, 1))).unwrap();
    assert!(owner(&m, &a[0]).is_some());
    assert!(owner(&m, &a[0]).is_some());
    consume(&m, 1, &a[0]).unwrap();
    assert_eq!(consume(&m, 1, &a[0]), Err(REJECT));
}
