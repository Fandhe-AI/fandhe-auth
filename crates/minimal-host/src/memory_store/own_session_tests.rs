//! 個別失効（`SESS-29`）のメモリ実装の試験。値は実行時に作り、失敗の表示に値を出さない（`SECR-23`）。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalId,
    Recorded, RefreshJti, Rejection, RevocationStore, SessionHandle, SessionId, SessionLineageId,
    SessionRecord, SessionRenewal, SessionScope, SessionScopeAssignment, SessionStore, StoreError,
};
use fandhe_auth_secret::SecretString;

use super::contract_tests::block_on;
use super::digest::{session_id_of, sha256, sha256_session, value_hash_of};
use super::refresh::{LineageOwner, add_lineage};
use super::session::SessionRow;
use super::session_failure::{SessionOperation, SessionStoreFailure};
use super::{MemoryStore, rejected};

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"host-client".to_vec()).unwrap()
}

const AT: i64 = 100;
const REVOKE_AT: i64 = 200;
const EXPIRES: i64 = 10_000;

fn plain() -> String {
    let part = || RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", part(), part())
}

fn principal(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).unwrap()
}

/// 本体が作る形の識別子の文字列。
fn handle_text() -> String {
    format!("{}A", &plain()[..21])
}

fn handle(text: &str) -> SessionHandle {
    SessionHandle::new(text).unwrap()
}

fn handle_of(login: &Login) -> SessionHandle {
    handle(login.handle.expose())
}

/// 保存した行の値と識別子。
struct Login {
    value: SecretString,
    handle: SecretString,
}

impl Login {
    fn id(&self) -> SessionId {
        session_id_of(sha256(&self.value)).unwrap()
    }

    fn live(&self, store: &MemoryStore) -> bool {
        let presented = PresentedSession::new(SecretString::new(self.value.expose())).unwrap();
        block_on(store.authenticate_session(&presented, REVOKE_AT))
            .unwrap()
            .is_some()
    }
}

fn record(lineage: u8, owner: u8, value: &str) -> SessionRecord {
    SessionRecord::at_login(
        SessionLineageId::new(vec![lineage]).unwrap(),
        principal(owner),
        value_hash_of(sha256(&SecretString::new(value))),
        AT,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        AT,
    )
    .expect("row")
}

fn save(store: &MemoryStore, record: SessionRecord) -> Result<(), StoreError> {
    block_on(store.insert_session(Recorded::new(record, ChangeKind::Issuance)))
}

/// ログインの行を置き、系列を 1 つと通知の宛先を 1 つ結び付ける。
fn login(store: &MemoryStore, lineage: u8, owner: u8) -> Login {
    let l = Login {
        value: SecretString::new(plain()),
        handle: SecretString::new(handle_text()),
    };
    save(
        store,
        record(lineage, owner, l.value.expose()).with_handle(handle_of(&l)),
    )
    .unwrap();
    let id = l.id();
    let scope = SessionScopeAssignment::standard(id.clone(), AT);
    block_on(store.assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))).unwrap();
    let first = NewRefresh::new(
        RefreshJti::new(vec![lineage]).unwrap(),
        SecretString::new(plain()),
        EXPIRES,
    )
    .unwrap();
    let key = sha256_session(&id);
    store
        .atomically(|s| {
            s.sessions
                .get_mut(&key)
                .unwrap()
                .clients
                .push(vec![lineage]);
            add_lineage(s, LineageOwner::Session(key), client(), &first)
        })
        .unwrap();
    l
}

/// `current` は操作中のセッションの値。
fn revoke_from(
    store: &MemoryStore,
    owner: u8,
    text: &str,
    current: &SecretString,
) -> Result<OwnSessionRevoked, StoreError> {
    let current = session_id_of(sha256(current)).unwrap();
    let target = OwnSessionRevocation::new(principal(owner), handle(text), current, REVOKE_AT);
    block_on(store.revoke_own_session_with_notice(Recorded::new(target, ChangeKind::Revocation)))
}

/// 失効した行の数・失効した系列の数・通知の数・記録の数。
fn effects(store: &MemoryStore) -> [usize; 4] {
    let state = store.lock().unwrap();
    [
        state
            .sessions
            .values()
            .filter(|r| r.revoked_at_ms.is_some())
            .count(),
        state.lineages.values().filter(|l| l.revoked).count(),
        state.notices.len(),
        state.changes.len(),
    ]
}

// SESS-29・AUDB-62・AUDB-18: 指した 1 行・その系列・通知を同じ操作で書き、ほかは変えない。
#[test]
fn only_the_pointed_row_ends_with_its_lineage_and_notices() {
    let store = MemoryStore::new();
    let current = login(&store, 1, 1);
    let target = login(&store, 2, 1);
    let stranger = login(&store, 3, 2);
    let before = effects(&store);
    let got = revoke_from(&store, 1, target.handle.expose(), &current.value);
    assert_eq!(got, Ok(OwnSessionRevoked::Other));
    assert!(!target.live(&store));
    assert!(current.live(&store) && stranger.live(&store));
    let after = effects(&store);
    assert_eq!([after[0], after[1], after[2]], [1, 1, 2]);
    assert!(after[3] > before[3]);
    let again = revoke_from(&store, 1, target.handle.expose(), &current.value);
    assert_eq!(again, Err(rejected(Rejection::AlreadyConsumed)));
    assert_eq!(effects(&store), after);
}

// SESS-29・THRT-25: 他の本人の識別子と未知の識別子は同じ拒否で、何も変えない。
#[test]
fn another_principals_handle_changes_nothing() {
    let store = MemoryStore::new();
    let mine = login(&store, 1, 1);
    let stranger = login(&store, 2, 2);
    let before = effects(&store);
    for text in [stranger.handle.expose(), &"A".repeat(22)] {
        let got = revoke_from(&store, 1, text, &mine.value);
        assert_eq!(got, Err(rejected(Rejection::AlreadyConsumed)));
    }
    assert!(mine.live(&store) && stranger.live(&store));
    assert_eq!(effects(&store), before);
}

// SESS-29: 識別子の無い行は対象にならず、識別子の重複は保存しない。
#[test]
fn rows_without_a_handle_are_not_targets_and_handles_are_unique() {
    let store = MemoryStore::new();
    let current = login(&store, 9, 1);
    save(&store, record(1, 1, &plain())).unwrap();
    save(&store, record(2, 1, &plain())).unwrap();
    let got = revoke_from(&store, 1, &"A".repeat(22), &current.value);
    assert_eq!(got, Err(rejected(Rejection::AlreadyConsumed)));
    assert_eq!(effects(&store)[0], 0);
    let text = handle_text();
    save(&store, record(3, 1, &plain()).with_handle(handle(&text))).unwrap();
    let duplicate = save(&store, record(4, 2, &plain()).with_handle(handle(&text)));
    assert_eq!(duplicate, Err(rejected(Rejection::AlreadyRegistered)));
}

// SESS-12・SESS-29: 値の入れ替えの後も、同じ識別子で失効できる。
#[test]
fn the_handle_survives_a_value_renewal() {
    let store = MemoryStore::new();
    let mut session = login(&store, 1, 1);
    let next = plain();
    let renewal = SessionRenewal::new(value_hash_of(sha256(&SecretString::new(&next))), AT + 1);
    let presented = PresentedSession::new(SecretString::new(session.value.expose())).unwrap();
    block_on(store.renew_session_value(
        &presented,
        Recorded::new(renewal, ChangeKind::Reauthentication),
    ))
    .unwrap();
    session.value = SecretString::new(next);
    assert!(session.live(&store));
    revoke_from(&store, 1, session.handle.expose(), &session.value).unwrap();
    assert!(!session.live(&store));
}

// LGUI-22: 操作中の行を指したときだけ「操作中」を返す。
#[test]
fn pointing_at_the_current_row_is_reported() {
    let store = MemoryStore::new();
    let current = login(&store, 1, 1);
    let got = revoke_from(&store, 1, current.handle.expose(), &current.value);
    assert_eq!(got, Ok(OwnSessionRevoked::Current));
    assert!(!current.live(&store));
}

// LIB-7・AUDB-28: 失敗の切り替えが個別失効にも掛かる。
#[test]
fn the_failure_switch_covers_the_own_session_revocation() {
    let store = MemoryStore::new();
    let target = login(&store, 1, 1);
    store.fail_session_operation(
        SessionOperation::RevokeOwnSessionWithNotice,
        SessionStoreFailure::Retryable,
    );
    let got = revoke_from(&store, 1, target.handle.expose(), &target.value);
    assert_eq!(got, Err(StoreError::Retryable));
    assert!(target.live(&store));
}

// SESS-29・LIFE-29: 操作中のセッションが条件を満たさなければ一様に拒否し、行・系列・通知・記録を変えない。
#[test]
fn a_current_session_that_does_not_hold_changes_nothing() {
    type Spoil = fn(&mut SessionRow);
    let cases: [(&str, Spoil); 5] = [
        ("revoked", |r| r.end(AT)),
        ("expired", |r| r.expires_at_ms = REVOKE_AT),
        ("other principal", |r| r.principal = Some(principal(7))),
        ("recovery", |r| {
            r.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        }),
        ("unassigned", |r| r.scope = None),
    ];
    for (name, spoil) in cases {
        let store = MemoryStore::new();
        let current = login(&store, 1, 1);
        let target = login(&store, 2, 1);
        spoil(
            store
                .lock()
                .unwrap()
                .sessions
                .get_mut(&sha256_session(&current.id()))
                .unwrap(),
        );
        let before = effects(&store);
        let got = revoke_from(&store, 1, target.handle.expose(), &current.value);
        assert_eq!(got, Err(rejected(Rejection::AlreadyConsumed)), "{name}");
        assert!(target.live(&store), "{name}");
        assert_eq!(effects(&store), before, "{name}");
    }
    // 値の入れ替えで、操作中の値がどの行も指さなくなった場合。
    let store = MemoryStore::new();
    let target = login(&store, 2, 1);
    let before = effects(&store);
    let replaced = SecretString::new(plain());
    let got = revoke_from(&store, 1, target.handle.expose(), &replaced);
    assert_eq!(got, Err(rejected(Rejection::AlreadyConsumed)));
    assert_eq!(effects(&store), before);
}
