//! 認証セッションの保存先を失敗させる切り替えの試験（`LIB-7`・`AUDB-28`）。失敗は成功として返らない。
//! 結果は〔仮想〕〔モック〕（`ACPT-7`）。失敗の表示に提示値・ハッシュ・ID を出さない（`SECR-23`）。

#[allow(dead_code)]
mod support;

use fandhe_auth_core::db_contract::{
    ChangeKind, OwnSessionRevocation, PresentedSession, Recorded, RevocationStore, SessionHandle,
    SessionId, SessionLineageId, SessionOrigin, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_minimal_host::{MemoryStore, SessionOperation, SessionStoreFailure};
use fandhe_auth_secret::SecretString;
use support::{plain, principal, run, secret};

use SessionOperation as Op;

const OPERATIONS: [Op; 13] = [
    Op::InsertSession,
    Op::RotateSessionWithNotice,
    Op::RenewSessionValue,
    Op::AuthenticateSession,
    Op::TouchSession,
    Op::RevokeSession,
    Op::RevokeSessionsByConnection,
    Op::RecordSessionReauthentication,
    Op::SessionAuthentication,
    Op::AssignSessionScope,
    Op::ListPrincipalSessions,
    Op::RevokeSessionWithNotice,
    Op::RevokeOwnSessionWithNotice,
];

const FAILURES: [(SessionStoreFailure, StoreError); 3] = [
    (SessionStoreFailure::Retryable, StoreError::Retryable),
    (SessionStoreFailure::Unknown, StoreError::Unknown),
    (SessionStoreFailure::UnknownAfterCommit, StoreError::Unknown),
];

const CREATED: i64 = 1_000;
const EXPIRES: i64 = CREATED + 3_600_000;
const LATER: i64 = 2_000;

/// ログイン済みの保存先と、操作に渡す値。値は秘密値の型で持ち、ハッシュは使う直前に求める（`SECR-10`・`SECR-30`）。
struct Fixture {
    store: MemoryStore,
    value: SecretString,
    next: SecretString,
    id: SessionId,
}

/// 状態の観測（一覧の時刻・スコープ・旧い値と新しい値が通るか）。
#[derive(PartialEq, Eq, Debug)]
struct Observed {
    times: Vec<[Option<i64>; 4]>,
    scope: Option<SessionScope>,
    old_accepted: bool,
    next_accepted: bool,
}

fn presented(value: &SecretString) -> PresentedSession {
    PresentedSession::new(value.clone()).unwrap()
}

fn value_hash(value: &SecretString) -> SessionValueHash {
    let digest = ring::digest::digest(&ring::digest::SHA256, value.expose().as_bytes());
    let mut hash = [0; 32];
    hash.copy_from_slice(digest.as_ref());
    SessionValueHash::new(hash)
}

fn record(value: &SecretString, lineage: u8) -> SessionRecord {
    SessionRecord::at_login(
        SessionLineageId::new(vec![lineage]).unwrap(),
        principal(1),
        value_hash(value),
        CREATED,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        CREATED,
    )
    .expect("row")
    .with_handle(handle(lineage))
}

fn handle(lineage: u8) -> SessionHandle {
    SessionHandle::new(format!("{:0>21}A", format!("handle-{lineage}"))).unwrap()
}

/// `scoped` が偽ならスコープを保存しない。
fn fixture(scoped: bool) -> Fixture {
    let store = MemoryStore::new();
    let (value, next) = (plain(), format!("{}-next", plain()));
    let (value, next) = (secret(&value), secret(&next));
    let change = Recorded::new(record(&value, 1), ChangeKind::Issuance);
    run(store.insert_session(change)).unwrap();
    let id = run(store.authenticate_session(&presented(&value), CREATED))
        .unwrap()
        .unwrap()
        .session()
        .clone();
    if scoped {
        let scope = SessionScopeAssignment::standard(id.clone(), CREATED);
        run(store.assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))).unwrap();
    }
    Fixture {
        store,
        value,
        next,
        id,
    }
}

fn fixture_for(op: Op) -> Fixture {
    fixture(op != Op::AssignSessionScope)
}

fn call(f: &Fixture, op: Op) -> Result<(), StoreError> {
    let Fixture {
        store,
        value,
        next,
        id,
    } = f;
    let revocation = || {
        let change = SessionRevocation::new(id.clone(), LATER);
        Recorded::new(change, ChangeKind::Revocation)
    };
    match op {
        Op::InsertSession => {
            run(store.insert_session(Recorded::new(record(next, 2), ChangeKind::Issuance)))
        }
        Op::RotateSessionWithNotice => {
            let change = Recorded::new(record(next, 2), ChangeKind::Issuance)
                .with_kind(ChangeKind::Revocation);
            run(store.rotate_session_with_notice(&presented(value), change))
        }
        Op::RenewSessionValue => {
            let change = SessionRenewal::new(value_hash(next), LATER);
            let change = Recorded::new(change, ChangeKind::Reauthentication);
            run(store.renew_session_value(&presented(value), change))
        }
        Op::AuthenticateSession => {
            run(store.authenticate_session(&presented(value), LATER)).map(drop)
        }
        Op::TouchSession => run(store.touch_session(id, LATER, touch_interval())).map(|_| ()),
        Op::RevokeSession => run(store.revoke_session(revocation())),
        Op::RevokeSessionsByConnection => {
            let origin = SessionOrigin::ExternalLogin(ConnectionId::new("conn").unwrap());
            let change = SessionOriginRevocation::new(origin, None, LATER).unwrap();
            run(store.revoke_sessions_by_connection(Recorded::new(change, ChangeKind::Revocation)))
        }
        Op::RecordSessionReauthentication => {
            let change = SessionReauthentication::new(id.clone(), LATER);
            let change = Recorded::new(change, ChangeKind::Issuance);
            run(store.record_session_reauthentication(change))
        }
        Op::SessionAuthentication => run(store.session_authentication(id, LATER)).map(drop),
        Op::AssignSessionScope => {
            let change = SessionScopeAssignment::standard(id.clone(), LATER);
            run(store.assign_session_scope(Recorded::new(change, ChangeKind::Issuance)))
        }
        Op::ListPrincipalSessions => {
            run(store.list_principal_sessions(&principal(1), None, LATER)).map(drop)
        }
        Op::RevokeSessionWithNotice => run(store.revoke_session_with_notice(revocation())),
        Op::RevokeOwnSessionWithNotice => {
            let change = OwnSessionRevocation::new(principal(1), handle(1), id.clone(), LATER);
            let change = Recorded::new(change, ChangeKind::Revocation);
            run(store.revoke_own_session_with_notice(change)).map(drop)
        }
    }
}

fn observe(f: &Fixture) -> Observed {
    let mut times: Vec<_> = run(f.store.list_principal_sessions(&principal(1), None, LATER))
        .unwrap()
        .iter()
        .map(|r| {
            [
                Some(r.created_at_ms()),
                r.auth_time_ms(),
                Some(r.last_active_at_ms()),
                Some(r.expires_at_ms()),
            ]
        })
        .collect();
    times.sort_unstable();
    let accepted = |v: &SecretString| {
        run(f.store.authenticate_session(&presented(v), LATER))
            .unwrap()
            .is_some()
    };
    Observed {
        times,
        scope: run(f.store.session_authentication(&f.id, LATER))
            .unwrap()
            .and_then(|a| a.scope()),
        old_accepted: accepted(&f.value),
        next_accepted: accepted(&f.next),
    }
}

/// 読むだけの操作と、この準備では対象が 0 件の接続の失効は状態を変えない。
/// 対象がある接続の失効は、crate 内の `contract_session_tests.rs` で確かめる。
fn writes(op: Op) -> bool {
    !matches!(
        op,
        Op::AuthenticateSession
            | Op::SessionAuthentication
            | Op::ListPrincipalSessions
            | Op::RevokeSessionsByConnection
    )
}

#[test]
fn lib7_audb28_every_session_failure_is_not_a_success() {
    for op in OPERATIONS {
        // 陽性対照: 切り替えが無ければ成功し、書く操作は状態を変える。
        let control = fixture_for(op);
        let before = observe(&control);
        assert_eq!(call(&control, op), Ok(()), "control: {op:?}");
        assert_eq!(observe(&control) != before, writes(op), "control: {op:?}");

        for (failure, expected) in FAILURES {
            let f = fixture_for(op);
            let before = observe(&f);
            f.store.fail_session_operation(op, failure);
            assert_eq!(call(&f, op), Err(expected), "{op:?} {failure:?}");
            f.store.clear_session_failures();
            let changed = observe(&f) != before;
            let committed = failure == SessionStoreFailure::UnknownAfterCommit;
            assert_eq!(changed, committed && writes(op), "{op:?} {failure:?}");
        }
    }
}

#[test]
fn lib7_session_failure_touches_one_operation_until_cleared() {
    for failing in OPERATIONS {
        for op in OPERATIONS {
            let f = fixture_for(op);
            f.store
                .fail_session_operation(failing, SessionStoreFailure::Unknown);
            // 1 回目で解除されないことも見る。
            if op == failing {
                assert_eq!(call(&f, op), Err(StoreError::Unknown), "{op:?}");
                assert_eq!(call(&f, op), Err(StoreError::Unknown), "{op:?}");
                f.store.clear_session_failures();
            }
            assert_eq!(call(&f, op), Ok(()), "failing {failing:?}, called {op:?}");
        }
    }
}

/// 時刻の差が小さいので、最小の間引きを渡す。
fn touch_interval() -> fandhe_auth_core::db_contract::SessionTouchInterval {
    let config = fandhe_auth_core::auth_config::AuthConfig::new()
        .with_session_touch_interval(std::time::Duration::from_millis(1));
    fandhe_auth_core::db_contract::SessionTouchInterval::from_config(&config).expect("interval")
}
