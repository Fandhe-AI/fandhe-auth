//! `principal_revocation` の単体試験（`IDLK-11`・`AUDB-47`・`AUDB-62`）。
//! 模擬の store は〔モック〕で、契約の充足の根拠にしない（契約の確かめは `db-tests`）。

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use super::revoke_all_of_principal;
use crate::db_contract::{
    AgentRegistrationRevocation, ChangeKind, CredentialRevocation, LeasedOutboxNotice,
    OutboxEntryId, OutboxSenderId, PrincipalId, PrincipalRevocation, PrincipalSessionsRevocation,
    Recorded, Rejection, RevocationStore, SessionRevocation, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn pid(v: u8) -> PrincipalId {
    PrincipalId::new(vec![v]).expect("principal id")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Behavior {
    /// 指定の本人の行だけを失効させる。
    Matching,
    /// 何もしない（対照）。
    NoOp,
    /// 本人を見ずに全件を失効させる（対照）。
    All,
    Fail(StoreError),
}

/// 失効の対象の種類。セッションは確立した手段ごとに分ける。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    ConnectionC,
    ConnectionD,
    Passkey,
    Registration,
}

struct Row {
    kind: Kind,
    principal: u8,
    revoked_at: Option<i64>,
}

struct Call {
    principal: PrincipalId,
    at_ms: i64,
    kinds: Vec<ChangeKind>,
}

struct Fake {
    behavior: Behavior,
    rows: Mutex<Vec<Row>>,
    calls: Mutex<Vec<Call>>,
    records: Mutex<usize>,
    notices: Mutex<usize>,
}

impl Fake {
    /// 本人 1・2 に、手段ごとのセッションと登録を 1 件ずつ置く。
    fn new(behavior: Behavior) -> Self {
        let mut rows = Vec::new();
        for principal in [1, 2] {
            for kind in [
                Kind::ConnectionC,
                Kind::ConnectionD,
                Kind::Passkey,
                Kind::Registration,
            ] {
                rows.push(Row {
                    kind,
                    principal,
                    revoked_at: None,
                });
            }
        }
        Self {
            behavior,
            rows: Mutex::new(rows),
            calls: Mutex::new(Vec::new()),
            records: Mutex::new(0),
            notices: Mutex::new(0),
        }
    }

    fn state(&self) -> Vec<(Kind, u8, Option<i64>)> {
        let rows = self.rows.lock().unwrap();
        rows.iter()
            .map(|r| (r.kind, r.principal, r.revoked_at))
            .collect()
    }

    fn counts(&self) -> (usize, usize) {
        (*self.records.lock().unwrap(), *self.notices.lock().unwrap())
    }

    fn apply(&self, revocation: Recorded<PrincipalRevocation>) -> Result<(), StoreError> {
        let (target, records) = revocation.into_parts();
        self.calls.lock().unwrap().push(Call {
            principal: target.principal().clone(),
            at_ms: target.at_ms(),
            kinds: records.iter().map(|r| r.kind()).collect(),
        });
        match self.behavior {
            Behavior::Fail(e) => return Err(e),
            Behavior::NoOp => return Ok(()),
            Behavior::Matching | Behavior::All => {}
        }
        let mut changed = 0;
        for row in self.rows.lock().unwrap().iter_mut() {
            let hit = self.behavior == Behavior::All || pid(row.principal) == *target.principal();
            if hit && row.revoked_at.is_none() {
                row.revoked_at = Some(target.at_ms());
                changed += 1;
            }
        }
        if changed > 0 {
            *self.records.lock().unwrap() += records.len();
            *self.notices.lock().unwrap() += changed;
        }
        Ok(())
    }
}

#[cfg(test)]
impl RevocationStore for Fake {
    fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.apply(revocation))
    }

    fn lease_outbox_notice(
        &self,
        _sender: &OutboxSenderId,
        _now_ms: i64,
        _lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn complete_outbox_notice(
        &self,
        _entry_id: &OutboxEntryId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_session_with_notice(
        &self,
        _r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        _r: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_credential_with_notice(
        &self,
        _r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _r: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

/// 本人 1 を停止した後、本人 1 の行だけが全て失効しているか。
fn only_principal_one_revoked(store: &Fake) -> bool {
    let got = block_on(revoke_all_of_principal(store, pid(1), 100));
    got.is_ok()
        && store.state().iter().all(|&(_, principal, at)| {
            if principal == 1 {
                at == Some(100)
            } else {
                at.is_none()
            }
        })
}

#[test]
fn calls_the_contract_once_with_the_given_principal_and_time() {
    let store = Fake::new(Behavior::Matching);
    let got = block_on(revoke_all_of_principal(&store, pid(1), 42));
    assert!(got == Ok(()), "revoked");
    let calls = store.calls.lock().unwrap();
    assert!(calls.len() == 1, "one call");
    let call = &calls[0];
    assert!(call.principal == pid(1), "given principal");
    assert!(call.at_ms == 42, "time as given");
    assert!(call.kinds == [ChangeKind::Revocation], "revocation record");
}

#[test]
fn revokes_every_method_and_registration_of_the_principal_only() {
    let store = Fake::new(Behavior::Matching);
    assert!(
        store.state().iter().all(|r| r.2.is_none()),
        "nothing revoked before the call"
    );
    assert!(
        only_principal_one_revoked(&store),
        "only the given principal"
    );
}

#[test]
fn repeated_or_empty_revocation_succeeds_without_changes() {
    let store = Fake::new(Behavior::Matching);
    let first = block_on(revoke_all_of_principal(&store, pid(1), 10));
    let state = store.state();
    let counts = store.counts();
    let again = block_on(revoke_all_of_principal(&store, pid(1), 20));
    // pid(3) は対象が 0 件の既知の本人を表す。模擬は未知の本人と区別しない（契約では未知の本人は `Rejected`）。
    let none = block_on(revoke_all_of_principal(&store, pid(3), 30));
    assert!(
        first == Ok(()) && again == Ok(()) && none == Ok(()),
        "all succeed"
    );
    assert!(store.state() == state, "first revocation time is kept");
    assert!(store.counts() == counts, "no extra record or notice");
}

#[test]
fn store_failures_stay_failures_without_retry() {
    for error in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyConsumed),
    ] {
        let store = Fake::new(Behavior::Fail(error));
        let got = block_on(revoke_all_of_principal(&store, pid(1), 1));
        assert!(got == Err(error), "failure is returned");
        assert!(store.calls.lock().unwrap().len() == 1, "no retry");
    }
}

#[test]
fn the_judgement_rejects_broken_stores() {
    for behavior in [Behavior::NoOp, Behavior::All] {
        let store = Fake::new(behavior);
        assert!(!only_principal_one_revoked(&store), "control must fail");
    }
}
