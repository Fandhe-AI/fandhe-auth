//! TASK-602 1/6: 失効と通知の記録を 1 操作にする口が crate の外から実装・呼び出せる（AUDB-62）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-62 の充足の根拠にならない。
//! 原子性の確認は #802、変異は #803。試験の数値は要件の値ではない。

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession,
};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AgentRegistrationRevocation, ChangeKind, CredentialId,
    CredentialRevocation, PrincipalId, PrincipalRevocation, Recorded, Rejection, RevocationStore,
    SessionId, SessionRevocation, StoreError,
};
use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxSenderId, OwnSessionRevocation, SessionHandle,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

/// 失効と通知を 1 つの `Mutex` の中で書くモック。`(失効済み, 通知の数)` を持つ。
#[derive(Default)]
struct Mock(Mutex<(BTreeSet<Vec<u8>>, usize)>);

impl Mock {
    fn revoke(&self, key: Vec<u8>) -> Result<(), StoreError> {
        let mut g = self.0.lock().unwrap();
        if !g.0.insert(key) {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        g.1 += 1;
        Ok(())
    }
}

impl RevocationStore for Mock {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        std::future::ready(Ok(None))
    }
    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(Ok(false))
    }
    fn revoke_session_with_notice(
        &self,
        r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let key = [&b"s"[..], r.into_parts().0.id().expose().as_bytes()].concat();
        std::future::ready(self.revoke(key))
    }
    fn revoke_principal_with_notice(
        &self,
        r: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let key = [&b"p"[..], r.into_parts().0.principal().as_bytes()].concat();
        std::future::ready(self.revoke(key))
    }
    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let key = [&b"c"[..], r.into_parts().0.credential_id().as_bytes()].concat();
        std::future::ready(self.revoke(key))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let key = [&b"a"[..], r.into_parts().0.id().as_bytes()].concat();
        std::future::ready(self.revoke(key))
    }
}

fn session(x: &str) -> Recorded<SessionRevocation> {
    Recorded::new(
        SessionRevocation::new(SessionId::new(x).unwrap(), 1),
        ChangeKind::Revocation,
    )
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}

/// 実行ごとに作るセッションの値（SECR-23）。
fn session_value() -> String {
    let hasher = std::hash::RandomState::new();
    format!("{:016x}", std::hash::BuildHasher::hash_one(&hasher, 0_u8))
}

/// 本人 `owner` の操作中のセッション `session` の条件。
fn acting(owner: u8, session: &str, at_ms: i64) -> ActingSessionCondition {
    let session = SessionId::new(session).unwrap();
    ActingSessionCondition::new(AuthenticatedSession::new(session, pid(owner)), at_ms)
}

#[test]
fn four_operations_are_callable() {
    let m = Mock::default();
    block_on(m.revoke_session_with_notice(session("a"))).unwrap();
    let p = Recorded::new(PrincipalRevocation::new(pid(1), 1), ChangeKind::Revocation);
    block_on(m.revoke_principal_with_notice(p)).unwrap();
    let c = CredentialRevocation::new(
        acting(1, &session_value(), 1),
        CredentialId::new(vec![9]).unwrap(),
        ActingSessionAfter::Keep,
    );
    block_on(m.revoke_credential_with_notice(Recorded::new(c, ChangeKind::Revocation))).unwrap();
    let a = AgentRegistrationRevocation::new(AgentRegistrationId::new(vec![7]).unwrap(), 1);
    block_on(m.revoke_agent_registration_with_notice(Recorded::new(a, ChangeKind::Revocation)))
        .unwrap();
    assert_eq!(m.0.lock().unwrap().1, 4);
}

// SECR-13・SECR-30: 失効 1 件の Debug に識別子が出ない。
#[test]
fn own_session_revocation_debug_hides_the_handle() {
    let text = format!("handle-{:0>14}A", std::process::id());
    let handle = SessionHandle::new(text.clone()).expect("canonical");
    let current = format!("current-{}", std::process::id());
    let session = SessionId::new(current.clone()).expect("non-empty");
    let target = OwnSessionRevocation::new(pid(1), handle, session, 1);
    let shown = format!("{target:?}{target:#?}");
    assert!(shown.contains("SessionHandle(..)"), "placeholder");
    assert!(!shown.contains(&text), "handle leaked");
    assert!(!shown.contains(&current), "session leaked");
}

// HOST-23・SESS-29: 上書きしない保存先は未対応の誤りを返し、成功と読まれない。何も変えない。
#[test]
fn own_session_revocation_is_unsupported_by_default() {
    let m = Mock::default();
    let handle = SessionHandle::new("A".repeat(22)).expect("canonical");
    let session = SessionId::new("s".to_owned()).expect("non-empty");
    let target = OwnSessionRevocation::new(pid(1), handle, session, 1);
    let got =
        block_on(m.revoke_own_session_with_notice(Recorded::new(target, ChangeKind::Revocation)));
    assert!(matches!(got, Err(StoreError::Unknown)));
    assert_eq!(m.0.lock().unwrap().1, 0);
}

#[test]
fn second_revocation_of_one_item_is_uniform_rejection() {
    let m = Mock::default();
    block_on(m.revoke_session_with_notice(session("a"))).unwrap();
    let again = block_on(m.revoke_session_with_notice(session("a")));
    assert!(matches!(
        again,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    ));
    assert_eq!(m.0.lock().unwrap().1, 1);
}

#[test]
fn agent_registration_id_rejects_empty() {
    assert!(AgentRegistrationId::new(vec![]).is_none());
}

#[test]
fn new_types_do_not_print_values() {
    let id = AgentRegistrationId::new(vec![0xAB, 0xCD]).unwrap();
    assert_eq!(format!("{id:?}"), "AgentRegistrationId(..)");
    let value = session_value();
    let c = CredentialRevocation::new(
        acting(0xAB, &value, 5),
        CredentialId::new(vec![0xCD]).unwrap(),
        ActingSessionAfter::Keep,
    );
    let d = format!("{c:?}");
    assert!(!d.contains(&value) && !d.contains("171") && !d.contains("205"));
}

#[test]
fn all_four_revocation_types_debug_as_placeholder() {
    let value = session_value();
    let s = SessionRevocation::new(SessionId::new(value.clone()).unwrap(), 987_654);
    let p = PrincipalRevocation::new(pid(0xAB), 987_654);
    let c = CredentialRevocation::new(
        acting(0xAB, &value, 987_654),
        CredentialId::new(vec![0xCD]).unwrap(),
        ActingSessionAfter::Revoke,
    );
    let a = AgentRegistrationRevocation::new(
        AgentRegistrationId::new(vec![0xAB, 0xCD]).unwrap(),
        987_654,
    );
    // ID は固定の文字列で出す。at_ms は秘密ではなく、派生の Debug が出す。
    for d in [
        format!("{s:?}"),
        format!("{p:?}"),
        format!("{c:?}"),
        format!("{a:?}"),
    ] {
        assert!(
            !d.contains(&value) && !d.contains("171") && !d.contains("205"),
            "{d}"
        );
        assert!(!d.contains('['), "{d}");
    }
}

#[test]
fn getters_return_inputs() {
    let id = CredentialId::new(vec![2]).unwrap();
    let c = CredentialRevocation::new(
        acting(1, &session_value(), 42),
        id,
        ActingSessionAfter::Revoke,
    );
    assert_eq!(c.principal().as_bytes(), &[1]);
    assert_eq!(c.credential_id().as_bytes(), &[2]);
    assert!(c.keep_session().is_none());
    assert_eq!(c.at_ms(), 42);
    let p = PrincipalRevocation::new(pid(3), 7);
    assert_eq!((p.principal().as_bytes(), p.at_ms()), (&[3][..], 7));
    let a = AgentRegistrationRevocation::new(AgentRegistrationId::new(vec![4]).unwrap(), 8);
    assert_eq!((a.id().as_bytes(), a.at_ms()), (&[4][..], 8));
}

/// 台帳の記録は、passkey の削除で対象が一致し、人の actor のものだけを添えられる（`AUDB-68`・`ORST-4`）。
#[test]
fn audb68_credential_revocation_accepts_only_its_own_ledger_record() {
    use fandhe_auth_core::db_contract::{
        LedgerActor, LedgerChange, LedgerId, LedgerRecord, LedgerSeq,
    };
    let id = |n| CredentialId::new(vec![n]).unwrap();
    let base = || {
        CredentialRevocation::new(
            acting(1, &session_value(), 42),
            id(2),
            ActingSessionAfter::Revoke,
        )
    };
    let record = |change, actor| {
        let seq = LedgerSeq::new(1).unwrap();
        LedgerRecord::new(LedgerId::new([1; 16]), seq, change, actor, 42, None)
    };
    let human = Some(LedgerActor::Principal(pid(1)));
    let own = record(LedgerChange::credential_removal(id(2)), human.clone());
    assert!(base().ledger_entry().is_none());
    let with = base().with_ledger_entry(own.clone()).unwrap();
    assert_eq!(with.ledger_entry(), Some(&own));
    let refused = [
        record(LedgerChange::credential_removal(id(3)), human.clone()),
        record(
            LedgerChange::recovery_credential_removal(id(2)),
            human.clone(),
        ),
        record(LedgerChange::principal_deletion(pid(1)), human),
        record(LedgerChange::credential_removal(id(2)), None),
        record(
            LedgerChange::credential_removal(id(2)),
            Some(LedgerActor::AutomaticMark),
        ),
        record(
            LedgerChange::automatic_mark(),
            Some(LedgerActor::AutomaticMark),
        ),
    ];
    for r in refused {
        assert!(base().with_ledger_entry(r).is_none());
    }
}
