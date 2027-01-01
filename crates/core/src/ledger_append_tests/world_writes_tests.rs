//! 試験の保存先 [`World`] が DB の書き込みを全て数えることの試験（`AUDB-68` の (b)・`ORST-9`。`AUDB-6`）。
//!
//! 数え漏れがあると「DB の更新が 0 回」の試験が空振りする。契約に書き込みが増えても、ここには自動で入らない。
//! 失敗の表示には操作の名前と件数だけを出す（`SECR-23`）。

use super::*;
use crate::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationId, CredentialAddition,
    OwnSessionRevocation, PresentedRecoveryCode, PrincipalSessionsRevocation as SessionsRevocation,
    SessionHandle, SessionLineageId, SessionOrigin, SessionRenewal, SessionValueHash,
};

/// `World` が数える書き込みの操作の数。
const WRITE_OPERATIONS: usize = 22;

fn new_session() -> Recorded<SessionRecord> {
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![1]).unwrap(),
        principal(),
        SessionValueHash::new([1; 32]),
        1_000,
        2_000_000,
        Duration::from_secs(1_800),
        1_000,
    )
    .unwrap();
    Recorded::new(record, ChangeKind::Issuance)
}

fn presented() -> PresentedSession {
    PresentedSession::new(runtime_secret()).unwrap()
}

fn session_id() -> SessionId {
    holder().session().clone()
}

fn revoked<C>(change: C) -> Recorded<C> {
    Recorded::new(change, ChangeKind::Revocation)
}

#[test]
fn audb68_world_counts_every_write() {
    let world = World::new(&[3], SessionScope::Standard);
    let mut counted = 0;
    let mut one_more = |operation: &str| {
        counted += 1;
        assert_eq!(world.db_calls(), counted, "{operation}");
    };
    let new = NewCredential::new(principal(), cid(1));
    let acting = ActingSessionCondition::new(holder(), 5);
    let sender = OutboxSenderId::new(vec![1]).unwrap();
    let entry = OutboxEntryId::new(vec![1]).unwrap();
    let lease = NonZeroU32::new(1).unwrap();
    let handle = SessionHandle::new("A".repeat(22)).unwrap();
    let connection = SessionOrigin::ExternalLogin(ConnectionId::new("c1").unwrap());

    let _ = block_on(world.register_credential(&new));
    one_more("register_credential");
    let addition = CredentialAddition::new(acting, cid(2));
    let _ = block_on(world.register_additional_credential(&addition));
    one_more("register_additional_credential");
    let _ = block_on(world.update_sign_count(&principal(), &cid(3), 1));
    one_more("update_sign_count");
    let name = CredentialName::new("tst-name").unwrap();
    let _ = block_on(world.rename_credential(&principal(), &cid(3), &name));
    one_more("rename_credential");

    let _ = block_on(world.insert_session(new_session()));
    one_more("insert_session");
    let _ = block_on(world.rotate_session_with_notice(&presented(), new_session()));
    one_more("rotate_session_with_notice");
    let renewal = SessionRenewal::new(SessionValueHash::new([2; 32]), 5);
    let renewal = Recorded::new(renewal, ChangeKind::Reauthentication);
    let _ = block_on(world.renew_session_value(&presented(), renewal));
    one_more("renew_session_value");
    let _ = block_on(world.touch_session(&session_id(), 5, touch_interval()));
    one_more("touch_session");
    let revocation = revoked(SessionRevocation::new(session_id(), 5));
    let _ = block_on(world.revoke_session(revocation));
    one_more("revoke_session");
    let by_connection = SessionOriginRevocation::new(connection, None, 5).unwrap();
    let _ = block_on(world.revoke_sessions_by_connection(revoked(by_connection)));
    one_more("revoke_sessions_by_connection");
    let reauth = SessionReauthentication::new(session_id(), 5);
    let reauth = Recorded::new(reauth, ChangeKind::Reauthentication);
    let _ = block_on(world.record_session_reauthentication(reauth));
    one_more("record_session_reauthentication");
    let scope = SessionScopeAssignment::standard(session_id(), 5);
    let scope = Recorded::new(scope, ChangeKind::Issuance);
    let _ = block_on(world.assign_session_scope(scope));
    one_more("assign_session_scope");

    let _ = block_on(world.lease_outbox_notice(&sender, 5, lease));
    one_more("lease_outbox_notice");
    let _ = block_on(world.complete_outbox_notice(&entry, 5));
    one_more("complete_outbox_notice");
    let revocation = revoked(SessionRevocation::new(session_id(), 5));
    let _ = block_on(world.revoke_session_with_notice(revocation));
    one_more("revoke_session_with_notice");
    let whole = revoked(PrincipalRevocation::new(principal(), 5));
    let _ = block_on(world.revoke_principal_with_notice(whole));
    one_more("revoke_principal_with_notice");
    let all = revoked(SessionsRevocation::new(principal(), None, 5));
    let _ = block_on(world.revoke_principal_sessions_with_notice(all));
    one_more("revoke_principal_sessions_with_notice");
    let own = OwnSessionRevocation::new(principal(), handle, session_id(), 5);
    let _ = block_on(world.revoke_own_session_with_notice(revoked(own)));
    one_more("revoke_own_session_with_notice");
    // モックは本人と残すセッションを照合する。
    let acting = ActingSessionCondition::new(holder(), 5);
    let credential = CredentialRevocation::new(acting, cid(3), ActingSessionAfter::Keep);
    let _ = block_on(world.revoke_credential_with_notice(revoked(credential)));
    one_more("revoke_credential_with_notice");
    let agent = AgentRegistrationId::new(vec![1]).unwrap();
    let agent = revoked(AgentRegistrationRevocation::new(agent, 5));
    let _ = block_on(world.revoke_agent_registration_with_notice(agent));
    one_more("revoke_agent_registration_with_notice");

    let code_id = RecoveryCodeId::new(vec![0]).unwrap();
    let code = PresentedRecoveryCode::new(principal(), code_id, runtime_secret()).unwrap();
    let start = RecoveryStart::new(code, session_id(), 10, 5).unwrap();
    let _ = block_on(world.start_recovery(Recorded::new(start, ChangeKind::Issuance)));
    one_more("start_recovery");
    let code_id = RecoveryCodeId::new(vec![1]).unwrap();
    let code = NewRecoveryCode::new(code_id, runtime_secret()).unwrap();
    let completion = RecoveryCompletion::new(session_id(), new, vec![code], 5).unwrap();
    let _ = block_on(world.complete_recovery(revoked(completion)));
    one_more("complete_recovery");

    assert_eq!(counted, WRITE_OPERATIONS);
}

#[test]
fn audb68_world_does_not_count_reads() {
    let world = World::new(&[3], SessionScope::Standard);
    let handle = PrincipalHandle::new("tst-handle").unwrap();
    let _ = block_on(world.list_credentials(&principal()));
    let _ = block_on(world.find_principal_by_handle(&handle));
    let _ = block_on(world.authenticate_session(&presented(), 5));
    let _ = block_on(world.session_authentication(&session_id(), 5));
    let _ = block_on(world.list_principal_sessions(&principal(), None, 5));
    assert_eq!(world.db_calls(), 0);
}

/// 陰性対照: 追記の前にほかの書き込みを呼び、追記の失敗は正しく返す削除の写し。
fn revoking_before_the_append(
    ledger: &CountingLedger,
    world: &World,
) -> Result<(), LedgerWriteError<Infallible>> {
    let all = revoked(SessionsRevocation::new(principal(), None, 5));
    let _ = block_on(world.revoke_principal_sessions_with_notice(all));
    let judge = ready(Ok(vec![LedgerChange::credential_removal(cid(3))]));
    block_on(write_ledger_first(
        write(ledger),
        Some(operator()),
        judge,
        |_| ready(Ok(())),
    ))
}

#[test]
fn orst9_a_write_outside_the_update_is_counted() {
    let ledger = CountingLedger::failing(StoreError::Unknown);
    let world = World::new(&[3], SessionScope::Standard);
    let result = revoking_before_the_append(&ledger, &world);
    assert_eq!(result, Err(LedgerWriteError::Ledger(StoreError::Unknown)));
    assert_eq!(world.db_calls(), 1);
}

fn touch_interval() -> crate::db_contract::SessionTouchInterval {
    let config = crate::auth_config::AuthConfig::new();
    crate::db_contract::SessionTouchInterval::from_config(&config).expect("default interval")
}
