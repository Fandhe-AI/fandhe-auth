//! 復旧の開始と完了の契約テスト（`AUDB-54`）。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_core::db_contract::{
    AccessTokenJti, ActingSessionCondition, AgentRegistrationId, AuthCodeBinding, AuthCodeClientId,
    AuthCodeGrant, AuthCodeGrantId, AuthCodeRedirectUri, AuthCodeScope, AuthCodeStore,
    AuthCodeValue, AuthenticatedSession, ChangeKind, CredentialId, InvitationStore, IssuedTokenSet,
    LedgerActor, LedgerChange, LedgerId, LedgerRecord, LedgerSeq, NewAuthCode, NewCredential,
    NewRecoveryCode, NewRefresh, PkceS256Challenge, PresentedRecoveryCode, PresentedRefresh,
    PresentedReinvitation, PresentedSession, PrincipalId, Recorded, RecoveryCodeId,
    RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore, RecoveryCompletion,
    RecoveryFlowStore, RecoveryStart, RefreshJti, RefreshRotation, RefreshRotationOutcome,
    ReinvitationIssuance, ReinvitationRedemption, Rejection, SessionId, SessionScope, SessionStore,
    StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::recovery_flow;
use fandhe_auth_secret::SecretString;

use super::MemoryStore;
use super::contract_tests::{block_on, run_table};
use super::credential::add_credential;
use super::digest::sha256_session;
use super::recovery::ReissueInjection;
use super::recovery::{RecoveryCompleteInjection, RecoveryStartInjection, code_counts, seed_code};
use super::redemption::PrincipalRow;
use super::refresh::{LineageOwner, add_lineage};
use super::session::SessionRow;

/// 再招待の値の形（43 文字の base64url の字種）の値を実行時に作る（#8333）。
fn reinvitation_value() -> String {
    let part = || format!("{:016x}", RandomState::new().build_hasher().finish());
    let long = format!("{}{}{}", part(), part(), part());
    format!("{}A", &long[..42])
}

impl recovery_flow::RecoveryFlowSeed for MemoryStore {
    async fn seed_recovery_flow(
        &self,
        plan: recovery_flow::RecoverySeedPlan,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            s.principals.entry(plan.principal.clone()).or_default();
            for id in &plan.credentials {
                add_credential(s, &plan.principal, id)?;
            }
            for code in &plan.codes {
                seed_code(s, code);
            }
            let mut other = SessionRow {
                scope: Some(SessionScope::Standard),
                ..SessionRow::new(Some(plan.principal.clone()), 0, i64::MAX)
            };
            other.clients.push(plan.other_client.clone());
            s.sessions
                .insert(sha256_session(&plan.other_session), other);
            Ok(())
        })
    }
}

impl recovery_flow::RecoveryFlowUnscopedSessionSeed for MemoryStore {
    async fn seed_unscoped_session(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> Result<(), StoreError> {
        let row = SessionRow {
            auth_time_ms: None,
            ..SessionRow::new(Some(principal.clone()), 0, i64::MAX)
        };
        self.atomically(|s| {
            s.sessions.insert(sha256_session(session), row);
            Ok(())
        })
    }
}

impl recovery_flow::RecoveryFlowInterruptedComplete for MemoryStore {
    async fn complete_recovery_interrupted(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: recovery_flow::CompleteInjection,
    ) -> Result<(), StoreError> {
        use RecoveryCompleteInjection as P;
        use recovery_flow::CompleteInjection as C;
        let at = match at {
            C::AfterMarkUsed => P::AfterMarkUsed,
            C::AfterRevokeCredentials => P::AfterRevokeCredentials,
            C::AfterRegisterCredential => P::AfterRegisterCredential,
            C::AfterRevokeCodes => P::AfterRevokeCodes,
            C::AfterReissueCodes => P::AfterReissueCodes,
            C::AfterRevocation => P::AfterRevocation,
            C::BeforeCommit => P::BeforeCommit,
        };
        self.finish_recovery(completion, Some(at))
    }
}

impl recovery_flow::RecoveryFlowInterruptedStart for MemoryStore {
    async fn start_recovery_interrupted(
        &self,
        start: Recorded<RecoveryStart>,
        at: recovery_flow::StartInjection,
    ) -> Result<(), StoreError> {
        let at = match at {
            recovery_flow::StartInjection::AfterConsume => RecoveryStartInjection::AfterConsume,
            recovery_flow::StartInjection::AfterIssueSession => {
                RecoveryStartInjection::AfterSession
            }
            recovery_flow::StartInjection::BeforeCommit => RecoveryStartInjection::BeforeCommit,
        };
        self.begin_recovery(start, Some(at))
    }
}

/// 確認と書き込みは 1 回のロックなので、挟む操作を先に終えてから契約の操作を呼ぶ。
impl recovery_flow::RecoveryFlowInterleavedStart for MemoryStore {
    fn holds_before_consume(&self) -> bool {
        false
    }

    async fn start_recovery_with_interleaved_change<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        change.await?;
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome: self.start_recovery(start).await,
        })
    }

    /// 開始は 1 回のロックの不可分の操作で止められないので、操作の後に流す。
    async fn start_recovery_held_before_consume<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'a>,
    ) -> Result<recovery_flow::HeldStartOutcome, StoreError> {
        let operated = operation.await;
        Ok(recovery_flow::HeldStartOutcome {
            start: self.start_recovery(start).await,
            operation: operated,
            order: recovery_flow::HeldOrder::Sequential,
        })
    }
}

fn injection(at: recovery_flow::ReissueInjectionPoint) -> ReissueInjection {
    match at {
        recovery_flow::ReissueInjectionPoint::AfterRevokeCodes => ReissueInjection::AfterRevoke,
        recovery_flow::ReissueInjectionPoint::AfterRevokeRecoverySessions => {
            ReissueInjection::AfterRevokeSessions
        }
        recovery_flow::ReissueInjectionPoint::BeforeCommit => ReissueInjection::BeforeCommit,
    }
}

/// 確認と書き込みは 1 回のロックなので、確定の直前では止められない。開始を確定させてから操作を流す。
impl recovery_flow::RecoveryFlowReissueControl for MemoryStore {
    fn holds_before_commit(&self) -> bool {
        false
    }

    async fn reissue_recovery_codes_interrupted(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
        at: recovery_flow::ReissueInjectionPoint,
    ) -> Result<(), StoreError> {
        self.replace_recovery_codes(reissue, Some(injection(at)))
    }

    async fn revoke_unused_recovery_codes_interrupted(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
        at: recovery_flow::ReissueInjectionPoint,
    ) -> Result<(), StoreError> {
        self.retire_recovery_codes(revocation, Some(injection(at)))
    }

    async fn start_recovery_held_before_commit<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'a>,
    ) -> Result<recovery_flow::HeldStartOutcome, StoreError> {
        let started = self.start_recovery(start).await;
        Ok(recovery_flow::HeldStartOutcome {
            start: started,
            operation: operation.await,
            order: recovery_flow::HeldOrder::Sequential,
        })
    }
}

impl recovery_flow::RecoveryFlowReadBack for MemoryStore {
    async fn observe_recovery(
        &self,
        principal: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> Result<recovery_flow::RecoveryObservation, StoreError> {
        let state = self.lock()?;
        let own = || {
            state
                .credentials
                .iter()
                .filter(|c| c.principal == *principal)
        };
        let (unused_codes, consumed_codes, revoked_codes) = code_counts(&state, principal);
        let active = |recovery: bool| {
            state
                .sessions
                .values()
                .filter(|r| {
                    r.principal.as_ref() == Some(principal)
                        && r.revoked_at_ms.is_none()
                        && (r.scope == Some(SessionScope::RecoveryPasskeyRegistration)) == recovery
                })
                .count()
        };
        Ok(recovery_flow::RecoveryObservation {
            valid_credentials: own().filter(|c| c.revoked_at_ms.is_none()).count(),
            credential_rows: own().count(),
            unused_codes,
            consumed_codes,
            revoked_codes,
            active_other_sessions: active(false),
            active_recovery_sessions: active(true),
            notices: state.notices.len(),
            records: state.changes.len(),
        })
    }
}

// AUDB-54・THRT-25: 復旧のスコープでないセッションと、別の本人の復旧セッションでは完了できず、何も変えない。
#[test]
fn audb_54_only_the_own_recovery_session_completes() {
    let store = MemoryStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    let other = PrincipalId::new(vec![2]).unwrap();
    let cases = [
        (&owner, SessionScope::Standard),
        (&other, SessionScope::RecoveryPasskeyRegistration),
    ];
    for (n, (holder, scope)) in (0u8..).zip(cases) {
        let id = SessionId::new(format!("session-{n}")).unwrap();
        let row = SessionRow {
            scope: Some(scope),
            ..SessionRow::new(Some(holder.clone()), 0, i64::MAX)
        };
        let key = sha256_session(&id);
        store.lock().unwrap().sessions.insert(key, row);
        let credential = NewCredential::new(owner.clone(), CredentialId::new(vec![n]).unwrap());
        let code = NewRecoveryCode::new(
            RecoveryCodeId::new(vec![n]).unwrap(),
            SecretString::new("marker"),
        )
        .unwrap();
        let completion = RecoveryCompletion::new(id, credential, vec![code], 1).unwrap();
        let completion = Recorded::new(completion, ChangeKind::Revocation);
        assert_eq!(
            block_on(store.complete_recovery(completion)),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        let state = store.lock().unwrap();
        assert!(state.credentials.is_empty() && state.changes.is_empty());
        assert_eq!(state.sessions[&key].revoked_at_ms, None);
    }
}

/// セッションと、そのセッションで交換した認可コード（発行物）を置き、コードを返す。
fn issued_code(store: &MemoryStore, session: &SessionId, n: u8) -> AuthCodeValue {
    let value = AuthCodeValue::new(SecretString::new(format!("code-{n}"))).unwrap();
    let client = AuthCodeClientId::new(vec![n]).unwrap();
    let uri = AuthCodeRedirectUri::new("https://rp.example.test/cb".to_owned()).unwrap();
    let pkce = PkceS256Challenge::new(&[n; 32]).unwrap();
    let grant = AuthCodeGrant::new(
        AuthCodeGrantId::new(vec![n]).unwrap(),
        client.clone(),
        uri.clone(),
        pkce.clone(),
        AuthCodeScope::new(["openid".to_owned()]).unwrap(),
        0,
    );
    let binding = AuthCodeBinding::new(client, Some(uri), Some(pkce));
    let code = NewAuthCode::new(value, grant, session.clone(), i64::MAX);
    block_on(store.issue_auth_code(&code)).unwrap();
    let issued = IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new(vec![0xAA, n]).expect("refresh jti"),
            SecretString::new(format!("issued-{n}")),
            i64::MAX,
        )
        .expect("refresh"),
        AccessTokenJti::new(vec![n; 32]).unwrap(),
        i64::MAX,
    );
    let records = Recorded::new(&issued, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    block_on(store.exchange_auth_code(code.value(), &binding, 0, records)).unwrap();
    AuthCodeValue::new(SecretString::new(format!("code-{n}"))).unwrap()
}

/// 試験の系列の発行先。
fn client() -> AuthCodeClientId {
    AuthCodeClientId::new(b"host-client".to_vec()).unwrap()
}

fn refresh(name: &str) -> NewRefresh {
    let jti = RefreshJti::new(name.as_bytes().to_vec()).unwrap();
    NewRefresh::new(jti, SecretString::new(name), i64::MAX).unwrap()
}

fn rotate(store: &MemoryStore, name: &str) -> Result<RefreshRotationOutcome, StoreError> {
    let presented = PresentedRefresh::new(SecretString::new(name)).unwrap();
    let next = refresh(&format!("{name}-next"));
    let change = RefreshRotation::new(presented, client(), next, 2).unwrap();
    let records = Recorded::new(change, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    block_on(store.rotate_refresh(records))
}

// AUDB-54・AUDB-18: 復旧の完了は、本人のセッションの系列・エージェントの登録と系列・交換の発行物を切り、別の本人のものは残す。
#[test]
fn audb_54_completion_cuts_lineages_agents_and_issued_tokens() {
    let store = MemoryStore::new();
    let people = [(1u8, "own"), (2u8, "kept")];
    let mut codes = Vec::new();
    for (n, who) in people {
        let principal = PrincipalId::new(vec![n]).unwrap();
        let session = SessionId::new(format!("session-{who}")).unwrap();
        let row = SessionRow {
            scope: Some(SessionScope::Standard),
            ..SessionRow::new(Some(principal.clone()), 0, i64::MAX)
        };
        let key = sha256_session(&session);
        let first = refresh(&format!("session-refresh-{who}"));
        store
            .atomically(|s| {
                s.sessions.insert(key, row);
                add_lineage(s, LineageOwner::Session(key), client(), &first)
            })
            .unwrap();
        codes.push(issued_code(&store, &session, n));
        let agent = AgentRegistrationId::new(vec![n; 16]).unwrap();
        block_on(store.seed_agent(&agent, &principal)).unwrap();
        let first = refresh(&format!("agent-refresh-{who}"));
        block_on(store.seed_agent_refresh(&agent, &first, &client())).unwrap();
    }
    let owner = PrincipalId::new(vec![1]).unwrap();
    let recovery = SessionId::new("recovery".to_owned()).unwrap();
    let row = SessionRow {
        scope: Some(SessionScope::RecoveryPasskeyRegistration),
        ..SessionRow::new(Some(owner.clone()), 0, i64::MAX)
    };
    let key = sha256_session(&recovery);
    store.lock().unwrap().sessions.insert(key, row);

    let credential = NewCredential::new(owner, CredentialId::new(vec![9]).unwrap());
    let new_code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![9]).unwrap(),
        SecretString::new("marker"),
    )
    .unwrap();
    let completion = RecoveryCompletion::new(recovery, credential, vec![new_code], 1).unwrap();
    let completion =
        Recorded::new(completion, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    assert_eq!(block_on(store.complete_recovery(completion)), Ok(()));

    let revoked = |name: &str| {
        let jti = RefreshJti::new(name.as_bytes().to_vec()).unwrap();
        block_on(store.count_refresh_effects(&[jti], 2))
            .unwrap()
            .revoked_records
    };
    for (who, cut) in [("own", true), ("kept", false)] {
        for kind in ["session-refresh", "agent-refresh"] {
            let name = format!("{kind}-{who}");
            assert_eq!(revoked(&name), usize::from(cut), "{name}");
            let expected = if cut {
                Err(StoreError::Rejected(Rejection::Expired))
            } else {
                Ok(RefreshRotationOutcome::Rotated)
            };
            assert_eq!(rotate(&store, &name), expected, "{name}");
        }
    }
    let owner = PrincipalId::new(vec![1]).unwrap();
    let records = block_on(store.count_recovery_records(&owner)).unwrap();
    assert_eq!((records.issuance, records.revocation), (1, 1));
    let live = |code| block_on(store.count_issued(code)).unwrap().live_refresh;
    assert_eq!((live(&codes[0]), live(&codes[1])), (0, 1));
    let state = store.lock().unwrap();
    for (n, cut) in [(1u8, true), (2, false)] {
        let agent = AgentRegistrationId::new(vec![n; 16]).unwrap();
        assert_eq!(state.agents[&agent].revoked_at_ms.is_some(), cut);
    }
}

// LIFE-52・LIFE-54・THRT-25: 無効な本人は復旧を開始も完了もできず、何も変えない。拒否はほかの不一致と同じ。
#[test]
fn life_52_inactive_principal_cannot_recover() {
    let store = MemoryStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    let code = |secret: &str| {
        let id = RecoveryCodeId::new(vec![1]).unwrap();
        PresentedRecoveryCode::new(owner.clone(), id, SecretString::new(secret)).unwrap()
    };
    let start = |secret: &str| {
        let id = SessionId::new("started".to_owned()).unwrap();
        let start = RecoveryStart::new(code(secret), id, 100, 1).unwrap();
        block_on(store.start_recovery(Recorded::new(start, ChangeKind::Issuance)))
    };
    let session = SessionId::new("recovery".to_owned()).unwrap();
    let complete = |session: &SessionId| {
        let credential = NewCredential::new(owner.clone(), CredentialId::new(vec![2]).unwrap());
        let new_code = NewRecoveryCode::new(
            RecoveryCodeId::new(vec![2]).unwrap(),
            SecretString::new("new"),
        )
        .unwrap();
        let change =
            RecoveryCompletion::new(session.clone(), credential, vec![new_code], 1).unwrap();
        block_on(store.complete_recovery(Recorded::new(change, ChangeKind::Revocation)))
    };
    let key = sha256_session(&session);
    let row = SessionRow {
        scope: Some(SessionScope::RecoveryPasskeyRegistration),
        ..SessionRow::new(Some(owner.clone()), 0, i64::MAX)
    };
    store
        .atomically(|s| {
            add_credential(s, &owner, &CredentialId::new(vec![1]).unwrap())?;
            seed_code(s, &code("held"));
            s.sessions.insert(key, row);
            s.inactive_principals.insert(owner.clone());
            Ok(())
        })
        .unwrap();

    let rejected = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
    assert_eq!(start("held"), rejected);
    assert_eq!(complete(&session), rejected);
    // ほかの拒否（不一致の秘密部・知らないセッション）と同じ結果。
    assert_eq!(start("wrong"), rejected);
    assert_eq!(
        complete(&SessionId::new("unknown".to_owned()).unwrap()),
        rejected
    );

    let state = store.lock().unwrap();
    assert_eq!(state.credentials.len(), 1);
    assert_eq!(state.credentials[0].revoked_at_ms, None);
    assert_eq!(code_counts(&state, &owner), (1, 0, 0));
    assert_eq!(state.recovery.len(), 1);
    assert_eq!(state.sessions.len(), 1);
    assert_eq!(state.sessions[&key].revoked_at_ms, None);
    assert!(state.changes.is_empty() && state.notices.is_empty());
    drop(state);

    // 有効に戻すと（試験の準備の口）、同じコードで開始できる。コードは使用済みになっていなかった（LIFE-52）。
    store.lock().unwrap().inactive_principals.remove(&owner);
    assert_eq!(start("held"), Ok(()));
}

// LIFE-52・LIFE-54: 無効な本人の復旧コードの単独の消費は拒否し、コードを未使用のまま残す。
#[test]
fn life_52_inactive_principal_cannot_consume_recovery_code() {
    let store = MemoryStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    let code = || {
        let id = RecoveryCodeId::new(vec![1]).unwrap();
        PresentedRecoveryCode::new(owner.clone(), id, SecretString::new("held")).unwrap()
    };
    store
        .atomically(|s| {
            seed_code(s, &code());
            s.inactive_principals.insert(owner.clone());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        block_on(store.consume_recovery_code(&code())),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(code_counts(&store.lock().unwrap(), &owner), (1, 0, 0));
    store.lock().unwrap().inactive_principals.remove(&owner);
    assert_eq!(block_on(store.consume_recovery_code(&code())), Ok(()));
    assert_eq!(code_counts(&store.lock().unwrap(), &owner), (0, 1, 0));
}

// LIFE-52・LIFE-54: 無効な本人の再招待の消費は拒否し、再招待を消費せず、何も書かない。
#[test]
fn life_52_inactive_principal_cannot_redeem_reinvitation() {
    let store = MemoryStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    let again = reinvitation_value();
    let presented = || PresentedReinvitation::new(SecretString::new(again.as_str())).unwrap();
    let redeem = || {
        let id = CredentialId::new(vec![3]).unwrap();
        let change = ReinvitationRedemption::new(presented(), id);
        block_on(store.redeem_reinvitation(Recorded::new(change, ChangeKind::Issuance), 1))
    };
    block_on(store.seed_reinvitation(&presented(), &owner, i64::MAX)).unwrap();
    store
        .atomically(|s| {
            s.principals.insert(owner.clone(), PrincipalRow::default());
            s.inactive_principals.insert(owner.clone());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        redeem(),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    {
        let state = store.lock().unwrap();
        assert!(state.credentials.is_empty() && state.enrollments.is_empty());
        assert!(state.changes.is_empty());
    }
    store.lock().unwrap().inactive_principals.remove(&owner);
    assert_eq!(redeem(), Ok(owner.clone()));
}

#[test]
fn audb_54_recovery_start() {
    run_table(recovery_flow::start_cases());
}

#[test]
fn recovery_start_rejection() {
    run_table(recovery_flow::rejection_cases());
}

#[test]
fn audb_54_recovery_complete() {
    run_table(recovery_flow::cases());
}

#[test]
fn audb_54_recovery_session_condition() {
    run_table(recovery_flow::session_condition_cases());
}

#[test]
fn idlk_16_recovery_unscoped_session() {
    run_table(recovery_flow::unscoped_session_cases());
}

#[test]
fn idlk_16_recovery_started_session_scope() {
    run_table(recovery_flow::started_session_scope_cases());
}

#[test]
fn audb_54_recovery_race() {
    run_table(recovery_flow::race_cases());
}

#[test]
fn life_28_recovery_start_race() {
    let table = recovery_flow::start_race_cases();
    assert_eq!(table.len(), 5);
    run_table(table);
}

#[test]
fn life_28_recovery_reissue_revokes_sessions() {
    let table = recovery_flow::reissue_revocation_cases();
    assert_eq!(table.len(), 8);
    run_table(table);
    let table = recovery_flow::reissue_held_revocation_cases();
    assert_eq!(table.len(), 3);
    run_table(table);
}

// AUDB-68・ORST-16: 適用済みの番号を持たないので、台帳の記録を伴う完了は何も変えず Unknown を返す。
#[test]
fn audb68_recovery_completion_with_ledger_records_changes_nothing() {
    let store = MemoryStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    let old = CredentialId::new(vec![2]).unwrap();
    let session = SessionId::new("session-ledger").unwrap();
    let key = sha256_session(&session);
    {
        let mut state = store.lock().unwrap();
        state
            .principals
            .insert(owner.clone(), PrincipalRow::default());
        add_credential(&mut state, &owner, &old).unwrap();
        let row = SessionRow {
            scope: Some(SessionScope::RecoveryPasskeyRegistration),
            ..SessionRow::new(Some(owner.clone()), 0, i64::MAX)
        };
        state.sessions.insert(key, row);
    }
    let completion = || {
        let credential = NewCredential::new(owner.clone(), CredentialId::new(vec![3]).unwrap());
        let code = NewRecoveryCode::new(
            RecoveryCodeId::new(vec![4]).unwrap(),
            SecretString::new("marker"),
        )
        .unwrap();
        RecoveryCompletion::new(session.clone(), credential, vec![code], 1).unwrap()
    };
    let record = LedgerRecord::new(
        LedgerId::new([1; 16]),
        LedgerSeq::new(1).unwrap(),
        LedgerChange::recovery_credential_removal(old.clone()),
        Some(LedgerActor::Principal(owner.clone())),
        1,
        None,
    );
    let with_records = completion()
        .with_ledger_records(vec![record])
        .expect("accepted records");
    let recorded = Recorded::new(with_records, ChangeKind::Revocation);
    assert_eq!(
        block_on(store.complete_recovery(recorded)),
        Err(StoreError::Unknown)
    );
    {
        let state = store.lock().unwrap();
        assert_eq!(state.credentials.len(), 1);
        assert!(state.credentials.iter().all(|c| c.revoked_at_ms.is_none()));
        assert_eq!(state.sessions[&key].revoked_at_ms, None);
        assert!(state.changes.is_empty() && state.notices.is_empty());
    }
    // 陽性対照: 同じ状態で記録を付けなければ成功する。
    let recorded = Recorded::new(completion(), ChangeKind::Revocation);
    assert_eq!(block_on(store.complete_recovery(recorded)), Ok(()));
}

// SESS-19: 1 時間を超える期限の復旧セッションも、無操作の上限（1 時間）ちょうどで照会を通らない。
#[test]
fn sess_19_recovery_session_idle_is_capped_at_one_hour() {
    const HOUR_MS: i64 = 3_600_000;
    let store = MemoryStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    // 値は実行のたびに作る（SECR-26・SECR-27）。
    let fresh = || {
        SecretString::new(format!(
            "{:016x}",
            RandomState::new().build_hasher().finish()
        ))
    };
    let held = fresh();
    let code = || {
        let id = RecoveryCodeId::new(vec![1]).unwrap();
        PresentedRecoveryCode::new(owner.clone(), id, held.clone()).unwrap()
    };
    store
        .atomically(|s| {
            seed_code(s, &code());
            Ok(())
        })
        .unwrap();
    let value = PresentedSession::new(fresh()).unwrap();
    let (id, _) = MemoryStore::presented_key(&value).unwrap();
    let start = RecoveryStart::new(code(), id, 1_000 + 2 * HOUR_MS, 1_000).unwrap();
    block_on(store.start_recovery(Recorded::new(start, ChangeKind::Issuance))).unwrap();
    let accepted = |at| {
        block_on(store.authenticate_session(&value, at))
            .unwrap()
            .is_some()
    };
    assert!(accepted(1_000 + HOUR_MS - 1));
    assert!(!accepted(1_000 + HOUR_MS));
}

// LIFE-40: 同じ対象への新しい再招待は旧い値を使えなくし、失敗した発行は旧い値を変えない。契約のケースは #2312。
#[test]
fn life_40_new_reinvitation_revokes_the_previous_one() {
    let store = MemoryStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    let (old, new) = (reinvitation_value(), reinvitation_value());
    let value = |v: &str| PresentedReinvitation::new(SecretString::new(v)).unwrap();
    let redeem = |v: &str| {
        let id = CredentialId::new(vec![3]).unwrap();
        let change = ReinvitationRedemption::new(value(v), id);
        block_on(store.redeem_reinvitation(Recorded::new(change, ChangeKind::Link), 1))
    };
    let admin = PrincipalId::new(vec![2]).unwrap();
    let session = SessionId::new(reinvitation_value()).unwrap();
    let who = AuthenticatedSession::new(session, admin.clone());
    block_on(store.seed_invitation_issuer(&admin)).unwrap();
    store
        .atomically(|s| {
            s.principals.insert(owner.clone(), PrincipalRow::default());
            Ok(())
        })
        .unwrap();
    block_on(store.seed_reinvitation(&value(&old), &owner, i64::MAX)).unwrap();

    let issue = || {
        let acting = ActingSessionCondition::new(who.clone(), 1);
        let one = ReinvitationIssuance::new(acting, owner.clone(), value(&new)).unwrap();
        let kind = ChangeKind::AdministratorReinvitationIssuance;
        block_on(store.issue_reinvitation(Recorded::new(one, kind)))
    };
    // セッションの行が無いので失敗し、旧い値は使えるまま。
    assert_eq!(
        issue(),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    let mut row = SessionRow::seeded(Some(admin.clone()), 0, i64::MAX);
    row.scope = Some(SessionScope::Standard);
    store
        .atomically(|s| {
            s.sessions.insert(sha256_session(who.session()), row);
            Ok(())
        })
        .unwrap();
    assert_eq!(issue(), Ok(()));
    assert_eq!(
        redeem(&old),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(redeem(&new), Ok(owner.clone()));
}
