//! 本人・認証手段・登録状態・連結の契約テスト（`AUDB-8`・`AUDB-45`・`AUDB-49`・`AUDB-74`）。

use std::cell::RefCell;

use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, Contact,
    ContactRegistration, CredentialEnrollment, CredentialId, CredentialRevocation, CredentialStore,
    ExternalIdentityLink, ExternalIdentityUnlink, NewCredential, PrincipalHandle, PrincipalId,
    PrincipalRole, PrincipalStore, Recorded, Rejection, RevocationStore, RoleAssignment,
    StoreError,
};
use fandhe_auth_core::external_assertion::ConnectionId;
use fandhe_auth_db_tests::contract::credential::lifecycle::{self, WatchWindow};
use fandhe_auth_db_tests::contract::credential::{self, additional, counter_race, deleted_login};
use fandhe_auth_db_tests::contract::identity_link::boundary::{
    self, IdentityLinkInjection, IdentityLinkRecordCounts,
};
use fandhe_auth_db_tests::contract::identity_link::{self, summary, unlink};
use fandhe_auth_db_tests::contract::principal::profile;
use fandhe_auth_db_tests::contract::session::ActingSessionSeed;
use fandhe_auth_db_tests::contract::{enrollment, principal};

use super::contract_tests::{block_on, run_table};
use super::credential::{CredentialRow, add_credential};
use super::identity::{LinkInjection, PrincipalInjection};
use super::records::Target;
use super::redemption::PrincipalRow;
use super::{MemoryStore, State};

/// 登録済みで認証手段を 1 件持つ本人を置く（試験の準備専用）。
pub(super) fn seed_enrolled(
    state: &mut State,
    principal: &PrincipalId,
    credential: &CredentialId,
) -> Result<(), StoreError> {
    state
        .principals
        .insert(principal.clone(), PrincipalRow::default());
    add_credential(state, principal, credential)
}

impl principal::PrincipalSeed for MemoryStore {
    async fn seed_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.atomically(|s| {
            s.principals
                .insert(principal.clone(), PrincipalRow::default());
            Ok(())
        })
    }
}

impl principal::PrincipalContactProbe for MemoryStore {
    async fn stored_contact(&self, principal: &PrincipalId) -> Result<Option<String>, StoreError> {
        let state = self.lock()?;
        Ok(state
            .principals
            .get(principal)
            .and_then(|row| row.contact.as_ref())
            .map(|c| c.as_str().to_owned()))
    }

    async fn count_contact_holders(
        &self,
        contact: &Contact,
        principals: &[PrincipalId],
    ) -> Result<usize, StoreError> {
        let state = self.lock()?;
        Ok(principals
            .iter()
            .filter_map(|p| state.principals.get(p))
            .filter(|row| row.contact.as_ref().map(Contact::as_str) == Some(contact.as_str()))
            .count())
    }
}

impl profile::PrincipalProfileReadBack for MemoryStore {
    async fn principal_profile(
        &self,
        principal: &PrincipalId,
    ) -> Result<profile::PrincipalProfileRows, StoreError> {
        let state = self.lock()?;
        let row = state.principals.get(principal);
        let target = Target::Principal(principal.clone());
        Ok(profile::PrincipalProfileRows {
            principals: usize::from(row.is_some()),
            contacts: row.map_or(0, |r| usize::from(r.contact.is_some())),
            roles: row.and_then(|r| r.role).into_iter().collect(),
            records: state
                .changes
                .iter()
                .filter(|c| c.target == target)
                .map(|c| c.kind)
                .collect(),
        })
    }
}

fn principal_point(at: profile::PrincipalWriteInjection) -> PrincipalInjection {
    match at {
        profile::PrincipalWriteInjection::AfterState => PrincipalInjection::AfterState,
        profile::PrincipalWriteInjection::AfterRecord => PrincipalInjection::AfterRecord,
        profile::PrincipalWriteInjection::RecordWrite => PrincipalInjection::RecordWrite,
    }
}

impl profile::PrincipalWriteInterrupted for MemoryStore {
    async fn register_principal_contact_interrupted(
        &self,
        registration: Recorded<ContactRegistration>,
        at: profile::PrincipalWriteInjection,
    ) -> Result<(), StoreError> {
        self.put_contact(registration, Some(principal_point(at)))
    }

    async fn assign_principal_role_interrupted(
        &self,
        assignment: Recorded<RoleAssignment>,
        at: profile::PrincipalWriteInjection,
    ) -> Result<(), StoreError> {
        self.put_role(assignment, Some(principal_point(at)))
    }
}

impl enrollment::EnrollmentSeed for MemoryStore {
    async fn seed_not_enrolled(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.atomically(|s| {
            if s.enrollments.contains_key(principal) {
                return Err(StoreError::Unknown);
            }
            s.principals
                .insert(principal.clone(), PrincipalRow::default());
            s.enrollments
                .insert(principal.clone(), CredentialEnrollment::NotEnrolled);
            Ok(())
        })
    }
}

impl lifecycle::CredentialLifecycleSeed for MemoryStore {
    async fn seed_principal_handle(
        &self,
        handle: &PrincipalHandle,
        principal: &PrincipalId,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            s.handles.push((handle.clone(), principal.clone()));
            Ok(())
        })
    }
}

thread_local! {
    /// 監視を始めた時点の状態。ケースは 1 スレッドで順に流れる。
    static WATCH: RefCell<Option<(WatchWindow, State)>> = const { RefCell::new(None) };
}

/// 窓の持ち物でない表のうち、変わったものの数。
///
/// ケースが中身を入れない表は「空でない」を書き込みと数える（空の表は書き換えられない）。
fn outside(window: WatchWindow, before: &State, now: &State) -> u64 {
    let State {
        connections,
        webauthn,
        devices,
        pending,
        recovery,
        sessions,
        agents,
        auth_codes,
        invitations,
        principals,
        enrollments,
        credentials,
        handles,
        links,
        inactive_principals,
        active_connections,
        inactive_connections,
        grants,
        pairwise,
        attempts,
        reinvitations,
        issuance_requests,
        issued_clients,
        signing_keys,
        lineages,
        refreshes,
        notices,
        notice_seq,
        changes,
    } = now;
    let untouched = [
        connections.is_empty(),
        devices.is_empty(),
        pending.is_empty(),
        recovery.is_empty(),
        agents.is_empty(),
        auth_codes.is_empty(),
        invitations.is_empty(),
        principals.is_empty(),
        links.is_empty(),
        inactive_principals.is_empty(),
        active_connections.is_empty(),
        inactive_connections.is_empty(),
        grants.is_empty(),
        pairwise.is_empty(),
        attempts.is_empty(),
        reinvitations.is_empty(),
        issuance_requests.is_empty(),
        issued_clients.is_empty(),
        signing_keys.is_empty(),
        lineages.is_empty(),
        refreshes.is_empty(),
        *handles == before.handles,
    ];
    let credential_write = window == WatchWindow::CredentialWrite;
    let revocation = window == WatchWindow::Revocation;
    let state_write = window == WatchWindow::StateWrite;
    let consumed = |s: &std::collections::HashMap<_, super::webauthn::WebauthnRow>| {
        let mut v: Vec<(Vec<u8>, bool)> = s
            .iter()
            .map(
                |(id, row): (&fandhe_auth_core::db_contract::WebauthnStateId, _)| {
                    (id.as_bytes().to_vec(), row.consumed)
                },
            )
            .collect();
        v.sort();
        v
    };
    let owned = [
        // 削除は操作中のセッションを残すので、どの窓でもセッションは変わらない。
        *sessions == before.sessions,
        state_write || consumed(webauthn) == consumed(&before.webauthn),
        credential_write || revocation || *credentials == before.credentials,
        credential_write || *enrollments == before.enrollments,
        revocation || (*notices == before.notices && *notice_seq == before.notice_seq),
        revocation || *changes == before.changes,
    ];
    let changed = untouched.iter().chain(&owned).filter(|same| !**same);
    u64::try_from(changed.count()).unwrap_or(u64::MAX)
}

impl lifecycle::CredentialLifecycleWriteWatch for MemoryStore {
    async fn begin_write_watch(&self, window: WatchWindow) -> Result<(), StoreError> {
        let snapshot = self.lock()?.clone();
        WATCH.set(Some((window, snapshot)));
        Ok(())
    }

    async fn writes_outside_contract(&self) -> Result<u64, StoreError> {
        let state = self.lock()?;
        WATCH.with_borrow(|w| {
            let (window, before) = w.as_ref().ok_or(StoreError::Unknown)?;
            Ok(outside(*window, before, &state))
        })
    }
}

fn link_injection(at: IdentityLinkInjection) -> LinkInjection {
    match at {
        IdentityLinkInjection::AfterLinkChange => LinkInjection::AfterLink,
        IdentityLinkInjection::AfterRecord => LinkInjection::AfterRecord,
        IdentityLinkInjection::BeforeCommit => LinkInjection::BeforeCommit,
    }
}

impl boundary::IdentityLinkInterrupted for MemoryStore {
    async fn link_interrupted(
        &self,
        link: Recorded<ExternalIdentityLink>,
        at: IdentityLinkInjection,
    ) -> Result<(), StoreError> {
        self.add_link(link, Some(link_injection(at))).map(|_| ())
    }

    async fn unlink_interrupted(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
        at: IdentityLinkInjection,
    ) -> Result<(), StoreError> {
        self.remove_link(unlink, Some(link_injection(at)))
            .map(|_| ())
    }
}

/// 失効の状態を直接作る（契約の削除の操作は使わない）。
impl unlink::IdentityLinkPasskeyRevocationSeed for MemoryStore {
    async fn revoke_seeded_passkeys(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.atomically(|s| {
            for c in s
                .credentials
                .iter_mut()
                .filter(|c| c.principal == *principal)
            {
                c.revoked_at_ms = Some(1_700_000_000_000);
            }
            Ok(())
        })
    }
}

/// 解除の判定材料の準備（契約の操作ではない）。
impl unlink::IdentityLinkConditionSeed for MemoryStore {
    async fn seed_passkey(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        // 認証手段の ID は全ての本人で一意なので、本人のバイト列から作る。
        let id = [b"seed-passkey:".as_slice(), principal.as_bytes()].concat();
        let id = CredentialId::new(id).ok_or(StoreError::Unknown)?;
        self.atomically(|s| add_credential(s, principal, &id))
    }

    async fn mark_connection_active(&self, connection: &ConnectionId) -> Result<(), StoreError> {
        self.atomically(|s| {
            s.active_connections.insert(connection.clone());
            Ok(())
        })
    }

    // 「確認済み」は外さない。無効を除く判定を、表が単独で見られる形にする。
    async fn mark_connection_inactive(&self, connection: &ConnectionId) -> Result<(), StoreError> {
        self.atomically(|s| {
            s.inactive_connections.insert(connection.clone());
            Ok(())
        })
    }

    async fn mark_principal_inactive(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.atomically(|s| {
            s.inactive_principals.insert(principal.clone());
            Ok(())
        })
    }
}

impl boundary::IdentityLinkReadBack for MemoryStore {
    async fn link_record_counts(&self) -> Result<IdentityLinkRecordCounts, StoreError> {
        let state = self.lock()?;
        let count = |kind| state.changes.iter().filter(|c| c.kind == kind).count();
        Ok(IdentityLinkRecordCounts {
            link: count(ChangeKind::Link),
            unlink: count(ChangeKind::Unlink),
        })
    }
}

#[test]
fn audb_49_principal_contact() {
    run_table(principal::cases());
}

/// `LIFE-18`: 大文字小文字だけが違う連絡先は別の本人に保存できない。
#[test]
fn life_18_contact_case_variant_is_rejected() {
    let store = MemoryStore::new();
    let [first, second] = [pid(1), pid(2)];
    let register = |principal: &PrincipalId, value: &str| {
        block_on(principal::PrincipalSeed::seed_principal(&store, principal)).expect("seed");
        let contact = Contact::new(value.to_owned()).expect("contact");
        block_on(store.register_principal_contact(Recorded::new(
            ContactRegistration::new(principal.clone(), contact, 1),
            ChangeKind::Issuance,
        )))
    };
    assert_eq!(register(&first, "variant@example.test"), Ok(()));
    assert_eq!(
        register(&second, "Variant@EXAMPLE.test"),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
}

#[test]
fn audb_8_credential_registration() {
    run_table(credential::cases());
}

#[test]
fn sess_38_credential_addition_requires_the_acting_session() {
    run_table(additional::additional_cases());
}

#[test]
fn audb_45_counter_race() {
    run_table(counter_race::counter_race_cases());
}

#[test]
fn audb_45_credential_lifecycle() {
    run_table(lifecycle::lifecycle_cases());
}

#[test]
fn pkey_26_deleted_credential_not_listed() {
    run_table(deleted_login::deleted_login_cases());
}

// 失効後のカウンタの更新の拒否は契約の約束ではなく、この実装の今の挙動。
#[test]
fn pkey_26_sign_count_update_is_rejected_after_revocation() {
    let store = MemoryStore::new();
    let p = pid(1);
    let gone = CredentialId::new(vec![1; 16]).unwrap();
    let kept = CredentialId::new(vec![2; 16]).unwrap();
    for id in [&gone, &kept] {
        block_on(store.register_credential(&NewCredential::new(p.clone(), id.clone()))).unwrap();
    }
    let session = block_on(store.seed_acting_session(&p, 1_700_000_000_000)).expect("session");
    let current = AuthenticatedSession::new(session, p.clone());
    let acting = ActingSessionCondition::new(current, 1_700_000_000_000);
    let keep = ActingSessionAfter::Keep;
    block_on(store.revoke_credential_with_notice(Recorded::new(
        CredentialRevocation::new(acting, gone.clone(), keep),
        ChangeKind::Revocation,
    )))
    .unwrap();
    assert!(matches!(
        block_on(store.update_sign_count(&p, &gone, 5)),
        Err(StoreError::Rejected(_))
    ));
    block_on(store.update_sign_count(&p, &kept, 5)).unwrap();
}

#[test]
fn idlk_21_enrollment() {
    run_table(enrollment::cases());
}

#[test]
fn audb_74_identity_link() {
    run_table(identity_link::cases());
    run_table(summary::summary_cases());
    run_table(boundary::boundary_cases());
}

// AUDB-74・IDLK-8・IDLK-20: 解除の表と解除の境界の表を全件流す。
#[test]
fn audb_74_identity_unlink() {
    run_table(unlink::unlink_cases());
    run_table(unlink::unlink_revoked_passkey_cases());
    run_table(boundary::unlink_boundary_cases());
}

fn pid(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).unwrap()
}

// AUDB-49: role は 1 度だけ。本人が無ければ行を作らない。
#[test]
fn audb_49_role_is_stored_once_for_an_existing_principal() {
    let store = MemoryStore::new();
    let assign = |who: u8, role| {
        let change = RoleAssignment::new(pid(who), role, 1);
        block_on(store.assign_principal_role(Recorded::new(change, ChangeKind::Issuance)))
    };
    let rejected = |kind| Err(StoreError::Rejected(kind));
    assert_eq!(
        assign(1, PrincipalRole::Member),
        rejected(Rejection::AlreadyConsumed)
    );
    assert!(store.lock().unwrap().principals.is_empty());
    block_on(principal::PrincipalSeed::seed_principal(&store, &pid(1))).unwrap();
    assert_eq!(assign(1, PrincipalRole::Member), Ok(()));
    assert_eq!(
        assign(1, PrincipalRole::Administrator),
        rejected(Rejection::AlreadyRegistered)
    );
    let state = store.lock().unwrap();
    assert_eq!(state.principals[&pid(1)].role, Some(PrincipalRole::Member));
    assert_eq!(state.changes.len(), 1);
}

// PKEY-31・THRT-25: 0 と 0 は成功、後退は拒否。重なるハンドルはどの本人も返さない。
#[test]
fn pkey_31_zero_counter_and_ambiguous_handle() {
    let store = MemoryStore::new();
    let id = CredentialId::new(vec![1]).unwrap();
    store
        .atomically(|s| {
            let handle = PrincipalHandle::new("h").unwrap();
            s.handles.push((handle.clone(), pid(1)));
            s.handles.push((handle, pid(2)));
            seed_enrolled(s, &pid(1), &id)
        })
        .unwrap();
    let advance = |to| block_on(store.update_sign_count(&pid(1), &id, to));
    assert_eq!(advance(0), Ok(()));
    assert_eq!(advance(2), Ok(()));
    assert_eq!(advance(0), Err(StoreError::Rejected(Rejection::Reused)));
    let handle = PrincipalHandle::new("h").unwrap();
    assert_eq!(block_on(store.find_principal_by_handle(&handle)), Ok(None));
    let count = |s: &State| {
        s.credentials
            .iter()
            .map(|c: &CredentialRow| c.sign_count)
            .sum::<u32>()
    };
    assert_eq!(count(&store.lock().unwrap()), 2);
}
