//! 組込み先が自分の実装に契約テストを流す形（`LIB-11`。〔仮想〕で、確定に数えない）。
//!
//! 準備用の trait は db-tests のものなので、試験の側の包みの型に実装する（孤児規則）。

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, ContactRegistration, ExternalRegistration, ExternalStore, PrincipalId,
    PrincipalStore, Recorded, Rejection, RoleAssignment, StoreError, WebauthnState,
    WebauthnStateId, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract::principal::profile::{
    PrincipalProfileReadBack, PrincipalProfileRows, PrincipalWriteInjection,
    PrincipalWriteInterrupted,
};
use fandhe_auth_db_tests::contract::principal::{PrincipalContactProbe, PrincipalSeed};
use fandhe_auth_db_tests::suite;
use fandhe_auth_third_party_host::{HostStore, PrincipalStop};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[derive(Default)]
struct UnderTest(HostStore);

impl PrincipalStore for UnderTest {
    async fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> Result<(), StoreError> {
        self.0.register_principal_contact(registration).await
    }

    async fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> Result<(), StoreError> {
        self.0.assign_principal_role(assignment).await
    }
}

impl PrincipalSeed for UnderTest {
    async fn seed_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.0.add_principal(principal)
    }
}

impl PrincipalContactProbe for UnderTest {
    async fn stored_contact(&self, principal: &PrincipalId) -> Result<Option<String>, StoreError> {
        self.0.stored_contact(principal)
    }

    async fn count_contact_holders(
        &self,
        contact: &Contact,
        principals: &[PrincipalId],
    ) -> Result<usize, StoreError> {
        self.0.contact_holders(contact, principals)
    }
}

impl PrincipalProfileReadBack for UnderTest {
    async fn principal_profile(
        &self,
        principal: &PrincipalId,
    ) -> Result<PrincipalProfileRows, StoreError> {
        let rows = self.0.principal_rows(principal)?;
        Ok(PrincipalProfileRows {
            principals: usize::from(rows.exists),
            contacts: usize::from(rows.has_contact),
            roles: rows.role.into_iter().collect(),
            records: rows.records,
        })
    }
}

fn stop_at(at: PrincipalWriteInjection) -> PrincipalStop {
    match at {
        PrincipalWriteInjection::AfterState => PrincipalStop::AfterState,
        PrincipalWriteInjection::AfterRecord => PrincipalStop::AfterRecord,
        PrincipalWriteInjection::RecordWrite => PrincipalStop::RecordWrite,
    }
}

impl PrincipalWriteInterrupted for UnderTest {
    async fn register_principal_contact_interrupted(
        &self,
        registration: Recorded<ContactRegistration>,
        at: PrincipalWriteInjection,
    ) -> Result<(), StoreError> {
        self.0.put_contact(registration, Some(stop_at(at)))
    }

    async fn assign_principal_role_interrupted(
        &self,
        assignment: Recorded<RoleAssignment>,
        at: PrincipalWriteInjection,
    ) -> Result<(), StoreError> {
        self.0.put_role(assignment, Some(stop_at(at)))
    }
}

#[test]
fn external_contract() {
    block_on(suite::external("third-party", HostStore::default));
}

#[test]
fn principal_contract() {
    block_on(suite::principal("third-party", UnderTest::default));
}

#[test]
fn webauthn_state_contract() {
    block_on(suite::webauthn_state("third-party", HostStore::default));
}

fn principal_id(bytes: &[u8]) -> PrincipalId {
    PrincipalId::new(bytes.to_vec()).expect("id")
}

fn contact(value: &str) -> Contact {
    Contact::new(value.to_owned()).expect("contact")
}

fn register(store: &HostStore, principal: &PrincipalId, value: &Contact) -> Result<(), StoreError> {
    let change = ContactRegistration::new(principal.clone(), value.clone(), 1_000);
    block_on(store.register_principal_contact(Recorded::new(change, ChangeKind::Issuance)))
}

/// 本人が無ければ拒否し、行を作らない（`LIFE-5`）。
#[test]
fn a_missing_principal_is_rejected_without_creating_it() {
    let store = HostStore::default();
    let missing = principal_id(b"missing");
    let value = contact("missing@example.test");

    assert!(matches!(
        register(&store, &missing, &value),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    ));
    assert_eq!(
        store
            .contact_holders(&value, std::slice::from_ref(&missing))
            .expect("read"),
        0
    );
    // 行が無ければ準備の操作が通る。
    store.add_principal(&missing).expect("no row was created");
}

/// 連絡先がある本人への別の連絡先は拒否し、上書きしない（`AUDB-49`）。
#[test]
fn a_second_contact_does_not_overwrite_the_first() {
    let store = HostStore::default();
    let principal = principal_id(b"holder");
    let first = contact("first@example.test");
    let second = contact("second@example.test");
    store.add_principal(&principal).expect("add");
    register(&store, &principal, &first).expect("first");

    assert!(matches!(
        register(&store, &principal, &second),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    ));
    let only = std::slice::from_ref(&principal);
    assert_eq!(store.contact_holders(&first, only).expect("read"), 1);
    assert_eq!(store.contact_holders(&second, only).expect("read"), 0);
}

/// 大文字小文字だけが違う連絡先は別の本人に保存できない（`LIFE-18`）。
#[test]
fn a_case_variant_contact_is_rejected() {
    let store = HostStore::default();
    let [first, second] = [principal_id(b"first"), principal_id(b"second")];
    store.add_principal(&first).expect("add");
    store.add_principal(&second).expect("add");
    register(&store, &first, &contact("variant@example.test")).expect("first");

    assert!(matches!(
        register(&store, &second, &contact("Variant@EXAMPLE.test")),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    ));
}

/// 件数を記録に残すときは、報告を読んでから失敗を判定する。
#[test]
fn counts_can_be_recorded_before_judging() {
    let report = block_on(suite::external_report("third-party", HostStore::default));
    assert!(report.executed() > 0);
    assert_eq!(report.failed(), 0);
    report.assert_clean();
}

/// 消費済みを見ない実装（対照）。
#[derive(Default)]
struct IgnoresConsumption {
    states: std::sync::Mutex<Vec<WebauthnState>>,
}

impl WebauthnStateStore for IgnoresConsumption {
    async fn issue_webauthn_state(&self, state: &WebauthnState) -> Result<(), StoreError> {
        let mut states = self.states.lock().map_err(|_| StoreError::Unknown)?;
        states.push(state.clone());
        Ok(())
    }

    async fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        _now_ms: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        let states = self.states.lock().map_err(|_| StoreError::Unknown)?;
        Ok(states.iter().find(|s| s.id() == id).cloned())
    }
}

#[test]
#[should_panic(expected = "contract webauthn_state failed for broken")]
fn entry_fails_the_test_for_a_broken_implementation() {
    block_on(suite::webauthn_state("broken", IgnoresConsumption::default));
}

/// 何も保存していない `HostStore` の登録の一覧は 0 件（`suite::external` のケースが全体の件数を見る前提の対照）。
#[test]
fn a_fresh_store_lists_nothing() {
    let listed: Vec<ExternalRegistration> =
        block_on(HostStore::default().list_connection_registrations()).expect("list");
    assert!(listed.is_empty());
}

/// 中身を入れた後も `Debug` は固定の表示だけ（`SECR-23`）。
#[test]
fn debug_output_is_fixed_and_shows_no_contents() {
    let store = HostStore::default();
    let principal = PrincipalId::new(b"debug-marker".to_vec()).expect("id");
    store.add_principal(&principal).expect("add");
    assert_eq!(format!("{store:?}"), "HostStore(..)");
    assert_eq!(format!("{store:#?}"), "HostStore(..)");
}
