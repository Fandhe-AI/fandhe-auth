//! 連結の解除で、契約テストの表が見ない点の試験（`AUDB-74`・`IDLK-8`・`IDLK-20`。〔仮想〕で、確定に数えない）。

use std::sync::Barrier;
use std::thread;

use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, CredentialStore, EnrollmentStore, ExternalIdentityKey,
    ExternalIdentityLink, ExternalIdentityUnlink, FirstPasskeyGrantId, FirstPasskeyGrantRedemption,
    IdentityLinkStore, IdentityUnlinkOutcome, NewCredential, NewFirstPasskeyGrant, PrincipalId,
    Recorded, Rejection, RevocationStore, SessionId, StoreError,
};
use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use fandhe_auth_db_tests::contract::identity_link::unlink::IdentityLinkConditionSeed;
use fandhe_auth_db_tests::contract::session::ActingSessionSeed;

use super::MemoryStore;
use super::contract_tests::block_on;
use super::records::Target;

fn principal(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).expect("principal")
}

/// 接続 ID ごとに別の鍵。
fn key(connection: &str) -> ExternalIdentityKey {
    ExternalIdentityKey::new(
        ConnectionId::new(connection).expect("connection"),
        AssertionIssuer::new("https://issuer.example").expect("issuer"),
        ExternalSubject::new("unlink-sub").expect("subject"),
    )
}

/// 連結して、接続を有効と確認済みにする。
fn link_active(store: &MemoryStore, p: &PrincipalId, k: &ExternalIdentityKey) {
    let link = ExternalIdentityLink::new(p.clone(), k.clone());
    block_on(store.link_external_identity(Recorded::new(link, ChangeKind::Link))).expect("link");
    block_on(store.mark_connection_active(k.connection_id())).expect("active");
}

fn unlink_as(
    store: &MemoryStore,
    p: &PrincipalId,
    k: &ExternalIdentityKey,
    kind: ChangeKind,
) -> Result<IdentityUnlinkOutcome, StoreError> {
    let unlink = ExternalIdentityUnlink::new(p.clone(), k.clone());
    block_on(store.unlink_external_identity(Recorded::new(unlink, kind)))
}

fn unlink(
    store: &MemoryStore,
    p: &PrincipalId,
    k: &ExternalIdentityKey,
) -> Result<IdentityUnlinkOutcome, StoreError> {
    unlink_as(store, p, k, ChangeKind::Unlink)
}

/// 連結の行の数と記録の数。
fn written(store: &MemoryStore) -> (usize, usize) {
    let s = store.lock().expect("lock");
    (s.links.len(), s.changes.len())
}

const LAST: Result<IdentityUnlinkOutcome, StoreError> =
    Err(StoreError::Rejected(Rejection::LastLoginMethod));

// IDLK-8: 失効した passkey は、残る認証手段に数えない。
#[test]
fn idlk_8_unlink_does_not_count_revoked_passkey() {
    let store = MemoryStore::new();
    let p = principal(1);
    let k = key("conn-a");
    let id = CredentialId::new(vec![1]).expect("credential");
    block_on(store.register_credential(&NewCredential::new(p.clone(), id.clone())))
        .expect("register");
    link_active(&store, &p, &k);
    // 陽性対照: 失効の前は、同じ形の解除が成立する。
    assert_eq!(unlink(&store, &p, &k), Ok(IdentityUnlinkOutcome::Unlinked));
    link_active(&store, &p, &k);
    let session = block_on(store.seed_acting_session(&p, 1_700_000_000_000)).expect("session");
    let current = AuthenticatedSession::new(session, p.clone());
    let acting = ActingSessionCondition::new(current, 1_700_000_000_000);
    let keep = ActingSessionAfter::Keep;
    block_on(store.revoke_credential_with_notice(Recorded::new(
        CredentialRevocation::new(acting, id, keep),
        ChangeKind::Revocation,
    )))
    .expect("revoke");
    let before = written(&store);
    assert_eq!(unlink(&store, &p, &k), LAST);
    assert_eq!(written(&store), before);
}

// IDLK-8: 別の本人の passkey と連結は数えない。
#[test]
fn idlk_8_unlink_counts_only_own_methods() {
    let store = MemoryStore::new();
    let (p, other) = (principal(1), principal(2));
    let k = key("conn-a");
    link_active(&store, &p, &k);
    link_active(&store, &other, &key("conn-b"));
    block_on(store.seed_passkey(&other)).expect("passkey");
    let before = written(&store);
    assert_eq!(unlink(&store, &p, &k), LAST);
    assert_eq!(written(&store), before);
}

// HOST-12: 解除の記録の種別が無ければ、何も書かない。
#[test]
fn host_12_unlink_without_record_kind_writes_nothing() {
    let store = MemoryStore::new();
    let p = principal(1);
    let k = key("conn-a");
    link_active(&store, &p, &k);
    block_on(store.seed_passkey(&p)).expect("passkey");
    let before = written(&store);
    assert_eq!(
        unlink_as(&store, &p, &k, ChangeKind::Link),
        Err(StoreError::Unknown)
    );
    assert_eq!(written(&store), before);
}

// HOST-11: 成立した解除の記録は 1 件で、対象は本人、種別は解除。
#[test]
fn host_11_unlink_records_one_entry_for_the_principal() {
    let store = MemoryStore::new();
    let p = principal(1);
    let k = key("conn-a");
    link_active(&store, &p, &k);
    block_on(store.seed_passkey(&p)).expect("passkey");
    let (_, records) = written(&store);
    assert_eq!(unlink(&store, &p, &k), Ok(IdentityUnlinkOutcome::Unlinked));
    let s = store.lock().expect("lock");
    assert_eq!(s.changes.len(), records + 1);
    let added = &s.changes[records];
    assert!(added.target == Target::Principal(p));
    assert!(added.kind == ChangeKind::Unlink);
}

// IDLK-20・AUDB-15: 2 件だけの本人の 2 件を実スレッドで同時に解除すると、成立は 1 件。
#[test]
fn idlk_20_unlink_threads_keep_one_method() {
    let p = principal(1);
    let keys = [key("conn-a"), key("conn-b")];
    for _ in 0..200 {
        let store = MemoryStore::new();
        for k in &keys {
            link_active(&store, &p, k);
        }
        let barrier = Barrier::new(keys.len());
        let results: Vec<_> = thread::scope(|scope| {
            let handles: Vec<_> = keys
                .iter()
                .map(|k| {
                    let (store, p, barrier) = (&store, &p, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        unlink(store, p, k)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("join"))
                .collect()
        });
        let unlinked = Ok(IdentityUnlinkOutcome::Unlinked);
        assert_eq!(results.iter().filter(|r| **r == unlinked).count(), 1);
        assert_eq!(results.iter().filter(|r| **r == LAST).count(), 1);
        assert_eq!(written(&store).0, 1);
    }
}

// AUDB-5・AUDB-28: 毒されたロックは成功にも「連結が無い」にも見せない。
#[test]
fn audb_28_unlink_on_poisoned_lock_is_unknown() {
    let store = MemoryStore::new();
    thread::scope(|s| {
        let joined = s
            .spawn(|| {
                let _guard = store.state.lock().expect("lock");
                panic!("poison");
            })
            .join();
        assert!(joined.is_err());
    });
    assert_eq!(
        unlink(&store, &principal(1), &key("conn-a")),
        Err(StoreError::Unknown)
    );
}

// AUDB-79: 解除した連結に結び付く最初の passkey の許可は使えない。
#[test]
fn audb_79_unlink_disables_the_bound_grant() {
    let store = MemoryStore::new();
    let p = principal(1);
    let (bound, kept) = (key("conn-a"), key("conn-b"));
    block_on(store.seed_not_enrolled(&p)).expect("seed");
    link_active(&store, &p, &bound);
    link_active(&store, &p, &kept);
    let sid = || SessionId::new("unlink-sid".to_owned()).expect("sid");
    let grant_id = || FirstPasskeyGrantId::new(vec![1]).expect("grant id");
    let grant = NewFirstPasskeyGrant::new(grant_id(), p.clone(), bound.clone(), sid(), 10_000);
    block_on(
        store
            .issue_first_passkey_grant(Recorded::new(grant, ChangeKind::FirstPasskeyGrantIssuance)),
    )
    .expect("issue");
    let found = || block_on(store.find_pending_first_passkey_grant(&p, &sid(), 9_000));
    // 陽性対照: 解除の前は使える。
    assert!(found().expect("find").is_some());

    assert_eq!(
        unlink(&store, &p, &bound),
        Ok(IdentityUnlinkOutcome::Unlinked)
    );

    assert!(found().expect("find").is_none());
    let credential = NewCredential::new(p.clone(), CredentialId::new(vec![1]).expect("credential"));
    let redemption = FirstPasskeyGrantRedemption::new(grant_id(), bound, sid(), credential);
    let consumed = block_on(store.consume_first_passkey_grant(
        Recorded::new(redemption, ChangeKind::FirstPasskeyGrantConsumption),
        9_000,
    ));
    assert_eq!(
        consumed,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
}
