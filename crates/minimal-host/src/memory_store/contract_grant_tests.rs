//! 最初の passkey の許可の契約テストと、表が見ない点の試験（`AUDB-79`・`IDLK-22`。〔仮想〕で、確定に数えない）。
//!
//! 表は連結を準備しないので、表を流すときだけ [`LinkedOnIssue`] で包む。
//! 包みは発行の直前に連結を足すだけで、期待と操作の結果は変えない。表以外の試験は包まずに流す。

use std::collections::HashSet;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::{Barrier, Mutex, OnceLock};
use std::thread;

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialAddition,
    CredentialEnrollment, CredentialId, CredentialName, CredentialStore, EnrollmentStore,
    ExternalIdentityKey, ExternalIdentityLink, FirstPasskeyGrantId, FirstPasskeyGrantRedemption,
    IdentityLinkOutcome, IdentityLinkStore, NewCredential, NewFirstPasskeyGrant,
    PendingFirstPasskeyGrant, PrincipalHandle, PrincipalId, Recorded, Rejection, SessionId,
    StoreError, StoredCredential,
};
use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use fandhe_auth_db_tests::contract::enrollment::grant::injection::{
    self, FirstPasskeyGrantInterrupted,
};
use fandhe_auth_db_tests::contract::enrollment::grant::{
    FirstPasskeyGrantConditionSeed, FirstPasskeyGrantReadBack, FirstPasskeyGrantRestoreRevocation,
    GrantEffects, grant_cases,
};

use super::MemoryStore;
use super::contract_tests::{block_on, run_table_with};
use super::digest::sha256_session;
use super::grant::{GrantConsumeStop, GrantIssueStop, GrantStatus};
use super::records::Target;

/// 発行の前に、鍵ごとに 1 回だけ連結する包み。解除の後に連結し直さない。
#[derive(Default)]
struct LinkedOnIssue {
    store: MemoryStore,
    prepared: Mutex<HashSet<ExternalIdentityKey>>,
}

impl LinkedOnIssue {
    /// 発行の入力の鍵と本人を連結してから、入力をそのまま返す。
    async fn prepare(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
    ) -> Result<Recorded<NewFirstPasskeyGrant>, StoreError> {
        let (input, records) = grant.into_parts();
        let key = input.identity().clone();
        let fresh = self
            .prepared
            .lock()
            .map_err(|_| StoreError::Unknown)?
            .insert(key.clone());
        if fresh {
            self.store
                .link_external_identity(link_of(&key, input.principal()))
                .await?;
        }
        let mut kinds = records.iter().map(|r| r.kind());
        let first = kinds.next().ok_or(StoreError::Unknown)?;
        Ok(kinds.fold(Recorded::new(input, first), Recorded::with_kind))
    }
}

impl EnrollmentStore for LinkedOnIssue {
    async fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<CredentialEnrollment>, StoreError> {
        self.store.credential_enrollment(principal).await
    }

    async fn issue_first_passkey_grant(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
    ) -> Result<(), StoreError> {
        let grant = self.prepare(grant).await?;
        self.store.issue_first_passkey_grant(grant).await
    }

    async fn consume_first_passkey_grant(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.store
            .consume_first_passkey_grant(redemption, now_ms)
            .await
    }

    async fn find_pending_first_passkey_grant(
        &self,
        principal: &PrincipalId,
        sid: &SessionId,
        now_ms: i64,
    ) -> Result<Option<PendingFirstPasskeyGrant>, StoreError> {
        self.store
            .find_pending_first_passkey_grant(principal, sid, now_ms)
            .await
    }
}

impl CredentialStore for LinkedOnIssue {
    async fn register_additional_credential(
        &self,
        addition: &CredentialAddition,
    ) -> Result<(), StoreError> {
        self.store.register_additional_credential(addition).await
    }

    async fn register_credential(&self, credential: &NewCredential) -> Result<(), StoreError> {
        self.store.register_credential(credential).await
    }

    async fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<StoredCredential>, StoreError> {
        self.store.list_credentials(principal).await
    }

    async fn update_sign_count(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        sign_count: u32,
    ) -> Result<(), StoreError> {
        self.store
            .update_sign_count(principal, credential_id, sign_count)
            .await
    }

    async fn find_principal_by_handle(
        &self,
        handle: &PrincipalHandle,
    ) -> Result<Option<PrincipalId>, StoreError> {
        self.store.find_principal_by_handle(handle).await
    }

    async fn rename_credential(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        name: &CredentialName,
    ) -> Result<(), StoreError> {
        self.store
            .rename_credential(principal, credential_id, name)
            .await
    }
}

impl EnrollmentSeed for LinkedOnIssue {
    async fn seed_not_enrolled(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.store.seed_not_enrolled(principal).await
    }
}

impl FirstPasskeyGrantReadBack for LinkedOnIssue {
    async fn grant_effects(&self, principal: &PrincipalId) -> Result<GrantEffects, StoreError> {
        let state = self.store.lock()?;
        let grants = |status| {
            state
                .grants
                .values()
                .filter(|r| r.principal == *principal && r.status == status)
                .count()
        };
        let records = |kind| {
            state
                .changes
                .iter()
                .filter(|c| c.kind == kind)
                .filter(|c| matches!(&c.target, Target::Principal(p) if p == principal))
                .count()
        };
        Ok(GrantEffects {
            pending: grants(GrantStatus::Pending),
            consumed: grants(GrantStatus::Consumed),
            revoked: grants(GrantStatus::Revoked),
            credentials: state
                .credentials
                .iter()
                .filter(|c| c.principal == *principal)
                .count(),
            issuance_records: records(ChangeKind::FirstPasskeyGrantIssuance),
            consumption_records: records(ChangeKind::FirstPasskeyGrantConsumption),
        })
    }
}

impl FirstPasskeyGrantConditionSeed for LinkedOnIssue {
    async fn mark_identity_unlinked(&self, key: &ExternalIdentityKey) -> Result<(), StoreError> {
        self.store.atomically(|s| {
            s.links.retain(|(k, _)| k != key);
            Ok(())
        })
    }

    async fn mark_connection_inactive(&self, connection: &ConnectionId) -> Result<(), StoreError> {
        self.store.atomically(|s| {
            s.inactive_connections.insert(connection.clone());
            Ok(())
        })
    }

    async fn mark_principal_inactive(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.store.atomically(|s| {
            s.inactive_principals.insert(principal.clone());
            Ok(())
        })
    }
}

impl FirstPasskeyGrantRestoreRevocation for LinkedOnIssue {
    async fn revoke_all_usable_first_passkey_grants(&self) -> Result<(), StoreError> {
        self.store.atomically(|s| {
            for row in s.grants.values_mut() {
                if row.status == GrantStatus::Pending {
                    row.status = GrantStatus::Revoked;
                }
            }
            Ok(())
        })
    }
}

impl FirstPasskeyGrantInterrupted for LinkedOnIssue {
    async fn issue_first_passkey_grant_interrupted(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
        at: injection::GrantIssueInjection,
    ) -> Result<(), StoreError> {
        use injection::GrantIssueInjection as A;
        let at = match at {
            A::AfterRevokeOld => GrantIssueStop::AfterRevokeOld,
            A::AfterInsertNew => GrantIssueStop::AfterInsertNew,
            A::AfterRecord => GrantIssueStop::AfterRecord,
            A::BeforeCommit => GrantIssueStop::BeforeCommit,
        };
        let grant = self.prepare(grant).await?;
        self.store.issue_grant(grant, Some(at))
    }

    async fn consume_first_passkey_grant_interrupted(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
        at: injection::GrantConsumeInjection,
    ) -> Result<(), StoreError> {
        use injection::GrantConsumeInjection as A;
        let at = match at {
            A::AfterGrantUpdate => GrantConsumeStop::AfterGrantUpdate,
            A::AfterCredentialInsert => GrantConsumeStop::AfterCredentialInsert,
            A::AfterEnrollmentUpdate => GrantConsumeStop::AfterEnrollmentUpdate,
            A::AfterRecord => GrantConsumeStop::AfterRecord,
            A::BeforeCommit => GrantConsumeStop::BeforeCommit,
        };
        self.store.consume_grant(redemption, now_ms, Some(at))
    }
}

#[test]
fn audb_79_grant_contract() {
    run_table_with(LinkedOnIssue::default, grant_cases());
}

#[test]
fn audb_79_grant_injection() {
    run_table_with(LinkedOnIssue::default, injection::grant_injection_cases());
}

const EXP: i64 = 10_000;
const NOW: i64 = 9_000;

fn principal(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).expect("principal")
}

fn identity() -> ExternalIdentityKey {
    ExternalIdentityKey::new(
        ConnectionId::new("grant-conn").expect("connection"),
        AssertionIssuer::new("https://issuer.example").expect("issuer"),
        ExternalSubject::new("grant-sub").expect("subject"),
    )
}

/// 実行ごとに 1 つの値（固定の文字列を置かない）。同じ実行の中では同じ `sid` を返す。
fn sid() -> SessionId {
    static SEED: OnceLock<RandomState> = OnceLock::new();
    let value = SEED.get_or_init(RandomState::new).hash_one(0u8);
    SessionId::new(format!("grant-sid-{value:016x}")).expect("sid")
}

fn grant_id(n: u8) -> FirstPasskeyGrantId {
    FirstPasskeyGrantId::new(vec![n]).expect("grant id")
}

fn link_of(key: &ExternalIdentityKey, p: &PrincipalId) -> Recorded<ExternalIdentityLink> {
    Recorded::new(
        ExternalIdentityLink::new(p.clone(), key.clone()),
        ChangeKind::Link,
    )
}

fn input(n: u8, p: &PrincipalId) -> NewFirstPasskeyGrant {
    input_bound(n, p, &identity(), &sid())
}

fn input_bound(
    n: u8,
    p: &PrincipalId,
    key: &ExternalIdentityKey,
    sid: &SessionId,
) -> NewFirstPasskeyGrant {
    NewFirstPasskeyGrant::new(grant_id(n), p.clone(), key.clone(), sid.clone(), EXP)
}

fn issue(store: &MemoryStore, n: u8, p: &PrincipalId) -> Result<(), StoreError> {
    let grant = Recorded::new(input(n, p), ChangeKind::FirstPasskeyGrantIssuance);
    block_on(store.issue_first_passkey_grant(grant))
}

fn redemption(n: u8, p: &PrincipalId) -> FirstPasskeyGrantRedemption {
    redemption_bound(n, p, &identity(), &sid())
}

/// 許可 `n` を、本人 `p`・鍵・`sid` を指定して提示する入力。
fn redemption_bound(
    n: u8,
    p: &PrincipalId,
    key: &ExternalIdentityKey,
    sid: &SessionId,
) -> FirstPasskeyGrantRedemption {
    let credential = NewCredential::new(p.clone(), CredentialId::new(vec![n]).expect("credential"));
    FirstPasskeyGrantRedemption::new(grant_id(n), key.clone(), sid.clone(), credential)
}

fn consume_bound(
    store: &MemoryStore,
    n: u8,
    p: &PrincipalId,
    key: &ExternalIdentityKey,
    sid: &SessionId,
) -> Result<(), StoreError> {
    let r = Recorded::new(
        redemption_bound(n, p, key, sid),
        ChangeKind::FirstPasskeyGrantConsumption,
    );
    block_on(store.consume_first_passkey_grant(r, NOW))
}

fn key_of(connection: &str, issuer: &str, subject: &str) -> ExternalIdentityKey {
    ExternalIdentityKey::new(
        ConnectionId::new(connection).expect("connection"),
        AssertionIssuer::new(issuer).expect("issuer"),
        ExternalSubject::new(subject).expect("subject"),
    )
}

fn consume(store: &MemoryStore, n: u8, p: &PrincipalId) -> Result<(), StoreError> {
    let r = Recorded::new(redemption(n, p), ChangeKind::FirstPasskeyGrantConsumption);
    block_on(store.consume_first_passkey_grant(r, NOW))
}

fn found(store: &MemoryStore, p: &PrincipalId) -> Result<Option<FirstPasskeyGrantId>, StoreError> {
    block_on(store.find_pending_first_passkey_grant(p, &sid(), NOW))
        .map(|g| g.map(|g| g.id().clone()))
}

/// 許可の数・認証手段の数・記録の数。
fn written(store: &MemoryStore) -> (usize, usize, usize) {
    let s = store.lock().expect("lock");
    (s.grants.len(), s.credentials.len(), s.changes.len())
}

/// 未登録の本人を持つ保存先。
fn seeded(p: &PrincipalId) -> MemoryStore {
    let store = MemoryStore::new();
    block_on(store.seed_not_enrolled(p)).expect("seed");
    store
}

// AUDB-79: 連結が無い鍵の許可は使えない（行が無ければ拒否する）。
#[test]
fn grant_without_link_is_unusable_until_linked() {
    let p = principal(1);
    let other = principal(2);
    for owner in [None, Some(&other)] {
        let store = seeded(&p);
        if let Some(owner) = owner {
            block_on(store.link_external_identity(link_of(&identity(), owner))).expect("link");
        }
        issue(&store, 1, &p).expect("issue");
        let before = written(&store);
        assert_eq!(found(&store, &p), Ok(None));
        assert_eq!(
            consume(&store, 1, &p),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(written(&store), before);
        // 陽性対照: 本人に連結すると同じ許可で成功する。
        store
            .atomically(|s| {
                s.links.clear();
                Ok(())
            })
            .expect("clear");
        block_on(store.link_external_identity(link_of(&identity(), &p))).expect("link");
        assert_eq!(found(&store, &p), Ok(Some(grant_id(1))));
        assert_eq!(consume(&store, 1, &p), Ok(()));
    }
}

// IDLK-21: 本人の行が無ければ、認証手段を登録しても登録済みと読まない。
#[test]
fn principal_without_row_has_no_enrollment_and_no_grant() {
    let store = MemoryStore::new();
    let p = principal(1);
    block_on(store.register_credential(&NewCredential::new(
        p.clone(),
        CredentialId::new(vec![9]).expect("credential"),
    )))
    .expect("register");
    assert_eq!(block_on(store.credential_enrollment(&p)), Ok(None));
    let before = written(&store);
    assert_eq!(
        issue(&store, 1, &p),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(written(&store), before);
}

// LIFE-52・LIFE-54: 無効な本人への発行は拒否し、旧い許可を取り消さない。
#[test]
fn life_52_inactive_principal_cannot_get_a_grant() {
    let p = principal(1);
    let store = seeded(&p);
    issue(&store, 1, &p).expect("issue");
    store
        .atomically(|s| {
            s.inactive_principals.insert(p.clone());
            Ok(())
        })
        .expect("deactivate");
    let before = written(&store);
    assert_eq!(
        issue(&store, 2, &p),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(written(&store), before);
    let state = store.lock().expect("lock");
    assert!(
        state
            .grants
            .values()
            .all(|r| r.status == GrantStatus::Pending)
    );
}

// HOST-12: 必要な種別の無い操作は何も書かない。
#[test]
fn host_12_missing_record_kind_writes_nothing() {
    let p = principal(1);
    let store = seeded(&p);
    block_on(store.link_external_identity(link_of(&identity(), &p))).expect("link");
    let before = written(&store);
    let grant = Recorded::new(input(1, &p), ChangeKind::Issuance);
    assert_eq!(
        block_on(store.issue_first_passkey_grant(grant)),
        Err(StoreError::Unknown)
    );
    assert_eq!(written(&store), before);
    issue(&store, 1, &p).expect("issue");
    let before = written(&store);
    let r = Recorded::new(redemption(1, &p), ChangeKind::Issuance);
    assert_eq!(
        block_on(store.consume_first_passkey_grant(r, NOW)),
        Err(StoreError::Unknown)
    );
    assert_eq!(written(&store), before);
    assert_eq!(found(&store, &p), Ok(Some(grant_id(1))));
}

// AUDB-15: 実スレッドで同じ許可を同時に消費しても、成功は 1 件だけ。
#[test]
fn audb_15_threads_consume_once() {
    const THREADS: usize = 8;
    let p = principal(1);
    for _ in 0..20 {
        let store = seeded(&p);
        block_on(store.link_external_identity(link_of(&identity(), &p))).expect("link");
        issue(&store, 1, &p).expect("issue");
        let barrier = Barrier::new(THREADS);
        let results: Vec<_> = thread::scope(|scope| {
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        consume(&store, 1, &p)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("join"))
                .collect()
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        let lost = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        assert_eq!(results.iter().filter(|r| **r == lost).count(), THREADS - 1);
        // 発行 1 件・認証手段 1 件・記録は連結と発行と消費の 3 件。
        assert_eq!(written(&store), (1, 1, 3));
    }
}

// AUDB-5: 毒されたロックは成功にも「該当なし」にも見せない。
#[test]
fn poisoned_lock_makes_grant_operations_unknown() {
    let store = MemoryStore::new();
    let p = principal(1);
    thread::scope(|s| {
        let joined = s
            .spawn(|| {
                let _guard = store.state.lock().expect("lock");
                panic!("poison");
            })
            .join();
        assert!(joined.is_err());
    });
    assert_eq!(issue(&store, 1, &p), Err(StoreError::Unknown));
    assert_eq!(consume(&store, 1, &p), Err(StoreError::Unknown));
    assert_eq!(found(&store, &p), Err(StoreError::Unknown));
}

// IDLK-21: 発行の後に本人の行が無くなっていれば、消費も照会も未登録と読まない。
#[test]
fn grant_of_a_principal_without_row_is_unusable() {
    let p = principal(1);
    let store = seeded(&p);
    block_on(store.link_external_identity(link_of(&identity(), &p))).expect("link");
    issue(&store, 1, &p).expect("issue");
    store
        .atomically(|s| {
            s.principals.remove(&p);
            Ok(())
        })
        .expect("remove");
    let before = written(&store);
    assert_eq!(found(&store, &p), Ok(None));
    assert_eq!(
        consume(&store, 1, &p),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(written(&store), before);
}

// IDLK-23・AUDB-79: 自分の有効な許可を持つ他の本人は、識別子を知っていても他人の許可を使えない。
#[test]
fn idlk_23_another_principal_cannot_use_the_grant() {
    let (a, b) = (principal(1), principal(2));
    let key_a = identity();
    let key_b = key_of("grant-conn", "https://issuer.example", "grant-sub-b");
    let sid_a = sid();
    let sid_b = SessionId::new("grant-sid-b".to_owned()).expect("sid");
    let store = seeded(&a);
    block_on(store.seed_not_enrolled(&b)).expect("seed");
    for (n, p, key, sid) in [(1, &a, &key_a, &sid_a), (2, &b, &key_b, &sid_b)] {
        block_on(store.link_external_identity(link_of(key, p))).expect("link");
        let grant = Recorded::new(
            input_bound(n, p, key, sid),
            ChangeKind::FirstPasskeyGrantIssuance,
        );
        block_on(store.issue_first_passkey_grant(grant)).expect("issue");
    }
    let before = written(&store);
    for (step, key, sid) in [
        ("own key, own sid", &key_b, &sid_b),
        ("their key, their sid", &key_a, &sid_a),
        ("their key, own sid", &key_a, &sid_b),
        ("own key, their sid", &key_b, &sid_a),
    ] {
        assert_eq!(
            consume_bound(&store, 1, &b, key, sid),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            "{step}"
        );
        assert_eq!(written(&store), before, "{step}");
        for p in [&a, &b] {
            assert_eq!(
                block_on(store.credential_enrollment(p)),
                Ok(Some(CredentialEnrollment::NotEnrolled)),
                "{step}"
            );
        }
        let state = store.lock().expect("lock");
        assert!(
            state
                .grants
                .values()
                .all(|r| r.status == GrantStatus::Pending),
            "{step}"
        );
    }
    assert_eq!(
        block_on(store.find_pending_first_passkey_grant(&b, &sid_a, NOW))
            .map(|g| g.map(|g| g.id().clone())),
        Ok(None)
    );
    // 陽性対照: それぞれ自分の許可は使える。
    assert_eq!(consume_bound(&store, 1, &a, &key_a, &sid_a), Ok(()));
    // A が登録した後も、B には同じ拒否だけを返し、B の状態を変えない（`THRT-25`）。
    let after_a = written(&store);
    assert_eq!(
        consume_bound(&store, 1, &b, &key_a, &sid_a),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(written(&store), after_a);
    assert_eq!(
        block_on(store.credential_enrollment(&b)),
        Ok(Some(CredentialEnrollment::NotEnrolled))
    );
    assert_eq!(consume_bound(&store, 2, &b, &key_b, &sid_b), Ok(()));
}

// IDLK-23・IDLK-22: 接続・発行者・subject の 1 つだけが違う鍵では消費できない。
#[test]
fn idlk_23_each_part_of_the_identity_key_is_bound() {
    let p = principal(1);
    let store = seeded(&p);
    let other_connection = key_of("grant-conn-2", "https://issuer.example", "grant-sub");
    for key in [&identity(), &other_connection] {
        assert_eq!(
            block_on(store.link_external_identity(link_of(key, &p))),
            Ok(IdentityLinkOutcome::Linked)
        );
    }
    let other_issuer = key_of("grant-conn", "https://issuer-2.example", "grant-sub");
    let other_subject = key_of("grant-conn", "https://issuer.example", "grant-sub-2");
    // 同じ接続の別の鍵は口から連結できない（`IDLK-3`）。拒否の理由を許可の結び付きだけにするため行を直接足す。
    store
        .atomically(|s| {
            s.links.push((other_issuer.clone(), p.clone()));
            s.links.push((other_subject.clone(), p.clone()));
            Ok(())
        })
        .expect("links");
    issue(&store, 1, &p).expect("issue");
    let before = written(&store);
    for now in [NOW, EXP] {
        for (step, key) in [
            ("connection", &other_connection),
            ("issuer", &other_issuer),
            ("subject", &other_subject),
        ] {
            let r = Recorded::new(
                redemption_bound(1, &p, key, &sid()),
                ChangeKind::FirstPasskeyGrantConsumption,
            );
            assert_eq!(
                block_on(store.consume_first_passkey_grant(r, now)),
                Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                "{step} at {now}"
            );
            assert_eq!(written(&store), before, "{step} at {now}");
        }
    }
    assert_eq!(found(&store, &p), Ok(Some(grant_id(1))));
    assert_eq!(consume(&store, 1, &p), Ok(()));
}

// IDLK-22: `sid` を変えて再発行すると、旧い許可も旧い `sid` も使えず、新しい組だけが使える。
#[test]
fn idlk_22_reissue_with_a_new_sid_retires_the_old_binding() {
    let p = principal(1);
    let store = seeded(&p);
    block_on(store.link_external_identity(link_of(&identity(), &p))).expect("link");
    let (old, new) = (
        sid(),
        SessionId::new(format!(
            "grant-sid-new-{:016x}",
            RandomState::new().build_hasher().finish()
        ))
        .expect("sid"),
    );
    for (n, bound) in [(1, &old), (2, &new)] {
        let grant = Recorded::new(
            input_bound(n, &p, &identity(), bound),
            ChangeKind::FirstPasskeyGrantIssuance,
        );
        block_on(store.issue_first_passkey_grant(grant)).expect("issue");
    }
    let before = written(&store);
    for (step, n, bound) in [
        ("old id, old sid", 1, &old),
        ("old id, new sid", 1, &new),
        ("new id, old sid", 2, &old),
    ] {
        assert_eq!(
            consume_bound(&store, n, &p, &identity(), bound),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            "{step}"
        );
        assert_eq!(written(&store), before, "{step}");
    }
    let at = |now| {
        let r = Recorded::new(
            redemption_bound(2, &p, &identity(), &new),
            ChangeKind::FirstPasskeyGrantConsumption,
        );
        block_on(store.consume_first_passkey_grant(r, now))
    };
    // 期限ちょうどは拒否で未消費のまま、1 ms 前は成功する（陽性対照）。
    assert_eq!(at(EXP), Err(StoreError::Rejected(Rejection::Expired)));
    assert_eq!(written(&store), before);
    assert_eq!(at(EXP - 1), Ok(()));
}

// IDLK-22・IDLK-25: 有効な許可とセッションがあっても、未登録の本人は追加の登録を使えない。
#[test]
fn idlk_22_a_grant_does_not_open_the_additional_registration() {
    let p = principal(1);
    let store = seeded(&p);
    block_on(store.link_external_identity(link_of(&identity(), &p))).expect("link");
    block_on(store.seed_session_with_expiry(&sid(), NOW, NOW, EXP)).expect("session");
    store
        .atomically(|s| {
            let row = s.sessions.get_mut(&sha256_session(&sid()));
            row.ok_or(StoreError::Unknown)?.principal = Some(p.clone());
            Ok(())
        })
        .expect("owner");
    issue(&store, 1, &p).expect("issue");
    let addition = |n: u8| {
        let acting = ActingSessionCondition::new(AuthenticatedSession::new(sid(), p.clone()), NOW);
        CredentialAddition::new(acting, CredentialId::new(vec![n]).expect("credential"))
    };
    let before = written(&store);
    assert_eq!(
        block_on(store.register_additional_credential(&addition(7))),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(written(&store), before);
    assert_eq!(before.1, 0);
    assert_eq!(found(&store, &p), Ok(Some(grant_id(1))));
    assert_eq!(
        block_on(store.credential_enrollment(&p)),
        Ok(Some(CredentialEnrollment::NotEnrolled))
    );
    // 陽性対照: 許可で最初の登録を済ませた後は、同じセッションで追加できる。
    assert_eq!(consume(&store, 1, &p), Ok(()));
    assert_eq!(
        block_on(store.register_additional_credential(&addition(7))),
        Ok(())
    );
}
