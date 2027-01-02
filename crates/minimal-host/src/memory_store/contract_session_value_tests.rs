//! 値の回転・入れ替えの契約テスト（`SESS-10`〜`SESS-13`・`AUDB-49`・`AAUD-36`）と、表が見ない付け替え・再認証の途中停止の試験。
//! 再認証の表（`reauthentication_cases`）は `contract_session_suite_tests.rs` で流す。
//!
//! 同時の再認証の表（`race_tabs_*`。`SESS-16`）も流す。メモリの保存先の各操作は途中で待たないので、2 つのタブは順に実行される。
//! 見られるのは同じ旧い値の 2 回目の拒否・有効な値と行の数・`auth_time` までで、読みと書きが割り込む原子性は見ない。
//! 値の入れ替えに別の操作が割り込む形は、実スレッドで `session_value_race_tests.rs` が見る。

use std::future::{Future, poll_fn};
use std::task::Poll;
use std::time::{Duration, Instant};

use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeClientId, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind,
    IssuedTokenSet, NewAuthCode, NewRefresh, PresentedSession, PrincipalId, Recorded, RefreshJti,
    Rejection, RevocationStore, SessionId, SessionLineageId, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScopeAssignment, SessionStore,
    StoreError,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_db_tests::contract::session::{self, SessionStateSnapshot};
use fandhe_auth_db_tests::contract::token::exchange_lineage::notice::{
    ExchangeNoticeReadBack, exchange_notice_cases,
};
use fandhe_auth_db_tests::contract::token::exchange_lineage::{
    client_binding_exchange_cases, code_lineage_cases,
};
use fandhe_auth_db_tests::contract::token::session_idle::session_idle_exchange_cases;
use fandhe_auth_db_tests::contract::token::session_renewal::session_renewal_token_cases;
use fandhe_auth_db_tests::contract::token::session_revoked_tokens::session_revoked_token_cases;
use fandhe_auth_db_tests::contract::token::session_scope::session_scope_cases;
use fandhe_auth_secret::SecretString;

use super::MemoryStore;
use super::contract_session_tests::is_operation;
use super::contract_tests::{block_on, run_table};
use super::digest::{session_id_of, sha256, sha256_session, value_hash_of};
use super::outbox::NoticeTarget;
use super::records::Target;
use super::refresh::LineageOwner;
use super::session_value::{SessionRotateInjection, SessionWriteInjection};

impl session::SessionNoticeTargetSeed for MemoryStore {
    async fn seed_notice_target(&self, id: &SessionId) -> Result<(), StoreError> {
        let key = sha256_session(id);
        self.atomically(|s| {
            let row = s.sessions.get_mut(&key).ok_or(StoreError::Unknown)?;
            row.clients.push(b"notice-target".to_vec());
            Ok(())
        })
    }
}

impl MemoryStore {
    /// `at_ms` の操作の記録のうち種別 `kind` の件数。
    fn count_operations(&self, kind: ChangeKind, at_ms: i64) -> Result<usize, StoreError> {
        Ok(self
            .lock()?
            .changes
            .iter()
            .filter(|c| c.kind == kind && c.at_ms == at_ms && is_operation(&c.target))
            .count())
    }
}

impl ExchangeNoticeReadBack for MemoryStore {
    async fn session_notice_clients(
        &self,
        session: &SessionId,
    ) -> Result<Vec<AuthCodeClientId>, StoreError> {
        let key = sha256_session(session);
        self.lock()?
            .notices
            .iter()
            .filter_map(|n| match &n.target {
                Some(NoticeTarget::SessionClient(k, client)) if *k == key => Some(client.clone()),
                _ => None,
            })
            .map(|client| AuthCodeClientId::new(client).ok_or(StoreError::Unknown))
            .collect()
    }
}

impl session::SessionIssuanceReadBack for MemoryStore {
    async fn issuance_records(&self, at_ms: i64) -> Result<usize, StoreError> {
        self.count_operations(ChangeKind::Issuance, at_ms)
    }
}

impl session::SessionReauthRecordReadBack for MemoryStore {
    async fn reauthentication_records(&self, at_ms: i64) -> Result<usize, StoreError> {
        self.count_operations(ChangeKind::Reauthentication, at_ms)
    }
}

impl session::SessionRecordFailure for MemoryStore {
    async fn insert_session_failing_record(
        &self,
        record: Recorded<SessionRecord>,
    ) -> Result<(), StoreError> {
        self.put_session(record, Some(SessionWriteInjection::AfterState))
    }

    async fn assign_session_scope_failing_record(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        self.put_session_scope(assignment, Some(SessionWriteInjection::AfterState))
    }
}

impl session::SessionInterruptedRotate for MemoryStore {
    async fn rotate_session_with_notice_interrupted(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        at: session::SessionRotateInjection,
    ) -> Result<(), StoreError> {
        use session::SessionRotateInjection as A;
        let at = match at {
            A::AfterRevoke => SessionRotateInjection::AfterRevoke,
            A::AfterNotice => SessionRotateInjection::AfterNotice,
            A::AfterSave => SessionRotateInjection::AfterSave,
        };
        self.rotate_session(presented, record, Some(at))
    }
}

impl session::SessionStateReadBack for MemoryStore {
    async fn session_states(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<SessionStateSnapshot>, StoreError> {
        Ok(self
            .lock()?
            .sessions
            .values()
            .filter(|r| r.principal.as_ref() == Some(principal))
            .map(|r| {
                SessionStateSnapshot::new(
                    r.marker.to_be_bytes().to_vec(),
                    r.lineage_id.clone().unwrap_or_default(),
                    r.created_at_ms,
                    r.auth_time_ms,
                    r.last_active_at_ms,
                    r.expires_at_ms,
                    r.revoked_at_ms,
                )
            })
            .collect())
    }
}

#[test]
fn host_11_session_write_records() {
    run_table(session::session_write_record_cases());
}

#[test]
fn sess_10_rotation() {
    run_table(session::session_rotation_cases());
}

#[test]
fn sess_12_renewal() {
    run_table(session::session_renewal_cases());
}

#[test]
fn aaud_36_renewal_record() {
    run_table(session::session_renewal_record_cases());
}

#[test]
fn sess_12_renewal_notice() {
    run_table(session::session_renewal_notice_cases());
}

#[test]
fn oprv_26_renewal_count() {
    run_table(session::session_renewal_count_cases());
}

#[test]
fn sess_12_renewal_tokens() {
    run_table(session_renewal_token_cases());
}

#[test]
fn sess_30_revoked_session_tokens() {
    run_table(session_revoked_token_cases());
}

// TASK-594: 交換で始まる系列は回転でき、再利用と再提示で全部失効する。
#[test]
fn audb_18_lineage_started_by_the_exchange() {
    run_table(code_lineage_cases());
}

// TASK-389: 交換したクライアントがセッションの失効の通知の宛先に残る（SESS-31・RVPG-1）。
#[test]
fn sess_31_exchange_notice_recipients() {
    run_table(exchange_notice_cases());
}

#[test]
fn life_29_rotate_needs_standard_scope() {
    run_table(session_scope_cases());
}

#[test]
fn sess_13_session_times() {
    run_table(session::session_times_cases());
}

#[test]
fn sess_19_session_idle() {
    run_table(session::session_idle_cases());
}

/// 期限まで `Pending` を返す待ち。スレッドを止めないので、もう一方のタブも進む（ランタイムを持たない）。
struct YieldDelay;

impl session::TabDelay for YieldDelay {
    fn wait(&self, delay: Duration) -> impl Future<Output = ()> + Send {
        let deadline = Instant::now() + delay;
        poll_fn(move |cx| {
            if Instant::now() >= deadline {
                return Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }
}

/// 全試行で、指定した遅れの組を照合し、片方が成功・片方が拒否されたことを確かめる。
/// 実際に待ったかは db-tests の枠の側（`send_tab` の `applied`）が見る。
fn assert_one_renewed_per_trial(races: &[session::TabRace]) {
    use session::TabOutcome::{Failed, Rejected, Renewed};
    assert_eq!(races.len(), 20);
    for race in races {
        let jitter = session::TabJitter::for_trial(race.trial());
        let mut outcomes = [0; 3];
        for attempt in race.attempts() {
            assert_eq!(attempt.delay_ms(), jitter.delay_ms(attempt.tab()));
            match attempt.outcome() {
                Renewed => outcomes[0] += 1,
                Rejected => outcomes[1] += 1,
                Failed => outcomes[2] += 1,
            }
        }
        assert_eq!(outcomes, [1, 1, 0], "trial {}", race.trial());
    }
}

// SESS-16: この枠は記録するだけなので、戻り値の区分をここで判定する。
#[test]
fn sess_16_tab_race_all() {
    let store = MemoryStore::new();
    let config = session::TabRaceConfig::new();
    let races = block_on(session::race_tabs_all(&store, &YieldDelay, config)).unwrap();
    assert_one_renewed_per_trial(&races);
}

// SESS-16: 競合の後に有効な値と行が 1 つのまま。
#[test]
fn sess_16_tab_race_keeps_one_value() {
    let store = MemoryStore::new();
    let config = session::TabRaceConfig::new();
    let races = block_on(session::race_tabs_keep_one_value(
        &store,
        &YieldDelay,
        config,
    ))
    .unwrap();
    assert_one_renewed_per_trial(&races);
    assert_eq!(store.lock().unwrap().sessions.len(), 20);
}

// SESS-16: 競合の後の `auth_time` は成功した側の時刻。
#[test]
fn sess_16_tab_race_keeps_confirmed_auth_time() {
    let store = MemoryStore::new();
    let config = session::TabRaceConfig::new();
    let races = block_on(session::race_tabs_keep_confirmed_auth_time(
        &store,
        &YieldDelay,
        config,
    ))
    .unwrap();
    assert_one_renewed_per_trial(&races);
    let state = store.lock().unwrap();
    assert_eq!(state.sessions.len(), 20);
    // 表の読み返しとは別に、行の `auth_time` を直接読む。
    for race in &races {
        let winner = race
            .attempts()
            .iter()
            .find(|a| a.outcome() == session::TabOutcome::Renewed)
            .unwrap();
        let stored: Vec<Option<i64>> = state
            .sessions
            .values()
            .filter(|r| r.principal.as_ref() == Some(race.principal()))
            .map(|r| r.auth_time_ms)
            .collect();
        assert_eq!(stored, [Some(winner.at_ms())]);
    }
}

pub(super) const AT: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;

/// 呼ぶたびに違う値の文字列（秘密値を固定で置かない。`SECR-26`）。
pub(super) fn plain() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = || RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", part(), part())
}

/// ログインして通常のスコープを保存し、提示値の元と `SessionId` を返す。
pub(super) fn login(store: &MemoryStore) -> (String, SessionId) {
    let value = plain();
    let digest = sha256(&SecretString::new(&value));
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![1]).unwrap(),
        PrincipalId::new(vec![1]).unwrap(),
        value_hash_of(digest),
        AT,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        AT,
    )
    .expect("row");
    block_on(store.insert_session(Recorded::new(record, ChangeKind::Issuance))).unwrap();
    let id = session_id_of(digest).unwrap();
    let scope = SessionScopeAssignment::standard(id.clone(), AT);
    block_on(store.assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))).unwrap();
    (value, id)
}

pub(super) fn presented(value: &str) -> PresentedSession {
    PresentedSession::new(SecretString::new(value)).unwrap()
}

pub(super) fn renewal(new: &str, at_ms: i64) -> SessionRenewal {
    let digest = sha256(&SecretString::new(new));
    SessionRenewal::new(value_hash_of(digest), at_ms)
}

/// 毎回違う refresh の発行物。
fn token_set() -> IssuedTokenSet {
    IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new(plain().into_bytes()).expect("refresh jti"),
            SecretString::new(plain()),
            EXPIRES,
        )
        .expect("refresh"),
        AccessTokenJti::new(vec![2; 32]).unwrap(),
        EXPIRES,
    )
}

/// 認可コードを 1 件発行して交換し、読み返し用に同じ値を返す。
fn exchange(store: &MemoryStore, session: &SessionId) -> AuthCodeValue {
    let grant = test_grant(AuthCodeGrantId::new(vec![1; 32]).unwrap(), 1).unwrap();
    let binding = binding_for(&grant);
    let value = plain();
    let code = AuthCodeValue::new(SecretString::new(&value)).unwrap();
    let new = NewAuthCode::new(code, grant, session.clone(), EXPIRES);
    block_on(store.issue_auth_code(&new)).unwrap();
    let issued = token_set();
    block_on(store.exchange_auth_code(new.value(), &binding, AT, recorded_issued(&issued)))
        .unwrap();
    AuthCodeValue::new(SecretString::new(&value)).unwrap()
}

// AUDB-18: コードの再提示は系列の jti の記録と通知を 1 件ずつ書き、繰り返しても重ねない（参照実装だけの確認。系列ごとに 1 件は `D-2026-12-31-3` の (3)(s)）。
#[test]
fn audb_18_code_replay_records_and_notifies_once() {
    let store = MemoryStore::new();
    let (_, id) = login(&store);
    let code = exchange(&store, &id);
    let grant = test_grant(AuthCodeGrantId::new(vec![1; 32]).unwrap(), 1).unwrap();
    let binding = binding_for(&grant);
    assert_eq!(store.lock().unwrap().notices.len(), 0);
    for replay in 1..=2 {
        let issued = token_set();
        let r = block_on(store.exchange_auth_code(
            &code,
            &binding,
            AT + replay,
            recorded_issued(&issued),
        ));
        assert_eq!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
        let state = store.lock().unwrap();
        let jti_records = state
            .changes
            .iter()
            .filter(|c| matches!(c.target, Target::RefreshJti(_)))
            .filter(|c| c.kind == ChangeKind::Revocation)
            .count();
        assert_eq!(
            (jti_records, state.notices.len()),
            (1, 1),
            "replay {replay}"
        );
    }
}

// SESS-12: 入れ替えの後の失効は、入れ替え前に交換した発行物・系列・通知の宛先に届く。
#[test]
fn sess_12_revocation_after_renewal_reaches_issued_tokens_lineage_and_notice() {
    let store = MemoryStore::new();
    let (old, id) = login(&store);
    let code = exchange(&store, &id);
    let first = NewRefresh::new(
        RefreshJti::new(plain().into_bytes()).unwrap(),
        SecretString::new(plain()),
        EXPIRES,
    )
    .unwrap();
    let owner = LineageOwner::Session(sha256_session(&id));
    store
        .atomically(|s| super::refresh::add_lineage(s, owner, lineage_client(), &first))
        .unwrap();

    let new = plain();
    let change = Recorded::new(renewal(&new, AT + 1), ChangeKind::Reauthentication);
    block_on(store.renew_session_value(&presented(&old), change)).unwrap();
    assert_eq!(block_on(store.count_issued(&code)).unwrap().live_refresh, 1);

    let new_id = session_id_of(sha256(&SecretString::new(&new))).unwrap();
    let revocation = SessionRevocation::new(new_id.clone(), AT + 2);
    block_on(store.revoke_session_with_notice(Recorded::new(revocation, ChangeKind::Revocation)))
        .unwrap();

    assert_eq!(block_on(store.count_issued(&code)).unwrap().live_refresh, 0);
    let state = store.lock().unwrap();
    assert!(state.lineages.values().all(|l| l.revoked));
    let key = sha256_session(&new_id);
    // 発行の記録・スコープの記録も新しい鍵に付け替わっている。
    assert!(
        state
            .changes
            .iter()
            .filter(|c| matches!(c.target, Target::Session(_)))
            .all(|c| c.target == Target::Session(key))
    );
    // セッション × クライアントが 1 件と、交換で始まった系列・置いた系列が 1 件ずつ。
    assert_eq!(state.notices.len(), 3);
}

// AUDB-2: 途中の失敗は行・auth_time・記録を変えず、続く通常の操作は成功する。
#[test]
fn audb_2_interrupted_renewal_and_reauthentication_change_nothing() {
    for at in [
        SessionWriteInjection::AfterState,
        SessionWriteInjection::AfterRecord,
    ] {
        let store = MemoryStore::new();
        let (old, id) = login(&store);
        let before = store.lock().unwrap().changes.len();
        let auth_time = || {
            block_on(store.session_authentication(&id, AT + 9))
                .unwrap()
                .and_then(|a| a.auth_time_ms())
        };
        let new = plain();
        let renew = || Recorded::new(renewal(&new, AT + 1), ChangeKind::Reauthentication);
        let reauth = || {
            let change = SessionReauthentication::new(id.clone(), AT + 2);
            Recorded::new(change, ChangeKind::Issuance)
        };
        assert_eq!(
            block_on(store.renew_session_value_interrupted(&presented(&old), renew(), at)),
            Err(StoreError::Unknown)
        );
        assert_eq!(
            block_on(store.record_session_reauthentication_interrupted(reauth(), at)),
            Err(StoreError::Unknown)
        );
        assert_eq!(auth_time(), Some(AT), "{at:?}");
        assert_eq!(store.lock().unwrap().changes.len(), before, "{at:?}");
        assert!(
            block_on(store.authenticate_session(&presented(&new), AT + 9))
                .unwrap()
                .is_none()
        );
        block_on(store.record_session_reauthentication(reauth())).unwrap();
        assert_eq!(auth_time(), Some(AT + 2), "{at:?}");
        block_on(store.renew_session_value(&presented(&old), renew())).unwrap();
    }
}

// HOST-11・HOST-12: 種別の組が合わない要求は `Unknown` で何も変えない。
#[test]
fn host_12_wrong_record_kinds_change_nothing() {
    use ChangeKind::{Issuance, Link, Reauthentication, Revocation};
    let store = MemoryStore::new();
    let (old, _) = login(&store);
    let before = store.lock().unwrap().changes.len();
    let new = plain();
    for (first, rest) in [
        (Issuance, vec![]),
        (Reauthentication, vec![Reauthentication]),
        (Reauthentication, vec![Revocation]),
    ] {
        let change = rest
            .iter()
            .fold(Recorded::new(renewal(&new, AT + 1), first), |c, k| {
                c.with_kind(*k)
            });
        assert_eq!(
            block_on(store.renew_session_value(&presented(&old), change)),
            Err(StoreError::Unknown),
            "renew {first:?} {rest:?}"
        );
    }
    for (first, rest) in [
        (Issuance, vec![]),
        (Revocation, vec![Link]),
        (Issuance, vec![Revocation, Revocation]),
    ] {
        let record = SessionRecord::at_login(
            SessionLineageId::new(vec![2]).unwrap(),
            PrincipalId::new(vec![1]).unwrap(),
            value_hash_of(sha256(&SecretString::new(&new))),
            AT + 1,
            EXPIRES,
            fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
            AT + 1,
        )
        .expect("row");
        let change = rest
            .iter()
            .fold(Recorded::new(record, first), |c, k| c.with_kind(*k));
        assert_eq!(
            block_on(store.rotate_session_with_notice(&presented(&old), change)),
            Err(StoreError::Unknown),
            "rotate {first:?} {rest:?}"
        );
    }
    assert_eq!(store.lock().unwrap().changes.len(), before);
    assert!(
        block_on(store.authenticate_session(&presented(&old), AT + 1))
            .unwrap()
            .is_some()
    );
}

// AUDB-2: 一致する行が無い回転でも、指定した点で失敗して何も残さない。
#[test]
fn rotation_without_live_match_still_fails_at_the_injected_point() {
    for at in [
        SessionRotateInjection::AfterRevoke,
        SessionRotateInjection::AfterNotice,
        SessionRotateInjection::AfterSave,
    ] {
        let store = MemoryStore::new();
        let new = plain();
        let record = SessionRecord::at_login(
            SessionLineageId::new(vec![2]).unwrap(),
            PrincipalId::new(vec![1]).unwrap(),
            value_hash_of(sha256(&SecretString::new(&new))),
            AT,
            EXPIRES,
            fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
            AT,
        )
        .expect("row");
        let change = Recorded::new(record, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        let unknown = presented(&plain());
        assert_eq!(
            block_on(store.rotate_session_with_notice_interrupted(&unknown, change, at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert!(store.lock().unwrap().sessions.is_empty(), "{at:?}");
    }
}

#[test]
fn oprv_53_exchange_client_binding() {
    run_table(client_binding_exchange_cases());
}

#[test]
fn sess_19_exchange_idle() {
    run_table(session_idle_exchange_cases());
}

/// 試験の系列の発行先。
fn lineage_client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"host-client".to_vec()).unwrap()
}
