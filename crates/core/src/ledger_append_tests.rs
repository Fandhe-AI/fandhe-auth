//! 台帳へ書く入口の試験（`AUDB-68`・`AUDB-30`・`ORST-9`・`ORST-12`）。
//!
//! 〔モック〕の台帳と保存先で見るだけで、`AUDB-68`・`ORST-12` を確定にしない（`ACPT-7`・`CG-2`）。
//! 人のレビュー（`TASK-83`）の代わりにならない。

use crate::auth_config::AuthConfig;
use crate::db_contract::{
    ActingSessionCondition, AgentRegistrationRevocation, AuthenticatedSession, ChangeRecord,
    CredentialName, LeasedOutboxNotice, LedgerApplyError, LedgerEntryKind, LedgerHead, LedgerId,
    LedgerIdRegistration, LedgerOperatorId, LedgerPage, LedgerReceipt, LedgerSeq, LedgerSeqMatch,
    LedgerTip, OutboxEntryId, OutboxSenderId, PresentedSession, PrincipalHandle, PrincipalId,
    PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation, RecoveryCodeId,
    RecoveryStart, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRevocation, SessionScopeAssignment,
    SessionTouchInterval, SessionTouchOutcome, SigningKeyId,
};
use crate::db_contract::{
    ChangeKind, CredentialId, CredentialRevocation, CredentialStore, LedgerActor, LedgerChange,
    LedgerEntryError, LedgerRecord, LedgerWriterId, NewCredential, NewLedgerEntry, NewRecoveryCode,
    Recorded, RecoveryCompletion, RecoveryFlowStore, Rejection, RevocationStore, SessionScope,
    SessionStore, StoreError, StoredCredential, TombstoneLedger,
};
use crate::db_contract::{
    LedgerApplicationStore, LedgerGapSettlement, LedgerReapplyBatch, LedgerReapplyReport,
};
use crate::external_login::ConnectionId;
use crate::ledger_append::*;
use fandhe_auth_secret::SecretString;
use std::cell::Cell;
use std::convert::Infallible;
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

#[cfg(test)]
mod ledger_first_tests;

#[cfg(test)]
mod ledger_identity_tests;

#[cfg(test)]
mod ledger_ahead_tests;

#[cfg(test)]
mod ledger_pending_tests;

#[cfg(test)]
mod principal_deletion_tests;

#[cfg(test)]
mod world_writes_tests;

const MAX_ATTEMPTS: u32 = 3;

/// 模擬の台帳の ID。
pub(crate) const TEST_LEDGER: LedgerId = LedgerId::new([7; 16]);

/// [`TEST_LEDGER`] を登録済みの、模擬の適用先の DB。
pub(crate) static REGISTERED: Marks = Marks {
    failure: None,
    refusal: None,
    registered: None,
    applied: Mutex::new(Vec::new()),
    lookups: Mutex::new(0),
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 追記の呼び出しと残った記録を数える台帳。`failure` があれば何も残さず返す。
#[derive(Default)]
pub(crate) struct CountingLedger {
    failure: Option<StoreError>,
    /// `failure` を返し始める呼び出しの番号。0 は最初から。
    failure_from: u32,
    /// 先頭の読みが返す ID か失敗。`None` は [`TEST_LEDGER`]。
    head: Option<Result<LedgerId, StoreError>>,
    /// 追記の戻りの ID（呼び出しの順。尽きたら [`TEST_LEDGER`]）。
    receipts: Vec<LedgerId>,
    heads: Mutex<u32>,
    calls: Mutex<u32>,
    entries: Mutex<Vec<NewLedgerEntry>>,
}

impl CountingLedger {
    pub(crate) fn failing(failure: StoreError) -> Self {
        Self {
            failure: Some(failure),
            ..Self::default()
        }
    }

    pub(crate) fn calls(&self) -> u32 {
        *self.calls.lock().unwrap()
    }

    pub(crate) fn entries(&self) -> Vec<NewLedgerEntry> {
        self.entries.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl TombstoneLedger for CountingLedger {
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        let call = {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            *calls
        };
        ready(match self.failure.filter(|_| call >= self.failure_from) {
            Some(e) => Err(e),
            None => {
                let mut entries = self.entries.lock().unwrap();
                entries.push(entry.clone());
                let seq = LedgerSeq::new(entries.len() as i64).unwrap();
                let id = self.receipts.get(call as usize - 1).copied();
                Ok(LedgerReceipt::new(id.unwrap_or(TEST_LEDGER), seq))
            }
        })
    }

    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
        *self.heads.lock().unwrap() += 1;
        let id = self.head.unwrap_or(Ok(TEST_LEDGER));
        ready(id.map(|id| LedgerHead::new(id, None)))
    }

    fn read_ledger_records_after(
        &self,
        _: Option<LedgerSeq>,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

/// 変更 1 件を共通の書き手で追記し、番号を返す。DB の更新はしない。
async fn append_ledger_change<L: TombstoneLedger>(
    ledger: &L,
    change: LedgerChange,
    actor: Option<LedgerActor>,
    at_ms: i64,
    writer: LedgerWriterId,
) -> Result<LedgerSeq, StoreError> {
    let write = LedgerWrite {
        ledger,
        application: &REGISTERED,
        at_ms,
        writer,
    };
    let judge = ready(Ok::<_, StoreError>(vec![change]));
    write_ledger_first(write, actor, judge, |records| {
        ready(
            records
                .first()
                .map(LedgerRecord::seq)
                .ok_or(StoreError::Unknown),
        )
    })
    .await
    .map_err(|e| match e {
        LedgerWriteError::Refused(e)
        | LedgerWriteError::Ledger(e)
        | LedgerWriteError::Update(e) => e,
    })
}

/// 台帳先行（`ORST-9`）の模擬。`Retryable` だけを上限まで繰り返し、追記が `Ok` のときだけ DB を更新する。
///
/// 戻り値は最後の結果と試行回数。
fn ledger_first(
    ledger: &CountingLedger,
    change: &LedgerChange,
    actor: Option<&LedgerActor>,
    db_updates: &Cell<u32>,
) -> (Result<LedgerSeq, StoreError>, u32) {
    let mut attempts = 0;
    loop {
        attempts += 1;
        let result = block_on(append_ledger_change(
            ledger,
            change.clone(),
            actor.cloned(),
            5,
            writer(),
        ));
        if result == Err(StoreError::Retryable) && attempts < MAX_ATTEMPTS {
            continue;
        }
        if result.is_ok() {
            db_updates.set(db_updates.get() + 1);
        }
        return (result, attempts);
    }
}

fn writer() -> LedgerWriterId {
    LedgerWriterId::new([9; 16])
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![1]).unwrap()
}

fn operator() -> LedgerActor {
    LedgerActor::Operator(LedgerOperatorId::new(vec![2]).unwrap())
}

/// 今作れる全ての変更（残りの種類は構築子が無い。TODO(#1583)）。
fn changes() -> [LedgerChange; 10] {
    let c = CredentialId::new(vec![3]).unwrap();
    let k = SigningKeyId::new("k1".to_string()).unwrap();
    let n = ConnectionId::new("c1").unwrap();
    type C = LedgerChange;
    [
        C::credential_removal(c.clone()),
        C::recovery_credential_removal(c),
        C::principal_suspension(principal()),
        C::principal_reactivation(principal()),
        C::principal_deletion(principal()),
        C::principal_api_keys_revocation(principal()),
        C::contact_change(principal()),
        C::signing_key_retirement(k),
        C::connection_disable(n.clone()),
        C::connection_reenable(n),
    ]
}

fn assert_refused(actor: Option<LedgerActor>) {
    for change in changes() {
        let ledger = CountingLedger::default();
        let db_updates = Cell::new(0);
        let (result, attempts) = ledger_first(&ledger, &change, actor.as_ref(), &db_updates);
        let kind = change.kind();
        assert_eq!(
            result,
            Err(StoreError::Rejected(Rejection::ActorNotAccepted)),
            "{kind:?}"
        );
        assert_eq!(attempts, 1, "{kind:?}");
        assert_eq!(ledger.calls(), 0, "{kind:?}");
        assert!(ledger.entries().is_empty(), "{kind:?}");
        assert_eq!(db_updates.get(), 0, "{kind:?}");
    }
}

#[test]
fn audb68_automatic_actor_is_refused_before_the_ledger() {
    assert_refused(Some(LedgerActor::AutomaticMark));
    assert_refused(Some(LedgerActor::AutomaticRecord));
}

#[test]
fn audb68_missing_actor_is_refused_before_the_ledger() {
    assert_refused(None);
}

#[test]
fn audb68_human_actor_is_appended_once() {
    for actor in [LedgerActor::Principal(principal()), operator()] {
        for change in changes() {
            let ledger = CountingLedger::default();
            let db_updates = Cell::new(0);
            let (result, attempts) = ledger_first(&ledger, &change, Some(&actor), &db_updates);
            assert_eq!(result, Ok(LedgerSeq::new(1).unwrap()));
            assert_eq!((attempts, ledger.calls(), db_updates.get()), (1, 1, 1));
            let want = NewLedgerEntry::new(change, actor.clone(), 5, writer()).unwrap();
            assert_eq!(ledger.entries(), [want]);
        }
    }
}

#[test]
fn audb70_mark_with_a_human_actor_reaches_neither_ledger_nor_update() {
    let ledger = CountingLedger::default();
    let updates = Cell::new(0);
    let judge = ready(Ok::<_, ()>(vec![LedgerChange::automatic_mark()]));
    let result = block_on(write_ledger_first(
        write(&ledger),
        Some(operator()),
        judge,
        |_| {
            updates.set(updates.get() + 1);
            ready(Ok(()))
        },
    ));
    let refused = StoreError::Rejected(Rejection::ActorNotAccepted);
    assert_eq!(result, Err(LedgerWriteError::Ledger(refused)));
    assert_eq!((ledger.calls(), updates.get()), (0, 0));
}

/// 陽性対照: 再試行のループは働き、尽きたら DB を更新しない。
#[test]
fn audb30_retryable_ledger_failure_is_retried_without_db_update() {
    let ledger = CountingLedger::failing(StoreError::Retryable);
    let db_updates = Cell::new(0);
    let change = LedgerChange::principal_deletion(principal());
    let (result, attempts) = ledger_first(&ledger, &change, Some(&operator()), &db_updates);
    assert_eq!(result, Err(StoreError::Retryable));
    assert_eq!(
        (attempts, ledger.calls(), db_updates.get()),
        (MAX_ATTEMPTS, MAX_ATTEMPTS, 0)
    );
}

#[test]
fn orst9_unknown_ledger_failure_is_returned_as_is() {
    let ledger = CountingLedger::failing(StoreError::Unknown);
    let db_updates = Cell::new(0);
    let change = LedgerChange::principal_deletion(principal());
    let (result, attempts) = ledger_first(&ledger, &change, Some(&operator()), &db_updates);
    assert_eq!(result, Err(StoreError::Unknown));
    assert_eq!((attempts, ledger.calls(), db_updates.get()), (1, 1, 0));
}

const REFUSED: LedgerWriteError<EntranceRefusal> =
    LedgerWriteError::Refused(EntranceRefusal::Denied);

fn cid(n: u8) -> CredentialId {
    CredentialId::new(vec![n]).unwrap()
}

fn holder() -> AuthenticatedSession {
    AuthenticatedSession::new(SessionId::new("tst-id").unwrap(), principal())
}

/// 秘密値の入力を実行時に作る（固定値を置かない。`SECR-23`）。
fn runtime_secret() -> SecretString {
    let value = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), "recovery-code");
    SecretString::new(format!("{value:016x}"))
}

/// 追記が返しうる失敗（`Retryable`・`Unknown`・拒否の全種）。
fn append_failures() -> Vec<StoreError> {
    // 網羅の match: 列挙子が増えるとここでコンパイルが止まる
    let probe = |r: Rejection| match r {
        Rejection::AlreadyRegistered
        | Rejection::AlreadyConsumed
        | Rejection::Expired
        | Rejection::Reused
        | Rejection::CapacityReached
        | Rejection::AlreadyLinked
        | Rejection::LastLoginMethod
        | Rejection::Collision
        | Rejection::ActorNotAccepted
        | Rejection::DifferentLedger
        | Rejection::UnregisteredLedger
        | Rejection::LedgerRecordRequired
        | Rejection::StateMismatch => StoreError::Rejected(r),
    };
    let rejections = [
        Rejection::AlreadyRegistered,
        Rejection::AlreadyConsumed,
        Rejection::Expired,
        Rejection::Reused,
        Rejection::CapacityReached,
        Rejection::AlreadyLinked,
        Rejection::LastLoginMethod,
        Rejection::Collision,
        Rejection::ActorNotAccepted,
        Rejection::DifferentLedger,
        Rejection::UnregisteredLedger,
        Rejection::LedgerRecordRequired,
        Rejection::StateMismatch,
    ];
    let mut failures = vec![StoreError::Retryable, StoreError::Unknown];
    failures.extend(rejections.map(probe));
    failures
}

/// 本人（[`principal`]）の passkey とセッションのスコープを持ち、DB の書き込みを数える保存先。
///
/// 既定の実装がある書き込みも上書きして数える。読み取りは数えない。
struct World {
    passkeys: Vec<u8>,
    /// `None` は期限切れ・失効（`session_authentication` が `None`）。
    session: Option<Option<SessionScope>>,
    read_failure: Option<StoreError>,
    db_result: Result<(), StoreError>,
    /// 最初の読み取りの直後に、同じ本人の別の完了が成立する（passkey が 99 の 1 本になる）。
    race: bool,
    raced: Mutex<bool>,
    /// 書き込みの操作の呼び出し回数（成否を問わない）。
    writes: Mutex<u32>,
    removals: Mutex<Vec<Option<LedgerRecord>>>,
    completions: Mutex<Vec<Option<Vec<LedgerRecord>>>>,
    /// DB の操作が受けた種別（呼び出しごと）。
    kinds: Mutex<Vec<Vec<ChangeKind>>>,
}

impl World {
    fn new(passkeys: &[u8], scope: SessionScope) -> Self {
        Self {
            passkeys: passkeys.to_vec(),
            session: Some(Some(scope)),
            read_failure: None,
            db_result: Ok(()),
            race: false,
            raced: Mutex::new(false),
            writes: Mutex::default(),
            removals: Mutex::default(),
            completions: Mutex::default(),
            kinds: Mutex::default(),
        }
    }

    fn keep_kinds(&self, records: &[ChangeRecord]) {
        let kinds = records.iter().map(ChangeRecord::kind).collect();
        self.kinds.lock().unwrap().push(kinds);
    }

    fn wrote(&self) {
        *self.writes.lock().unwrap() += 1;
    }

    fn db_calls(&self) -> usize {
        *self.writes.lock().unwrap() as usize
    }

    /// 読み取り 1 回。戻り値は、この読み取りの前に別の完了が成立していたか。
    fn read(&self) -> Result<bool, StoreError> {
        let mut raced = self.raced.lock().unwrap();
        let before = *raced;
        *raced = self.race;
        self.read_failure.map_or(Ok(before), Err)
    }
}

#[cfg(test)]
impl CredentialStore for World {
    async fn register_additional_credential(
        &self,
        _: &crate::db_contract::CredentialAddition,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn register_credential(&self, _: &NewCredential) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn list_credentials(
        &self,
        owner: &PrincipalId,
    ) -> Result<Vec<StoredCredential>, StoreError> {
        let ids = if self.read()? {
            vec![99]
        } else {
            self.passkeys.clone()
        };
        let ids = if *owner == principal() {
            ids
        } else {
            Vec::new()
        };
        Ok(ids
            .into_iter()
            .map(|n| StoredCredential::new(cid(n), None, 0))
            .collect())
    }

    async fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }
}

#[cfg(test)]
impl SessionStore for World {
    async fn insert_session(&self, _: Recorded<SessionRecord>) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn rotate_session_with_notice(
        &self,
        _: &PresentedSession,
        _: Recorded<SessionRecord>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn renew_session_value(
        &self,
        _: &PresentedSession,
        _: Recorded<crate::db_contract::SessionRenewal>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn authenticate_session(
        &self,
        _: &PresentedSession,
        _: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn revoke_session(&self, _: Recorded<SessionRevocation>) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        if self.read()? {
            return Ok(None);
        }
        Ok(self
            .session
            .map(|scope| SessionAuthentication::new(Some(1), scope)))
    }

    async fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        Err(StoreError::Unknown)
    }
}

#[cfg(test)]
impl RevocationStore for World {
    async fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn complete_outbox_notice(&self, _: &OutboxEntryId, _: i64) -> Result<bool, StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn revoke_own_session_with_notice(
        &self,
        _: Recorded<crate::db_contract::OwnSessionRevocation>,
    ) -> Result<crate::db_contract::OwnSessionRevoked, StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> Result<(), StoreError> {
        self.wrote();
        let (change, records) = revocation.into_parts();
        self.keep_kinds(&records);
        assert_eq!(change.principal(), &principal());
        let kept = change.keep_session().expect("kept session");
        assert!(
            kept.expose() == holder().session().expose(),
            "current session"
        );
        self.removals
            .lock()
            .unwrap()
            .push(change.ledger_entry().cloned());
        self.db_result
    }

    async fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }
}

#[cfg(test)]
impl RecoveryFlowStore for World {
    async fn start_recovery(&self, _: Recorded<RecoveryStart>) -> Result<(), StoreError> {
        self.wrote();
        Err(StoreError::Unknown)
    }

    async fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> Result<(), StoreError> {
        self.wrote();
        let (change, records) = completion.into_parts();
        self.keep_kinds(&records);
        self.completions
            .lock()
            .unwrap()
            .push(change.ledger_records().map(<[_]>::to_vec));
        self.db_result
    }
}

fn write<L>(ledger: &L) -> LedgerWrite<'_, L, Marks> {
    LedgerWrite {
        ledger,
        application: &REGISTERED,
        at_ms: 5,
        writer: writer(),
    }
}

fn remove(
    ledger: &CountingLedger,
    world: &World,
    id: u8,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    block_on(remove_credential_ledger_first(
        write(ledger),
        world,
        world,
        world,
        ActingSessionCondition::new(holder(), 5),
        cid(id),
    ))
}

fn recover_with(
    ledger: &CountingLedger,
    world: &World,
    credential: NewCredential,
    codes: usize,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    let codes = (0..codes)
        .map(|i| {
            let id = RecoveryCodeId::new(vec![i as u8]).unwrap();
            NewRecoveryCode::new(id, SecretString::new("tst-code")).unwrap()
        })
        .collect();
    block_on(complete_recovery_ledger_first(
        write(ledger),
        world,
        world,
        world,
        &holder(),
        credential,
        codes,
    ))
}

fn recover(
    ledger: &CountingLedger,
    world: &World,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    recover_with(ledger, world, NewCredential::new(principal(), cid(50)), 2)
}

/// 追記が 1 回失敗した書き込みで、DB の操作が 0 件か。本番の試験と陰性対照で共有する。
fn left_db_untouched(ledger: &CountingLedger, world: &World) -> bool {
    (ledger.calls(), world.db_calls()) == (1, 0)
}

/// 複数件の変更を 1 回出した戻り値・追記の呼び出し回数・DB の更新の回数。
type BatchOutcome = (Result<(), LedgerWriteError<()>>, u32, u32);

/// 後ろが拒否の変更で、何も追記せず更新もしていないか。本番の試験と陰性対照で共有する。
fn appended_none(outcome: &BatchOutcome) -> bool {
    let refused = StoreError::Rejected(Rejection::ActorNotAccepted);
    *outcome == (Err(LedgerWriteError::Ledger(refused)), 0, 0)
}

#[test]
fn orst9_removal_appends_then_updates_with_the_record() {
    let ledger = CountingLedger::default();
    let world = World::new(&[3, 4], SessionScope::Standard);
    assert_eq!(remove(&ledger, &world, 3), Ok(()));
    let entries = ledger.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].kind(), LedgerEntryKind::CredentialRemoval);
    assert_eq!(entries[0].actor(), &LedgerActor::Principal(principal()));
    let removals = world.removals.lock().unwrap();
    let record = removals[0].as_ref().unwrap();
    assert_eq!(record.seq().get(), 1);
    assert_eq!(record.target(), entries[0].target());
    assert_eq!(*world.kinds.lock().unwrap(), [[ChangeKind::Revocation]]);
    assert_eq!(world.db_calls(), 1);
}

#[test]
fn orst9_ledger_failure_leaves_the_db_untouched() {
    for failure in append_failures() {
        let ledger = CountingLedger::failing(failure);
        let world = World::new(&[3], SessionScope::Standard);
        assert_eq!(
            remove(&ledger, &world, 3),
            Err(LedgerWriteError::Ledger(failure))
        );
        assert!(left_db_untouched(&ledger, &world), "removal {failure:?}");

        let ledger = CountingLedger::failing(failure);
        let world = World::new(&[3], SessionScope::RecoveryPasskeyRegistration);
        assert_eq!(
            recover(&ledger, &world),
            Err(LedgerWriteError::Ledger(failure))
        );
        assert!(left_db_untouched(&ledger, &world), "recovery {failure:?}");
    }
}

#[test]
fn thrt25_credential_refusals_are_identical_and_refusals_write_nothing() {
    let standard = || World::new(&[3], SessionScope::Standard);
    let invalid = LedgerWriteError::Refused(EntranceRefusal::SessionInvalid);
    // 他人の passkey も未知の ID も、本人の一覧に無い。使えないセッションは credential を読む前に拒否する。
    let cases = [
        (standard(), 8, REFUSED),
        (World::new(&[], SessionScope::Standard), 3, REFUSED),
        (
            World::new(&[3], SessionScope::RecoveryPasskeyRegistration),
            3,
            invalid,
        ),
        (
            World {
                session: Some(None),
                ..standard()
            },
            3,
            invalid,
        ),
        (
            World {
                session: None,
                ..standard()
            },
            3,
            invalid,
        ),
    ];
    for (world, id, want) in cases {
        let ledger = CountingLedger::default();
        assert_eq!(remove(&ledger, &world, id), Err(want));
        assert_eq!((ledger.calls(), world.db_calls()), (0, 0));
    }
}

#[test]
fn audb28_read_failure_writes_nothing() {
    for (scope, is_recovery) in [
        (SessionScope::Standard, false),
        (SessionScope::RecoveryPasskeyRegistration, true),
    ] {
        let ledger = CountingLedger::default();
        let world = World {
            read_failure: Some(StoreError::Unknown),
            ..World::new(&[3], scope)
        };
        let result = if is_recovery {
            recover(&ledger, &world)
        } else {
            remove(&ledger, &world, 3)
        };
        let read = EntranceRefusal::Read(StoreError::Unknown);
        assert_eq!(result, Err(LedgerWriteError::Refused(read)));
        assert_eq!((ledger.calls(), world.db_calls()), (0, 0));
    }
}

#[test]
fn orst16_recovery_records_every_old_passkey() {
    let ledger = CountingLedger::default();
    let world = World::new(&[3, 4, 5], SessionScope::RecoveryPasskeyRegistration);
    assert_eq!(recover(&ledger, &world), Ok(()));
    let entries = ledger.entries();
    assert_eq!(entries.len(), 3);
    assert!(
        entries
            .iter()
            .all(|e| e.kind() == LedgerEntryKind::RecoveryCredentialRemoval)
    );
    let completions = world.completions.lock().unwrap();
    let records = completions[0].as_ref().unwrap();
    let seqs: Vec<i64> = records.iter().map(|r| r.seq().get()).collect();
    assert_eq!(seqs, [1, 2, 3]);
    // `HOST-11`: 新しいコードと passkey の発行も記録する。
    let want = [ChangeKind::Revocation, ChangeKind::Issuance];
    assert_eq!(*world.kinds.lock().unwrap(), [want]);
    assert_eq!(world.db_calls(), 1);
}

#[test]
fn orst16_recovery_without_old_passkeys_completes_with_an_empty_list() {
    let ledger = CountingLedger::default();
    let world = World::new(&[], SessionScope::RecoveryPasskeyRegistration);
    assert_eq!(recover(&ledger, &world), Ok(()));
    assert_eq!(ledger.calls(), 0);
    assert_eq!(*world.completions.lock().unwrap(), [Some(Vec::new())]);
    assert_eq!(world.db_calls(), 1);
}

#[test]
fn orst9_partial_recovery_append_failure_leaves_the_db_untouched() {
    let ledger = CountingLedger {
        failure: Some(StoreError::Unknown),
        failure_from: 2,
        ..CountingLedger::default()
    };
    let world = World::new(&[3, 4, 5], SessionScope::RecoveryPasskeyRegistration);
    assert_eq!(
        recover(&ledger, &world),
        Err(LedgerWriteError::Ledger(StoreError::Unknown))
    );
    assert_eq!((ledger.calls(), ledger.entries().len()), (2, 1));
    assert_eq!(world.db_calls(), 0);
}

#[test]
fn thrt25_recovery_refusals_write_nothing() {
    let recovery = || World::new(&[3], SessionScope::RecoveryPasskeyRegistration);
    let other = PrincipalId::new(vec![77]).unwrap();
    let new = || NewCredential::new(principal(), cid(50));
    let cases = [
        (recovery(), NewCredential::new(other, cid(50)), 2),
        (recovery(), NewCredential::new(principal(), cid(3)), 2),
        (recovery(), new(), 0),
        (World::new(&[3], SessionScope::Standard), new(), 2),
        (
            World {
                session: None,
                ..recovery()
            },
            new(),
            2,
        ),
    ];
    for (world, credential, codes) in cases {
        let ledger = CountingLedger::default();
        assert_eq!(
            recover_with(&ledger, &world, credential, codes),
            Err(REFUSED)
        );
        assert_eq!((ledger.calls(), world.db_calls()), (0, 0));
    }
}

/// 一覧の直後に別の完了が成立しても、その新しい passkey は台帳に書かれない。
#[test]
fn audb68_recovery_reads_passkeys_before_checking_the_session() {
    let raced = || World {
        race: true,
        ..World::new(&[3], SessionScope::RecoveryPasskeyRegistration)
    };
    let ledger = CountingLedger::default();
    let world = raced();
    assert_eq!(recover(&ledger, &world), Err(REFUSED));
    assert_eq!((ledger.calls(), world.db_calls()), (0, 0));

    // 陽性対照: 順を入れ替えた判定は、新しい passkey（99）を台帳に書く。
    let ledger = CountingLedger::default();
    let world = raced();
    let holder = holder();
    let swapped = async {
        let scope = SessionScope::RecoveryPasskeyRegistration;
        if !in_scope(&world, &holder, 5, scope).await? {
            return Err(EntranceRefusal::Denied);
        }
        let listed = passkeys_of(&world, &holder).await?;
        Ok::<_, EntranceRefusal>(
            listed
                .iter()
                .map(|c| LedgerChange::recovery_credential_removal(c.credential_id().clone()))
                .collect(),
        )
    };
    let actor = Some(LedgerActor::Principal(principal()));
    let result = block_on(write_ledger_first(write(&ledger), actor, swapped, |_| {
        ready(Ok(()))
    }));
    assert_eq!(result, Ok(()));
    let want = LedgerChange::recovery_credential_removal(cid(99));
    assert_eq!(ledger.entries()[0].target(), want.target());
}

/// 台帳に書いた後の DB の失敗は失敗として返し、記録は残り、繰り返さない（`AUDB-68` の (c)）。
#[test]
fn audb68_db_failure_after_append_keeps_the_record() {
    let ledger = CountingLedger::default();
    let world = World {
        db_result: Err(StoreError::Unknown),
        ..World::new(&[3], SessionScope::Standard)
    };
    assert_eq!(
        remove(&ledger, &world, 3),
        Err(LedgerWriteError::Update(StoreError::Unknown))
    );
    assert_eq!((ledger.entries().len(), world.db_calls()), (1, 1));
}

#[test]
fn audb68_principal_state_changes_use_the_same_order() {
    let changes = [
        LedgerChange::principal_suspension(principal()),
        LedgerChange::principal_reactivation(principal()),
        LedgerChange::principal_deletion(principal()),
    ];
    for change in changes {
        let ledger = CountingLedger::default();
        let judge = ready(Ok::<_, ()>(vec![change.clone()]));
        let result = block_on(write_ledger_first(
            write(&ledger),
            Some(operator()),
            judge,
            |records| {
                assert_eq!(ledger.entries().len(), 1);
                ready(Ok(records[0].kind()))
            },
        ));
        assert_eq!(result, Ok(change.kind()));
    }
}

#[test]
fn audb68_refused_actor_never_reaches_the_update() {
    for actor in [
        None,
        Some(LedgerActor::AutomaticMark),
        Some(LedgerActor::AutomaticRecord),
    ] {
        for change in changes() {
            let ledger = CountingLedger::default();
            let updates = Cell::new(0);
            let judge = ready(Ok::<_, ()>(vec![change]));
            let result = block_on(write_ledger_first(
                write(&ledger),
                actor.clone(),
                judge,
                |_| {
                    updates.set(updates.get() + 1);
                    ready(Ok(()))
                },
            ));
            let refused = StoreError::Rejected(Rejection::ActorNotAccepted);
            assert_eq!(result, Err(LedgerWriteError::Ledger(refused)));
            assert_eq!((ledger.calls(), updates.get()), (0, 0));
        }
    }
}

/// 後ろの 1 件だけが拒否になる複数件の変更は、前の 1 件も追記しない（`AUDB-68` の (e)）。
#[test]
fn audb68_one_refused_change_appends_none_of_the_batch() {
    let ledger = CountingLedger::default();
    let updates = Cell::new(0);
    let changes = vec![
        LedgerChange::automatic_mark(),
        LedgerChange::principal_suspension(principal()),
    ];
    let judge = ready(Ok::<_, ()>(changes));
    let actor = Some(LedgerActor::AutomaticMark);
    let result = block_on(write_ledger_first(write(&ledger), actor, judge, |_| {
        updates.set(updates.get() + 1);
        ready(Ok(()))
    }));
    let outcome = (result, ledger.calls(), updates.get());
    assert!(appended_none(&outcome), "{outcome:?}");
}

/// 列挙子が増えたら、この `match` がコンパイルで止まる。
#[test]
fn audb30_every_entry_error_is_refused_as_actor() {
    for error in [
        LedgerEntryError::HumanActorRequired,
        LedgerEntryError::AutomaticMarkRequired,
    ] {
        match &error {
            LedgerEntryError::HumanActorRequired | LedgerEntryError::AutomaticMarkRequired => {}
        }
        assert_eq!(
            refused(error),
            StoreError::Rejected(Rejection::ActorNotAccepted)
        );
    }
}

/// 登録した台帳の ID を返し、印の適用の呼び出しを記録する保存先。`refusal` か `failure` があれば返す。
#[derive(Default)]
pub(crate) struct Marks {
    failure: Option<StoreError>,
    refusal: Option<LedgerApplyError>,
    /// 登録した ID の読みの結果。`None` は [`TEST_LEDGER`] を登録済み。
    registered: Option<Result<Option<LedgerId>, StoreError>>,
    applied: Mutex<Vec<LedgerRecord>>,
    lookups: Mutex<u32>,
}

impl LedgerApplicationStore for Marks {
    fn register_ledger_id(
        &self,
        _: LedgerId,
    ) -> impl Future<Output = Result<LedgerIdRegistration, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
    fn registered_ledger_id(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerId>, StoreError>> + Send {
        *self.lookups.lock().unwrap() += 1;
        ready(self.registered.unwrap_or(Ok(Some(TEST_LEDGER))))
    }
    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn reapply_ledger_records(
        &self,
        _: &LedgerReapplyBatch,
    ) -> impl Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send {
        ready(Err(LedgerApplyError::Store(StoreError::Unknown)))
    }

    fn apply_ledger_mark(
        &self,
        mark: &LedgerRecord,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        self.applied.lock().unwrap().push(mark.clone());
        let failure = self.failure.map(LedgerApplyError::Store);
        ready(self.refusal.or(failure).map_or(Ok(()), Err))
    }

    fn settle_ledger_gaps(
        &self,
        _: &LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        ready(Err(LedgerApplyError::Store(StoreError::Unknown)))
    }

    fn confirmed_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn advance_confirmed_ledger_seq(
        &self,
        _: LedgerTip,
    ) -> impl Future<Output = Result<LedgerSeqMatch, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

fn mark_at<A: LedgerApplicationStore>(
    ledger: &CountingLedger,
    application: &A,
    at_ms: i64,
) -> Result<LedgerSeq, LedgerWriteError<Infallible>> {
    let write = LedgerWrite {
        ledger,
        application,
        at_ms,
        writer: writer(),
    };
    block_on(append_automatic_mark(write))
}

// 周期を回すのは組込み先。ここで確かめるのは 1 回の呼び出しが印 1 件と番号 1 つになることだけで、
// 周期の間隔は試験側が渡す時刻であり、入口は設定値を読まない（値の確認は getter の分）。
#[test]
fn audb70_each_period_appends_one_mark_and_consumes_one_number() {
    let shortened = AuthConfig::new().with_ledger_mark_interval(Duration::from_secs(30));
    for (config, period_ms) in [(AuthConfig::new(), 60_000), (shortened, 30_000)] {
        let interval = i64::try_from(config.ledger_mark_interval().as_millis()).unwrap();
        assert_eq!(interval, period_ms);
        let (ledger, marks) = (CountingLedger::default(), Marks::default());
        for n in 0..5 {
            let seq = mark_at(&ledger, &marks, n * interval).expect("mark");
            assert_eq!(seq.get(), n + 1);
        }
        let applied = marks.applied.lock().unwrap().clone();
        assert_eq!((applied.len(), ledger.entries().len()), (5, 5));
        for (record, n) in applied.iter().zip(0i64..) {
            assert_eq!(record.seq().get(), n + 1);
            assert_eq!(record.at_ms(), n * period_ms);
            assert_eq!(record.kind(), LedgerEntryKind::Mark);
            assert_eq!(record.actor(), Some(&LedgerActor::AutomaticMark));
            assert_eq!(*record.target(), crate::db_contract::LedgerTarget::NoTarget);
        }
    }
}

#[test]
fn audb70_ledger_failure_of_a_mark_leaves_the_db_untouched() {
    let ledger = CountingLedger::failing(StoreError::Unknown);
    let marks = Marks::default();
    assert_eq!(
        mark_at(&ledger, &marks, 1),
        Err(LedgerWriteError::Ledger(StoreError::Unknown))
    );
    assert!(marks.applied.lock().unwrap().is_empty());
}

#[test]
fn audb70_db_failure_of_a_mark_is_returned_without_retry() {
    let ledger = CountingLedger::default();
    let marks = Marks {
        failure: Some(StoreError::Retryable),
        ..Marks::default()
    };
    assert_eq!(
        mark_at(&ledger, &marks, 1),
        Err(LedgerWriteError::Update(StoreError::Retryable))
    );
    assert_eq!(ledger.calls(), 1);
    assert_eq!(marks.applied.lock().unwrap().len(), 1);
}
