//! passkey の削除の入口の試験（`SESS-38`・`SESS-45`・`PKEY-26`）。本番の入口だけを通す。
//! 保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。時刻と窓は試験の値で、要件の値ではない。
//! 値は実行時に作り、失敗の表示には分類名と件数だけを出す（`SECR-23`）。

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::{PasskeyDeleteError, PasskeyDeleteRequest, delete_passkey_with_session, failed};
use crate::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationRevocation, AuthenticatedSession,
    ChangeKind, CredentialId, CredentialName, CredentialRevocation, CredentialStore,
    LeasedOutboxNotice, LedgerActor, LedgerChange, LedgerEntryKind, LedgerRecord, LedgerSeq,
    LedgerWriterId, NewCredential, NewLedgerEntry, OutboxEntryId, OutboxSenderId, PrincipalHandle,
    PrincipalId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded, Rejection,
    RevocationStore, SessionRevocation, SessionScope, SessionStore, StoreError, StoredCredential,
    TombstoneLedger,
};
use crate::ledger_append::{
    EntranceRefusal, LedgerWrite, LedgerWriteError, remove_credential_ledger_first,
};
use crate::ledger_append_tests::{CountingLedger, REGISTERED};
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{FakeSessions, presented as fake_presented};
use crate::session_value::completion_tests::{
    EXPIRY, Model, attempt_reauthentication, authenticated_at, begin_recovery, block_on,
    foreign_value, grant_standard, person, presented,
};
use crate::session_value::rejection_tests::finish;

#[cfg(test)]
mod atomicity_tests;

/// ログインの完了の時刻（`finish` が使う時刻と同じで、鮮度の起点）。
const AUTH_AT: i64 = 100;
const WINDOW_MS: i64 = 1_000;
const WINDOW: Option<Duration> = Some(Duration::from_millis(1_000));
/// 窓の内の最後の時刻。
const FRESH: i64 = AUTH_AT + WINDOW_MS - 1;

/// 対象・同じ本人のもう 1 本・他の本人の 1 本。
const TARGET: (u8, u8) = (1, 1);
const SPARE: (u8, u8) = (1, 2);
const STRANGER: (u8, u8) = (2, 3);
const UNKNOWN_ID: u8 = 9;

fn credential_id(n: u8) -> CredentialId {
    CredentialId::new(vec![n; 8]).expect("credential id")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Credential {
    principal: u8,
    id: u8,
    revoked: bool,
}

/// 模擬が受けた呼び出しの分類。識別子そのものは出さない。
struct Call {
    principal: Option<u8>,
    id: Option<u8>,
    keeps_session: bool,
    at_ms: i64,
    kinds: Vec<ChangeKind>,
    record: Option<LedgerRecord>,
}

/// 1 操作の契約を守らない形。`LostReply` は両方を反映して応答だけを失う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Split {
    CredentialFirst,
    SessionsFirst,
    LostReply,
}

/// credential の行と呼び出し、台帳を持つ模擬。
struct Credentials<'a> {
    model: &'a Model,
    rows: Mutex<Vec<Credential>>,
    calls: Mutex<Vec<Call>>,
    other_operations: Mutex<usize>,
    fails_with: Option<StoreError>,
    ledger: CountingLedger,
    split: Option<Split>,
    /// 関門が別の模擬を見る試験だけで使う。この模擬はセッションの行を持たず、条件を判定できない。
    sessions_elsewhere: bool,
    /// 次の失効の直前に先に成立する、並行の失効。
    rival: Mutex<Option<CredentialRevocation>>,
    /// 最後に成立した失効の台帳の番号（適用済みの番号の模擬）。
    applied: Mutex<Option<LedgerSeq>>,
}

impl<'a> Credentials<'a> {
    fn new(model: &'a Model) -> Self {
        let rows = [TARGET, SPARE, STRANGER].map(|(principal, id)| Credential {
            principal,
            id,
            revoked: false,
        });
        Self {
            model,
            rows: Mutex::new(rows.to_vec()),
            calls: Mutex::default(),
            other_operations: Mutex::default(),
            fails_with: None,
            ledger: CountingLedger::default(),
            split: None,
            sessions_elsewhere: false,
            rival: Mutex::default(),
            applied: Mutex::default(),
        }
    }

    fn rows(&self) -> Vec<Credential> {
        self.rows.lock().unwrap().clone()
    }

    fn active_ids(&self) -> Vec<u8> {
        let rows = self.rows();
        rows.iter().filter(|c| !c.revoked).map(|c| c.id).collect()
    }

    fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    fn other_count(&self) -> usize {
        *self.other_operations.lock().unwrap()
    }

    fn apply(&self, r: &CredentialRevocation) -> Result<(), StoreError> {
        if let Some(e) = self.fails_with {
            return Err(e);
        }
        if !self.sessions_elsewhere && !self.acting_is_valid(r.acting()) {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|c| {
                // 台帳の記録が付いた削除は、本人のものが失効済みでも続けて成功にする（契約の義務）。
                (!c.revoked || r.ledger_entry().is_some())
                    && credential_id(c.id).as_bytes() == r.credential_id().as_bytes()
                    && person(c.principal).as_bytes() == r.principal().as_bytes()
            })
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        if self.split == Some(Split::CredentialFirst) {
            row.revoked = true;
        }
        self.model
            .end_other_sessions(r.principal(), r.keep_session(), r.at_ms())?;
        if self.split == Some(Split::SessionsFirst) {
            return Err(StoreError::Unknown);
        }
        row.revoked = true;
        if let Some(record) = r.ledger_entry() {
            *self.applied.lock().unwrap() = Some(record.seq());
        }
        match self.split {
            Some(Split::LostReply) => Err(StoreError::Unknown),
            _ => Ok(()),
        }
    }

    /// 操作中のセッションの条件の模擬（同じ本人・未失効・期限内・通常のスコープ）。
    fn acting_is_valid(&self, acting: &ActingSessionCondition) -> bool {
        let (id, at_ms) = (acting.session(), acting.at_ms());
        let standard = block_on(self.model.session_authentication(id, at_ms))
            .expect("lookup")
            .is_some_and(|a| a.scope() == Some(SessionScope::Standard));
        let own = block_on(
            self.model
                .list_principal_sessions(acting.principal(), Some(id), at_ms),
        )
        .expect("list")
        .iter()
        .any(|s| s.is_current());
        standard && own
    }

    fn other<T>(&self) -> impl Future<Output = Result<T, StoreError>> + Send + use<T>
    where
        T: Send,
    {
        *self.other_operations.lock().unwrap() += 1;
        ready(Err(StoreError::Unknown))
    }
}

#[cfg(test)]
impl CredentialStore for Credentials<'_> {
    fn register_additional_credential(
        &self,
        _: &crate::db_contract::CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn register_credential(
        &self,
        _: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn list_credentials(
        &self,
        owner: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        ready(Ok(self
            .rows()
            .into_iter()
            .filter(|c| !c.revoked && person(c.principal).as_bytes() == owner.as_bytes())
            .map(|c| StoredCredential::new(credential_id(c.id), None, 0))
            .collect()))
    }

    fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.other()
    }

    fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }
}

#[cfg(test)]
impl RevocationStore for Credentials<'_> {
    fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, records) = revocation.into_parts();
        self.calls.lock().unwrap().push(Call {
            principal: [1, 2]
                .into_iter()
                .find(|n| person(*n).as_bytes() == r.principal().as_bytes()),
            id: [TARGET.1, SPARE.1, STRANGER.1, UNKNOWN_ID]
                .into_iter()
                .find(|n| credential_id(*n).as_bytes() == r.credential_id().as_bytes()),
            keeps_session: r.keep_session().is_some(),
            at_ms: r.at_ms(),
            kinds: records.iter().map(|r| r.kind()).collect(),
            record: r.ledger_entry().cloned(),
        });
        if let Some(rival) = self.rival.lock().unwrap().take() {
            self.apply(&rival).expect("rival applies first");
        }
        ready(self.apply(&r))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.other()
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.other()
    }

    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }
}

fn writer() -> LedgerWriterId {
    LedgerWriterId::new([7; 16])
}

/// 本人 1 の通常のセッションを 1 件作る。
fn logged_in(model: &Model) -> SecretString {
    let value = finish(model, None, 1, 1, TARGET.0);
    grant_standard(model, &value, AUTH_AT);
    value
}

fn delete(
    model: &Model,
    store: &Credentials<'_>,
    value: &SecretString,
    id: u8,
    now_ms: i64,
    window: Option<Duration>,
) -> Result<(), PasskeyDeleteError> {
    let value = presented(value);
    let request = PasskeyDeleteRequest {
        presented: &value,
        credential_id: credential_id(id),
        now_ms,
        window,
        writer: writer(),
    };
    block_on(delete_passkey_with_session(
        &store.ledger,
        &REGISTERED,
        model,
        store,
        store,
        request,
    ))
}

/// 拒否の前後で比べる状態。
#[derive(Debug, PartialEq, Eq)]
struct State {
    calls: usize,
    ledger_appends: u32,
    other_operations: usize,
    rows: Vec<Credential>,
    session_alive: bool,
}

fn state(model: &Model, store: &Credentials<'_>, value: &SecretString, at_ms: i64) -> State {
    State {
        calls: store.call_count(),
        ledger_appends: store.ledger.calls(),
        other_operations: store.other_count(),
        rows: store.rows(),
        session_alive: authenticated_at(model, value, at_ms).is_ok(),
    }
}

/// 拒否が期待の分類で、保存先とセッションが不変であることを確かめる。
fn assert_untouched(
    model: &Model,
    value: &SecretString,
    now_ms: i64,
    window: Option<Duration>,
    want: PasskeyDeleteError,
    label: &str,
) {
    let store = Credentials::new(model);
    let before = state(model, &store, value, now_ms);
    let got = delete(model, &store, value, TARGET.1, now_ms, window);
    assert!(got == Err(want), "{label}: {got:?}");
    assert!(
        before.calls == 0 && before.ledger_appends == 0,
        "{label}: no call before"
    );
    assert!(
        state(model, &store, value, now_ms) == before,
        "{label}: unchanged"
    );
}

// SESS-38・PKEY-26・SESS-34（検討中）: 窓の内（端の 1 ms 前）は成功し、対象だけが有効から外れ、操作中は残る。
// SESS-40（検討中）: ログインだけのセッション（再認証なし）でも、窓の内なら通る。
#[test]
fn a_recent_authentication_deletes_the_target_only() {
    let model = Model::default();
    let value = logged_in(&model);
    let store = Credentials::new(&model);
    let got = delete(&model, &store, &value, TARGET.1, FRESH, WINDOW);
    assert!(got == Ok(()), "{got:?}");
    assert!(store.active_ids() == [SPARE.1, STRANGER.1], "target only");
    assert!(store.other_count() == 0, "no other operation");
    assert!(
        authenticated_at(&model, &value, FRESH).is_ok(),
        "current session stays"
    );
    let calls = store.calls.lock().unwrap();
    assert!(calls.len() == 1, "exactly once");
    let call = &calls[0];
    assert!(call.principal == Some(TARGET.0), "principal of the session");
    assert!(call.id == Some(TARGET.1), "requested credential");
    assert!(call.keeps_session, "keeps the current session");
    assert!(call.at_ms == FRESH, "time as given");
    assert!(call.kinds == [ChangeKind::Revocation], "revocation record");
    // AUDB-68・ORST-9: 台帳へ 1 件だけ追記し、その記録を付けて失効させる。
    let entries = store.ledger.entries();
    assert!(entries.len() == 1, "one ledger entry");
    assert!(
        entries[0].kind() == LedgerEntryKind::CredentialRemoval,
        "kind"
    );
    let actor = LedgerActor::Principal(person(TARGET.0));
    assert!(entries[0].actor() == &actor, "actor is the holder");
    let record = call.record.as_ref().expect("ledger record");
    assert!(record.target() == entries[0].target(), "same target");
}

// SESS-38・SESS-45: 経過が窓以上、または起点が未来なら、保存先に触れず、セッションも残す。
#[test]
fn a_stale_authentication_is_refused() {
    let edge = AUTH_AT + WINDOW_MS;
    for (now_ms, label) in [
        (edge, "elapsed equals the window"),
        (edge + 1, "elapsed exceeds the window"),
        (AUTH_AT - 1, "origin in the future"),
    ] {
        let model = Model::default();
        let value = logged_in(&model);
        assert_untouched(
            &model,
            &value,
            now_ms,
            WINDOW,
            PasskeyDeleteError::Gate(ReauthGateRefusal::ReauthRequired),
            label,
        );
    }
}

// SESS-38・IDLK-24: 能動的な認証が無い（`auth_time` が無い）通常のセッションは拒否する。
#[test]
fn a_session_without_an_active_authentication_is_refused() {
    let model = Model::default();
    let store = Credentials::new(&model);
    let before = store.rows();
    let sessions = FakeSessions {
        info: Ok(Some((None, Some(SessionScope::Standard)))),
        ..FakeSessions::ok(TARGET.0, AUTH_AT)
    };
    let value = fake_presented();
    let request = PasskeyDeleteRequest {
        presented: &value,
        credential_id: credential_id(TARGET.1),
        now_ms: FRESH,
        window: WINDOW,
        writer: writer(),
    };
    let got = block_on(delete_passkey_with_session(
        &store.ledger,
        &REGISTERED,
        &sessions,
        &store,
        &store,
        request,
    ));
    assert!(
        got == Err(PasskeyDeleteError::Gate(ReauthGateRefusal::ReauthRequired)),
        "{got:?}"
    );
    assert!(
        store.call_count() == 0 && store.other_count() == 0 && store.ledger.calls() == 0,
        "no call"
    );
    assert!(store.rows() == before, "rows unchanged");
    let writes = sessions.unused.load(Ordering::SeqCst);
    assert!(writes == 0, "no other session operation");
}

// SESS-38: 再認証を記録して呼び直すと通る。
#[test]
fn a_reauthentication_opens_the_window_again() {
    let model = Model::default();
    let value = logged_in(&model);
    let now_ms = AUTH_AT + WINDOW_MS;
    assert_untouched(
        &model,
        &value,
        now_ms,
        WINDOW,
        PasskeyDeleteError::Gate(ReauthGateRefusal::ReauthRequired),
        "before",
    );
    assert!(
        attempt_reauthentication(&model, &value, now_ms).is_ok(),
        "recorded"
    );
    let store = Credentials::new(&model);
    let got = delete(&model, &store, &value, TARGET.1, now_ms, WINDOW);
    assert!(got == Ok(()) && store.call_count() == 1, "{got:?}");
}

// SESS-38: 窓が未設定・0・1 ms 未満・表せない長さなら拒否する。
#[test]
fn an_unusable_window_is_refused() {
    for (window, label) in [
        (None, "unset"),
        (Some(Duration::ZERO), "zero"),
        (Some(Duration::from_nanos(999_999)), "below 1 ms"),
        (Some(Duration::MAX), "not representable"),
    ] {
        let model = Model::default();
        let value = logged_in(&model);
        assert_untouched(
            &model,
            &value,
            FRESH,
            window,
            PasskeyDeleteError::Gate(ReauthGateRefusal::WindowInvalid),
            label,
        );
    }
}

/// `value` の有効なセッションと本人の組。
fn authenticated(model: &Model, value: &SecretString, at_ms: i64) -> AuthenticatedSession {
    block_on(model.authenticate_session(&presented(value), at_ms))
        .expect("lookup")
        .expect("live")
}

/// 使えないセッションの分類。
#[derive(Debug, Clone, Copy)]
enum Unusable {
    Unknown,
    Revoked,
    Expired,
    Recovery,
    Unassigned,
}

// LIFE-29・AUDB-49: 通常のスコープの有効なセッションでなければ拒否し、互いに区別しない。
#[test]
fn an_unusable_session_is_refused() {
    for kind in [
        Unusable::Unknown,
        Unusable::Revoked,
        Unusable::Expired,
        Unusable::Recovery,
        Unusable::Unassigned,
    ] {
        let model = Model::default();
        let value = match kind {
            Unusable::Unknown => foreign_value(70_000),
            Unusable::Recovery => {
                let value = foreign_value(70_001);
                begin_recovery(&model, &value, TARGET.0, AUTH_AT);
                value
            }
            Unusable::Unassigned => finish(&model, None, 1, 1, TARGET.0),
            Unusable::Revoked => {
                let value = logged_in(&model);
                let owner = person(TARGET.0);
                model
                    .end_other_sessions(&owner, None, AUTH_AT)
                    .expect("revoked first");
                value
            }
            Unusable::Expired => logged_in(&model),
        };
        let now_ms = match kind {
            Unusable::Expired => EXPIRY,
            _ => FRESH,
        };
        assert_untouched(
            &model,
            &value,
            now_ms,
            WINDOW,
            PasskeyDeleteError::Gate(ReauthGateRefusal::SessionInvalid),
            &format!("{kind:?}"),
        );
    }
}

// AUDB-28: セッションの照会の失敗は通さない。
#[test]
fn a_failed_session_lookup_is_refused() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let model = Model::failing_authentication(error);
        let value = logged_in(&model);
        assert_untouched(
            &model,
            &value,
            FRESH,
            WINDOW,
            PasskeyDeleteError::Gate(ReauthGateRefusal::SessionStore(error)),
            "lookup",
        );
    }
}

// THRT-25: 他の本人の credential と未知の credential は同じ拒否で、どの行も変わらない。
#[test]
fn another_principals_credential_looks_unknown() {
    let got = [STRANGER.1, UNKNOWN_ID].map(|id| {
        let model = Model::default();
        let value = logged_in(&model);
        let store = Credentials::new(&model);
        let before = store.rows();
        let got = delete(&model, &store, &value, id, FRESH, WINDOW);
        assert!(store.rows() == before, "rows unchanged");
        assert!(authenticated_at(&model, &value, FRESH).is_ok(), "session");
        assert!(
            store.call_count() == 0 && store.ledger.calls() == 0,
            "nothing written"
        );
        got
    });
    let want = Err(PasskeyDeleteError::Denied);
    assert!(got == [want, want], "{got:?}");
}

// AUDB-28・AUDB-30: 契約の操作の失敗は成功にせず、再試行しない。
#[test]
fn a_failed_deletion_stays_a_failure_without_retry() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let model = Model::default();
        let value = logged_in(&model);
        let store = Credentials {
            fails_with: Some(error),
            ..Credentials::new(&model)
        };
        let got = delete(&model, &store, &value, TARGET.1, FRESH, WINDOW);
        assert!(
            got == Err(PasskeyDeleteError::Unconfirmed(error)),
            "{got:?}"
        );
        assert!(store.call_count() == 1, "no retry");
        assert!(store.ledger.entries().len() == 1, "the ledger stays ahead");
        assert!(store.other_count() == 0, "no other operation");
    }
}

// 限界を固定する試験で、望ましい振る舞いではない（`SESS-33`）。追記の後に DB が失敗し、再適用が passkey の
// 印だけを付けると、入口からの再試行は拒否になり、本人のセッションが残る。再適用は模擬が行を書き換えて表す。
// TODO(#8324): 解いたらこの期待を置き換える。
#[test]
fn a_retry_after_reapply_is_denied_and_sessions_remain() {
    let model = Model::default();
    let value = logged_in(&model);
    let other = finish(&model, None, 2, 2, TARGET.0);
    let mut store = Credentials {
        fails_with: Some(StoreError::Unknown),
        ..Credentials::new(&model)
    };
    let got = delete(&model, &store, &value, TARGET.1, FRESH, WINDOW);
    let want = PasskeyDeleteError::Unconfirmed(StoreError::Unknown);
    assert!(got == Err(want), "{got:?}");

    store.fails_with = None;
    for row in store.rows.lock().unwrap().iter_mut() {
        row.revoked |= (row.principal, row.id) == TARGET;
    }
    let got = delete(&model, &store, &value, TARGET.1, FRESH, WINDOW);
    assert!(got == Err(PasskeyDeleteError::Denied), "{got:?}");
    assert!(authenticated_at(&model, &value, FRESH).is_ok(), "current");
    assert!(authenticated_at(&model, &other, FRESH).is_ok(), "other");
    assert!(
        store.call_count() == 1 && store.ledger.calls() == 1,
        "the retry writes nothing"
    );
}

// SESS-38（`D-2026-12-26-1` の (3)(l)）: 判定の後に別のセッションの削除が先に成立し、操作中が失効したら、
// 書き込みは拒否され「結果を確かめられない」になる。先の削除のセッションと、対象の行は残る。
#[test]
fn a_removal_from_a_just_revoked_session_is_refused_by_the_write() {
    let model = Model::default();
    let value = logged_in(&model);
    let other = finish(&model, None, 2, 2, TARGET.0);
    grant_standard(&model, &other, AUTH_AT);
    let acting = ActingSessionCondition::new(authenticated(&model, &other, FRESH), FRESH);
    let store = Credentials::new(&model);
    let rival = CredentialRevocation::new(acting, credential_id(SPARE.1), ActingSessionAfter::Keep);
    *store.rival.lock().unwrap() = Some(rival);

    let got = delete(&model, &store, &value, TARGET.1, FRESH, WINDOW);
    let refused = StoreError::Rejected(Rejection::AlreadyConsumed);
    assert!(
        got == Err(PasskeyDeleteError::Unconfirmed(refused)),
        "{got:?}"
    );
    assert!(store.active_ids() == [TARGET.1, STRANGER.1], "target stays");
    assert!(authenticated_at(&model, &value, FRESH).is_err(), "current");
    assert!(authenticated_at(&model, &other, FRESH).is_ok(), "rival");
    assert!(store.ledger.entries().len() == 1, "the ledger stays ahead");
}

// 今の動きの記録（望ましい動きとはしない）: 同じ本人の 2 つのセッションの削除が、どちらも追記の前の確認を
// 通ると、後の削除は DB で拒否され、適用済みの番号がその記録の手前に残る。TODO(#1573)
#[test]
fn a_losing_concurrent_removal_leaves_the_ledger_ahead_of_the_applied_number() {
    let model = Model::default();
    let value = logged_in(&model);
    let other = finish(&model, None, 2, 2, TARGET.0);
    grant_standard(&model, &other, AUTH_AT);
    let acting = ActingSessionCondition::new(authenticated(&model, &other, FRESH), FRESH);
    let store = Credentials::new(&model);

    // 先の削除は確認を通って追記まで済み、DB の更新は後の削除の追記の後に走る。
    let change = LedgerChange::credential_removal(credential_id(SPARE.1));
    let actor = LedgerActor::Principal(person(TARGET.0));
    let entry = NewLedgerEntry::new(change, actor, FRESH, writer()).expect("entry");
    let receipt = block_on(store.ledger.append_ledger_entry(&entry)).expect("append");
    let first = LedgerRecord::from_entry(receipt, &entry);
    let rival = CredentialRevocation::new(acting, credential_id(SPARE.1), ActingSessionAfter::Keep)
        .with_ledger_entry(first.clone())
        .expect("record");
    *store.rival.lock().unwrap() = Some(rival);

    let got = delete(&model, &store, &value, TARGET.1, FRESH, WINDOW);
    let refused = StoreError::Rejected(Rejection::AlreadyConsumed);
    assert!(
        got == Err(PasskeyDeleteError::Unconfirmed(refused)),
        "{got:?}"
    );
    assert!(store.ledger.entries().len() == 2, "both were appended");
    assert!(
        *store.applied.lock().unwrap() == Some(first.seq()),
        "applied stays before the refused record"
    );
    assert!(store.active_ids() == [TARGET.1, STRANGER.1], "target stays");
}

// 低 4: 追記の前の確認・台帳の記録・DB の確認の時刻は、条件の時刻の 1 つにする。書き手の時刻は読まない。
#[test]
fn the_removal_entrance_uses_the_time_of_the_condition() {
    for (acting_at, writer_at, accepted) in [(EXPIRY, FRESH, false), (FRESH, EXPIRY, true)] {
        let model = Model::default();
        let value = logged_in(&model);
        let session = authenticated(&model, &value, FRESH);
        let store = Credentials::new(&model);
        let write = LedgerWrite {
            ledger: &store.ledger,
            application: &REGISTERED,
            at_ms: writer_at,
            writer: writer(),
        };
        let got = block_on(remove_credential_ledger_first(
            write,
            &model,
            &store,
            &store,
            ActingSessionCondition::new(session, acting_at),
            credential_id(TARGET.1),
        ));
        let entries = store.ledger.entries();
        if accepted {
            assert!(got.is_ok(), "{got:?}");
            assert!(entries.len() == 1 && entries[0].at_ms() == acting_at);
        } else {
            let want = LedgerWriteError::Refused(EntranceRefusal::SessionInvalid);
            assert!(got == Err(want), "{got:?}");
            assert!(entries.is_empty() && store.call_count() == 0);
        }
    }
}

// SESS-45: 関門の後に操作中が使えなくなった拒否は、credential の拒否と混ぜず関門と同じ種類にする。
#[test]
fn a_session_lost_after_the_gate_maps_to_the_gate_refusal() {
    let lost = LedgerWriteError::Refused(EntranceRefusal::SessionInvalid);
    let want = PasskeyDeleteError::Gate(ReauthGateRefusal::SessionInvalid);
    assert!(failed(lost) == want);
}

// ORST-9・AUDB-28: 台帳へ追記できなければ、DB を更新せず失敗にする。
#[test]
fn a_failed_ledger_append_leaves_the_store_untouched() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let model = Model::default();
        let value = logged_in(&model);
        let store = Credentials {
            ledger: CountingLedger::failing(error),
            ..Credentials::new(&model)
        };
        let before = store.rows();
        let got = delete(&model, &store, &value, TARGET.1, FRESH, WINDOW);
        assert!(got == Err(PasskeyDeleteError::Ledger(error)), "{got:?}");
        assert!(
            store.call_count() == 0 && store.ledger.calls() == 1,
            "no update, no retry"
        );
        assert!(store.rows() == before, "rows unchanged");
        assert!(authenticated_at(&model, &value, FRESH).is_ok(), "session");
    }
}

// 陰性対照: 確認を通さず契約の操作を呼ぶ写しは、同じ状態の比較で検出される。
#[test]
fn skipping_the_check_is_detected() {
    let model = Model::default();
    let value = logged_in(&model);
    let store = Credentials::new(&model);
    let stale = AUTH_AT + WINDOW_MS;
    let before = state(&model, &store, &value, stale);
    let acting = ActingSessionCondition::new(authenticated(&model, &value, stale), stale);
    let target =
        CredentialRevocation::new(acting, credential_id(TARGET.1), ActingSessionAfter::Revoke);
    let got = block_on(
        store.revoke_credential_with_notice(Recorded::new(target, ChangeKind::Revocation)),
    );
    assert!(got == Ok(()), "{got:?}");
    let after = state(&model, &store, &value, stale);
    assert!(after.calls == 1 && after.rows != before.rows);
    assert!(before.session_alive && !after.session_alive);
}
