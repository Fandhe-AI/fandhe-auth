//! セッション・トークン・失効・発行の領域の契約の口。失効の本体は revocation.rs。
//!
//! - 参照は毎回 1 回のロックで状態を読み、結果を持ち越さない（`SESS-9`）。
//! - `SessionId` は提示値の SHA-256 の 16 進で、値との関係は仮置き（未定。`TASK-213`・`TASK-504`）。
//! - 個別失効の識別子（`SessionHandle`）は秘密値ではなく、そのまま持つ（`D-2026-12-26-4` の (3)(d)）。
//! - 値の回転・入れ替え・再認証の記録の本体は session_value.rs。trait の各操作は失敗の切り替え（session_failure.rs）を通る。
//! - トークンの持ち主になれるのは、スコープに通常を保存したセッションだけ（`SESS-40`・`LIFE-29`）。

use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, ChangeKind, CredentialRevocation,
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, LeasedOutboxNotice,
    NewIssuance, OutboxEntryId, OutboxSenderId, OwnSessionRevocation, OwnSessionRevoked,
    PresentedSession, PrincipalId, PrincipalRevocation, PrincipalSessionSummary,
    PrincipalSessionsRevocation, Recorded, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, Rejection, RevocationStore, SessionAuthentication, SessionHandle,
    SessionId, SessionOrigin, SessionOriginRevocation, SessionReauthentication, SessionRecord,
    SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError, TokenStore,
};

use super::digest::{Digest, session_id_of, sha256, sha256_session, sha256_value_hash};
use super::records::{Target, check_kinds};
use super::revocation::record_change;
use super::session_failure::SessionOperation as Op;
use super::session_value::SessionWriteInjection;
use super::{MemoryStore, State, fail_at, rejected};

/// 認証セッションの行。復旧セッションもスコープで区別して同じ表に置き、失効を同じく受ける。
#[derive(Clone, PartialEq)]
pub(super) struct SessionRow {
    /// 本人を持たない行は試験の準備で置いたもの。認証では引けない。
    pub(super) principal: Option<PrincipalId>,
    pub(super) lineage_id: Option<Vec<u8>>,
    pub(super) origin: SessionOrigin,
    pub(super) scope: Option<SessionScope>,
    pub(super) created_at_ms: i64,
    pub(super) auth_time_ms: Option<i64>,
    pub(super) last_active_at_ms: i64,
    pub(super) expires_at_ms: i64,
    /// 無操作の期限の長さ。行の値で判定する（`SESS-19`・`SESS-24`）。
    pub(super) idle_timeout_ms: i64,
    pub(super) revoked_at_ms: Option<i64>,
    /// 個別失効で行を指す識別子。ハッシュにせずそのまま持つ（`SESS-29`・`D-2026-12-26-4` の (3)(d)）。無い行は対象にならない。
    pub(super) handle: Option<SessionHandle>,
    /// トークンを交換したクライアント（失効の通知の宛先）。
    pub(super) clients: Vec<Vec<u8>>,
    /// 行ごとの連番（試験の読み返しの印）。値やハッシュから作らない。
    #[allow(dead_code)] // 読むのは試験の読み返しだけ。
    pub(super) marker: u64,
}

/// 次の行の連番。
fn next_marker() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// 無操作の期限の長さの上限（ミリ秒。`SESS-19`）。core の既定値が上限でもあるので、そこから取る。表せなければ 0（認証しない）。
fn idle_timeout_limit_ms() -> i64 {
    let limit = fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout();
    i64::try_from(limit.as_millis()).unwrap_or(0)
}

impl SessionRow {
    /// ログイン直後の行。
    ///
    /// 無操作の期限は「期限 − 作成時刻」（1 以上）と上限（[`idle_timeout_limit_ms`]）の小さい方。記録から作る行は `new_row` が上書きする。
    pub(super) fn new(principal: Option<PrincipalId>, at_ms: i64, expires_at_ms: i64) -> Self {
        Self {
            principal,
            lineage_id: None,
            origin: SessionOrigin::OtherMethod,
            scope: None,
            created_at_ms: at_ms,
            auth_time_ms: Some(at_ms),
            last_active_at_ms: at_ms,
            expires_at_ms,
            idle_timeout_ms: expires_at_ms
                .saturating_sub(at_ms)
                .max(1)
                .min(idle_timeout_limit_ms()),
            revoked_at_ms: None,
            handle: None,
            clients: Vec::new(),
            marker: next_marker(),
        }
    }

    /// 試験の準備の行。無操作の期限は上限にする。絶対期限までで丸めると、絶対期限の確かめが無操作の期限で通る。
    pub(super) fn seeded(principal: Option<PrincipalId>, at_ms: i64, expires_at_ms: i64) -> Self {
        Self {
            idle_timeout_ms: idle_timeout_limit_ms(),
            ..Self::new(principal, at_ms, expires_at_ms)
        }
    }

    /// 未失効かつ期限内（`now_ms == expires_at` は期限切れ。`AUDB-16`）。
    pub(super) fn valid(&self, now_ms: i64) -> bool {
        self.revoked_at_ms.is_none() && now_ms < self.expires_at_ms
    }

    /// 無操作の期限内か（ちょうどは期限切れ。`SESS-19`）。和を表せなければ拒否する。
    ///
    /// 認証・延長・refresh の回転・認可コードの交換・重要な操作・再認証・値の入れ替え・スコープの保存・
    /// 認証時刻の読み取り・本人の一覧が使う。失効の操作には足さないので、[`Self::valid`] に混ぜない。
    pub(super) fn within_idle_timeout(&self, now_ms: i64) -> bool {
        self.last_active_at_ms
            .checked_add(self.idle_timeout_ms)
            .is_some_and(|deadline| now_ms < deadline)
    }

    /// トークンの持ち主になれるか。通常のスコープを保存した行だけがなる。
    ///
    /// 復旧セッションと、スコープ未保存の行はならない（`LIFE-29`。未保存を制限なしと読まない）。
    pub(super) fn serves_tokens(&self, now_ms: i64) -> bool {
        self.valid(now_ms) && self.scope == Some(SessionScope::Standard)
    }

    /// 失効の印を立てる。最初の時刻を保つ。
    pub(super) fn end(&mut self, at_ms: i64) {
        self.revoked_at_ms.get_or_insert(at_ms);
    }
}

/// 保存する記録から行の鍵と行を作る。
pub(super) fn new_row(record: &SessionRecord) -> Result<(Digest, SessionRow), StoreError> {
    let key = sha256_value_hash(record.value_hash())?;
    let row = SessionRow {
        lineage_id: Some(record.lineage().as_bytes().to_vec()),
        auth_time_ms: record.auth_time_ms(),
        last_active_at_ms: record.last_active_at_ms(),
        idle_timeout_ms: record.idle_timeout_ms(),
        revoked_at_ms: record.revoked_at_ms(),
        handle: record.handle().cloned(),
        ..SessionRow::new(
            Some(record.principal().clone()),
            record.created_at_ms(),
            record.expires_at_ms(),
        )
    };
    Ok((key, row))
}

/// 作成から絶対期限までの上限（24 時間。`SESS-18`）。
const SESSION_LIFETIME_LIMIT_MS: i64 = 24 * 60 * 60 * 1_000;

/// 行を足す。期限が作成時刻以前か上限を超える行は `Expired`（仮置き。`HOST-17`）。
/// 値のハッシュ・系譜 ID・識別子の重複は `AlreadyRegistered`。
pub(super) fn add_row(state: &mut State, key: Digest, row: SessionRow) -> Result<(), StoreError> {
    let length = row.expires_at_ms.checked_sub(row.created_at_ms);
    if !length.is_some_and(|ms| ms > 0 && ms <= SESSION_LIFETIME_LIMIT_MS) {
        return Err(rejected(Rejection::Expired));
    }
    let taken = state.sessions.contains_key(&key)
        || (row.lineage_id.is_some()
            && state
                .sessions
                .values()
                .any(|r| r.lineage_id == row.lineage_id))
        || (row.handle.is_some() && state.sessions.values().any(|r| r.handle == row.handle));
    if taken {
        return Err(rejected(Rejection::AlreadyRegistered));
    }
    state.sessions.insert(key, row);
    Ok(())
}

impl MemoryStore {
    /// 行と記録を同じ単位で保存する。`stop` は試験専用の停止点で、契約の操作は `None` を渡す。
    pub(super) fn put_session(
        &self,
        record: Recorded<SessionRecord>,
        stop: Option<SessionWriteInjection>,
    ) -> Result<(), StoreError> {
        let (record, records) = record.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Issuance])?;
        let (key, row) = new_row(&record)?;
        self.atomically(|s| {
            add_row(s, key, row)?;
            fail_at(stop, SessionWriteInjection::AfterState)?;
            record_change(s, &Target::Session(key), &kinds, record.created_at_ms());
            Ok(())
        })
    }

    /// 未保存の有効な行にだけスコープと記録を同じ単位で書く。上書きしない（`LIFE-29`）。
    pub(super) fn put_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
        stop: Option<SessionWriteInjection>,
    ) -> Result<(), StoreError> {
        let (assignment, records) = assignment.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Issuance])?;
        let key = sha256_session(assignment.id());
        self.atomically(|s| {
            let row = s
                .sessions
                .get_mut(&key)
                .filter(|r| {
                    r.valid(assignment.at_ms()) && r.within_idle_timeout(assignment.at_ms())
                })
                .ok_or_else(|| rejected(Rejection::Expired))?;
            if row.scope.is_some() {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            row.scope = Some(assignment.scope());
            fail_at(stop, SessionWriteInjection::AfterState)?;
            record_change(s, &Target::Session(key), &kinds, assignment.at_ms());
            Ok(())
        })
    }

    /// 提示値の識別子と行の鍵。
    pub(super) fn presented_key(
        presented: &PresentedSession,
    ) -> Result<(SessionId, Digest), StoreError> {
        let id = session_id_of(sha256(presented.secret())).ok_or(StoreError::Unknown)?;
        let key = sha256_session(&id);
        Ok((id, key))
    }
}

impl SessionStore for MemoryStore {
    async fn insert_session(&self, record: Recorded<SessionRecord>) -> Result<(), StoreError> {
        self.guarded(Op::InsertSession, || self.put_session(record, None))
    }

    async fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> Result<(), StoreError> {
        self.guarded(Op::RotateSessionWithNotice, || {
            self.rotate_session(presented, record, None)
        })
    }

    async fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> Result<(), StoreError> {
        self.guarded(Op::RenewSessionValue, || {
            self.renew_value(presented, renewal, None)
        })
    }

    async fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        self.guarded(Op::AuthenticateSession, || {
            let (id, key) = Self::presented_key(presented)?;
            let principal = self
                .lock()?
                .sessions
                .get(&key)
                .filter(|r| r.valid(now_ms) && r.within_idle_timeout(now_ms))
                .and_then(|r| r.principal.clone());
            Ok(principal.map(|p| AuthenticatedSession::new(id, p)))
        })
    }

    /// 有効と間引きの判定と更新を同じロックで行い、`last_active_at` だけを書く（`SESS-19`・`SESS-20`・`AUDB-21`）。
    async fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        self.guarded(Op::TouchSession, || {
            let key = sha256_session(id);
            let mut state = self.lock()?;
            let row = state
                .sessions
                .get_mut(&key)
                .filter(|r| r.valid(now_ms) && r.within_idle_timeout(now_ms))
                .ok_or_else(|| rejected(Rejection::Expired))?;
            // 間隔との和を表せなければ成功にしない（参照実装と同じ拒否で、何も書かない）。
            let due = row
                .last_active_at_ms
                .checked_add(interval.as_millis())
                .ok_or_else(|| rejected(Rejection::Expired))?;
            if now_ms < due {
                return Ok(SessionTouchOutcome::Thinned);
            }
            row.last_active_at_ms = now_ms;
            Ok(SessionTouchOutcome::Recorded)
        })
    }

    async fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        self.guarded(Op::RevokeSession, || {
            self.end_session(revocation, false, None)
        })
    }

    async fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        self.guarded(Op::RevokeSessionsByConnection, || {
            self.end_connection_sessions(revocation)
        })
    }

    async fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        self.guarded(Op::RecordSessionReauthentication, || {
            self.record_reauthentication(reauthentication, None)
        })
    }

    async fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        self.guarded(Op::SessionAuthentication, || {
            let key = sha256_session(id);
            Ok(self
                .lock()?
                .sessions
                .get(&key)
                .filter(|r| r.valid(now_ms) && r.within_idle_timeout(now_ms))
                .map(|r| SessionAuthentication::new(r.auth_time_ms, r.scope)))
        })
    }

    async fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        self.guarded(Op::AssignSessionScope, || {
            self.put_session_scope(assignment, None)
        })
    }

    async fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        self.guarded(Op::ListPrincipalSessions, || {
            let current = current.map(sha256_session);
            let state = self.lock()?;
            Ok(state
                .sessions
                .iter()
                .filter(|(_, r)| {
                    r.principal.as_ref() == Some(principal)
                        && r.valid(now_ms)
                        && r.within_idle_timeout(now_ms)
                })
                .map(|(key, r)| {
                    let summary = PrincipalSessionSummary::new(
                        r.created_at_ms,
                        r.auth_time_ms,
                        r.last_active_at_ms,
                        r.expires_at_ms,
                        current == Some(*key),
                    );
                    match &r.handle {
                        Some(handle) => summary.with_handle(handle.clone()),
                        None => summary,
                    }
                })
                .collect())
        })
    }
}

impl TokenStore for MemoryStore {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        self.rotate(rotation, None)
    }

    async fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        self.end_presented_lineage(revocation)
    }
}

impl RevocationStore for MemoryStore {
    async fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        self.lease_notice(sender, now_ms, lease_ms)
    }

    async fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        self.finish_notice(entry_id, now_ms)
    }

    async fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        self.guarded(Op::RevokeSessionWithNotice, || {
            self.end_session(revocation, true, None)
        })
    }

    async fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> Result<OwnSessionRevoked, StoreError> {
        self.guarded(Op::RevokeOwnSessionWithNotice, || {
            self.end_own_session(revocation)
        })
    }

    async fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> Result<(), StoreError> {
        self.end_principal(revocation, None)
    }

    async fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> Result<(), StoreError> {
        self.end_principal_sessions(revocation, None)
    }

    async fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> Result<(), StoreError> {
        self.end_credential(revocation, None)
    }

    async fn revoke_agent_registration_with_notice(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
    ) -> Result<(), StoreError> {
        self.end_agent(revocation, None)
    }
}

impl IssuanceStore for MemoryStore {
    async fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> Result<IssuanceOutcome, StoreError> {
        self.put_issuance(issuance, None)
    }

    async fn issuance_exists(&self, id: &IssuanceRequestId) -> Result<bool, StoreError> {
        self.has_issuance(id)
    }

    async fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<IssuedClientId>, StoreError> {
        self.clients_of(principal)
    }
}
