//! 本人の登録状態の試験専用のメモリ実装（TASK-758 5/6。`IDLK-21`・`IDLK-25`）。
//!
//! TASK-716 のメモリ実装ではなく、移しは人の判断を待つ（LIB-6・LIB-15）。本番の代わりに使わない。
//! credential の行と登録状態を 1 つのロックで持ち、登録と状態の更新を同じ単位にする。
//! 読み取りは保存した状態だけを見て、件数から導かない。〔モック〕の確認で、充足の根拠にしない（ACPT-7）。名前は仮称。

use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialEnrollment, CredentialId, CredentialName, CredentialRevocation,
    CredentialStore, EnrollmentStore, ExternalIdentityKey, FirstPasskeyGrantId,
    FirstPasskeyGrantRedemption, FirstPasskeyGrantRoute, LeasedOutboxNotice, NewCredential,
    NewFirstPasskeyGrant, OutboxEntryId, OutboxSenderId, PendingFirstPasskeyGrant, PrincipalHandle,
    PrincipalId, PrincipalRevocation, Recorded, Rejection, RevocationStore, SessionId,
    SessionRevocation, StoreError, StoredCredential,
};
use fandhe_auth_core::external_assertion::ConnectionId;
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use fandhe_auth_db_tests::contract::enrollment::grant::injection::{
    FirstPasskeyGrantInterrupted, GrantConsumeInjection, GrantIssueInjection,
};
use fandhe_auth_db_tests::contract::enrollment::grant::{
    FirstPasskeyGrantConditionSeed, FirstPasskeyGrantReadBack, FirstPasskeyGrantRestoreRevocation,
    GrantEffects,
};
use fandhe_auth_db_tests::contract::session::ActingSessionSeed;
use std::future::{Future, ready};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GrantStatus {
    Pending,
    Consumed,
    Revoked,
}

/// 許可の 1 行（試験用）。`sid` の照合は試験の中の `expose()` 同士に限る（SECR-10）。
#[derive(Clone)]
struct GrantRow {
    id: FirstPasskeyGrantId,
    principal: PrincipalId,
    identity: ExternalIdentityKey,
    sid: SessionId,
    expires_at_ms: i64,
    status: GrantStatus,
    route: FirstPasskeyGrantRoute,
}

impl GrantRow {
    /// 本人・外部 Identity の鍵・`sid` の全てが一致するか。
    fn binds(
        &self,
        principal: &PrincipalId,
        identity: &ExternalIdentityKey,
        sid: &SessionId,
    ) -> bool {
        &self.principal == principal
            && &self.identity == identity
            && self.sid.expose() == sid.expose()
    }
}

#[derive(Default, Clone)]
struct State {
    grants: Vec<GrantRow>,
    /// 成功した変更の記録。変更と同じロックの中で積む（HOST-11・HOST-12）。
    records: Vec<(PrincipalId, ChangeKind)>,
    /// 判定材料は入力で受けず行から見る（案で人の確認待ち）。これは試験で行の状態を作る私的な集合で、既定は空（全て有効）。
    unlinked: Vec<ExternalIdentityKey>,
    disabled_connections: Vec<ConnectionId>,
    disabled_principals: Vec<PrincipalId>,
    /// （本人, credential ID, 失効済みか）。
    creds: Vec<(PrincipalId, CredentialId, bool)>,
    enrollments: Vec<(PrincipalId, CredentialEnrollment)>,
}

/// 登録と登録状態の更新を同じロックの中で行うメモリ実装。
#[derive(Default)]
pub struct MemoryEnrollmentStore {
    state: Mutex<State>,
}

impl MemoryEnrollmentStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// ロックを毒にする（AUDB-28 の試験用）。
    pub fn poison_for_test(&self) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = self.state.lock().unwrap();
            panic!("poison for test");
        }));
    }

    /// 連結の解除を入れる（試験用。契約の操作ではない）。
    pub fn unlink_for_test(&self, key: &ExternalIdentityKey) {
        self.state.lock().unwrap().unlinked.push(key.clone());
    }

    /// 接続の無効を入れる（試験用）。
    pub fn disable_connection_for_test(&self, id: &ConnectionId) {
        self.state
            .lock()
            .unwrap()
            .disabled_connections
            .push(id.clone());
    }

    /// 本人の無効を入れる（試験用）。
    pub fn disable_principal_for_test(&self, p: &PrincipalId) {
        self.state
            .lock()
            .unwrap()
            .disabled_principals
            .push(p.clone());
    }

    /// 本人の許可の件数（未消費・消費済み・取り消し済み）。値は返さない（試験用）。
    pub fn grant_status_counts_for_test(&self, p: &PrincipalId) -> (usize, usize, usize) {
        let g = self.state.lock().unwrap();
        let n = |s| {
            g.grants
                .iter()
                .filter(|r| &r.principal == p && r.status == s)
                .count()
        };
        (
            n(GrantStatus::Pending),
            n(GrantStatus::Consumed),
            n(GrantStatus::Revoked),
        )
    }

    /// 積まれた記録の種別（試験用）。
    pub fn record_kinds_for_test(&self) -> Vec<ChangeKind> {
        self.state
            .lock()
            .unwrap()
            .records
            .iter()
            .map(|(_, k)| *k)
            .collect()
    }

    /// 失効済みを含む credential の行数（試験用）。
    pub fn credential_count_for_test(&self) -> usize {
        self.state.lock().unwrap().creds.len()
    }

    fn issue_now(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
        stop: Option<GrantIssueInjection>,
    ) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        // 写しに書き、最後まで進んだときだけ入れ替える。途中の失敗は何も残さない（同じ単位）。
        let mut w = g.clone();
        issue_steps(&mut w, grant, stop)?;
        *g = w;
        Ok(())
    }

    fn consume_now(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
        stop: Option<GrantConsumeInjection>,
    ) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let mut w = g.clone();
        consume_steps(&mut w, redemption, now_ms, stop)?;
        *g = w;
        Ok(())
    }

    fn find_now(
        &self,
        principal: &PrincipalId,
        sid: &SessionId,
        now_ms: i64,
    ) -> Result<Option<PendingFirstPasskeyGrant>, StoreError> {
        let g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let not_enrolled = g
            .enrollments
            .iter()
            .any(|(p, e)| p == principal && *e == CredentialEnrollment::NotEnrolled);
        if !not_enrolled || g.disabled_principals.contains(principal) {
            return Ok(None);
        }
        Ok(g.grants
            .iter()
            .find(|x| {
                x.status == GrantStatus::Pending
                    && &x.principal == principal
                    && x.sid.expose() == sid.expose()
                    && now_ms < x.expires_at_ms
                    && !g.unlinked.contains(&x.identity)
                    && !g.disabled_connections.contains(x.identity.connection_id())
            })
            .map(|x| PendingFirstPasskeyGrant::new(x.id.clone(), x.expires_at_ms, x.route)))
    }

    fn register_now(&self, c: &NewCredential) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        if g.creds.iter().any(|(_, id, _)| id == c.credential_id()) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        g.creds
            .push((c.principal().clone(), c.credential_id().clone(), false));
        // 未登録のときだけ登録済みへ進める。行の無い本人は作らない。
        if let Some((_, e)) = g.enrollments.iter_mut().find(|(p, _)| p == c.principal()) {
            *e = CredentialEnrollment::Enrolled;
        }
        Ok(())
    }

    fn revoke_now(&self, r: &CredentialRevocation) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        for (p, id, revoked) in g.creds.iter_mut() {
            if p == r.principal() && id == r.credential_id() {
                *revoked = true;
            }
        }
        Ok(())
    }
}

/// 再発行の段。契約の文の並びに沿い、`stop` の位置に着いたら `Unknown` を返す（注入の経路も同じ関数を通る）。
fn issue_steps(
    g: &mut State,
    grant: Recorded<NewFirstPasskeyGrant>,
    stop: Option<GrantIssueInjection>,
) -> Result<(), StoreError> {
    let hit = |at| {
        if stop == Some(at) {
            Err(StoreError::Unknown)
        } else {
            Ok(())
        }
    };
    let (n, recs) = grant.into_parts();
    if g.disabled_principals.contains(n.principal()) {
        return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
    }
    match g.enrollments.iter().find(|(p, _)| p == n.principal()) {
        None => return Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        Some((_, CredentialEnrollment::Enrolled)) => {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        Some(_) => {}
    }
    if g.grants.iter().any(|r| &r.id == n.id()) {
        return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
    }
    for r in g.grants.iter_mut() {
        if &r.principal == n.principal() && r.status == GrantStatus::Pending {
            r.status = GrantStatus::Revoked;
        }
    }
    hit(GrantIssueInjection::AfterRevokeOld)?;
    g.grants.push(GrantRow {
        id: n.id().clone(),
        principal: n.principal().clone(),
        identity: n.identity().clone(),
        sid: n.sid().clone(),
        expires_at_ms: n.expires_at_ms(),
        status: GrantStatus::Pending,
        route: FirstPasskeyGrantRoute::Reissue,
    });
    hit(GrantIssueInjection::AfterInsertNew)?;
    g.records
        .extend(recs.iter().map(|r| (n.principal().clone(), r.kind())));
    hit(GrantIssueInjection::AfterRecord)?;
    hit(GrantIssueInjection::BeforeCommit)
}

/// 消費の段。`issue_steps` と同じ作りで、全ての判定を通してから書く。
fn consume_steps(
    g: &mut State,
    redemption: Recorded<FirstPasskeyGrantRedemption>,
    now_ms: i64,
    stop: Option<GrantConsumeInjection>,
) -> Result<(), StoreError> {
    let hit = |at| {
        if stop == Some(at) {
            Err(StoreError::Unknown)
        } else {
            Ok(())
        }
    };
    let (r, recs) = redemption.into_parts();
    let uniform = StoreError::Rejected(Rejection::AlreadyConsumed);
    // THRT-25: 結び付きの不一致・無い・使用済み・無効は一様に AlreadyConsumed。
    let Some(idx) = g.grants.iter().position(|x| {
        &x.id == r.id()
            && x.status == GrantStatus::Pending
            && x.binds(r.principal(), r.identity(), r.sid())
    }) else {
        return Err(uniform);
    };
    let key = g.grants[idx].identity.clone();
    if g.unlinked.contains(&key)
        || g.disabled_connections.contains(key.connection_id())
        || g.disabled_principals.contains(r.principal())
    {
        return Err(uniform);
    }
    // AUDB-16: ちょうどは期限切れ。
    if now_ms >= g.grants[idx].expires_at_ms {
        return Err(StoreError::Rejected(Rejection::Expired));
    }
    match g.enrollments.iter().find(|(p, _)| p == r.principal()) {
        None => return Err(uniform),
        Some((_, CredentialEnrollment::Enrolled)) => {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        Some(_) => {}
    }
    let cred = r.credential();
    if g.creds.iter().any(|(_, id, _)| id == cred.credential_id()) {
        return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
    }
    g.grants[idx].status = GrantStatus::Consumed;
    hit(GrantConsumeInjection::AfterGrantUpdate)?;
    g.creds.push((
        cred.principal().clone(),
        cred.credential_id().clone(),
        false,
    ));
    hit(GrantConsumeInjection::AfterCredentialInsert)?;
    if let Some((_, e)) = g.enrollments.iter_mut().find(|(p, _)| p == r.principal()) {
        *e = CredentialEnrollment::Enrolled;
    }
    hit(GrantConsumeInjection::AfterEnrollmentUpdate)?;
    g.records
        .extend(recs.iter().map(|x| (r.principal().clone(), x.kind())));
    hit(GrantConsumeInjection::AfterRecord)?;
    hit(GrantConsumeInjection::BeforeCommit)
}

impl std::fmt::Debug for MemoryEnrollmentStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryEnrollmentStore(..)")
    }
}

impl EnrollmentStore for MemoryEnrollmentStore {
    fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            g.enrollments
                .iter()
                .find(|(p, _)| p == principal)
                .map(|(_, e)| *e)
        }))
    }

    fn issue_first_passkey_grant(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.issue_now(grant, None))
    }

    fn consume_first_passkey_grant(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.consume_now(redemption, now_ms, None))
    }

    fn find_pending_first_passkey_grant(
        &self,
        principal: &PrincipalId,
        sid: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<PendingFirstPasskeyGrant>, StoreError>> + Send {
        ready(self.find_now(principal, sid, now_ms))
    }
}

impl FirstPasskeyGrantReadBack for MemoryEnrollmentStore {
    fn grant_effects(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<GrantEffects, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            let n = |s| {
                g.grants
                    .iter()
                    .filter(|r| &r.principal == principal && r.status == s)
                    .count()
            };
            let rec = |k| {
                g.records
                    .iter()
                    .filter(|(p, kind)| p == principal && *kind == k)
                    .count()
            };
            GrantEffects {
                pending: n(GrantStatus::Pending),
                consumed: n(GrantStatus::Consumed),
                revoked: n(GrantStatus::Revoked),
                credentials: g.creds.iter().filter(|(p, _, _)| p == principal).count(),
                issuance_records: rec(ChangeKind::FirstPasskeyGrantIssuance),
                consumption_records: rec(ChangeKind::FirstPasskeyGrantConsumption),
            }
        }))
    }
}

impl FirstPasskeyGrantConditionSeed for MemoryEnrollmentStore {
    fn mark_identity_unlinked(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unlink_for_test(key);
        ready(Ok(()))
    }

    fn mark_connection_inactive(
        &self,
        connection: &ConnectionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.disable_connection_for_test(connection);
        ready(Ok(()))
    }

    fn mark_principal_inactive(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.disable_principal_for_test(principal);
        ready(Ok(()))
    }
}

impl FirstPasskeyGrantRestoreRevocation for MemoryEnrollmentStore {
    fn revoke_all_usable_first_passkey_grants(
        &self,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(
            self.state
                .lock()
                .map_err(|_| StoreError::Unknown)
                .map(|mut g| {
                    for r in g
                        .grants
                        .iter_mut()
                        .filter(|r| r.status == GrantStatus::Pending)
                    {
                        r.status = GrantStatus::Revoked;
                    }
                }),
        )
    }
}

impl FirstPasskeyGrantInterrupted for MemoryEnrollmentStore {
    fn issue_first_passkey_grant_interrupted(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
        at: GrantIssueInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.issue_now(grant, Some(at)))
    }

    fn consume_first_passkey_grant_interrupted(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
        at: GrantConsumeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.consume_now(redemption, now_ms, Some(at)))
    }
}

/// セッションの表を持たないので、ID を返すだけ（この実装の削除は操作中の条件を見ない）。
impl ActingSessionSeed for MemoryEnrollmentStore {
    fn seed_acting_session(
        &self,
        _who: &PrincipalId,
        _at_ms: i64,
    ) -> impl Future<Output = Result<SessionId, StoreError>> + Send {
        ready(
            SessionId::new(format!(
                "{:016x}",
                std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), "enrollment")
            ))
            .ok_or(StoreError::Unknown),
        )
    }
}

impl EnrollmentSeed for MemoryEnrollmentStore {
    fn seed_not_enrolled(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(
            self.state
                .lock()
                .map_err(|_| StoreError::Unknown)
                .and_then(|mut g| {
                    // 挿入だけ。記録がある本人には失敗し、登録済みを戻さない。
                    if g.enrollments.iter().any(|(p, _)| p == principal) {
                        return Err(StoreError::Unknown);
                    }
                    g.enrollments
                        .push((principal.clone(), CredentialEnrollment::NotEnrolled));
                    Ok(())
                }),
        )
    }
}

impl CredentialStore for MemoryEnrollmentStore {
    async fn register_additional_credential(
        &self,
        _: &fandhe_auth_core::db_contract::CredentialAddition,
    ) -> Result<(), fandhe_auth_core::db_contract::StoreError> {
        Err(fandhe_auth_core::db_contract::StoreError::Unknown)
    }

    fn register_credential(
        &self,
        credential: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.register_now(credential))
    }

    // 失効済みを含めない（AUDB-54）。
    fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            g.creds
                .iter()
                .filter(|(p, _, revoked)| p == principal && !revoked)
                .map(|(_, id, _)| StoredCredential::new(id.clone(), None, 0))
                .collect()
        }))
    }

    fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl RevocationStore for MemoryEnrollmentStore {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: std::num::NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = r.into_parts();
        ready(self.revoke_now(&r))
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}
