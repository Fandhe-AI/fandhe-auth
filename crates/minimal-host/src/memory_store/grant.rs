//! 最初の passkey の登録の許可の発行・消費・照会（`AUDB-79`・`IDLK-22`・`IDLK-23`）。
//!
//! 書き込みは 1 単位で確定する（`AUDB-2`）。消費と照会は同じロックの中で連結・接続・本人の有効性を見る。
//! 連結は実際の行の有無で判定し、行が無ければ拒否する。復元の後の全部の取り消しは契約の操作が無く、持たない。
//! `sid` のセッションの有効性は条件にしない（契約の成立条件に無い）。

use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialEnrollment, ExternalIdentityKey, FirstPasskeyGrantRedemption,
    FirstPasskeyGrantRoute, NewFirstPasskeyGrant, PendingFirstPasskeyGrant, PrincipalId, Recorded,
    Rejection, SessionId, StoreError,
};

use super::credential::{enrollment_of, insert_credential, mark_enrolled};
use super::digest::{Digest, sha256_session};
use super::identity::record_principal;
use super::records::check_kinds;
use super::{MemoryStore, State, fail_at, rejected};

/// 許可の行の状態。未消費から他の 2 つへの 1 方向だけ。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GrantStatus {
    Pending,
    Consumed,
    Revoked,
}

/// 許可の行。`sid` はハッシュで持つ（`SECR-34`）。`Debug` は付けない。
#[derive(Clone)]
pub(super) struct GrantRow {
    pub(super) principal: PrincipalId,
    identity: ExternalIdentityKey,
    sid: Digest,
    expires_at_ms: i64,
    pub(super) status: GrantStatus,
    route: FirstPasskeyGrantRoute,
}

/// 発行の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GrantIssueStop {
    AfterRevokeOld,
    AfterInsertNew,
    AfterRecord,
    BeforeCommit,
}

/// 消費の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GrantConsumeStop {
    AfterGrantUpdate,
    AfterCredentialInsert,
    AfterEnrollmentUpdate,
    AfterRecord,
    BeforeCommit,
}

/// 連結が残り、接続と本人が有効か。消費と照会が同じ判定を使う。
fn binding_is_live(state: &State, row: &GrantRow) -> bool {
    state
        .links
        .iter()
        .any(|(k, p)| *k == row.identity && *p == row.principal)
        && !state
            .inactive_connections
            .contains(row.identity.connection_id())
        && !state.inactive_principals.contains(&row.principal)
}

impl MemoryStore {
    /// 旧い未消費の許可の取り消し・新しい許可・記録を 1 単位で書く（`AUDB-79` の (a)）。
    ///
    /// 無効な本人と行の無い本人は `AlreadyConsumed`（`LIFE-52`・`LIFE-54`）。
    pub(super) fn issue_grant(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
        stop: Option<GrantIssueStop>,
    ) -> Result<(), StoreError> {
        let (change, records) = grant.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::FirstPasskeyGrantIssuance])?;
        let principal = change.principal();
        self.atomically(|s| {
            if s.inactive_principals.contains(principal) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            match enrollment_of(s, principal) {
                Some(CredentialEnrollment::NotEnrolled) => {}
                Some(CredentialEnrollment::Enrolled) => {
                    return Err(rejected(Rejection::AlreadyRegistered));
                }
                None => return Err(rejected(Rejection::AlreadyConsumed)),
            }
            if s.grants.contains_key(change.id()) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            // 期限によらず取り消し、有効な許可を 1 本人に高々 1 件にする。
            for row in s.grants.values_mut() {
                if row.principal == *principal && row.status == GrantStatus::Pending {
                    row.status = GrantStatus::Revoked;
                }
            }
            fail_at(stop, GrantIssueStop::AfterRevokeOld)?;
            let row = GrantRow {
                principal: principal.clone(),
                identity: change.identity().clone(),
                sid: sha256_session(change.sid()),
                expires_at_ms: change.expires_at_ms(),
                status: GrantStatus::Pending,
                route: FirstPasskeyGrantRoute::Reissue,
            };
            s.grants.insert(change.id().clone(), row);
            fail_at(stop, GrantIssueStop::AfterInsertNew)?;
            // 発行の入力は時刻を持たないので、記録の時刻は 0（`AUDB-16`）。
            record_principal(s, principal, &kinds, 0);
            fail_at(stop, GrantIssueStop::AfterRecord)?;
            fail_at(stop, GrantIssueStop::BeforeCommit)
        })
    }

    /// 許可の消費・認証手段・登録状態・記録を 1 単位で書く（`AUDB-79`・`AUDB-8`）。
    ///
    /// 不一致・無効は一様に `AlreadyConsumed` にする（`THRT-25`）。判定の順は変えない。
    pub(super) fn consume_grant(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
        stop: Option<GrantConsumeStop>,
    ) -> Result<(), StoreError> {
        let (change, records) = redemption.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::FirstPasskeyGrantConsumption])?;
        let principal = change.principal();
        let sid = sha256_session(change.sid());
        self.atomically(|s| {
            let uniform = || rejected(Rejection::AlreadyConsumed);
            let row = s
                .grants
                .get(change.id())
                .filter(|r| {
                    r.status == GrantStatus::Pending
                        && r.principal == *principal
                        && r.identity == *change.identity()
                        && r.sid == sid
                })
                .ok_or_else(uniform)?;
            if !binding_is_live(s, row) {
                return Err(uniform());
            }
            // ちょうどは期限切れ（`AUDB-16`）。
            if now_ms >= row.expires_at_ms {
                return Err(rejected(Rejection::Expired));
            }
            match enrollment_of(s, principal) {
                Some(CredentialEnrollment::NotEnrolled) => {}
                Some(CredentialEnrollment::Enrolled) => {
                    return Err(rejected(Rejection::AlreadyRegistered));
                }
                None => return Err(uniform()),
            }
            s.grants.get_mut(change.id()).ok_or_else(uniform)?.status = GrantStatus::Consumed;
            fail_at(stop, GrantConsumeStop::AfterGrantUpdate)?;
            insert_credential(s, principal, change.credential().credential_id())?;
            fail_at(stop, GrantConsumeStop::AfterCredentialInsert)?;
            mark_enrolled(s, principal);
            fail_at(stop, GrantConsumeStop::AfterEnrollmentUpdate)?;
            record_principal(s, principal, &kinds, now_ms);
            fail_at(stop, GrantConsumeStop::AfterRecord)?;
            fail_at(stop, GrantConsumeStop::BeforeCommit)
        })
    }

    /// 有効な許可を状態を変えずに返す。有効でない理由は区別せず `Ok(None)`（`THRT-25`）。
    pub(super) fn find_grant(
        &self,
        principal: &PrincipalId,
        sid: &SessionId,
        now_ms: i64,
    ) -> Result<Option<PendingFirstPasskeyGrant>, StoreError> {
        let sid = sha256_session(sid);
        let state = self.lock()?;
        if enrollment_of(&state, principal) != Some(CredentialEnrollment::NotEnrolled) {
            return Ok(None);
        }
        let found = state.grants.iter().find(|(_, r)| {
            r.status == GrantStatus::Pending
                && r.principal == *principal
                && r.sid == sid
                && now_ms < r.expires_at_ms
                && binding_is_live(&state, r)
        });
        Ok(
            found
                .map(|(id, r)| PendingFirstPasskeyGrant::new(id.clone(), r.expires_at_ms, r.route)),
        )
    }
}
