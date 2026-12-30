//! 本人が識別子で指した認証セッション 1 件の失効（`SESS-29`）。

use std::collections::HashSet;

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, ChangeKind, OwnSessionRevocation, OwnSessionRevoked, PrincipalId,
    Recorded, Rejection, SessionId, SessionScope, StoreError,
};

use super::digest::sha256_session;
use super::records::{Target, check_kinds};
use super::refresh::LineageOwner;
use super::revocation::{Plan, apply};
use super::{MemoryStore, State, rejected};

/// 操作中の行が同じ本人・未失効・期限内・通常のスコープでなければ一様の拒否（`LIFE-29`・`THRT-25`）。
fn require_acting_row(
    state: &State,
    session: &SessionId,
    principal: &PrincipalId,
    at_ms: i64,
) -> Result<(), StoreError> {
    state
        .sessions
        .get(&sha256_session(session))
        .filter(|r| {
            r.principal.as_ref() == Some(principal)
                && r.valid(at_ms)
                && r.scope == Some(SessionScope::Standard)
        })
        .map(|_| ())
        .ok_or_else(|| rejected(Rejection::AlreadyConsumed))
}

/// 書き込みの条件。呼ぶ側は書き込みと同じロックの中で使う（`AUDB-2`）。
pub(super) fn require_acting(
    state: &State,
    acting: &ActingSessionCondition,
) -> Result<(), StoreError> {
    require_acting_row(state, acting.session(), acting.principal(), acting.at_ms())?;
    state
        .sessions
        .get(&sha256_session(acting.session()))
        .filter(|r| r.within_idle_timeout(acting.at_ms()))
        .map(|_| ())
        .ok_or_else(|| rejected(Rejection::AlreadyConsumed))
}

impl MemoryStore {
    /// 対象（本人・識別子・未失効）と操作中のセッション（同じ本人・未失効・期限内・通常のスコープ）の確認と、
    /// 失効・系列・通知・記録を 1 回のロックで行う（`SESS-29`・`LIFE-29`・`AUDB-2`・`AUDB-62`）。
    ///
    /// 0 件は理由を区別せず同じ拒否（`THRT-25`）。
    pub(super) fn end_own_session(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> Result<OwnSessionRevoked, StoreError> {
        let (change, records) = revocation.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Revocation])?;
        let current = sha256_session(change.current());
        self.atomically(|s| {
            require_acting_row(s, change.current(), change.principal(), change.at_ms())?;
            let key = s
                .sessions
                .iter()
                .find(|(_, r)| {
                    r.principal.as_ref() == Some(change.principal())
                        && r.handle.as_ref() == Some(change.handle())
                        && r.revoked_at_ms.is_none()
                })
                .map(|(k, _)| *k)
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            let plan = Plan {
                sessions: vec![key],
                agents: Vec::new(),
                owners: HashSet::from([LineageOwner::Session(key)]),
            };
            let target = Target::Session(key);
            apply(s, &plan, &target, &kinds, change.at_ms(), true, None)?;
            Ok(if key == current {
                OwnSessionRevoked::Current
            } else {
                OwnSessionRevoked::Other
            })
        })
    }
}
