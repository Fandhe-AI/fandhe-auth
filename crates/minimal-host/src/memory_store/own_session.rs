//! 本人が識別子で指した認証セッション 1 件の失効（`SESS-29`）。

use std::collections::HashSet;

use fandhe_auth_core::db_contract::{
    ChangeKind, OwnSessionRevocation, OwnSessionRevoked, Recorded, Rejection, SessionScope,
    StoreError,
};

use super::digest::{sha256_handle, sha256_session};
use super::records::{Target, check_kinds};
use super::refresh::LineageOwner;
use super::revocation::{Plan, apply};
use super::{MemoryStore, rejected};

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
        let handle = sha256_handle(change.handle());
        let current = sha256_session(change.current());
        self.atomically(|s| {
            s.sessions
                .get(&current)
                .filter(|r| {
                    r.principal.as_ref() == Some(change.principal())
                        && r.valid(change.at_ms())
                        && r.scope == Some(SessionScope::Standard)
                })
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            let key = s
                .sessions
                .iter()
                .find(|(_, r)| {
                    r.principal.as_ref() == Some(change.principal())
                        && r.handle == Some(handle)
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
