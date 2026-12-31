//! 認証セッションの値の回転・入れ替えと、再認証の記録（`SESS-10`〜`SESS-13`・`AUDB-2`・`AUDB-49`）。
//!
//! どれも `atomically` の 1 回で状態と記録を確定する。拒否の理由は区別しない（`THRT-25`）。
//! 名前と操作の形は仮称で、人の確認待ち（`ACPT-7`）。

use std::collections::HashSet;

use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, Recorded, Rejection, SessionReauthentication, SessionRecord,
    SessionRenewal, SessionScope, StoreError,
};

use super::auth_code::move_issued_session;
use super::digest::{Digest, sha256_session, sha256_value_hash};
use super::records::{Target, check_kinds};
use super::refresh::LineageOwner;
use super::revocation::{Plan, RevocationInjection, apply, record_change};
use super::session::{SessionRow, add_row, new_row};
use super::{MemoryStore, State, fail_at, rejected};

/// 値の回転の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRotateInjection {
    /// 旧い行の失効と記録の後、通知の前。
    AfterRevoke,
    /// 通知の後。
    AfterNotice,
    /// 新しい行と記録の保存の後、確定の前。
    AfterSave,
}

/// 行の保存・値の入れ替え・再認証の記録の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionWriteInjection {
    /// 状態の変更の後、記録の前。
    AfterState,
    /// 記録の後、確定の前。
    AfterRecord,
}

/// 再認証の対象の行。有効で無操作の期限の内にあり、スコープに通常を保存したものだけ（`LIFE-29`・`AUDB-49`・`SESS-19`）。
fn reauthenticable(
    state: &mut State,
    key: Digest,
    at_ms: i64,
) -> Result<&mut SessionRow, StoreError> {
    state
        .sessions
        .get_mut(&key)
        .filter(|r| {
            r.valid(at_ms)
                && r.within_idle_timeout(at_ms)
                && r.scope == Some(SessionScope::Standard)
        })
        .ok_or_else(|| rejected(Rejection::Expired))
}

/// 行の鍵を持つ参照を新しい鍵へ付け替える。失効が入れ替え後の系列・発行物・記録に届く（`SESS-12`）。
///
/// 通知の宛先は付け替えない。通知は失効のときだけ書き、入れ替えは未失効の行だけが対象。
fn move_references(state: &mut State, from: Digest, to: Digest) {
    for lineage in state.lineages.values_mut() {
        if lineage.owner == LineageOwner::Session(from) {
            lineage.owner = LineageOwner::Session(to);
        }
    }
    move_issued_session(state, from, to);
    for change in &mut state.changes {
        if change.target == Target::Session(from) {
            change.target = Target::Session(to);
        }
    }
}

impl MemoryStore {
    /// 旧い行の失効・通知と、新しい行の保存を 1 単位で行う。一致する行が無ければ新しい行だけを保存する。
    pub(super) fn rotate_session(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        stop: Option<SessionRotateInjection>,
    ) -> Result<(), StoreError> {
        let (record, records) = record.into_parts();
        let mut kinds = check_kinds(&records, &[ChangeKind::Issuance, ChangeKind::Revocation])?;
        if kinds
            .iter()
            .filter(|k| **k == ChangeKind::Revocation)
            .count()
            != 1
        {
            return Err(StoreError::Unknown);
        }
        kinds.retain(|k| *k != ChangeKind::Revocation);
        let (_, old) = Self::presented_key(presented)?;
        let (key, row) = new_row(&record)?;
        let at_ms = record.created_at_ms();
        self.atomically(|s| {
            if s.sessions.get(&old).is_some_and(|r| r.valid(at_ms)) {
                let plan = Plan {
                    sessions: vec![old],
                    agents: Vec::new(),
                    owners: HashSet::from([LineageOwner::Session(old)]),
                };
                let inner = match stop {
                    Some(SessionRotateInjection::AfterRevoke) => {
                        Some(RevocationInjection::AfterRecord)
                    }
                    Some(SessionRotateInjection::AfterNotice) => {
                        Some(RevocationInjection::AfterNotice)
                    }
                    Some(SessionRotateInjection::AfterSave) | None => None,
                };
                let target = Target::Session(old);
                let revoked = [ChangeKind::Revocation];
                apply(s, &plan, &target, &revoked, at_ms, true, inner)?;
            }
            // 一致する行が無くても、指定した点では必ず失敗させる。
            fail_at(stop, SessionRotateInjection::AfterRevoke)?;
            fail_at(stop, SessionRotateInjection::AfterNotice)?;
            add_row(s, key, row)?;
            record_change(s, &Target::Session(key), &kinds, at_ms);
            fail_at(stop, SessionRotateInjection::AfterSave)
        })
    }

    /// 同じ行の値のハッシュと `auth_time` だけを替える。絶対期限は延ばさない（`SESS-18`）。
    pub(super) fn renew_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
        stop: Option<SessionWriteInjection>,
    ) -> Result<(), StoreError> {
        let (renewal, records) = renewal.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Reauthentication])?;
        let reauthentications = kinds
            .iter()
            .filter(|k| **k == ChangeKind::Reauthentication)
            .count();
        if reauthentications != 1 || kinds.contains(&ChangeKind::Revocation) {
            return Err(StoreError::Unknown);
        }
        let (_, old) = Self::presented_key(presented)?;
        let new = sha256_value_hash(renewal.value_hash())?;
        let at_ms = renewal.at_ms();
        self.atomically(|s| {
            let mut row = reauthenticable(s, old, at_ms)?.clone();
            // 提示値と同じハッシュもここで拒否する（旧い値を残さない）。
            if s.sessions.contains_key(&new) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            row.auth_time_ms = row.auth_time_ms.max(Some(at_ms));
            s.sessions.remove(&old);
            s.sessions.insert(new, row);
            move_references(s, old, new);
            fail_at(stop, SessionWriteInjection::AfterState)?;
            record_change(s, &Target::Session(new), &kinds, at_ms);
            fail_at(stop, SessionWriteInjection::AfterRecord)
        })
    }

    /// 値を変えずに `auth_time` を進める。要る記録の種別は未決なので、1 件以上だけを求める。
    pub(super) fn record_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
        stop: Option<SessionWriteInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = reauthentication.into_parts();
        let kinds = check_kinds(&records, &[])?;
        if kinds.is_empty() {
            return Err(StoreError::Unknown);
        }
        let key = sha256_session(change.id());
        let at_ms = change.at_ms();
        self.atomically(|s| {
            let row = reauthenticable(s, key, at_ms)?;
            row.auth_time_ms = row.auth_time_ms.max(Some(at_ms));
            fail_at(stop, SessionWriteInjection::AfterState)?;
            record_change(s, &Target::Session(key), &kinds, at_ms);
            fail_at(stop, SessionWriteInjection::AfterRecord)
        })
    }

    /// 試験専用: `at` で失敗させる値の回転。契約の操作と同じ経路を通る。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn rotate_session_with_notice_interrupted(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        at: SessionRotateInjection,
    ) -> Result<(), StoreError> {
        self.rotate_session(presented, record, Some(at))
    }

    /// 試験専用: `at` で失敗させる値の入れ替え。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn renew_session_value_interrupted(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
        at: SessionWriteInjection,
    ) -> Result<(), StoreError> {
        self.renew_value(presented, renewal, Some(at))
    }

    /// 試験専用: `at` で失敗させる再認証の記録。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn record_session_reauthentication_interrupted(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
        at: SessionWriteInjection,
    ) -> Result<(), StoreError> {
        self.record_reauthentication(reauthentication, Some(at))
    }
}
