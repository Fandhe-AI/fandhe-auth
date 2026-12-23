//! refresh の回転と、再利用の検知による系列の失効（`AUDB-17`・`AUDB-18`・`AUDB-48`）。
//!
//! 系列の持ち主は認証セッションだけで、エージェントの登録が持ち主の系列（`AUDB-55`）を作る口は無い。
// TODO(#5207): 登録が持ち主の系列と、再利用での登録の失効を足す。

use std::collections::HashSet;

use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, Recorded, RefreshJti, RefreshRotation, RefreshRotationOutcome,
    Rejection, StoreError,
};

use super::auth_code::SessionRow;
use super::digest::{Digest, sha256};
use super::records::{ChangeEntry, Target, check_kinds};
use super::{MemoryStore, State, fail_at, rejected};

#[derive(Clone)]
pub(super) struct LineageRow {
    session: Digest,
    revoked: bool,
}

#[derive(Clone)]
pub(super) struct RefreshRow {
    jti: RefreshJti,
    lineage: u64,
    expires_at_ms: i64,
    consumed: bool,
}

/// 回転の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateInjection {
    /// 旧いものの消費の後。
    AfterConsume,
    /// 新しいものの発行の後。
    AfterIssue,
    /// 全部を書いた後、確定の直前。
    BeforeCommit,
    /// 再利用の経路: 系列を失効させた後。
    AfterLineageRevoke,
    /// 再利用の経路: 失効の記録の後。
    AfterRevocationRecords,
    /// 再利用の経路: 通知の記録の後、確定の直前。
    BeforeReuseCommit,
}

/// refresh の件数（試験の読み返し。jti・値は持たない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshReuseEffects {
    /// 渡した jti のうち保存されている refresh の件数。
    pub stored: usize,
    /// そのうち有効なもの（未消費・系列が未失効・期限内）の件数。
    pub active: usize,
    /// 渡した jti の失効の記録の件数（重複も数える）。
    pub revoked_records: usize,
    /// 渡した jti の発行の記録の件数（重複も数える）。
    pub issued_records: usize,
    /// 保存されている渡した jti の系列に対する通知の記録の件数（重複も数える）。
    pub notices: usize,
}

/// 系列を失効させ、全 jti の失効の記録と通知の記録を残す。失効済みなら何もしない。
fn end_lineage(
    state: &mut State,
    lineage: u64,
    at_ms: i64,
    stop: Option<RotateInjection>,
) -> Result<(), StoreError> {
    let row = state
        .lineages
        .get_mut(&lineage)
        .ok_or(StoreError::Unknown)?;
    if row.revoked {
        return Ok(());
    }
    row.revoked = true;
    fail_at(stop, RotateInjection::AfterLineageRevoke)?;
    for token in state.refreshes.values().filter(|r| r.lineage == lineage) {
        state.changes.push(ChangeEntry {
            target: Target::RefreshJti(token.jti.clone()),
            kind: ChangeKind::Revocation,
            at_ms,
        });
    }
    fail_at(stop, RotateInjection::AfterRevocationRecords)?;
    state.notices.push(lineage);
    fail_at(stop, RotateInjection::BeforeReuseCommit)?;
    Ok(())
}

/// 同じ値か同じ jti の行があるか。
fn taken(state: &State, key: &Digest, jti: &RefreshJti) -> bool {
    state.refreshes.contains_key(key) || state.refreshes.values().any(|r| r.jti == *jti)
}

impl MemoryStore {
    pub(super) fn rotate(
        &self,
        rotation: Recorded<RefreshRotation>,
        stop: Option<RotateInjection>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let (change, records) = rotation.into_parts();
        check_kinds(&records, &[ChangeKind::Issuance, ChangeKind::Revocation])?;
        let presented = sha256(change.presented().secret());
        let next = change.next();
        let next_key = sha256(next.secret());
        let now_ms = change.now_ms();
        self.atomically(|s| {
            let row = s
                .refreshes
                .get(&presented)
                .ok_or_else(|| rejected(Rejection::Expired))?;
            let lineage = row.lineage;
            // 消費済みの提示は、セッションや期限によらず再利用（AUDB-18）。
            if row.consumed {
                end_lineage(s, lineage, now_ms, stop)?;
                return Ok(RefreshRotationOutcome::ReuseDetected);
            }
            let owner = s.lineages.get(&lineage).ok_or(StoreError::Unknown)?;
            let session_valid = s
                .sessions
                .get(&owner.session)
                .is_some_and(|x| x.valid(now_ms));
            if owner.revoked || !session_valid || now_ms >= row.expires_at_ms {
                return Err(rejected(Rejection::Expired));
            }
            if taken(s, &next_key, next.jti()) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            s.refreshes
                .get_mut(&presented)
                .ok_or(StoreError::Unknown)?
                .consumed = true;
            fail_at(stop, RotateInjection::AfterConsume)?;
            let issued = RefreshRow {
                jti: next.jti().clone(),
                lineage,
                expires_at_ms: next.expires_at_ms(),
                consumed: false,
            };
            s.refreshes.insert(next_key, issued);
            fail_at(stop, RotateInjection::AfterIssue)?;
            s.changes.push(ChangeEntry {
                target: Target::RefreshJti(next.jti().clone()),
                kind: ChangeKind::Issuance,
                at_ms: now_ms,
            });
            fail_at(stop, RotateInjection::BeforeCommit)?;
            Ok(RefreshRotationOutcome::Rotated)
        })
    }

    /// 試験の準備専用: 有効な持ち主のセッションつきの系列と、未消費の refresh を 1 件置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ値か jti があれば `AlreadyRegistered`。
    pub async fn seed_refresh(&self, first: &NewRefresh) -> Result<(), StoreError> {
        self.put_refresh(first, i64::MAX, false)
    }

    /// 試験の準備専用: 持ち主のセッションの期限と失効を指定して置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ値か jti があれば `AlreadyRegistered`。
    pub async fn seed_refresh_with_owner(
        &self,
        first: &NewRefresh,
        owner_expires_at_ms: i64,
        owner_revoked: bool,
    ) -> Result<(), StoreError> {
        self.put_refresh(first, owner_expires_at_ms, owner_revoked)
    }

    fn put_refresh(
        &self,
        first: &NewRefresh,
        owner_expires_at_ms: i64,
        owner_revoked: bool,
    ) -> Result<(), StoreError> {
        let key = sha256(first.secret());
        self.atomically(|s| {
            if taken(s, &key, first.jti()) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let lineage = u64::try_from(s.lineages.len()).map_err(|_| StoreError::Unknown)?;
            // 持ち主のセッションは、実際のセッション ID と重ならない refresh のハッシュを鍵にする。
            let session = SessionRow {
                expires_at_ms: owner_expires_at_ms,
                revoked: owner_revoked,
            };
            s.sessions.insert(key, session);
            let owner = LineageRow {
                session: key,
                revoked: false,
            };
            s.lineages.insert(lineage, owner);
            let row = RefreshRow {
                jti: first.jti().clone(),
                lineage,
                expires_at_ms: first.expires_at_ms(),
                consumed: false,
            };
            s.refreshes.insert(key, row);
            Ok(())
        })
    }

    /// 試験専用: `at` で失敗させる回転。注入点は、成立の経路と再利用の経路のそれぞれで通る点だけに掛かる。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        self.rotate(rotation, Some(at))
    }

    /// 試験の読み返し: 渡した jti の保存・有効の件数と、失効・発行の記録と通知の件数。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<RefreshReuseEffects, StoreError> {
        let wanted: HashSet<&RefreshJti> = jtis.iter().collect();
        let state = self.lock()?;
        let rows: Vec<&RefreshRow> = state
            .refreshes
            .values()
            .filter(|r| wanted.contains(&r.jti))
            .collect();
        let active = rows
            .iter()
            .filter(|r| {
                !r.consumed
                    && now_ms < r.expires_at_ms
                    && state.lineages.get(&r.lineage).is_some_and(|l| !l.revoked)
            })
            .count();
        let records = |kind: ChangeKind| {
            state
                .changes
                .iter()
                .filter(|c| c.kind == kind)
                .filter(|c| matches!(&c.target, Target::RefreshJti(j) if wanted.contains(j)))
                .count()
        };
        let lineages: HashSet<u64> = rows.iter().map(|r| r.lineage).collect();
        let notices = state
            .notices
            .iter()
            .filter(|l| lineages.contains(l))
            .count();
        Ok(RefreshReuseEffects {
            stored: rows.len(),
            active,
            revoked_records: records(ChangeKind::Revocation),
            issued_records: records(ChangeKind::Issuance),
            notices,
        })
    }
}
