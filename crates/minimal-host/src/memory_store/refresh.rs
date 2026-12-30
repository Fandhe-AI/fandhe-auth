//! refresh の回転と、再利用の検知による系列の失効（`AUDB-17`・`AUDB-18`・`AUDB-48`）。
//!
//! 系列の持ち主は認証セッションかエージェントの登録で、登録が持ち主の系列の再利用は登録も失効させる（`AUDB-55`）。

use std::collections::HashSet;

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AuthCodeClientId, ChangeKind, NewRefresh, Recorded, RefreshJti,
    RefreshRotation, RefreshRotationOutcome, Rejection, SessionScope, StoreError,
};

use super::digest::{Digest, sha256};
use super::outbox::{NoticeTarget, push_notice};
use super::records::{ChangeEntry, Target, check_kinds};
use super::revocation::{mark_lineages, record_change, record_jtis};
use super::session::SessionRow;
use super::{MemoryStore, State, fail_at, rejected};

/// 系列の持ち主。
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum LineageOwner {
    Session(Digest),
    Agent(AgentRegistrationId),
}

#[derive(Clone)]
pub(super) struct LineageRow {
    pub(super) owner: LineageOwner,
    /// 発行先のクライアント。系列の作成後は変えない。
    pub(super) client: AuthCodeClientId,
    pub(super) revoked: bool,
}

#[derive(Clone)]
pub(super) struct RefreshRow {
    pub(super) jti: RefreshJti,
    pub(super) lineage: u64,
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
    /// 再利用の経路: 全部を書いた後、確定の直前。
    BeforeReuseCommit,
    /// 再利用の経路: 系列の通知の後。
    AfterLineageNotice,
    /// 登録が持ち主の再利用の経路: 登録を失効させた後。
    AfterRegistrationRevoke,
    /// 同上: 登録のほかの系列を失効させた後。
    AfterSiblingLineages,
    /// 同上: ほかの系列の失効の記録の後。
    AfterSiblingRecords,
    /// 同上: 登録の変更の記録の後。
    AfterChangeRecord,
    /// 同上: 登録とほかの系列の通知の後。
    AfterRegistrationNotice,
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

/// 再利用の検知の失効。系列と、持ち主が登録なら登録とそのほかの系列を失効させる（`AUDB-18`・`AUDB-55`）。
///
/// 失効済みのものは変えない。系列が失効済みでも、持ち主の登録が未失効なら登録は失効させる。
fn end_reused(
    state: &mut State,
    lineage: u64,
    at_ms: i64,
    stop: Option<RotateInjection>,
) -> Result<(), StoreError> {
    let owner = state
        .lineages
        .get(&lineage)
        .ok_or(StoreError::Unknown)?
        .owner
        .clone();
    let mut changed = end_lineage(state, lineage, at_ms, stop)?;
    if let LineageOwner::Agent(id) = &owner
        && let Some(agent) = state.agents.get_mut(id)
        && agent.revoked_at_ms.is_none()
    {
        agent.revoked_at_ms = Some(at_ms);
        changed = true;
        fail_at(stop, RotateInjection::AfterRegistrationRevoke)?;
        let siblings = mark_lineages(state, &HashSet::from([owner.clone()]));
        fail_at(stop, RotateInjection::AfterSiblingLineages)?;
        record_jtis(state, &siblings, at_ms);
        fail_at(stop, RotateInjection::AfterSiblingRecords)?;
        let target = Target::Agent(id.clone());
        record_change(state, &target, &[ChangeKind::Revocation], at_ms);
        fail_at(stop, RotateInjection::AfterChangeRecord)?;
        push_notice(state, NoticeTarget::Agent(id.clone()))?;
        for sibling in siblings {
            push_notice(state, NoticeTarget::Lineage(sibling))?;
        }
        fail_at(stop, RotateInjection::AfterRegistrationNotice)?;
    }
    if changed {
        fail_at(stop, RotateInjection::BeforeReuseCommit)?;
    }
    Ok(())
}

/// 系列を失効させ、全 jti の失効の記録と通知を書く。失効済みなら何も書かず `false`。
pub(super) fn end_lineage(
    state: &mut State,
    lineage: u64,
    at_ms: i64,
    stop: Option<RotateInjection>,
) -> Result<bool, StoreError> {
    let row = state
        .lineages
        .get_mut(&lineage)
        .ok_or(StoreError::Unknown)?;
    if row.revoked {
        return Ok(false);
    }
    row.revoked = true;
    fail_at(stop, RotateInjection::AfterLineageRevoke)?;
    record_jtis(state, &[lineage], at_ms);
    fail_at(stop, RotateInjection::AfterRevocationRecords)?;
    push_notice(state, NoticeTarget::Lineage(lineage))?;
    fail_at(stop, RotateInjection::AfterLineageNotice)?;
    Ok(true)
}

/// 同じ値か同じ jti の行があるか。
fn taken(state: &State, key: &Digest, jti: &RefreshJti) -> bool {
    state.refreshes.contains_key(key) || state.refreshes.values().any(|r| r.jti == *jti)
}

/// `owner` の新しい系列と、未消費の refresh を 1 件置く。
pub(super) fn add_lineage(
    state: &mut State,
    owner: LineageOwner,
    client: AuthCodeClientId,
    first: &NewRefresh,
) -> Result<(), StoreError> {
    start_lineage(state, owner, client, first).map(drop)
}

/// [`add_lineage`] と同じで、始めた系列の番号を返す。
pub(super) fn start_lineage(
    state: &mut State,
    owner: LineageOwner,
    client: AuthCodeClientId,
    first: &NewRefresh,
) -> Result<u64, StoreError> {
    let key = sha256(first.secret());
    if taken(state, &key, first.jti()) {
        return Err(rejected(Rejection::AlreadyRegistered));
    }
    // 系列は消さないので、件数がそのまま次の番号になる。
    let lineage = u64::try_from(state.lineages.len()).map_err(|_| StoreError::Unknown)?;
    let row = LineageRow {
        owner,
        client,
        revoked: false,
    };
    state.lineages.insert(lineage, row);
    let token = RefreshRow {
        jti: first.jti().clone(),
        lineage,
        expires_at_ms: first.expires_at_ms(),
        consumed: false,
    };
    state.refreshes.insert(key, token);
    Ok(lineage)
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
            let family = s.lineages.get(&lineage).ok_or(StoreError::Unknown)?;
            // 発行先でないクライアントは拒否して何も変えない（OPRV-53）。消費済みの判定より先に置くのは
            // 根拠: AUDB-18・D-2026-12-29-2 の (3)(d)。
            if family.client != *change.client() {
                return Err(rejected(Rejection::Expired));
            }
            // 消費済みの提示は、持ち主や期限によらず再利用（AUDB-18）。
            if row.consumed {
                end_reused(s, lineage, now_ms, stop)?;
                return Ok(RefreshRotationOutcome::ReuseDetected);
            }
            let owner = family.owner.clone();
            let owner_valid = match &owner {
                LineageOwner::Session(key) => s
                    .sessions
                    .get(key)
                    .is_some_and(|x| x.serves_tokens(now_ms) && x.within_idle_timeout(now_ms)),
                LineageOwner::Agent(id) => {
                    s.agents.get(id).is_some_and(|a| a.revoked_at_ms.is_none())
                }
            };
            if family.revoked || !owner_valid || now_ms >= row.expires_at_ms {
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
            // 回転と同じ書き込みで最後の操作の時刻を進める。間引かず、後ろへ戻さない（SESS-19・SESS-20）。
            if let LineageOwner::Session(key) = &owner {
                let row = s.sessions.get_mut(key).ok_or(StoreError::Unknown)?;
                row.last_active_at_ms = row.last_active_at_ms.max(now_ms);
            }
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
    pub async fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        self.put_refresh(first, client, i64::MAX, false)
    }

    /// 試験の準備専用: 持ち主のセッションの期限と失効を指定して置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ値か jti があれば `AlreadyRegistered`。
    pub async fn seed_refresh_with_owner(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
        owner_expires_at_ms: i64,
        owner_revoked: bool,
    ) -> Result<(), StoreError> {
        self.put_refresh(first, client, owner_expires_at_ms, owner_revoked)
    }

    fn put_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
        owner_expires_at_ms: i64,
        owner_revoked: bool,
    ) -> Result<(), StoreError> {
        // 持ち主のセッションは、実際のセッション ID と重ならない refresh のハッシュを鍵にする。
        let key = sha256(first.secret());
        self.atomically(|s| {
            if s.sessions.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let mut owner = SessionRow {
                scope: Some(SessionScope::Standard),
                ..SessionRow::seeded(None, 0, owner_expires_at_ms)
            };
            // 回転の時刻は準備では渡らないので、refresh の期限までを無操作の期限の内にする（SESS-19）。
            owner.last_active_at_ms = first.expires_at_ms();
            if owner_revoked {
                owner.end(0);
            }
            s.sessions.insert(key, owner);
            add_lineage(s, LineageOwner::Session(key), client.clone(), first)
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
            .filter(|n| matches!(n.target, Some(NoticeTarget::Lineage(l)) if lineages.contains(&l)))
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
