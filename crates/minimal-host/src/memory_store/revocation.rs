//! 失効の共通部と、失効の各操作の本体（`AUDB-18`・`AUDB-47`・`AUDB-55`・`AUDB-62`・`AUDB-78`）。
//!
//! - どの操作も `atomically` の 1 回で、失効の印・系列・`jti` の記録・操作の記録・通知を確定する。
//!   戻った時点で、次にロックを取る参照・更新から見える。
//! - 段の順: 認証手段の印 → セッション → 登録 → 系列・コード交換の発行物 → `jti` の記録 → 操作の記録 → 通知。
//! - 失効の条件は「未失効」だけで、期限切れでも失効させる。最初の失効の時刻を保つ。
//! - 名前と操作の形は仮称で、人の確認待ち（`ACPT-7`）。

use std::collections::HashSet;

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AgentRegistrationRevocation, AuthCodeClientId, ChangeKind,
    CredentialRevocation, NewRefresh, PrincipalId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, RefreshLineageRevocation, Rejection, SessionId,
    SessionOrigin, SessionOriginRevocation, SessionRevocation, SessionScope, StoreError,
};

use super::auth_code::revoke_issued_of_sessions;
use super::credential::live_credential;
use super::digest::{Digest, sha256, sha256_session};
use super::outbox::{NoticeTarget, push_notice};
use super::own_session::require_acting;
use super::records::{ChangeEntry, Target, check_kinds};
use super::refresh::{LineageOwner, add_lineage};
use super::{MemoryStore, State, fail_at, rejected};

/// エージェントの登録の行。
#[derive(Clone)]
pub(super) struct AgentRow {
    pub(super) principal: PrincipalId,
    pub(super) revoked_at_ms: Option<i64>,
}

/// 失効の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RevocationInjection {
    AfterCredentialMark,
    AfterSessions,
    AfterAgents,
    AfterLineages,
    AfterLineageRecords,
    AfterRecord,
    AfterNotice,
    BeforeCommit,
}

/// 1 回の失効で変える対象。`sessions`・`agents` は未失効のものだけを入れる。
pub(super) struct Plan {
    pub(super) sessions: Vec<Digest>,
    pub(super) agents: Vec<AgentRegistrationId>,
    /// この持ち主の未失効の系列を失効させる。
    pub(super) owners: HashSet<LineageOwner>,
}

/// 持ち主が該当する未失効の系列に印を立て、新しく失効した系列の番号を返す。
pub(super) fn mark_lineages(state: &mut State, owners: &HashSet<LineageOwner>) -> Vec<u64> {
    let mut ended: Vec<u64> = state
        .lineages
        .iter_mut()
        .filter(|(_, l)| !l.revoked && owners.contains(&l.owner))
        .map(|(id, l)| {
            l.revoked = true;
            *id
        })
        .collect();
    ended.sort_unstable();
    ended
}

/// 系列の全ての `jti` の失効を記録する。
pub(super) fn record_jtis(state: &mut State, lineages: &[u64], at_ms: i64) {
    for token in state.refreshes.values() {
        if lineages.contains(&token.lineage) {
            state.changes.push(ChangeEntry {
                target: Target::RefreshJti(token.jti.clone()),
                kind: ChangeKind::Revocation,
                at_ms,
            });
        }
    }
}

/// 操作の記録を、渡された種別ごとに 1 件残す。
pub(super) fn record_change(state: &mut State, target: &Target, kinds: &[ChangeKind], at_ms: i64) {
    for kind in kinds {
        state.changes.push(ChangeEntry {
            target: target.clone(),
            kind: *kind,
            at_ms,
        });
    }
}

/// 失効・記録と、`notify` のときは通知（セッション×クライアント・登録・系列ごと）を書く。
pub(super) fn apply(
    state: &mut State,
    plan: &Plan,
    record: &Target,
    kinds: &[ChangeKind],
    at_ms: i64,
    notify: bool,
    stop: Option<RevocationInjection>,
) -> Result<(), StoreError> {
    for key in &plan.sessions {
        let row = state.sessions.get_mut(key).ok_or(StoreError::Unknown)?;
        row.end(at_ms);
    }
    fail_at(stop, RevocationInjection::AfterSessions)?;
    for id in &plan.agents {
        let row = state.agents.get_mut(id).ok_or(StoreError::Unknown)?;
        row.revoked_at_ms.get_or_insert(at_ms);
    }
    fail_at(stop, RevocationInjection::AfterAgents)?;
    let mut ended = mark_lineages(state, &plan.owners);
    // 通知なしの失効（`owners` が空）でも、そのセッションの発行物は残さない。
    let mut sessions: HashSet<Digest> = plan.sessions.iter().copied().collect();
    sessions.extend(plan.owners.iter().filter_map(|o| match o {
        LineageOwner::Session(key) => Some(*key),
        LineageOwner::Agent(_) => None,
    }));
    ended.extend(revoke_issued_of_sessions(state, &sessions, at_ms));
    ended.sort_unstable();
    fail_at(stop, RevocationInjection::AfterLineages)?;
    record_jtis(state, &ended, at_ms);
    fail_at(stop, RevocationInjection::AfterLineageRecords)?;
    record_change(state, record, kinds, at_ms);
    fail_at(stop, RevocationInjection::AfterRecord)?;
    if notify {
        for key in &plan.sessions {
            let clients = state.sessions.get(key).map(|r| r.clients.clone());
            for client in clients.ok_or(StoreError::Unknown)? {
                push_notice(state, NoticeTarget::SessionClient(*key, client))?;
            }
        }
        for id in &plan.agents {
            push_notice(state, NoticeTarget::Agent(id.clone()))?;
        }
        for lineage in ended {
            push_notice(state, NoticeTarget::Lineage(lineage))?;
        }
    }
    fail_at(stop, RevocationInjection::AfterNotice)?;
    fail_at(stop, RevocationInjection::BeforeCommit)
}

/// 本人の行・セッション・登録のどれかがあるか。
fn known_principal(state: &State, principal: &PrincipalId) -> bool {
    state.principals.contains_key(principal)
        || state.credentials.iter().any(|c| c.principal == *principal)
        || state
            .sessions
            .values()
            .any(|s| s.principal.as_ref() == Some(principal))
        || state.agents.values().any(|a| a.principal == *principal)
}

/// 本人の全セッション（`keep` 以外）を対象にする。失効済みのセッションの系列も含める。
///
/// `keep` は本人の未失効のセッションのときだけ残る。ほかは無視する。
fn plan_of_principal(state: &State, principal: &PrincipalId, keep: Option<&SessionId>) -> Plan {
    let keep = keep.map(sha256_session);
    let mut plan = Plan {
        sessions: Vec::new(),
        agents: Vec::new(),
        owners: HashSet::new(),
    };
    for (key, row) in &state.sessions {
        if row.principal.as_ref() != Some(principal) {
            continue;
        }
        let live = row.revoked_at_ms.is_none();
        if live && keep == Some(*key) {
            continue;
        }
        if live {
            plan.sessions.push(*key);
        }
        plan.owners.insert(LineageOwner::Session(*key));
    }
    plan
}

/// 本人の全セッション・全登録とその系列を対象にする（本人単位の失効と復旧の完了）。
pub(super) fn plan_of_whole_principal(state: &State, principal: &PrincipalId) -> Plan {
    let mut plan = plan_of_principal(state, principal, None);
    for (id, agent) in &state.agents {
        if agent.principal != *principal {
            continue;
        }
        if agent.revoked_at_ms.is_none() {
            plan.agents.push(id.clone());
        }
        plan.owners.insert(LineageOwner::Agent(id.clone()));
    }
    plan
}

impl MemoryStore {
    /// 認証セッション 1 件の失効。`notify` のときはそのセッションの系列も失効させて通知する。
    /// `notify` でなくても、コードの交換で始めた系列は通知なしで失効する。
    ///
    /// 未知と失効済みは同じ拒否（`THRT-25`）。
    pub(super) fn end_session(
        &self,
        revocation: Recorded<SessionRevocation>,
        notify: bool,
        stop: Option<RevocationInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Revocation])?;
        let key = sha256_session(change.id());
        self.atomically(|s| {
            if !s
                .sessions
                .get(&key)
                .is_some_and(|r| r.revoked_at_ms.is_none())
            {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            let owners = if notify {
                HashSet::from([LineageOwner::Session(key)])
            } else {
                HashSet::new()
            };
            let plan = Plan {
                sessions: vec![key],
                agents: Vec::new(),
                owners,
            };
            let target = Target::Session(key);
            apply(s, &plan, &target, &kinds, change.at_ms(), notify, stop)
        })
    }

    /// 接続 ID で確立した未失効のセッションと、その系列の失効。通知は書かない。
    ///
    /// 対象が 0 件なら何も変えず `Ok`（`AUDB-78`）。
    pub(super) fn end_connection_sessions(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Revocation])?;
        let SessionOrigin::ExternalLogin(connection) = change.origin() else {
            return Err(StoreError::Unknown);
        };
        self.atomically(|s| {
            let sessions: Vec<Digest> = s
                .sessions
                .iter()
                .filter(|(_, r)| {
                    r.revoked_at_ms.is_none()
                        && r.origin == *change.origin()
                        && change
                            .principal()
                            .is_none_or(|p| r.principal.as_ref() == Some(p))
                })
                .map(|(k, _)| *k)
                .collect();
            if sessions.is_empty() {
                return Ok(());
            }
            let owners = sessions.iter().map(|k| LineageOwner::Session(*k)).collect();
            let plan = Plan {
                sessions,
                agents: Vec::new(),
                owners,
            };
            let target = Target::Connection(connection.clone());
            apply(s, &plan, &target, &kinds, change.at_ms(), false, None)
        })
    }

    /// 本人単位の失効（全セッション・全登録・その系列）。
    pub(super) fn end_principal(
        &self,
        revocation: Recorded<PrincipalRevocation>,
        stop: Option<RevocationInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Revocation])?;
        let principal = change.principal();
        self.atomically(|s| {
            if !known_principal(s, principal) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            let plan = plan_of_whole_principal(s, principal);
            let target = Target::Principal(principal.clone());
            apply(s, &plan, &target, &kinds, change.at_ms(), true, stop)
        })
    }

    /// 本人の全セッション（残す 1 件を除く）の失効。登録は変えない。
    pub(super) fn end_principal_sessions(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
        stop: Option<RevocationInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Revocation])?;
        let principal = change.principal();
        self.atomically(|s| {
            if !known_principal(s, principal) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            // 残す行（操作している側）だけに、期限と通常のスコープを求める（`SESS-19`・`SESS-28`）。
            // 失効済みの行は残す対象にならない。
            let refused_keep = change.keep_session().is_some_and(|keep| {
                s.sessions.get(&sha256_session(keep)).is_some_and(|r| {
                    r.principal.as_ref() == Some(principal)
                        && r.revoked_at_ms.is_none()
                        && !(r.valid(change.at_ms())
                            && r.scope == Some(SessionScope::Standard)
                            && r.within_idle_timeout(change.at_ms()))
                })
            });
            if refused_keep {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            let plan = plan_of_principal(s, principal, change.keep_session());
            let target = Target::Principal(principal.clone());
            apply(s, &plan, &target, &kinds, change.at_ms(), true, stop)
        })
    }

    /// 認証手段の失効と、本人のセッション（残す 1 件を除く）の失効。登録状態は変えない（`IDLK-21`）。
    ///
    /// 未知・他の本人のもの・失効済みは同じ拒否（`THRT-25`）。
    pub(super) fn end_credential(
        &self,
        revocation: Recorded<CredentialRevocation>,
        stop: Option<RevocationInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Revocation])?;
        // 適用済みの番号を持たないので、台帳の記録を伴う呼び出しは何も変えない（黙って無視しない）。
        if change.ledger_entry().is_some() {
            return Err(StoreError::Unknown);
        }
        let principal = change.principal();
        self.atomically(|s| {
            // 操作中のセッションの条件は、何も書く前に同じロックの中で確かめる（`AUDB-2`・`THRT-25`）。
            require_acting(s, change.acting())?;
            let credential = live_credential(s, principal, change.credential_id())
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            credential.revoked_at_ms = Some(change.at_ms());
            fail_at(stop, RevocationInjection::AfterCredentialMark)?;
            let plan = plan_of_principal(s, principal, change.keep_session());
            let target = Target::Credential(change.credential_id().clone());
            apply(s, &plan, &target, &kinds, change.at_ms(), true, stop)
        })
    }

    /// エージェントの登録とその系列の失効。未知と失効済みは同じ拒否（`THRT-25`）。
    pub(super) fn end_agent(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
        stop: Option<RevocationInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Revocation])?;
        let id = change.id();
        self.atomically(|s| {
            if !s.agents.get(id).is_some_and(|a| a.revoked_at_ms.is_none()) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            let plan = Plan {
                sessions: Vec::new(),
                agents: vec![id.clone()],
                owners: HashSet::from([LineageOwner::Agent(id.clone())]),
            };
            let target = Target::Agent(id.clone());
            apply(s, &plan, &target, &kinds, change.at_ms(), true, stop)
        })
    }

    /// 提示された refresh の系列 1 本の失効（`OPRV-53`）。消費済み・期限切れの値でも失効させる。
    ///
    /// 未知と失効済みは同じ拒否（`THRT-25`）。
    pub(super) fn end_presented_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        check_kinds(&records, &[ChangeKind::Revocation])?;
        let presented = sha256(change.presented().secret());
        self.atomically(|s| {
            let lineage = s
                .refreshes
                .get(&presented)
                .map(|r| r.lineage)
                .ok_or_else(|| rejected(Rejection::Expired))?;
            // 発行先でないクライアントは、失効の印を付ける前に同じ拒否にする（OPRV-53）。
            let row = s
                .lineages
                .get_mut(&lineage)
                .filter(|l| !l.revoked && l.client == *change.client())
                .ok_or_else(|| rejected(Rejection::Expired))?;
            row.revoked = true;
            record_jtis(s, &[lineage], change.at_ms());
            push_notice(s, NoticeTarget::Lineage(lineage))
        })
    }

    /// 試験の準備専用: エージェントの登録を 1 件置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ ID があれば `AlreadyRegistered`。
    pub async fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        principal: &PrincipalId,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            if s.agents.contains_key(registration) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let row = AgentRow {
                principal: principal.clone(),
                revoked_at_ms: None,
            };
            s.agents.insert(registration.clone(), row);
            Ok(())
        })
    }

    /// 試験の準備専用: 置いた登録が持ち主の系列と未消費の refresh を 1 件置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 登録が無ければ `Unknown`。同じ値か jti があれば `AlreadyRegistered`。
    pub async fn seed_agent_refresh(
        &self,
        registration: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            if !s.agents.contains_key(registration) {
                return Err(StoreError::Unknown);
            }
            let owner = LineageOwner::Agent(registration.clone());
            add_lineage(s, owner, client.clone(), first)
        })
    }
}
