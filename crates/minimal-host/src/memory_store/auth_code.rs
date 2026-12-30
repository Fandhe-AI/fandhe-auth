//! 認可コードの発行と交換、再提示による発行物の失効（`AUDB-10`・`AUDB-11`・`AUDB-48`・`AUDB-52`）。
//!
//! 交換は発行物の refresh で新しい系列を同じ単位で始め、持ち主はコードに結び付いたセッションにする。
//! 再提示とセッションの失効は、発行物とその系列の両方を失効させる（[`revoke_issued_of_sessions`]）。

use std::collections::HashSet;

use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeGrant, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, Recorded, Rejection, SessionId, SessionScope, StoreError,
};

use super::digest::{Digest, sha256, sha256_session};
use super::records::{ChangeEntry, Target, check_kinds};
use super::refresh::{LineageOwner, end_lineage, start_lineage};
use super::session::SessionRow;
use super::{MemoryStore, State, fail_at, rejected};

#[derive(Clone)]
pub(super) struct AuthCodeRow {
    grant: AuthCodeGrant,
    session: Digest,
    expires_at_ms: i64,
    consumed: bool,
    issued: Option<IssuedRow>,
}

/// 最初の交換の発行物。
#[derive(Clone, PartialEq, Eq)]
struct IssuedRow {
    /// 交換で始めた系列。refresh の値は系列の側だけが持つ。
    lineage: u64,
    access_jti: AccessTokenJti,
    access_expires_at_ms: i64,
    revoked: bool,
}

/// 認可コードの交換の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeInjection {
    /// 成功の経路: コードの消費の後。
    AfterConsume,
    /// 成功の経路: 系列を始めた後、発行物の保存の前。
    AfterLineageStart,
    /// 成功の経路: 発行物の保存の後。
    AfterIssue,
    /// 成功の経路: 発行の記録の後。
    AfterIssueRecord,
    /// 再提示の経路: 発行物の失効の後。
    AfterRevoke,
    /// 再提示の経路: 系列の失効・記録・通知の後。
    AfterLineageRevoke,
    /// 再提示の経路: 失効の記録の後。
    AfterRevocationRecord,
}

/// 発行物の件数（試験の読み返し。値・jti は持たない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedCounts {
    /// 保存された発行物の件数。
    pub stored: usize,
    /// 失効していない refresh の件数。
    pub live_refresh: usize,
    /// 失効していないアクセストークンの jti の件数。
    pub live_access_jti: usize,
}

/// 対象 1 つ（コード・本人の復旧コード）に紐付く変更の記録の件数（試験の読み返し）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordCounts {
    /// 発行の記録の件数。
    pub issuance: usize,
    /// 失効の記録の件数。
    pub revocation: usize,
}

/// 失効させるセッションのコード交換の発行物を失効させ、再提示の経路と同じ失効の記録を残す。
///
/// 発行物の系列も失効させ、今回失効させた系列の番号を返す。jti の記録は呼び出し側が書く。通知は呼び出し側の `notify` のときだけで、
/// 通知なしの失効では系列も通知なしで失効する（後のコードの再提示でも、失効済みの系列には通知を書かない）。
pub(super) fn revoke_issued_of_sessions(
    state: &mut State,
    sessions: &HashSet<Digest>,
    at_ms: i64,
) -> Vec<u64> {
    let mut ended = Vec::new();
    for (key, row) in &mut state.auth_codes {
        if !sessions.contains(&row.session) {
            continue;
        }
        if let Some(issued) = row.issued.as_mut().filter(|i| !i.revoked) {
            issued.revoked = true;
            state.changes.push(ChangeEntry {
                target: Target::AuthCode(*key),
                kind: ChangeKind::Revocation,
                at_ms,
            });
        }
        let lineage = row.issued.as_ref().map(|i| i.lineage);
        if let Some(id) = lineage
            && let Some(row) = state.lineages.get_mut(&id)
            && !row.revoked
        {
            row.revoked = true;
            ended.push(id);
        }
    }
    ended
}

/// 発行物のあるコードのセッションの鍵を付け替える（値の入れ替え）。
///
/// 未交換のコードは付け替えず、交換は `Expired` になる（fail-closed。扱いは未決で、決めるのは利用者）。
pub(super) fn move_issued_session(state: &mut State, from: Digest, to: Digest) {
    for row in state.auth_codes.values_mut() {
        if row.session == from && row.issued.is_some() {
            row.session = to;
        }
    }
}

impl MemoryStore {
    /// 発行の時点ではセッションの有効性を条件にしない（`AUDB-11`）。
    pub(super) fn put_auth_code(&self, code: &NewAuthCode) -> Result<(), StoreError> {
        let key = sha256(code.value().secret());
        let row = AuthCodeRow {
            grant: code.grant().clone(),
            session: sha256_session(code.session()),
            expires_at_ms: code.expires_at_ms(),
            consumed: false,
            issued: None,
        };
        self.atomically(|s| {
            if s.auth_codes.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            s.auth_codes.insert(key, row);
            Ok(())
        })
    }

    pub(super) fn redeem_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        stop: Option<ExchangeInjection>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let (issued, records) = issued.into_parts();
        check_kinds(&records, &[ChangeKind::Issuance, ChangeKind::Revocation])?;
        let key = sha256(code.secret());
        // `None` は「拒否だが書き込みは確定する」経路。
        let grant = self.atomically(|s| {
            let row = s
                .auth_codes
                .get_mut(&key)
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            if row.consumed {
                // 発行物の印と系列の印は別々に見る。先に発行物だけ失効していても系列は閉じる。
                if let Some(first) = row.issued.as_mut() {
                    let newly = !first.revoked;
                    let lineage = first.lineage;
                    first.revoked = true;
                    if newly {
                        fail_at(stop, ExchangeInjection::AfterRevoke)?;
                    }
                    end_lineage(s, lineage, now_ms, None)?;
                    if newly {
                        fail_at(stop, ExchangeInjection::AfterLineageRevoke)?;
                        s.changes.push(ChangeEntry {
                            target: Target::AuthCode(key),
                            kind: ChangeKind::Revocation,
                            at_ms: now_ms,
                        });
                        fail_at(stop, ExchangeInjection::AfterRevocationRecord)?;
                    }
                }
                return Ok(None);
            }
            let session = s.sessions.get(&row.session);
            if now_ms >= row.expires_at_ms
                || !session.is_some_and(|x| x.valid(now_ms) && x.within_idle_timeout(now_ms))
            {
                return Err(rejected(Rejection::Expired));
            }
            // 一致する提示でも、復旧のスコープと未保存は保存していない値と同じ拒否で何も変えない（LIFE-29・AUDB-48）。
            // 不一致の提示はスコープによらず下で消費する（OPRV-32）。
            let matches = row.grant.matches(presented);
            if matches && !session.is_some_and(|x| x.serves_tokens(now_ms)) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            row.consumed = true;
            fail_at(stop, ExchangeInjection::AfterConsume)?;
            if !matches {
                return Ok(None);
            }
            let grant = row.grant.clone();
            let owner = row.session;
            // 値・jti の重複は拒否にせず、消費も残さない（AUDB-28）。
            // 発行先は保存済みのコードのクライアント。提示の値は使わない。
            let client = grant.client().clone();
            let session = LineageOwner::Session(owner);
            let lineage = start_lineage(s, session, client, issued.refresh())
                .map_err(|_| StoreError::Unknown)?;
            fail_at(stop, ExchangeInjection::AfterLineageStart)?;
            s.auth_codes
                .get_mut(&key)
                .ok_or(StoreError::Unknown)?
                .issued = Some(IssuedRow {
                lineage,
                access_jti: issued.access_jti().clone(),
                access_expires_at_ms: issued.access_expires_at_ms(),
                revoked: false,
            });
            // 失効の通知の宛先として、交換したクライアントをセッションに残す。
            let session = s.sessions.get_mut(&owner).ok_or(StoreError::Unknown)?;
            let client = grant.client().as_bytes();
            if !session.clients.iter().any(|c| c.as_slice() == client) {
                session.clients.push(client.to_vec());
            }
            fail_at(stop, ExchangeInjection::AfterIssue)?;
            s.changes.push(ChangeEntry {
                target: Target::AuthCode(key),
                kind: ChangeKind::Issuance,
                at_ms: now_ms,
            });
            fail_at(stop, ExchangeInjection::AfterIssueRecord)?;
            Ok(Some(grant))
        })?;
        grant.ok_or_else(|| rejected(Rejection::AlreadyConsumed))
    }

    /// 試験の準備専用: 未失効で通常のスコープのセッションを 1 件置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ ID があれば `AlreadyRegistered`。
    pub async fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        let key = sha256_session(id);
        self.atomically(|s| {
            if s.sessions.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let row = SessionRow {
                auth_time_ms: Some(auth_time_ms),
                scope: Some(SessionScope::Standard),
                ..SessionRow::seeded(None, created_at_ms, expires_at_ms)
            };
            s.sessions.insert(key, row);
            Ok(())
        })
    }

    /// 試験の準備専用: 置いたセッションを失効済みにする（契約の操作ではない）。
    ///
    /// # Errors
    /// その ID が無ければ `Unknown`。
    pub async fn seed_revoke_session(&self, id: &SessionId) -> Result<(), StoreError> {
        let key = sha256_session(id);
        self.atomically(|s| {
            let row = s.sessions.get_mut(&key).ok_or(StoreError::Unknown)?;
            row.end(row.created_at_ms);
            Ok(())
        })
    }

    /// 試験専用: `at` で失敗させる交換。契約の操作と同じ経路を通る。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        at: ExchangeInjection,
    ) -> Result<AuthCodeGrant, StoreError> {
        self.redeem_auth_code(code, presented, now_ms, issued, Some(at))
    }

    /// 試験の読み返し: コードの最初の交換で保存した発行物の件数。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn count_issued(&self, code: &AuthCodeValue) -> Result<IssuedCounts, StoreError> {
        let key = sha256(code.secret());
        let state = self.lock()?;
        let issued = state.auth_codes.get(&key).and_then(|r| r.issued.as_ref());
        let live_refresh =
            issued.is_some_and(|i| state.lineages.get(&i.lineage).is_some_and(|l| !l.revoked));
        Ok(IssuedCounts {
            stored: usize::from(issued.is_some()),
            live_refresh: usize::from(live_refresh),
            live_access_jti: usize::from(issued.is_some_and(|i| !i.revoked)),
        })
    }

    /// 試験の読み返し: コードに紐付く記録の件数。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn count_records(&self, code: &AuthCodeValue) -> Result<RecordCounts, StoreError> {
        let target = Target::AuthCode(sha256(code.secret()));
        let state = self.lock()?;
        let count = |kind| {
            state
                .changes
                .iter()
                .filter(|c| c.target == target && c.kind == kind)
                .count()
        };
        Ok(RecordCounts {
            issuance: count(ChangeKind::Issuance),
            revocation: count(ChangeKind::Revocation),
        })
    }
}
