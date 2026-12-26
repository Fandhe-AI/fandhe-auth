//! 認可コードの発行と交換、再提示による発行物の失効（`AUDB-10`・`AUDB-11`・`AUDB-48`・`AUDB-52`）。
//!
//! 保存した refresh は `IssuedTokenSet` に `RefreshJti` が無いので回転の表へつながず、提示すると拒否になる。
//! 契約の「系列の開始」のうち回転できる系列は作れていない（未実装）。
//!
//! 系列につないでいなくても、セッションの失効はその発行物に届く（[`revoke_issued_of_sessions`]）。
// TODO(#7906): `IssuedTokenSet` の形（共有は未決。決定は #7905）が決まったら系列へつなぐ。

use std::collections::HashSet;

use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeGrant, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, Recorded, Rejection, SessionId, SessionScope, StoreError,
};

use super::digest::{Digest, sha256, sha256_session};
use super::records::{ChangeEntry, Target, check_kinds};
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
    refresh: Digest,
    access_jti: AccessTokenJti,
    refresh_expires_at_ms: i64,
    access_expires_at_ms: i64,
    revoked: bool,
}

/// 認可コードの交換の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeInjection {
    /// 成功の経路: コードの消費の後。
    AfterConsume,
    /// 成功の経路: 発行物の保存の後。
    AfterIssue,
    /// 成功の経路: 発行の記録の後。
    AfterIssueRecord,
    /// 再提示の経路: 発行物の失効の後。
    AfterRevoke,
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
pub(super) fn revoke_issued_of_sessions(state: &mut State, sessions: &HashSet<Digest>, at_ms: i64) {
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
    }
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
                if let Some(first) = row.issued.as_mut().filter(|i| !i.revoked) {
                    first.revoked = true;
                    fail_at(stop, ExchangeInjection::AfterRevoke)?;
                    s.changes.push(ChangeEntry {
                        target: Target::AuthCode(key),
                        kind: ChangeKind::Revocation,
                        at_ms: now_ms,
                    });
                    fail_at(stop, ExchangeInjection::AfterRevocationRecord)?;
                }
                return Ok(None);
            }
            let session_valid = s
                .sessions
                .get(&row.session)
                .is_some_and(|x| x.serves_tokens(now_ms));
            if now_ms >= row.expires_at_ms || !session_valid {
                return Err(rejected(Rejection::Expired));
            }
            row.consumed = true;
            fail_at(stop, ExchangeInjection::AfterConsume)?;
            if !row.grant.matches(presented) {
                return Ok(None);
            }
            row.issued = Some(IssuedRow {
                refresh: sha256(issued.refresh()),
                access_jti: issued.access_jti().clone(),
                refresh_expires_at_ms: issued.refresh_expires_at_ms(),
                access_expires_at_ms: issued.access_expires_at_ms(),
                revoked: false,
            });
            let grant = row.grant.clone();
            // 失効の通知の宛先として、交換したクライアントをセッションに残す。
            let session = s
                .sessions
                .get_mut(&row.session)
                .ok_or(StoreError::Unknown)?;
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
                ..SessionRow::new(None, created_at_ms, expires_at_ms)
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
        let live = usize::from(issued.is_some_and(|i| !i.revoked));
        Ok(IssuedCounts {
            stored: usize::from(issued.is_some()),
            live_refresh: live,
            live_access_jti: live,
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
