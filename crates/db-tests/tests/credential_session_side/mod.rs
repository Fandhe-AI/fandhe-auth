//! `credential_lifecycle_fake.rs` の偽の実装の、認証セッションと登録状態の側（TASK-236。SESS-38・AUDB-2）。
//! 試験専用で、メモリ実装でも DB の実装でもない。使わない操作は成否不明の誤りを返す。

use super::idle_fake::IdleClock;
use super::{Fake, Fault};
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, CredentialEnrollment, EnrollmentStore, PresentedSession, PrincipalId,
    PrincipalSessionSummary, Recorded, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRenewal, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use std::collections::hash_map::Entry;
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};

pub struct SessionRow {
    pub id: SessionId,
    pub hash: [u8; 32],
    pub principal: Vec<u8>,
    pub expires: i64,
    pub revoked: bool,
    pub scope: Option<SessionScope>,
    pub idle: IdleClock,
}

/// 試験専用のハッシュの代わりで、暗号用ではない。
fn fake_hash(presented: &PresentedSession) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(presented.secret().expose().as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

fn unknown<T: Send>() -> impl Future<Output = Result<T, StoreError>> + Send {
    ready(Err(StoreError::Unknown))
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(fake_hash(presented))
    }
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        let mut g = self.lock();
        let row = g
            .sessions
            .iter_mut()
            .find(|s| s.id.expose() == session.expose() && !s.revoked && s.scope.is_none())
            .ok_or(StoreError::Unknown)?;
        row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        Ok(())
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let mut g = self.lock();
        let id = SessionId::new(format!("s{}", g.sessions.len())).expect("id");
        g.sessions.push(SessionRow {
            id,
            hash: r.value_hash().expose(),
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            revoked: false,
            scope: None,
            idle: IdleClock::new(r.idle_timeout_ms(), r.last_active_at_ms()),
        });
        ready(Ok(()))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let hash = fake_hash(presented);
        let found = self
            .lock()
            .sessions
            .iter()
            .find(|s| s.hash == hash && !s.revoked && now_ms < s.expires)
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    s.id.clone(),
                    PrincipalId::new(s.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (a, _) = assignment.into_parts();
        let mut g = self.lock();
        let row = g
            .sessions
            .iter_mut()
            .find(|s| s.id.expose() == a.id().expose());
        let r = row.map(|s| s.scope = Some(a.scope()));
        ready(r.ok_or(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut g = self.lock();
        let row = g
            .sessions
            .iter_mut()
            .find(|s| s.id.expose() == change.id().expose());
        let r = row.map(|s| s.revoked = true);
        ready(r.ok_or(StoreError::Unknown))
    }

    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let old = fake_hash(presented);
        let mut g = self.lock();
        let now = r.created_at_ms();
        for s in g.sessions.iter_mut() {
            if s.hash == old && now < s.expires {
                s.revoked = true;
            }
        }
        let id = SessionId::new(format!("s{}", g.sessions.len())).expect("id");
        g.sessions.push(SessionRow {
            id,
            hash: r.value_hash().expose(),
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            revoked: false,
            scope: None,
            idle: IdleClock::new(r.idle_timeout_ms(), r.last_active_at_ms()),
        });
        ready(Ok(()))
    }

    /// 値の入れ替え。`SessionId` は値につながるので変わる（陽性対照は変えない形）。
    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let old = fake_hash(presented);
        let (change, _) = renewal.into_parts();
        let stable = matches!(
            self.fault,
            Fault::StableIdAcrossRenewal
                | Fault::StableIdRetryableAfterChange
                | Fault::DropsWriteAfterRenewal
        );
        let mut g = self.lock();
        g.renewed = true;
        let next_id = SessionId::new(format!("s{}-r", g.sessions.len())).expect("id");
        let row = g.sessions.iter_mut().find(|s| s.hash == old && !s.revoked);
        let r = row.map(|s| {
            s.hash = change.value_hash().expose();
            if !stable {
                s.id = next_id;
            }
        });
        ready(r.ok_or(StoreError::Unknown))
    }

    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mut g = self.lock();
        let row = g
            .sessions
            .iter_mut()
            .find(|s| s.id.expose() == id.expose() && !s.revoked);
        let got = match row {
            Some(s) => Ok(if s.idle.touch(now_ms, interval.as_millis()) {
                SessionTouchOutcome::Recorded
            } else {
                SessionTouchOutcome::Thinned
            }),
            None => Err(StoreError::Unknown),
        };
        ready(got)
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let found = self
            .lock()
            .sessions
            .iter()
            .find(|s| s.id.expose() == id.expose() && !s.revoked && now_ms < s.expires)
            .map(|s| SessionAuthentication::new(None, s.scope));
        ready(Ok(found))
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        unknown()
    }
}

impl EnrollmentStore for Fake {
    fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        let found = self.lock().enrollments.get(principal.as_bytes()).copied();
        ready(Ok(found))
    }
}

impl EnrollmentSeed for Fake {
    fn seed_not_enrolled(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.lock();
        let key = principal.as_bytes().to_vec();
        let r = match g.enrollments.entry(key) {
            Entry::Occupied(_) => Err(StoreError::Unknown),
            Entry::Vacant(e) => {
                e.insert(CredentialEnrollment::NotEnrolled);
                Ok(())
            }
        };
        ready(r)
    }
}
