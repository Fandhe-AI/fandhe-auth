//! 招待の発行のケース（`issue_cases`）を、試験専用の偽の実装で確かめる（TASK-245 1/8。LIFE-7・SESS-38）。
//! 陰性対照は、条件を見ない・重複を条件より先に判定する・記録を書かない・重複を上書きする・セッションの本人・失効・期限・スコープを見ない実装。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, InvitationIssuance, InvitationRedemption, InvitationStore,
    PresentedInvitation, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, Rejection,
    SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::invitation::issue::{InvitationIssueReadBack, issue_cases};
use fandhe_auth_db_tests::contract::invitation::{InvitationReadBack, RedemptionEffects};
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_secret::SecretString;
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// 偽の実装の future はすぐに終わるので、上限つきで回して無限待ちにしない。
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not finish");
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    IgnoresCondition,
    DropsRecord,
    Overwrites,
    IgnoresOwner,
    IgnoresRevocation,
    IgnoresSessionExpiry,
    IgnoresScope,
    ChecksDuplicateFirst,
}

struct Session {
    hash: SessionValueHash,
    id: SecretString,
    principal: Vec<u8>,
    expires_at_ms: i64,
    revoked: bool,
    scope: Option<SessionScope>,
}

struct Invitation {
    secret: SecretString,
    contact: String,
    expires_at_ms: i64,
    consumed: bool,
}

#[derive(Default)]
struct Tables {
    sessions: Vec<Session>,
    invitations: Vec<Invitation>,
    /// 発行の記録の対象。
    records: Vec<Vec<u8>>,
    /// 消費で作った本人と連絡先。
    principals: Vec<(Vec<u8>, String)>,
    ids: u64,
}

struct Fake {
    mode: Mode,
    tables: Mutex<Tables>,
}

fn unknown<T: Send>() -> impl Future<Output = Result<T, StoreError>> + Send {
    ready(Err(StoreError::Unknown))
}

fn rejected(kind: Rejection) -> StoreError {
    StoreError::Rejected(kind)
}

/// 試験専用のハッシュの代わりで、暗号用ではない。
fn fake_hash(presented: &PresentedSession) -> SessionValueHash {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(presented.secret().expose().as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    SessionValueHash::new(out)
}

impl Fake {
    fn issue(&self, issuance: &InvitationIssuance) -> Result<(), StoreError> {
        let acting = issuance.acting_session();
        let mut t = self.tables.lock().unwrap();
        let holds = t.sessions.iter().any(|s| {
            s.id.expose() == acting.session().expose()
                && (self.mode == Mode::IgnoresOwner || s.principal == acting.principal().as_bytes())
                && (self.mode == Mode::IgnoresRevocation || !s.revoked)
                && (self.mode == Mode::IgnoresSessionExpiry || acting.at_ms() < s.expires_at_ms)
                && (self.mode == Mode::IgnoresScope || s.scope == Some(SessionScope::Standard))
        });
        let secret = issuance.invitation().secret();
        let found = t
            .invitations
            .iter()
            .position(|i| i.secret.expose() == secret.expose());
        if self.mode == Mode::ChecksDuplicateFirst && found.is_some() {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        if !holds && self.mode != Mode::IgnoresCondition {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        if let Some(at) = found {
            if self.mode != Mode::Overwrites {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            t.invitations.remove(at);
        }
        t.invitations.push(Invitation {
            secret: secret.clone(),
            contact: issuance.contact().as_str().to_owned(),
            expires_at_ms: issuance.expires_at_ms(),
            consumed: false,
        });
        if self.mode != Mode::DropsRecord {
            t.records.push(acting.principal().as_bytes().to_vec());
        }
        Ok(())
    }

    fn redeem(&self, r: &InvitationRedemption, now_ms: i64) -> Result<(), StoreError> {
        let mut t = self.tables.lock().unwrap();
        let secret = r.invitation().secret();
        let at = t
            .invitations
            .iter()
            .position(|i| !i.consumed && i.secret.expose() == secret.expose())
            .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
        if now_ms >= t.invitations[at].expires_at_ms {
            return Err(rejected(Rejection::Expired));
        }
        let contact = t.invitations[at].contact.clone();
        if t.principals.iter().any(|p| p.1 == contact) {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        t.invitations[at].consumed = true;
        t.principals
            .push((r.principal().as_bytes().to_vec(), contact));
        Ok(())
    }
}

impl InvitationStore for Fake {
    fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.issue(&issuance.into_parts().0))
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.redeem(&redemption.into_parts().0, now_ms))
    }
    fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        unknown()
    }
    fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        unknown()
    }
}

impl InvitationIssueReadBack for Fake {
    fn count_issuer_records(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        ready(Ok(t
            .records
            .iter()
            .filter(|p| p.as_slice() == issuer.as_bytes())
            .count()))
    }
    fn count_invitation_rows(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        ready(Ok(t
            .invitations
            .iter()
            .filter(|i| i.secret.expose() == invitation.secret().expose())
            .count()))
    }
}

impl InvitationReadBack for Fake {
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        let n = t
            .principals
            .iter()
            .filter(|p| principals.iter().any(|x| x.as_bytes() == p.0))
            .count();
        ready(Ok(RedemptionEffects {
            principals: n,
            credentials: n,
            records: n,
            contacts: n,
            roles: n,
            attempts: n,
        }))
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        fake_hash(presented)
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let mut t = self.tables.lock().unwrap();
        t.ids += 1;
        let id = SecretString::new(format!("fake-{}", t.ids));
        t.sessions.push(Session {
            hash: SessionValueHash::new(r.value_hash().expose()),
            id,
            principal: r.principal().as_bytes().to_vec(),
            expires_at_ms: r.expires_at_ms(),
            revoked: false,
            scope: None,
        });
        ready(Ok(()))
    }
    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let hash = fake_hash(presented).expose();
        let t = self.tables.lock().unwrap();
        let found = t
            .sessions
            .iter()
            .find(|s| s.hash.expose() == hash && !s.revoked && now_ms < s.expires_at_ms)
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    SessionId::new(s.id.expose().to_owned())?,
                    PrincipalId::new(s.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }
    /// 行は変えず値と ID を替える。旧い ID はどの行も指さない。
    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let old = fake_hash(presented).expose();
        let new = renewal.into_parts().0;
        let mut t = self.tables.lock().unwrap();
        t.ids += 1;
        let id = SecretString::new(format!("fake-{}", t.ids));
        let got = match t.sessions.iter_mut().find(|s| s.hash.expose() == old) {
            Some(s) => {
                s.hash = SessionValueHash::new(new.value_hash().expose());
                s.id = id;
                Ok(())
            }
            None => Err(rejected(Rejection::Expired)),
        };
        ready(got)
    }
    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut t = self.tables.lock().unwrap();
        for s in &mut t.sessions {
            if s.id.expose() == change.id().expose() {
                s.revoked = true;
            }
        }
        ready(Ok(()))
    }
    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let mut t = self.tables.lock().unwrap();
        for s in &mut t.sessions {
            if s.id.expose() == change.id().expose() {
                s.scope = Some(change.scope());
            }
        }
        ready(Ok(()))
    }
    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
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
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        unknown()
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

/// 不合格になったケースの ID。
fn failed(mode: Mode) -> Vec<&'static str> {
    let table = issue_cases::<Fake>();
    let run = block_on(run_cases(
        "fake",
        || Fake {
            mode,
            tables: Mutex::default(),
        },
        &table,
    ));
    assert_eq!(run.executed(), 5);
    run.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

#[test]
fn correct_fake_passes_all() {
    assert_eq!(failed(Mode::Correct), Vec::<&str>::new());
}

#[test]
fn ignoring_the_condition_is_detected() {
    assert_eq!(
        failed(Mode::IgnoresCondition),
        [
            "SESS-38/issue-condition",
            "SESS-38/issue-condition-before-duplicate",
            "SESS-38/issue-after-session-renewal",
        ]
    );
}

#[test]
fn checking_the_duplicate_first_is_detected() {
    assert_eq!(
        failed(Mode::ChecksDuplicateFirst),
        ["SESS-38/issue-condition-before-duplicate"]
    );
}

#[test]
fn dropping_the_record_is_detected() {
    assert_eq!(
        failed(Mode::DropsRecord),
        ["LIFE-7/issue-then-redeem", "LIFE-7/issue-no-overwrite"]
    );
}

#[test]
fn overwriting_a_duplicate_is_detected() {
    assert_eq!(failed(Mode::Overwrites), ["LIFE-7/issue-no-overwrite"]);
}

#[test]
fn ignoring_the_owner_is_detected() {
    assert_eq!(failed(Mode::IgnoresOwner), ["SESS-38/issue-condition"]);
}

#[test]
fn ignoring_the_revocation_is_detected() {
    assert_eq!(
        failed(Mode::IgnoresRevocation),
        [
            "SESS-38/issue-condition",
            "SESS-38/issue-condition-before-duplicate",
        ]
    );
}

#[test]
fn ignoring_the_session_expiry_is_detected() {
    assert_eq!(
        failed(Mode::IgnoresSessionExpiry),
        ["SESS-38/issue-condition"]
    );
}

#[test]
fn ignoring_the_scope_is_detected() {
    assert_eq!(failed(Mode::IgnoresScope), ["SESS-38/issue-condition"]);
}
