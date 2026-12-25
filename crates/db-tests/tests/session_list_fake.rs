//! 一覧の範囲のケース（`session_list_cases`）を、試験専用の偽の実装で確かめる（TASK-231 1/8。SESS-37・SESS-36）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, CredentialRevocation, LeasedOutboxNotice,
    OutboxEntryId, OutboxSenderId, PresentedSession, PrincipalId, PrincipalRevocation,
    PrincipalSessionSummary, PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore,
    SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRevocation, SessionScopeAssignment, SessionStore, SessionValueHash,
    StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::num::NonZeroU32;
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
    ListsRevoked,
    ListsExpired,
    /// `now_ms == expires_at` を有効と扱う。
    ValidAtExpiry,
    NoPrincipalFilter,
    /// 有効な行を 1 件落とす。
    DropsOne,
    MarksAll,
    MarksNone,
    /// 一致が無いとき先頭の行に印を付ける。
    MarksFirstWithoutMatch,
    /// 他のセッションの失効が成功を返すだけ。
    OthersNoop,
    OthersRevokesKept,
    OthersCrossesPrincipal,
    ListUnknown,
}

struct Row {
    hash: SessionValueHash,
    principal: Vec<u8>,
    created: i64,
    expires: i64,
    revoked: bool,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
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

/// 行の `SessionId`（偽の実装の中の対応づけ）。
fn id_of(hash: &SessionValueHash) -> String {
    hash.expose().iter().map(|b| format!("{b:02x}")).collect()
}

fn unknown<T>() -> impl Future<Output = Result<T, StoreError>> + Send
where
    T: Send,
{
    ready(Err(StoreError::Unknown))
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
        self.rows.lock().unwrap().push(Row {
            hash: SessionValueHash::new(r.value_hash().expose()),
            principal: r.principal().as_bytes().to_vec(),
            created: r.created_at_ms(),
            expires: r.expires_at_ms(),
            revoked: false,
        });
        ready(Ok(()))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = fake_hash(presented).expose();
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|x| x.hash.expose() == want && !x.revoked && now_ms < x.expires)
            .and_then(|x| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(&x.hash))?,
                    PrincipalId::new(x.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let mode = self.mode;
        let rows = self.rows.lock().unwrap();
        let mut listed: Vec<&Row> = rows
            .iter()
            .filter(|x| mode == Mode::NoPrincipalFilter || x.principal == principal.as_bytes())
            .filter(|x| mode == Mode::ListsRevoked || !x.revoked)
            .filter(|x| match mode {
                Mode::ListsExpired => true,
                Mode::ValidAtExpiry => now_ms <= x.expires,
                _ => now_ms < x.expires,
            })
            .collect();
        if mode == Mode::DropsOne {
            listed.pop();
        }
        let is = |x: &Row| current.is_some_and(|c| c.expose() == id_of(&x.hash));
        let matched = listed.iter().any(|x| is(x));
        let out: Vec<_> = listed
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let mark = match mode {
                    Mode::MarksAll => true,
                    Mode::MarksNone => false,
                    Mode::MarksFirstWithoutMatch if !matched => i == 0,
                    _ => is(x),
                };
                PrincipalSessionSummary::new(x.created, x.created, x.created, x.expires, mark)
            })
            .collect();
        ready(if mode == Mode::ListUnknown {
            Err(StoreError::Unknown)
        } else {
            Ok(out)
        })
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let out = rows
            .iter_mut()
            .find(|x| id_of(&x.hash) == change.id().expose())
            .map(|x| x.revoked = true)
            .ok_or(StoreError::Rejected(Rejection::Expired));
        ready(out)
    }

    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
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
}

impl RevocationStore for Fake {
    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let keep = change.keep_session();
        for x in self.rows.lock().unwrap().iter_mut() {
            let own = x.principal == change.principal().as_bytes();
            let kept = keep.is_some_and(|k| k.expose() == id_of(&x.hash));
            x.revoked |= match self.mode {
                Mode::OthersNoop => false,
                Mode::OthersRevokesKept => own,
                Mode::OthersCrossesPrincipal => !kept,
                _ => own && !kept,
            };
        }
        ready(Ok(()))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        unknown()
    }
    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        unknown()
    }
    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake {
            mode,
            rows: Mutex::default(),
        },
        &contract::session::session_list_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
    assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(Mode::Correct), Vec::<usize>::new());
}

#[test]
fn listing_revoked_sessions_is_detected() {
    assert_eq!(failed_at(Mode::ListsRevoked), vec![0, 1, 2]);
}

#[test]
fn listing_expired_sessions_is_detected() {
    assert_eq!(failed_at(Mode::ListsExpired), vec![0, 1]);
}

#[test]
fn treating_the_expiry_instant_as_valid_is_detected() {
    assert_eq!(failed_at(Mode::ValidAtExpiry), vec![0, 1]);
}

#[test]
fn listing_other_principals_is_detected() {
    assert_eq!(failed_at(Mode::NoPrincipalFilter), vec![0, 1, 2]);
}

#[test]
fn dropping_a_valid_session_is_detected() {
    assert_eq!(failed_at(Mode::DropsOne), vec![0, 1, 2]);
}

#[test]
fn marking_every_row_is_detected() {
    assert_eq!(failed_at(Mode::MarksAll), vec![0, 1, 2]);
}

#[test]
fn marking_no_row_is_detected() {
    assert_eq!(failed_at(Mode::MarksNone), vec![1, 2]);
}

#[test]
fn marking_the_first_row_without_a_match_is_detected() {
    assert_eq!(failed_at(Mode::MarksFirstWithoutMatch), vec![0, 1, 2]);
}

#[test]
fn revoking_others_that_does_nothing_is_detected() {
    assert_eq!(failed_at(Mode::OthersNoop), vec![2]);
}

#[test]
fn revoking_others_that_ends_the_kept_session_is_detected() {
    assert_eq!(failed_at(Mode::OthersRevokesKept), vec![2]);
}

#[test]
fn revoking_others_that_reaches_other_principals_is_detected() {
    assert_eq!(failed_at(Mode::OthersCrossesPrincipal), vec![2]);
}

#[test]
fn indeterminate_list_is_a_failure() {
    assert_eq!(failed_at(Mode::ListUnknown), vec![0, 1, 2]);
}

/// 提示値・ハッシュ・セッション ID はどれも長い 16 進なので、理由に 16 桁以上の 16 進が無いことで確かめる。
#[test]
fn failure_reasons_carry_no_values() {
    let modes = [
        Mode::ListsRevoked,
        Mode::NoPrincipalFilter,
        Mode::MarksFirstWithoutMatch,
        Mode::OthersNoop,
        Mode::ListUnknown,
    ];
    let mut seen = 0;
    for mode in modes {
        for o in run(mode).outcomes() {
            let Some(reason) = o.failure() else { continue };
            seen += 1;
            let longest = reason
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 16, "a failure reason carries a long hex run");
        }
    }
    assert!(seen > 0, "no failure reason was checked");
}
