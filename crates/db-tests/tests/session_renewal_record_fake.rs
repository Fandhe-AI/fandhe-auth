//! 値の入れ替えの完了の記録のケース（`session_renewal_record_cases`）の検知力を、試験専用の偽の実装で確かめる
//! （TASK-219 5/8。SESS-12・AAUD-36）。偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary,
    Recorded, Rejection, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRenewal, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::{
    SessionIssuanceReadBack, SessionReauthRecordReadBack, SessionRevocationEffects,
    SessionRevocationReadBack, SessionValueHashSource,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Correct,
    /// 値を替えて記録を書かない。
    NoRecord,
    /// 発行の種別で書く。
    IssuanceKind,
    /// 失効の種別で書く。
    RevocationKind,
    /// 再認証の記録を 2 件書く。
    TwoRecords,
    /// 再認証の記録に失効の記録を足す。
    AlsoRevocation,
    /// 違う時刻で書く。
    WrongTime,
    /// 拒否を返しつつ記録を書く。
    RejectedRecords,
    /// 記録だけを書いて値を替えない。
    RecordOnly,
    /// 成否不明を返す。
    Unknown,
    /// 絶対期限だけが理由の拒否のときにだけ記録を書く（無操作の期限の拒否が先）。
    RecordsOnAbsoluteExpiry,
    /// 無操作の期限だけが理由の拒否で、値の入れ替えが記録を書く。
    RenewRecordsOnIdle,
    /// 同じく、再認証の記録が記録だけを書く。
    ReauthRecordsOnIdle,
    /// 同じく、スコープの保存が記録だけを書く。
    AssignRecordsOnIdle,
}

struct Row {
    standard: bool,
    hash: [u8; 32],
    principal: Vec<u8>,
    expires: i64,
    active: i64,
    idle: i64,
    revoked: bool,
}

#[derive(Default)]
struct State {
    rows: Vec<Row>,
    records: Vec<(ChangeKind, i64)>,
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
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

/// 行の `SessionId`（偽の実装の中の対応づけ）。
fn id_of(hash: [u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn expired() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
}

fn unused() -> std::future::Ready<Result<(), StoreError>> {
    ready(Err(StoreError::Unknown))
}

impl Row {
    /// 絶対期限の内で、無操作の期限だけが切れている。
    fn idle_only_expired(&self, at_ms: i64) -> bool {
        at_ms >= self.active.saturating_add(self.idle) && at_ms < self.expires
    }

    fn live(&self, at_ms: i64) -> bool {
        !self.revoked && at_ms < self.active.saturating_add(self.idle) && at_ms < self.expires
    }
}

impl Fake {
    /// ID の行の再認証の記録とスコープの保存。拒否は `Expired`。
    fn write_by_id(
        &self,
        id: &SessionId,
        at: i64,
        kinds: &[ChangeKind],
        broken: Mode,
        scope: Option<SessionScope>,
    ) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
        let Some(i) = s.rows.iter().position(|r| id_of(r.hash) == id.expose()) else {
            return Err(expired());
        };
        if !s.rows[i].live(at) {
            if self.mode == broken && s.rows[i].idle_only_expired(at) {
                s.records.extend(kinds.iter().map(|k| (*k, at)));
            }
            return Err(expired());
        }
        match scope {
            Some(scope) => s.rows[i].standard = scope == SessionScope::Standard,
            None => s.records.extend(kinds.iter().map(|k| (*k, at))),
        }
        Ok(())
    }

    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    fn renew(
        &self,
        old: [u8; 32],
        new: [u8; 32],
        at: i64,
        kinds: &[ChangeKind],
    ) -> Result<(), StoreError> {
        let mode = self.mode;
        if mode == Mode::Unknown {
            return Err(StoreError::Unknown);
        }
        let mut s = self.state.lock().unwrap();
        let found = s
            .rows
            .iter()
            .position(|r| r.hash == old && !r.revoked && r.standard);
        let target = found.filter(|&i| {
            let r = &s.rows[i];
            at < r.active.saturating_add(r.idle) && at < r.expires
        });
        let rejection = match target {
            None => Some(expired()),
            Some(_) if s.rows.iter().any(|r| r.hash == new) => {
                Some(StoreError::Rejected(Rejection::AlreadyRegistered))
            }
            Some(_) => None,
        };
        if let Some(e) = rejection {
            let absolute_only = found.is_some_and(|i| {
                let r = &s.rows[i];
                at < r.active.saturating_add(r.idle) && at >= r.expires
            });
            let idle_only = found.is_some_and(|i| s.rows[i].idle_only_expired(at));
            if mode == Mode::RejectedRecords
                || (mode == Mode::RenewRecordsOnIdle && idle_only)
                || (mode == Mode::RecordsOnAbsoluteExpiry && absolute_only)
            {
                s.records.extend(kinds.iter().map(|k| (*k, at)));
            }
            return Err(e);
        }
        let i = target.ok_or_else(expired)?;
        if mode != Mode::RecordOnly {
            s.rows[i].hash = new;
        }
        for &k in kinds {
            match mode {
                Mode::NoRecord => {}
                Mode::IssuanceKind => s.records.push((ChangeKind::Issuance, at)),
                Mode::RevocationKind => s.records.push((ChangeKind::Revocation, at)),
                Mode::TwoRecords => s.records.extend([(k, at), (k, at)]),
                Mode::AlsoRevocation => {
                    s.records.extend([(k, at), (ChangeKind::Revocation, at)]);
                }
                Mode::WrongTime => s.records.push((k, at + 1)),
                _ => s.records.push((k, at)),
            }
        }
        Ok(())
    }

    fn count(&self, kind: ChangeKind, at_ms: i64) -> usize {
        self.state
            .lock()
            .unwrap()
            .records
            .iter()
            .filter(|r| **r == (kind, at_ms))
            .count()
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(fake_hash(presented))
    }
}

impl SessionReauthRecordReadBack for Fake {
    fn reauthentication_records(
        &self,
        at_ms: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        ready(Ok(self.count(ChangeKind::Reauthentication, at_ms)))
    }
}

impl SessionIssuanceReadBack for Fake {
    fn issuance_records(
        &self,
        at_ms: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        ready(Ok(self.count(ChangeKind::Issuance, at_ms)))
    }
}

impl SessionRevocationReadBack for Fake {
    fn revocation_effects(
        &self,
        _: &[SessionId],
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionRevocationEffects, StoreError>> + Send {
        ready(Ok(SessionRevocationEffects {
            records: self.count(ChangeKind::Revocation, at_ms),
            notices: 0,
            revoked_at: Vec::new(),
        }))
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let mut s = self.state.lock().unwrap();
        s.records.push((ChangeKind::Issuance, r.created_at_ms()));
        s.rows.push(Row {
            standard: false,
            hash: r.value_hash().expose(),
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            active: r.last_active_at_ms(),
            idle: r.idle_timeout_ms(),
            revoked: false,
        });
        ready(Ok(()))
    }

    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = renewal.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        let new = change.value_hash().expose();
        ready(self.renew(fake_hash(presented), new, change.at_ms(), &kinds))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = fake_hash(presented);
        let found = self
            .state
            .lock()
            .unwrap()
            .rows
            .iter()
            .find(|r| r.hash == want && !r.revoked && now_ms < r.expires)
            .and_then(|r| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(r.hash))?,
                    PrincipalId::new(r.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut s = self.state.lock().unwrap();
        let out = s
            .rows
            .iter_mut()
            .find(|r| id_of(r.hash) == change.id().expose())
            .map(|r| r.revoked = true)
            .ok_or_else(expired);
        ready(out)
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = reauthentication.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        ready(self.write_by_id(
            change.id(),
            change.at_ms(),
            &kinds,
            Mode::ReauthRecordsOnIdle,
            None,
        ))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = assignment.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        ready(self.write_by_id(
            change.id(),
            change.at_ms(),
            &kinds,
            Mode::AssignRecordsOnIdle,
            Some(change.scope()),
        ))
    }

    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::session_renewal_record_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

const EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::NoRecord, &[0, 1]),
    (Mode::IssuanceKind, &[0, 1]),
    (Mode::RevocationKind, &[0, 1]),
    (Mode::TwoRecords, &[0, 1]),
    (Mode::AlsoRevocation, &[0]),
    (Mode::WrongTime, &[0, 1]),
    (Mode::RejectedRecords, &[1]),
    (Mode::RecordOnly, &[0, 1]),
    (Mode::Unknown, &[0, 1]),
    (Mode::RecordsOnAbsoluteExpiry, &[1]),
    (Mode::RenewRecordsOnIdle, &[1]),
    (Mode::ReauthRecordsOnIdle, &[1]),
    (Mode::AssignRecordsOnIdle, &[1]),
];

#[test]
fn each_broken_store_fails_the_expected_cases() {
    for (mode, want) in EXPECTED {
        assert_eq!(failed_at(&run(*mode)), *want, "{mode:?}");
    }
}

/// 提示値・ハッシュ・セッション ID はどれも長い 16 進なので、理由に 16 桁以上の 16 進が無いことで確かめる。
#[test]
fn failure_reasons_carry_no_values() {
    let mut seen = 0;
    for (mode, _) in EXPECTED {
        for o in run(*mode).outcomes() {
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
