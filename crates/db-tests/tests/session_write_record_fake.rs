//! 保存の記録のケース（`session_write_record_cases`）の検知力を、試験専用の偽の実装で確かめる（TASK-718。HOST-11・HOST-12）。
//! 無操作の期限（`SESS-19`）は持たない。流す表は期限の中だけを照会し、期限の検知は `session_idle_fake.rs` が見る。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::{
    SessionIssuanceReadBack, SessionRecordFailure, SessionValueHashSource,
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
    /// 行の保存の記録を書かない。
    NoInsertRecord,
    /// スコープの保存の記録を書かない。
    NoScopeRecord,
    TwoRecords,
    /// 違う時刻で書く。
    WrongTime,
    /// 状態を先に確定してから記録を書く。
    StateFirst,
    /// 記録を先に確定してから状態を書く。
    RecordFirst,
    /// 拒否を返しつつ記録を書く。
    RejectedRecords,
    /// 記録の失敗を無視して成功を返す。
    IgnoreRecordFailure,
}

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Insert,
    Scope,
}

struct Row {
    hash: [u8; 32],
    lineage: Vec<u8>,
    principal: Vec<u8>,
    created: i64,
    expires: i64,
    revoked: bool,
    scope: Option<SessionScope>,
}

#[derive(Default)]
struct State {
    rows: Vec<Row>,
    records: Vec<i64>,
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

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    fn record(&self, s: &mut State, op: Op, at: i64) {
        match self.mode {
            Mode::NoInsertRecord if op == Op::Insert => {}
            Mode::NoScopeRecord if op == Op::Scope => {}
            Mode::TwoRecords => s.records.extend([at, at]),
            Mode::WrongTime => s.records.push(at + 1),
            _ => s.records.push(at),
        }
    }

    /// 条件の確認・状態の変更・記録を 1 つの単位で行う。`fail` は記録の保存の失敗。
    fn write(
        &self,
        op: Op,
        at: i64,
        fail: bool,
        check: impl FnOnce(&State) -> Result<(), StoreError>,
        apply: impl FnOnce(&mut State),
    ) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
        if self.mode == Mode::RecordFirst {
            if fail {
                return Err(StoreError::Unknown);
            }
            self.record(&mut s, op, at);
            check(&s)?;
            apply(&mut s);
            return Ok(());
        }
        if let Err(e) = check(&s) {
            if self.mode == Mode::RejectedRecords {
                self.record(&mut s, op, at);
            }
            return Err(e);
        }
        if fail {
            return match self.mode {
                Mode::StateFirst => {
                    apply(&mut s);
                    Err(StoreError::Unknown)
                }
                Mode::IgnoreRecordFailure => {
                    apply(&mut s);
                    Ok(())
                }
                _ => Err(StoreError::Unknown),
            };
        }
        apply(&mut s);
        self.record(&mut s, op, at);
        Ok(())
    }

    fn insert(&self, record: Recorded<SessionRecord>, fail: bool) -> Result<(), StoreError> {
        let (r, _) = record.into_parts();
        let row = Row {
            hash: r.value_hash().expose(),
            lineage: r.lineage().as_bytes().to_vec(),
            principal: r.principal().as_bytes().to_vec(),
            created: r.created_at_ms(),
            expires: r.expires_at_ms(),
            revoked: false,
            scope: None,
        };
        let (hash, lineage) = (row.hash, row.lineage.clone());
        self.write(
            Op::Insert,
            r.created_at_ms(),
            fail,
            |s| {
                if s.rows
                    .iter()
                    .any(|x| x.hash == hash || x.lineage == lineage)
                {
                    return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
                }
                Ok(())
            },
            |s| s.rows.push(row),
        )
    }

    fn assign(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
        fail: bool,
    ) -> Result<(), StoreError> {
        let (change, _) = assignment.into_parts();
        let (id, at) = (change.id().expose().to_owned(), change.at_ms());
        let scope = change.scope();
        self.write(
            Op::Scope,
            at,
            fail,
            |s| match s.rows.iter().find(|r| id_of(r.hash) == id) {
                Some(r) if !r.revoked && at < r.expires => match r.scope {
                    None => Ok(()),
                    Some(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
                },
                _ => Err(expired()),
            },
            |s| {
                if let Some(r) = s.rows.iter_mut().find(|r| id_of(r.hash) == id) {
                    r.scope = Some(scope);
                }
            },
        )
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(fake_hash(presented))
    }
}

impl SessionIssuanceReadBack for Fake {
    fn issuance_records(
        &self,
        at_ms: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let s = self.state.lock().unwrap();
        ready(Ok(s.records.iter().filter(|r| **r == at_ms).count()))
    }
}

impl SessionRecordFailure for Fake {
    fn insert_session_failing_record(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.insert(record, true))
    }

    fn assign_session_scope_failing_record(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.assign(assignment, true))
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.insert(record, false))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.assign(assignment, false))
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

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let found = self
            .state
            .lock()
            .unwrap()
            .rows
            .iter()
            .find(|r| id_of(r.hash) == id.expose() && !r.revoked && now_ms < r.expires)
            .map(|r| SessionAuthentication::new(Some(r.created), r.scope));
        ready(Ok(found))
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        _: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let found = self
            .state
            .lock()
            .unwrap()
            .rows
            .iter()
            .filter(|r| r.principal == principal.as_bytes() && !r.revoked && now_ms < r.expires)
            .map(|r| {
                PrincipalSessionSummary::new(
                    r.created,
                    Some(r.created),
                    r.created,
                    r.expires,
                    false,
                )
            })
            .collect();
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

    fn renew_session_value(
        &self,
        _: &PresentedSession,
        _: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::session_write_record_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

const EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::NoInsertRecord, &[0, 2]),
    (Mode::NoScopeRecord, &[1, 2]),
    (Mode::TwoRecords, &[0, 1, 2]),
    (Mode::WrongTime, &[0, 1, 2]),
    (Mode::StateFirst, &[2]),
    (Mode::RecordFirst, &[0, 1]),
    (Mode::RejectedRecords, &[0, 1]),
    (Mode::IgnoreRecordFailure, &[2]),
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
