//! 引き継ぐ再認証のケース（`session_renewal_cases`）の検知力を、試験専用の偽の実装で確かめる（TASK-219 2/8。SESS-12）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `SESS-12` の確定にも数えない（ACPT-7）。

mod idle_fake;

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, SessionTouchInterval, SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed;
use fandhe_auth_db_tests::contract::session::{
    SessionStateReadBack, SessionStateSnapshot, SessionValueHashSource,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use idle_fake::{IDLE_FAULTS, Idle, IdleClock};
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
    /// 値の入れ替えで、無操作の期限の条件を壊す。
    Idle(Idle),
    /// 何も替えずに成功を返す。
    Noop,
    /// 旧い値も通るままにする。
    OldStillValid,
    /// 旧い行を失効させて写しを足す。
    RevokeAndCopy,
    /// 行を消して新しい行の印で作り直す。
    Recreate,
    ChangesLineage,
    ChangesCreated,
    ChangesExpiry,
    ChangesLastActive,
    ChangesScope,
    /// `auth_time` を最大でなく上書きする。
    OverwritesAuthTime,
    /// 同じ本人の別の未失効の行も更新する。
    UpdatesSiblings,
    AcceptsAtExpiry,
    AcceptsRevoked,
    SkipsDuplicateCheck,
    AcceptsSameHash,
    /// 復旧と未保存のスコープの行も入れ替える。
    IgnoresScope,
    /// 拒否を返しつつ書く。
    RejectedRenewWrites,
    /// 成否不明を返す。
    Unknown,
    /// 無い `auth_time` を作成時刻で埋める。
    FillsAbsentAuthTime,
}

#[derive(Clone)]
struct Row {
    marker: u64,
    lineage: Vec<u8>,
    hash: [u8; 32],
    /// 通るままになっている旧い値。
    stale: Option<[u8; 32]>,
    principal: Vec<u8>,
    created: i64,
    auth: Option<i64>,
    active: i64,
    expires: i64,
    revoked: Option<i64>,
    scope: Option<SessionScope>,
    clock: IdleClock,
}

impl Row {
    fn live(&self, now_ms: i64) -> bool {
        self.revoked.is_none() && now_ms < self.expires
    }

    fn matches(&self, hash: [u8; 32]) -> bool {
        self.hash == hash || self.stale == Some(hash)
    }
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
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

fn find<'a>(rows: &'a mut [Row], id: &SessionId, now_ms: i64) -> Option<&'a mut Row> {
    rows.iter_mut()
        .find(|x| id_of(x.hash) == id.expose() && x.live(now_ms))
}

fn expired() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
        }
    }

    fn renew(&self, old: [u8; 32], new: [u8; 32], at: i64) -> Result<(), StoreError> {
        let mode = self.mode;
        if mode == Mode::Unknown {
            return Err(StoreError::Unknown);
        }
        if mode == Mode::Noop {
            return Ok(());
        }
        let mut rows = self.rows.lock().unwrap();
        let target = rows.iter().position(|x| x.hash == old);
        let rejection = match target {
            None => Some(expired()),
            Some(i) => {
                let fault = match mode {
                    Mode::Idle(fault) => fault,
                    _ => Idle::Checked,
                };
                let idle_ok = rows[i].clock.admits(fault, at);
                let x = &rows[i];
                let in_time = at < x.expires || (mode == Mode::AcceptsAtExpiry && at == x.expires);
                let usable = x.revoked.is_none() || mode == Mode::AcceptsRevoked;
                let taken = rows
                    .iter()
                    .enumerate()
                    .any(|(j, y)| j != i && y.hash == new);
                let standard = x.scope == Some(SessionScope::Standard);
                if !in_time || !idle_ok || !usable || (!standard && mode != Mode::IgnoresScope) {
                    Some(expired())
                } else if (taken && mode != Mode::SkipsDuplicateCheck)
                    || (new == old && mode != Mode::AcceptsSameHash)
                {
                    Some(StoreError::Rejected(Rejection::AlreadyRegistered))
                } else {
                    None
                }
            }
        };
        if let Some(e) = rejection {
            if let Some(i) = target
                && mode == Mode::RejectedRenewWrites
            {
                rows[i].auth = Some(at);
            }
            return Err(e);
        }
        let i = target.ok_or_else(expired)?;
        if mode == Mode::UpdatesSiblings {
            let who = rows[i].principal.clone();
            for (j, y) in rows.iter_mut().enumerate() {
                if j != i && y.principal == who && y.revoked.is_none() {
                    y.auth = y.auth.max(Some(at));
                }
            }
        }
        let next_marker = rows.len() as u64 + 100;
        if mode == Mode::RevokeAndCopy {
            let mut copy = rows[i].clone();
            copy.marker = next_marker;
            copy.hash = new;
            copy.auth = copy.auth.max(Some(at));
            rows[i].revoked = Some(at);
            rows.push(copy);
            return Ok(());
        }
        let x = &mut rows[i];
        x.hash = new;
        x.auth = if mode == Mode::OverwritesAuthTime {
            Some(at)
        } else {
            x.auth.max(Some(at))
        };
        match mode {
            Mode::OldStillValid => x.stale = Some(old),
            Mode::Recreate => x.marker = next_marker,
            Mode::ChangesLineage => x.lineage.push(0),
            Mode::ChangesCreated => x.created += 1,
            Mode::ChangesExpiry => x.expires += 1,
            Mode::ChangesLastActive => x.active = at,
            Mode::ChangesScope => x.scope = Some(SessionScope::RecoveryPasskeyRegistration),
            _ => {}
        }
        Ok(())
    }
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|x| id_of(x.hash) == session.expose() && x.revoked.is_none() && x.scope.is_none())
            .ok_or(StoreError::Unknown)?;
        row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        Ok(())
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(fake_hash(presented))
    }
}

impl SessionStateReadBack for Fake {
    fn session_states(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<SessionStateSnapshot>, StoreError>> + Send {
        let out = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|x| x.principal == principal.as_bytes())
            .map(|x| {
                SessionStateSnapshot::new(
                    x.marker.to_be_bytes().to_vec(),
                    x.lineage.clone(),
                    x.created,
                    x.auth,
                    x.active,
                    x.expires,
                    x.revoked,
                )
            })
            .collect();
        ready(Ok(out))
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let marker = rows.len() as u64;
        rows.push(Row {
            marker,
            lineage: r.lineage().as_bytes().to_vec(),
            hash: r.value_hash().expose(),
            stale: None,
            principal: r.principal().as_bytes().to_vec(),
            created: r.created_at_ms(),
            auth: match self.mode {
                Mode::FillsAbsentAuthTime => r.auth_time_ms().or(Some(r.created_at_ms())),
                _ => r.auth_time_ms(),
            },
            active: r.last_active_at_ms(),
            expires: r.expires_at_ms(),
            revoked: None,
            scope: None,
            clock: IdleClock::new(r.idle_timeout_ms(), r.last_active_at_ms()),
        });
        ready(Ok(()))
    }

    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = renewal.into_parts();
        let new = change.value_hash().expose();
        ready(self.renew(fake_hash(presented), new, change.at_ms()))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = fake_hash(presented);
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|x| x.matches(want) && x.live(now_ms))
            .and_then(|x| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(x.hash))?,
                    PrincipalId::new(x.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let out = find(&mut rows, id, now_ms)
            .map(|x| {
                x.active = x.active.max(now_ms);
                x.clock.last_active_at_ms = x.active;
            })
            .ok_or_else(expired);
        ready(out.map(|()| SessionTouchOutcome::Recorded))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let out = find(&mut rows, change.id(), change.at_ms())
            .map(|x| x.revoked = Some(change.at_ms()))
            .ok_or_else(expired);
        ready(out)
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = reauthentication.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let out = find(&mut rows, change.id(), change.at_ms())
            .filter(|x| x.scope == Some(SessionScope::Standard))
            .map(|x| x.auth = x.auth.max(Some(change.at_ms())))
            .ok_or_else(expired);
        ready(out)
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let out = find(&mut rows, change.id(), change.at_ms())
            .map(|x| x.scope = Some(change.scope()))
            .ok_or_else(expired);
        ready(out)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let out = find(&mut rows, id, now_ms).map(|x| SessionAuthentication::new(x.auth, x.scope));
        ready(Ok(out))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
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
        &contract::session::session_renewal_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 6, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

const EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::Noop, &[0, 1, 2, 3, 4, 5]),
    (Mode::OldStillValid, &[0, 1, 4, 5]),
    (Mode::RevokeAndCopy, &[0, 1, 2, 4]),
    (Mode::Recreate, &[0, 1, 2, 4]),
    (Mode::ChangesLineage, &[0, 1, 2, 4]),
    (Mode::ChangesCreated, &[0, 1, 2, 4]),
    (Mode::ChangesExpiry, &[0, 1, 2, 4]),
    (Mode::ChangesLastActive, &[0, 1, 2, 4]),
    (Mode::ChangesScope, &[0]),
    (Mode::OverwritesAuthTime, &[1]),
    (Mode::UpdatesSiblings, &[0, 2]),
    (Mode::AcceptsAtExpiry, &[2]),
    (Mode::AcceptsRevoked, &[2]),
    (Mode::SkipsDuplicateCheck, &[3]),
    (Mode::AcceptsSameHash, &[3]),
    (Mode::IgnoresScope, &[2]),
    (Mode::RejectedRenewWrites, &[2, 3]),
    (Mode::Unknown, &[0, 1, 2, 3, 4, 5]),
    (Mode::FillsAbsentAuthTime, &[4]),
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

/// 無操作の期限の条件（`SESS-19`）を壊すと、足したケースだけが落ちる。
#[test]
fn breaking_the_idle_condition_is_detected() {
    let got: Vec<_> = IDLE_FAULTS
        .into_iter()
        .map(|fault| (fault, failed_at(&run(Mode::Idle(fault)))))
        .collect();
    let want = IDLE_FAULTS.map(|fault| match fault {
        // 前からある表は、30 分より後の入れ替えで固定の長さを落とす。
        Idle::Fixed => (fault, vec![2, 4, 5]),
        _ => (fault, vec![5]),
    });
    assert_eq!(got, want);
}
