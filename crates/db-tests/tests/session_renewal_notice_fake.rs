//! 値の入れ替えが失効の通知を出さないケース（`session_renewal_notice_cases`）の検知力を、試験専用の偽の実装で確かめる
//! （TASK-219 4/8。SESS-12）。偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, CredentialRevocation, LeasedOutboxNotice,
    OutboxEntryId, OutboxJti, OutboxSenderId, PresentedSession, PrincipalId, PrincipalRevocation,
    PrincipalSessionSummary, PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore,
    SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::{
    SessionLineageSeed, SessionNoticeTargetSeed, SessionRevocationEffects,
    SessionRevocationReadBack, SessionValueHashSource,
};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// 偽の実装の future はすぐに終わるので、上限つきで回して無限待ちにしない。
/// 取り出しは 1 件ごとに 1 回制御を返すので、ケースの取り出しの上限より十分大きくする。
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100_000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not finish");
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Correct,
    /// 入れ替えでセッション宛ての通知を積む。
    RenewNotifiesSession,
    /// 入れ替えで系列宛ての通知だけを積む。
    RenewNotifiesLineage,
    /// 入れ替えで系列だけを失効させる。
    RenewRevokesLineage,
    /// 入れ替えで失効の記録だけを書く。
    RenewWritesRevocationRecord,
    /// 旧い行を失効させて新しい行を作る。
    RevokeAndRecreate,
    /// 拒否を返しつつ通知を積む。
    RejectedRenewNotifies,
    /// 拒否を返しつつ失効の記録を書く。
    RejectedRenewWritesRevocationRecord,
    /// 重複ハッシュの拒否で、提示した行を失効させる。
    RejectedRenewRevokesRow,
    /// 重複ハッシュの拒否で、提示した行の系列を失効させる。
    RejectedRenewRevokesLineage,
    /// 重複ハッシュの拒否で、重なった相手の行の系列を失効させる。
    RejectedRenewRevokesOtherLineage,
    /// 失効済みの値の拒否で、失効の記録を書き直す。
    RejectedRevokedRenewWritesRecord,
    /// 失効済みの値の拒否で、セッション宛ての通知を積み直す。
    RejectedRevokedRenewNotifiesSession,
    /// 失効済みの値の拒否で、系列宛ての通知を積み直す。
    RejectedRevokedRenewNotifiesLineage,
    /// 失効しても通知を積まない。
    RevokeWithoutNotice,
    /// 貸出が常に空を返す。
    LeaseAlwaysEmpty,
    /// 貸出が終わらない。
    LeaseNeverEnds,
    /// 入れ替えが成否不明を返す。
    Unknown,
}

struct Row {
    standard: bool,
    hash: [u8; 32],
    principal: Vec<u8>,
    expires: i64,
    revoked: Option<i64>,
    target: bool,
    /// 系列があれば、失効したか。
    lineage_revoked: Option<bool>,
}

/// 送信待ちの 1 件。`row` はセッション宛てなら行の位置、系列宛てなら `None`。
struct Notice {
    row: Option<usize>,
    done: bool,
    lease_expires: Option<i64>,
}

#[derive(Default)]
struct State {
    rows: Vec<Row>,
    notices: Vec<Notice>,
    /// 失効の記録の時刻。
    records: Vec<i64>,
}

impl State {
    fn notify(&mut self, row: Option<usize>) {
        self.notices.push(Notice {
            row,
            done: false,
            lease_expires: None,
        });
    }

    fn live(&self, id: &SessionId, now_ms: i64) -> Option<usize> {
        self.position(id).filter(|&i| {
            let r = &self.rows[i];
            r.revoked.is_none() && now_ms < r.expires
        })
    }

    fn position(&self, id: &SessionId) -> Option<usize> {
        self.rows.iter().position(|r| id_of(r.hash) == id.expose())
    }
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

    fn renew(&self, old: [u8; 32], new: [u8; 32], at: i64) -> Result<(), StoreError> {
        if self.mode == Mode::Unknown {
            return Err(StoreError::Unknown);
        }
        let mut s = self.state.lock().unwrap();
        let target = s
            .rows
            .iter()
            .position(|r| r.hash == old && r.revoked.is_none() && at < r.expires && r.standard);
        let rejection = match target {
            None => Some(expired()),
            Some(_) if s.rows.iter().any(|r| r.hash == new) => {
                Some(StoreError::Rejected(Rejection::AlreadyRegistered))
            }
            Some(_) => None,
        };
        if let Some(e) = rejection {
            // `target` があって拒否するのは重複ハッシュだけ。
            let other = s.rows.iter().position(|r| r.hash == new);
            let revoked = s
                .rows
                .iter()
                .position(|r| r.hash == old && r.revoked.is_some());
            match (self.mode, revoked) {
                (Mode::RejectedRevokedRenewWritesRecord, Some(_)) => s.records.push(at),
                (Mode::RejectedRevokedRenewNotifiesSession, Some(k)) => s.notify(Some(k)),
                (Mode::RejectedRevokedRenewNotifiesLineage, Some(_)) => s.notify(None),
                _ => {}
            }
            match (self.mode, target, other) {
                (Mode::RejectedRenewNotifies, _, _) => s.notify(None),
                (Mode::RejectedRenewWritesRevocationRecord, _, _) => s.records.push(at),
                (Mode::RejectedRenewRevokesRow, Some(i), _) => s.rows[i].revoked = Some(at),
                (Mode::RejectedRenewRevokesLineage, Some(i), _) => {
                    s.rows[i].lineage_revoked = Some(true);
                }
                (Mode::RejectedRenewRevokesOtherLineage, Some(_), Some(j)) => {
                    s.rows[j].lineage_revoked = Some(true);
                }
                _ => {}
            }
            return Err(e);
        }
        let i = target.ok_or_else(expired)?;
        match self.mode {
            Mode::RenewNotifiesSession => s.notify(Some(i)),
            Mode::RenewNotifiesLineage => s.notify(None),
            Mode::RenewRevokesLineage => s.rows[i].lineage_revoked = Some(true),
            Mode::RenewWritesRevocationRecord => s.records.push(at),
            Mode::RevokeAndRecreate => {
                s.rows[i].revoked = Some(at);
                s.records.push(at);
                s.notify(Some(i));
                let row = Row {
                    standard: true,
                    hash: new,
                    principal: s.rows[i].principal.clone(),
                    expires: s.rows[i].expires,
                    revoked: None,
                    target: false,
                    lineage_revoked: None,
                };
                s.rows.push(row);
                return Ok(());
            }
            _ => {}
        }
        s.rows[i].hash = new;
        Ok(())
    }

    fn revoke(&self, id: &SessionId, at: i64) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
        let i = s.live(id, at).ok_or_else(expired)?;
        s.rows[i].revoked = Some(at);
        s.records.push(at);
        let lineage = s.rows[i].lineage_revoked.is_some();
        if lineage {
            s.rows[i].lineage_revoked = Some(true);
        }
        if self.mode != Mode::RevokeWithoutNotice {
            if s.rows[i].target {
                s.notify(Some(i));
            }
            if lineage {
                s.notify(None);
            }
        }
        Ok(())
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(fake_hash(presented))
    }
}

impl SessionNoticeTargetSeed for Fake {
    fn seed_notice_target(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut s = self.state.lock().unwrap();
        let out = s.position(session).ok_or(StoreError::Unknown);
        ready(out.map(|i| s.rows[i].target = true))
    }
}

impl SessionLineageSeed for Fake {
    fn seed_lineage_credential(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut s = self.state.lock().unwrap();
        let out = s.position(session).ok_or(StoreError::Unknown);
        ready(out.map(|i| s.rows[i].lineage_revoked = Some(false)))
    }

    fn lineage_credential_revoked(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let s = self.state.lock().unwrap();
        let out = s
            .position(session)
            .and_then(|i| s.rows[i].lineage_revoked)
            .ok_or(StoreError::Unknown);
        ready(out)
    }
}

impl SessionRevocationReadBack for Fake {
    fn revocation_effects(
        &self,
        sessions: &[SessionId],
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionRevocationEffects, StoreError>> + Send {
        let s = self.state.lock().unwrap();
        let rows: Option<Vec<usize>> = sessions.iter().map(|id| s.position(id)).collect();
        let out = rows
            .map(|rows| SessionRevocationEffects {
                records: s.records.iter().filter(|&&t| t == at_ms).count(),
                notices: s
                    .notices
                    .iter()
                    .filter(|n| n.row.is_some_and(|i| rows.contains(&i)))
                    .count(),
                revoked_at: rows.iter().map(|&i| s.rows[i].revoked).collect(),
            })
            .ok_or(StoreError::Unknown);
        ready(out)
    }
}

impl RevocationStore for Fake {
    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        let mut s = self.state.lock().unwrap();
        let expires = now_ms + i64::from(lease_ms.get());
        let index = match self.mode {
            Mode::LeaseAlwaysEmpty => None,
            Mode::LeaseNeverEnds => Some(0),
            _ => s
                .notices
                .iter()
                .position(|n| !n.done && n.lease_expires.is_none_or(|e| e <= now_ms)),
        };
        if let Some(n) = index.and_then(|i| s.notices.get_mut(i)) {
            n.lease_expires = Some(expires);
        }
        let out = index.map(|i| {
            let key = (i as u64).to_be_bytes().to_vec();
            Some(LeasedOutboxNotice::new(
                OutboxEntryId::new(key.clone())?,
                OutboxJti::new(key)?,
                expires,
            ))
        });
        ready(match out {
            None => Ok(None),
            Some(Some(n)) => Ok(Some(n)),
            Some(None) => Err(StoreError::Unknown),
        })
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let mut s = self.state.lock().unwrap();
        let index = <[u8; 8]>::try_from(entry_id.as_bytes())
            .ok()
            .and_then(|b| usize::try_from(u64::from_be_bytes(b)).ok());
        // 終わらない貸出の偽の実装は、積まれていない 1 件も完了できたことにする。
        let moved = match index.and_then(|i| s.notices.get_mut(i)) {
            Some(n) => !std::mem::replace(&mut n.done, true),
            None => false,
        };
        ready(Ok(moved || self.mode == Mode::LeaseNeverEnds))
    }

    fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        ready(self.revoke(change.id(), change.at_ms()))
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        self.state.lock().unwrap().rows.push(Row {
            standard: false,
            hash: r.value_hash().expose(),
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            revoked: None,
            target: false,
            lineage_revoked: None,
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
            .state
            .lock()
            .unwrap()
            .rows
            .iter()
            .find(|r| r.hash == want && r.revoked.is_none() && now_ms < r.expires)
            .and_then(|r| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(r.hash))?,
                    PrincipalId::new(r.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let out = self
            .state
            .lock()
            .unwrap()
            .rows
            .iter_mut()
            .find(|r| id_of(r.hash) == change.id().expose())
            .map(|r| r.standard = change.scope() == SessionScope::Standard)
            .ok_or_else(expired);
        ready(out)
    }

    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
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

fn run(mode: Mode) -> Report {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::session_renewal_notice_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &Report) -> Vec<usize> {
    assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure.is_some())
        .map(|(i, _)| i)
        .collect()
}

const EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::RenewNotifiesSession, &[0, 1]),
    (Mode::RenewNotifiesLineage, &[0, 1]),
    (Mode::RenewRevokesLineage, &[0, 1]),
    (Mode::RenewWritesRevocationRecord, &[0, 1]),
    (Mode::RevokeAndRecreate, &[0, 1]),
    (Mode::RejectedRenewNotifies, &[1]),
    (Mode::RejectedRenewWritesRevocationRecord, &[1]),
    (Mode::RejectedRenewRevokesRow, &[1]),
    (Mode::RejectedRenewRevokesLineage, &[1]),
    (Mode::RejectedRenewRevokesOtherLineage, &[1]),
    (Mode::RejectedRevokedRenewWritesRecord, &[1]),
    (Mode::RejectedRevokedRenewNotifiesSession, &[1]),
    (Mode::RejectedRevokedRenewNotifiesLineage, &[1]),
    (Mode::RevokeWithoutNotice, &[0, 1]),
    (Mode::LeaseAlwaysEmpty, &[0, 1]),
    (Mode::LeaseNeverEnds, &[0, 1]),
    (Mode::Unknown, &[0, 1]),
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
        for o in &run(*mode).outcomes {
            let Some(reason) = &o.failure else { continue };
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
