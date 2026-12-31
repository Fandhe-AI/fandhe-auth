//! 一覧のケース（`session_list_cases`）を、試験専用の偽の実装で確かめる（TASK-231 1/8・3/8。SESS-37・SESS-36・SESS-29）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

mod idle_fake;

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, CredentialRevocation, LeasedOutboxNotice,
    OutboxEntryId, OutboxSenderId, OwnSessionRevocation, OwnSessionRevoked, PresentedSession,
    PrincipalId, PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation,
    Recorded, Rejection, RevocationStore, SessionAuthentication, SessionHandle, SessionId,
    SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRenewal,
    SessionRevocation, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use idle_fake::{IDLE_FAULTS, Idle, IdleClock};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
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
    /// 一覧で、無操作の期限の条件を壊す。
    Idle(Idle),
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
    /// 最後の操作の時刻に作成時刻を返す。
    ActiveIsCreated,
    /// 作成時刻に最後の操作の時刻を返す。
    CreatedIsActive,
    TimesSwapped,
    /// 最後の操作の時刻に照会の時刻を返す。
    ActiveIsNow,
    /// 延長が成功を返すだけで書かない。
    TouchNoop,
    TouchesAllOwn,
    TouchesOtherPrincipals,
    TouchWritesCreated,
    TouchUnknown,
    /// current があるとき、最後の操作が最も新しい行に印を付ける。
    MarksNewestActive,
    /// 保存した識別子を返さず、どの行も `None` にする。
    OmitsHandles,
    /// 保存した識別子を、最初の 1 行だけ返さない。
    OmitsOneHandle,
    /// 別の行の識別子を返す。
    SwapsHandles,
    /// 操作中の行だけ識別子を返さない。
    OmitsCurrentHandle,
    /// 値の入れ替えで識別子を消す。
    RenewDropsHandle,
    /// 値の入れ替えで識別子を作り直す。
    RenewReplacesHandle,
    /// 回転で作った行だけ識別子を返さない。
    RotatedRowOmitsHandle,
    /// 英数字だけの識別子しか保存できない。
    NarrowAlphabet,
    /// 末尾が `A` の識別子しか返さない。
    NarrowTail,
    /// 個別失効が、識別子の無い本人の行も切る。
    OwnRevokesUnnamedRows,
    /// 操作中の行に識別子が無いと個別失効を拒む。
    OwnRevokeNeedsNamedActing,
    /// 識別子を保存していない行に値を作って返す。
    InventsHandle,
    /// 返す識別子は正しいが、個別失効が別の行を切る。
    OwnRevokesWrongRow,
    /// 返す識別子は正しいが、個別失効に未対応。
    OwnRevokeUnsupported,
}

struct Row {
    hash: SessionValueHash,
    principal: Vec<u8>,
    created: i64,
    active: i64,
    expires: i64,
    revoked: bool,
    handle: Option<SessionHandle>,
    rotated: bool,
    clock: IdleClock,
}

fn row(r: &SessionRecord) -> Row {
    Row {
        hash: SessionValueHash::new(r.value_hash().expose()),
        principal: r.principal().as_bytes().to_vec(),
        created: r.created_at_ms(),
        active: r.last_active_at_ms(),
        expires: r.expires_at_ms(),
        revoked: false,
        handle: r.handle().cloned(),
        rotated: false,
        clock: IdleClock::new(r.idle_timeout_ms(), r.last_active_at_ms()),
    }
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
    /// 実行の中で保存を求められた識別子と、偽の側が作って返した識別子の値。失敗の理由の検査だけに使う。
    given: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn remember(&self, r: &SessionRecord) {
        if let Some(h) = r.handle() {
            self.given.lock().unwrap().push(h.as_str().to_owned());
        }
    }

    /// 偽の側で識別子を作り、理由の検査の照合の相手に加える。
    fn made_up(&self, value: &str) -> Option<SessionHandle> {
        self.given.lock().unwrap().push(value.to_owned());
        SessionHandle::new(value)
    }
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
        self.remember(&r);
        let narrow = r
            .handle()
            .is_some_and(|h| !h.as_str().bytes().all(|b| b.is_ascii_alphanumeric()));
        if self.mode == Mode::NarrowAlphabet && narrow {
            return ready(Err(StoreError::Unknown));
        }
        self.rows.lock().unwrap().push(row(&r));
        ready(Ok(()))
    }

    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = renewal.into_parts();
        let want = fake_hash(presented).expose();
        let mut rows = self.rows.lock().unwrap();
        let out = rows
            .iter_mut()
            .find(|x| x.hash.expose() == want && !x.revoked && change.at_ms() < x.expires)
            .map(|x| {
                x.hash = SessionValueHash::new(change.value_hash().expose());
                match self.mode {
                    Mode::RenewDropsHandle => x.handle = None,
                    Mode::RenewReplacesHandle => {
                        x.handle = self.made_up("madeupmadeupmadeupmadQ");
                    }
                    _ => {}
                }
            })
            .ok_or(StoreError::Rejected(Rejection::Expired));
        ready(out)
    }

    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        self.remember(&r);
        let old = fake_hash(presented).expose();
        let mut rows = self.rows.lock().unwrap();
        for x in rows.iter_mut().filter(|x| x.hash.expose() == old) {
            x.revoked = true;
        }
        rows.push(Row {
            rotated: true,
            ..row(&r)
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
        let fault = match mode {
            Mode::Idle(fault) => fault,
            _ => Idle::Checked,
        };
        let mut rows = self.rows.lock().unwrap();
        // 一覧に出る候補の行だけに当てる。期限内かは行ごとに 1 回だけ見る。
        let within: Vec<bool> = rows
            .iter_mut()
            .map(|x| {
                x.principal != principal.as_bytes()
                    || x.revoked
                    || now_ms >= x.expires
                    || x.clock.admits(fault, now_ms)
            })
            .collect();
        let mut listed: Vec<&Row> = rows
            .iter()
            .zip(&within)
            .filter_map(|(x, ok)| ok.then_some(x))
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
        let newest = listed.iter().map(|x| x.active).max();
        let out: Vec<_> = listed
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let mark = match mode {
                    Mode::MarksAll => true,
                    Mode::MarksNone => false,
                    Mode::MarksFirstWithoutMatch if !matched => i == 0,
                    Mode::MarksNewestActive => current.is_some() && newest == Some(x.active),
                    _ => is(x),
                };
                let (created, active) = match mode {
                    Mode::ActiveIsCreated => (x.created, x.created),
                    Mode::CreatedIsActive => (x.active, x.active),
                    Mode::TimesSwapped => (x.active, x.created),
                    Mode::ActiveIsNow => (x.created, now_ms),
                    _ => (x.created, x.active),
                };
                let row =
                    PrincipalSessionSummary::new(created, Some(x.created), active, x.expires, mark);
                let handle = match mode {
                    Mode::OmitsHandles => None,
                    Mode::OmitsOneHandle if i == 0 => None,
                    Mode::OmitsCurrentHandle if is(x) => None,
                    Mode::RotatedRowOmitsHandle if x.rotated => None,
                    Mode::NarrowTail => x.handle.clone().filter(|h| h.as_str().ends_with('A')),
                    // 識別子を持つ次の行の値を返す。
                    Mode::SwapsHandles if x.handle.is_some() => listed
                        .iter()
                        .cycle()
                        .skip(i + 1)
                        .take(listed.len())
                        .find_map(|y| y.handle.clone()),
                    Mode::InventsHandle if x.handle.is_none() => {
                        self.made_up("madeupmadeupmadeupmadA")
                    }
                    _ => x.handle.clone(),
                };
                match handle {
                    Some(h) => row.with_handle(h),
                    None => row,
                }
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
        id: &SessionId,
        now_ms: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mode = self.mode;
        let mut rows = self.rows.lock().unwrap();
        let target = rows
            .iter()
            .find(|x| id_of(&x.hash) == id.expose() && !x.revoked && now_ms < x.expires)
            .map(|x| x.principal.clone());
        let out = match target {
            _ if mode == Mode::TouchUnknown => Err(StoreError::Unknown),
            None => Err(StoreError::Rejected(Rejection::Expired)),
            Some(owner) => {
                for x in rows.iter_mut() {
                    let hit = id_of(&x.hash) == id.expose()
                        || (mode == Mode::TouchesAllOwn && x.principal == owner)
                        || (mode == Mode::TouchesOtherPrincipals && x.principal != owner);
                    if !hit || mode == Mode::TouchNoop {
                        continue;
                    }
                    x.active = x.active.max(now_ms);
                    x.clock.last_active_at_ms = x.active;
                    if mode == Mode::TouchWritesCreated {
                        x.created = now_ms;
                    }
                }
                Ok(())
            }
        };
        ready(out.map(|()| SessionTouchOutcome::Recorded))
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
    fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> impl Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        if self.mode == Mode::OwnRevokeUnsupported {
            return ready(Err(StoreError::Unknown));
        }
        let (change, _) = revocation.into_parts();
        let current = change.current().expose();
        let own = |x: &Row| x.principal == change.principal().as_bytes() && !x.revoked;
        let mut rows = self.rows.lock().unwrap();
        let unnamed_acting = rows
            .iter()
            .any(|x| id_of(&x.hash) == current && x.handle.is_none());
        if self.mode == Mode::OwnRevokeNeedsNamedActing && unnamed_acting {
            return ready(Err(StoreError::Rejected(Rejection::Expired)));
        }
        let mut target = rows
            .iter()
            .position(|x| own(x) && x.handle.as_ref() == Some(change.handle()));
        if self.mode == Mode::OwnRevokesWrongRow {
            let pointed = target;
            target = rows
                .iter()
                .enumerate()
                .position(|(i, x)| own(x) && Some(i) != pointed && id_of(&x.hash) != current);
        }
        if self.mode == Mode::OwnRevokesUnnamedRows && target.is_some() {
            for x in rows.iter_mut().filter(|x| own(x) && x.handle.is_none()) {
                x.revoked = true;
            }
        }
        let out = match target {
            Some(i) => {
                rows[i].revoked = true;
                Ok(if id_of(&rows[i].hash) == current {
                    OwnSessionRevoked::Current
                } else {
                    OwnSessionRevoked::Other
                })
            }
            None => Err(StoreError::Rejected(Rejection::Expired)),
        };
        ready(out)
    }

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
    run_recording(mode).0
}

/// [`run`] に、その実行で保存を求められた識別子の値を足したもの。
fn run_recording(mode: Mode) -> (TableRun, Vec<String>) {
    let given = Arc::new(Mutex::new(Vec::new()));
    let report = block_on(run_cases(
        "fake",
        || Fake {
            mode,
            rows: Mutex::default(),
            given: Arc::clone(&given),
        },
        &contract::session::session_list_cases(),
    ));
    let given = given.lock().unwrap().clone();
    (report, given)
}

/// 識別子の一部とみなす長さ。
const FRAGMENT: usize = 6;

/// `reason` が、どれかの識別子の連続する [`FRAGMENT`] 文字以上を含むか。
fn carries_fragment(reason: &str, handles: &[String]) -> bool {
    handles.iter().any(|h| {
        h.as_bytes()
            .windows(FRAGMENT)
            .any(|w| reason.as_bytes().windows(FRAGMENT).any(|r| r == w))
    })
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
    assert_eq!(r.executed(), 6, "0 件や欠けを合格と読まない（AUDB-6）");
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
    assert_eq!(failed_at(Mode::ListsRevoked), vec![0, 1, 2, 4]);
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
    assert_eq!(failed_at(Mode::NoPrincipalFilter), vec![0, 1, 2, 3, 4, 5]);
}

#[test]
fn dropping_a_valid_session_is_detected() {
    assert_eq!(failed_at(Mode::DropsOne), vec![0, 1, 2, 3, 4, 5]);
}

#[test]
fn marking_every_row_is_detected() {
    assert_eq!(failed_at(Mode::MarksAll), vec![0, 1, 2, 3, 5]);
}

#[test]
fn marking_no_row_is_detected() {
    assert_eq!(failed_at(Mode::MarksNone), vec![1, 2, 3, 5]);
}

#[test]
fn marking_the_first_row_without_a_match_is_detected() {
    assert_eq!(failed_at(Mode::MarksFirstWithoutMatch), vec![0, 1, 2, 3, 5]);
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
    assert_eq!(failed_at(Mode::ListUnknown), vec![0, 1, 2, 3, 4, 5]);
}

#[test]
fn wrong_item_times_are_detected() {
    for mode in [
        Mode::ActiveIsCreated,
        Mode::CreatedIsActive,
        Mode::TimesSwapped,
        Mode::ActiveIsNow,
    ] {
        assert_eq!(failed_at(mode), vec![3]);
    }
}

#[test]
fn wrong_touch_is_detected() {
    // [5] は延長した行を場面に使うので、延長が書かれないか失敗する壊し方も落ちる。
    let got: Vec<_> = [
        Mode::TouchNoop,
        Mode::TouchesAllOwn,
        Mode::TouchesOtherPrincipals,
        Mode::TouchWritesCreated,
        Mode::TouchUnknown,
    ]
    .into_iter()
    .map(failed_at)
    .collect();
    assert_eq!(got, [vec![3, 5], vec![3], vec![3], vec![3], vec![3, 5]]);
}

#[test]
fn marking_the_most_recently_active_row_is_detected() {
    assert_eq!(failed_at(Mode::MarksNewestActive), vec![1, 2, 3, 5]);
}

/// 不合格の理由の段まで見て、別の理由で落ちたことを合格と読まない。
#[test]
fn wrong_listed_handles_are_detected() {
    for (mode, want) in [
        (Mode::OmitsHandles, "own handles: stored handle not listed"),
        (
            Mode::OmitsOneHandle,
            "own handles: stored handle not listed",
        ),
        (
            Mode::OmitsCurrentHandle,
            "own handles: stored handle not listed",
        ),
        (
            Mode::RenewDropsHandle,
            "after renewal: stored handle not listed",
        ),
        (
            Mode::RenewReplacesHandle,
            "after renewal: handle not stored on the row",
        ),
        (
            Mode::RotatedRowOmitsHandle,
            "after rotation: stored handle not listed",
        ),
        (Mode::NarrowAlphabet, "seed: insert not ok"),
        (Mode::NarrowTail, "own handles: stored handle not listed"),
        (
            Mode::SwapsHandles,
            "own handles: handle not stored on the row",
        ),
        (
            Mode::InventsHandle,
            "own handles: handle not stored on the row",
        ),
        (
            Mode::OwnRevokesWrongRow,
            "listed handle: unexpected validity",
        ),
        (Mode::OwnRevokeUnsupported, "listed handle: not revoked"),
        (
            Mode::OwnRevokesUnnamedRows,
            "listed handle: unnamed row ended",
        ),
        (
            Mode::OwnRevokeNeedsNamedActing,
            "listed handle: not revoked by the unnamed row",
        ),
    ] {
        assert_eq!(failed_at(mode), vec![4]);
        let r = run(mode);
        let reason = r.outcomes()[4].failure().expect("fails");
        assert!(reason.contains(want), "failed for another reason");
    }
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
        Mode::ActiveIsNow,
        Mode::TouchNoop,
        Mode::OmitsHandles,
        Mode::OmitsCurrentHandle,
        Mode::RenewDropsHandle,
        Mode::RenewReplacesHandle,
        Mode::RotatedRowOmitsHandle,
        Mode::NarrowAlphabet,
        Mode::NarrowTail,
        Mode::SwapsHandles,
        Mode::InventsHandle,
        Mode::OwnRevokesWrongRow,
        Mode::OwnRevokeUnsupported,
        Mode::OwnRevokesUnnamedRows,
        Mode::OwnRevokeNeedsNamedActing,
    ];
    let mut seen = 0;
    for mode in modes {
        let (report, given) = run_recording(mode);
        // 値を 1 つも受け取らない実行は、照合が空になるので合格にしない。
        assert!(!given.is_empty(), "no handle was given to the store");
        // 偽の側が作った値も照合の相手に入っている。
        if matches!(mode, Mode::InventsHandle | Mode::RenewReplacesHandle) {
            assert!(given.iter().any(|v| v.starts_with("madeup")), "made-up");
        }
        for o in report.outcomes() {
            let Some(reason) = o.failure() else { continue };
            seen += 1;
            let longest = reason
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 16, "a failure reason carries a long hex run");
            assert!(
                !carries_fragment(reason, &given),
                "a failure reason carries a handle fragment"
            );
            for time in ["601000", "301000", "1203000"] {
                assert!(!reason.contains(time), "a failure reason carries a time");
            }
        }
    }
    assert!(seen > 0, "no failure reason was checked");
}

/// 上の検査の対照。実行で使った識別子の断片を混ぜた理由は落ち、短い断片と値の無い理由は通る。
#[test]
fn a_handle_fragment_in_a_reason_is_detected() {
    let (_, given) = run_recording(Mode::Correct);
    let handle = given.first().expect("a handle was given");
    for at in [0, 5, handle.len() - FRAGMENT] {
        let reason = format!("after renewal: got {}", &handle[at..at + FRAGMENT]);
        assert!(carries_fragment(&reason, &given), "fragment at {at}");
    }
    let short = format!("after renewal: got {}", &handle[5..5 + FRAGMENT - 1]);
    assert!(!carries_fragment(&short, &given));
    assert!(!carries_fragment("after renewal: unexpected rows", &given));
}

/// 無操作の期限の条件（`SESS-19`）を壊すと、足したケースだけが落ちる。
#[test]
fn breaking_the_idle_condition_is_detected() {
    let got: Vec<_> = IDLE_FAULTS
        .into_iter()
        .map(|fault| (fault, failed_at(Mode::Idle(fault))))
        .collect();
    assert_eq!(got, IDLE_FAULTS.map(|fault| (fault, vec![5])));
}
