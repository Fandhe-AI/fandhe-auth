//! 入れ替えの後の refresh と発行済みトークンのケース（`session_renewal_token_cases`。TASK-219 3/8。SESS-12）と、
//! 失効の前後を比べるケース（`session_revoked_token_cases`。TASK-232 1/4・2/4・3/4。SESS-30）の検知力と、
//! 持ち主のスコープと回転のケース（`session_scope_cases`）の検知力と、
//! 交換で始まる系列のケース（`code_lineage_cases`。TASK-594）と、交換したクライアントの通知の宛先のケース（`exchange_notice_cases`。
//! TASK-389）の検知力を、試験専用の偽の実装で確かめる。
//! 値は摘要だけを持つ。合格は組込み先の合格にも `SESS-12`・`SESS-30` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeStore,
    AuthCodeValue, AuthenticatedSession, ChangeKind, CredentialRevocation, IssuedTokenSet,
    LeasedOutboxNotice, NewAuthCode, NewRefresh, OutboxEntryId, OutboxSenderId, PresentedSession,
    PrincipalId, PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation,
    Recorded, RefreshJti, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome,
    Rejection, RevocationStore, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRenewal, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::auth_code::injection::{
    AuthCodeInterruptedExchange, ExchangeInjection,
};
use fandhe_auth_db_tests::contract::auth_code::{AuthCodeIssuedReadBack, IssuedCounts};
use fandhe_auth_db_tests::contract::ledger_backed::lineages::RefreshLineageNoticeReadBack;
use fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::contract::token::exchange_lineage::notice::{
    ExchangeNoticeReadBack, exchange_notice_cases,
};
use fandhe_auth_db_tests::contract::token::exchange_lineage::{
    client_binding_exchange_cases, code_lineage_cases, code_lineage_notice_cases,
};
use fandhe_auth_db_tests::contract::token::session_renewal::session_renewal_token_cases;
use fandhe_auth_db_tests::contract::token::session_revoked_tokens::session_revoked_token_cases;
use fandhe_auth_db_tests::contract::token::session_scope::session_scope_cases;
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{RefreshReuseEffects, RefreshReuseReadBack};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::{HashMap, HashSet};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// 偽の実装の future はすぐに終わるので、上限つきで回して無限待ちにしない。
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
    /// この口は系列の通知を書かない。
    LineageNoticeSkipped(Site),
    /// この口は系列 1 本に通知を 2 件書く。
    LineageNoticeDoubled(Site),
    /// この口は失効させない系列 1 本にも通知を書く。
    LineageNoticeOnSibling(Site),
    /// この口は系列の数によらず通知を 1 件だけ書く。
    LineageNoticeOncePerOperation(Site),
    /// この口は系列の `jti` ごとに通知を書く。
    LineageNoticePerJti(Site),
    /// コードの 2 回目の再提示でも系列の通知を書く。
    LineageNoticeOnSecondReplay,
    Correct,
    /// 系列の持ち主を値から導いた ID で引く（入れ替えで持ち主が見つからなくなる）。
    OwnerKeyedById,
    /// 旧い行を失効させて新しい行を作る。
    RevokeAndCopy,
    /// 入れ替えで系列を失効させる。
    RevokesLineages,
    /// 入れ替えで系列をセッションから切り離す。
    DetachesLineages,
    /// 入れ替えで絶対期限を延ばす。
    ExtendsExpiry,
    /// 入れ替えで発行済みの jti を失効させる。
    RevokesIssued,
    /// 旧い値も通るままにする。
    OldStillValid,
    /// 成否不明を返す。
    Unknown,
    /// セッションの失効が成功を返すだけで何も変えない。
    RevokeDoesNothing,
    /// 失効が全セッションに及ぶ。
    RevokesAllSessions,
    /// 交換が成功を返すが発行物を保存しない。
    DropsIssued,
    /// セッションの読みだけが失効を見ない。
    ReadIgnoresRevocation,
    /// 回転だけがセッションの失効を見ない。
    RotateIgnoresRevocation,
    /// 失効したセッションの回転を成否不明で返す。
    UnknownOnRevoked,
    /// 失効が発行物の印を変え回転を拒否するが、セッションの読みは有効のまま。
    MarksIssuedOnly,
    /// セッションの読みが、失効後の最初の 1 回だけ無効を返す。
    ReadSeesRevocationOnce,
    /// 失効したセッションの回転を、最初の 1 回だけ拒否する。
    RotateSeesRevocationOnce,
    /// 失効したセッションの回転を拒否するが、旧いものを消費済みにする。
    ConsumesOnRejection,
    /// 失効したセッションの回転を拒否するが、新しいものを保存する。
    IssuesOnRejection,
    /// 失効したセッションの回転を、未知の値と別の拒否で返す。
    RejectsDifferently,
    /// 回転がスコープを見ない。
    RotateIgnoresScope,
    /// 回転がスコープ未保存を通常とみなす。
    RotateTreatsUnsavedAsStandard,
    /// 回転が保存済みならどのスコープも通す。
    RotateAcceptsAnySavedScope,
    /// 交換が系列を始めない。
    ExchangeStartsNoLineage,
    /// コードの再提示が系列を失効させない。
    ReplayKeepsLineage,
    /// コードの再提示が最初の refresh だけを失効させる。
    ReplayRevokesFirstOnly,
    /// コードの再提示が系列を失効させるが、最初の jti だけを記録する。
    ReplayRecordsFirstOnly,
    /// 失効済みの系列への 2 回目の再提示を、成否不明で返す。
    SecondReplayFails,
    /// コードの再提示が同じセッションの系列を全部失効させる。
    ReplayRevokesSessionLineages,
    /// コードの再提示が系列に印を付けず、その時点の refresh の行だけを（後で）失効させる。
    ReplayRevokesRowSnapshot,
    /// コードの再提示が系列を失効させ、消費済みの refresh の行を消す。
    ReplayDropsConsumedRows,
    /// コードの再提示が系列を失効させ、消費済みの印を失う。
    ReplayLosesConsumedMark,
    /// 成立しない交換が系列を残す。
    LineageOnMismatch,
    /// 途中の失敗が系列だけを残す。
    LineageLeftOnFailure,
    /// 途中の失敗が消費だけを残す。
    ConsumeLeftOnFailure,
    /// 再提示の途中の失敗が系列の失効だけを残す。
    RevocationLeftOnFailure,
    /// 重複する refresh の交換が、コードを消費する。
    ConsumesOnDuplicate,
    /// 重複する refresh の交換を、拒否として返す。
    RejectsDuplicate,
    /// 重複する refresh の交換が、保存済みの値を上書きして成立する。
    OverwritesDuplicate,
    /// 交換が、コードのクライアントではない値を発行先に保存する。
    ExchangeStoresOtherClient,
    /// 交換で始まる系列の回転と失効が発行先を照合しない。
    IgnoresLineageClient,
    /// 交換で始まる系列の発行先の大小を無視する。
    IgnoresClientCase,
    /// 提示の末尾の空白を落として比べる。
    TrimsClient,
    /// 交換が通知の宛先を残さない。
    ForgetsRecipient,
    /// 不一致の交換が、提示の側のクライアントを宛先に残す。
    RecipientOnMismatchPresented,
    /// 不一致の交換が、保存の側のクライアントを宛先に残す。
    RecipientOnMismatchStored,
    /// 途中の失敗が宛先だけを残す。
    RecipientLeftOnFailure,
    /// 同じクライアントを交換のたびに重ねて残す。
    DuplicatesRecipient,
    /// 保存の値と別のクライアントを宛先に残す。
    RemembersOtherRecipient,
    /// 交換の宛先を全セッションに書く。
    RecipientOnEverySession,
    /// 交換の宛先を同じ本人の全セッションに書く。
    RecipientOnPrincipalSessions,
    /// 消費済みのコードの再提示が、提示の側のクライアントを宛先に残す。
    RecipientOnReplayPresented,
    /// 宛先を、交換の時点の `SessionId` で引く（入れ替えで見つからなくなる）。
    RecipientKeyedById,
    /// 失効が、宛先を読んでから譲り、その後でセッションに印を付ける。
    RecipientReadBeforeMark,
    /// 本人単位の 2 つの失効だけが、宛先を読まない。
    PrincipalRevocationSkipsRecipients,
    /// セッションの失効が、交換で始めた系列の `jti` を記録しない。
    RevocationSkipsExchangeJti,
    /// セッションの失効が、系列の一覧を読んでから譲り、その後でセッションに印を付ける。
    RevocationReadsLineagesBeforeMark,
    /// 失効の時刻に期限内の refresh が無いクライアントへは通知しない。
    ExpiredExchangeRecipientDropped,
    /// 失効が、系列の未消費の refresh の `jti` だけを記録する。
    RecordsLatestJtiOnly,
    /// 値の入れ替えの後の交換は宛先を残さない。
    RecipientDroppedAfterRenew,
    /// 本人単位の 2 つの失効だけが、系列の `jti` を記録しない。
    PrincipalRevocationSkipsJti,
    /// 本人単位の 2 つの失効だけが、セッションごとに 1 件しか通知しない。
    PrincipalNotifiesOnePerSession,
    /// 正しい形の対照。失効が未消費の refresh の行を消す（`jti` は記録する）。
    DeletesUnconsumedRows,
    /// この表では見分けない形。失効が、期限の切れた refresh の `jti` を記録しない（契約は全件の記録を求める）。
    SkipsExpiredJti,
    /// セッションの失効だけが、系列がどれも回転したクライアントへ通知しない。
    RevocationDropsRotatedRecipient,
}

struct Session {
    scope: Option<SessionScope>,
    hash: [u8; 32],
    /// 通るままになっている旧い値。
    stale: Option<[u8; 32]>,
    principal: Vec<u8>,
    expires: i64,
    revoked: bool,
    /// 失効した後に読んだ回数。
    revoked_reads: u32,
    /// 失効した後に回転を受けた回数。
    revoked_rotations: u32,
    /// 値を入れ替えたことがある。
    renewed: bool,
}

impl Session {
    fn live(&self, now_ms: i64) -> bool {
        !self.revoked && now_ms < self.expires
    }

    fn standard(&self) -> bool {
        self.scope == Some(SessionScope::Standard)
    }
}

enum Owner {
    Row(usize),
    ById(SessionId),
    Detached,
}

struct Lineage {
    owner: Owner,
    client: Vec<u8>,
    revoked: bool,
    /// この系列を宛先とする通知の数。
    notices: usize,
}

/// 系列を失効させる口。
#[derive(Clone, Copy, PartialEq, Debug)]
enum Site {
    CodeReplay,
    Reuse,
    SessionRevocation,
}

struct RefreshRow {
    jti: Vec<u8>,
    lineage: usize,
    expires: i64,
    consumed: bool,
    /// 系列でなく行に付けた失効。
    revoked: bool,
}

struct Code {
    grant: AuthCodeGrant,
    session: SessionId,
    consumed: bool,
    expires: i64,
    /// 保存した発行物があれば、失効していないか。
    issued_live: Option<bool>,
    /// 交換で始めた系列。
    lineage: Option<usize>,
    /// 交換の最初の refresh の jti。
    first_jti: Vec<u8>,
}

#[derive(Default)]
struct State {
    sessions: Vec<Session>,
    lineages: Vec<Lineage>,
    tokens: HashMap<[u8; 32], RefreshRow>,
    records: HashSet<Vec<u8>>,
    codes: HashMap<[u8; 32], Code>,
    /// 再提示が写し取った、これから失効させる行。
    snapshot: Option<Vec<[u8; 32]>>,
    /// セッションの失効の通知の宛先（行の番号・引く ID・クライアント）。ID は [`Mode::RecipientKeyedById`] だけが持つ。
    recipients: Vec<(usize, Option<SessionId>, Vec<u8>)>,
    /// 記録したクライアント宛の通知（行の番号とクライアント）。
    notices: Vec<(usize, Vec<u8>)>,
}

impl State {
    /// 系列の持ち主のセッションが `now_ms` に有効か。
    fn owner_live(&self, lineage: usize, now_ms: i64) -> bool {
        match &self.lineages[lineage].owner {
            Owner::Row(i) => self.sessions[*i].live(now_ms),
            Owner::ById(id) => self
                .sessions
                .iter()
                .any(|s| id_of(s.hash) == id.expose() && s.live(now_ms)),
            Owner::Detached => true,
        }
    }

    /// 系列の持ち主のスコープが回転を通すか。
    fn owner_scope_allows(&self, lineage: usize, mode: Mode) -> bool {
        let allows = |s: &Session| match mode {
            Mode::RotateIgnoresScope => true,
            Mode::RotateTreatsUnsavedAsStandard => s.scope.is_none() || s.standard(),
            Mode::RotateAcceptsAnySavedScope => s.scope.is_some(),
            _ => s.standard(),
        };
        match &self.lineages[lineage].owner {
            Owner::Row(i) => allows(&self.sessions[*i]),
            Owner::ById(id) => self
                .sessions
                .iter()
                .any(|s| id_of(s.hash) == id.expose() && allows(s)),
            Owner::Detached => true,
        }
    }

    /// 系列の持ち主の行が失効しているか。期限切れは含めない。
    fn owner_revoked(&self, lineage: usize) -> bool {
        matches!(self.lineages[lineage].owner, Owner::Row(i) if self.sessions[i].revoked)
    }

    /// 持ち主のセッションが失効後の回転を受けた回数を足し、2 回目以降かを返す。
    fn already_rejected(&mut self, lineage: usize) -> bool {
        let Owner::Row(i) = self.lineages[lineage].owner else {
            return false;
        };
        self.sessions[i].revoked_rotations += 1;
        self.sessions[i].revoked_rotations > 1
    }

    /// 系列の失効の印を立てる。新しく失効したら通知を 1 件書く。
    fn mark_lineage(&mut self, n: usize) {
        let lineage = &mut self.lineages[n];
        lineage.notices += usize::from(!lineage.revoked);
        lineage.revoked = true;
    }

    fn notice_counts(&self) -> Vec<usize> {
        self.lineages.iter().map(|l| l.notices).collect()
    }

    /// `site` の操作が増やした通知を壊す。
    fn distort_notices(&mut self, mode: Mode, site: Site, before: &[usize]) {
        let newly: Vec<usize> = (0..before.len())
            .filter(|&n| self.lineages[n].notices > before[n])
            .collect();
        match mode {
            Mode::LineageNoticeSkipped(broken) if broken == site => {
                for n in newly {
                    self.lineages[n].notices -= 1;
                }
            }
            Mode::LineageNoticeDoubled(broken) if broken == site => {
                for n in newly {
                    self.lineages[n].notices += 1;
                }
            }
            Mode::LineageNoticeOncePerOperation(broken) if broken == site => {
                for &n in newly.iter().skip(1) {
                    self.lineages[n].notices -= 1;
                }
            }
            Mode::LineageNoticePerJti(broken) if broken == site => {
                for n in newly {
                    let jtis = self.tokens.values().filter(|t| t.lineage == n).count();
                    self.lineages[n].notices += jtis - 1;
                }
            }
            Mode::LineageNoticeOnSibling(broken) if broken == site && !newly.is_empty() => {
                if let Some(other) = self.lineages.iter_mut().rfind(|l| !l.revoked) {
                    other.notices += 1;
                }
            }
            Mode::LineageNoticeOnSecondReplay if site == Site::CodeReplay && newly.is_empty() => {
                for l in self.lineages.iter_mut().filter(|l| l.revoked) {
                    l.notices += 1;
                }
            }
            _ => {}
        }
    }

    /// 系列を失効させ、全部の jti を記録する。
    fn end_lineage(&mut self, n: usize) {
        self.mark_lineage(n);
        for t in self.tokens.values().filter(|t| t.lineage == n) {
            self.records.insert(t.jti.clone());
        }
    }

    fn row_of(&self, session: &SessionId) -> Option<usize> {
        self.sessions
            .iter()
            .position(|s| id_of(s.hash) == session.expose())
    }

    /// 行 `row` の失効で出すクライアント宛の通知。`live_at` があれば、その時刻に期限内の refresh があるクライアントだけ。
    fn due(&self, row: usize, live_at: Option<i64>) -> Vec<(usize, Vec<u8>)> {
        let now = id_of(self.sessions[row].hash);
        let live = |client: &[u8]| {
            live_at.is_none_or(|at| {
                self.tokens.values().any(|t| {
                    let l = &self.lineages[t.lineage];
                    matches!(l.owner, Owner::Row(i) if i == row)
                        && l.client == client
                        && at < t.expires
                })
            })
        };
        self.recipients
            .iter()
            .filter(|(r, id, _)| *r == row && id.as_ref().is_none_or(|id| id.expose() == now))
            .filter(|(_, _, c)| live(c))
            .map(|(_, _, c)| (row, c.clone()))
            .collect()
    }

    /// クライアントの系列があり、そのどれもが回転済み。
    fn only_rotated(&self, row: usize, client: &[u8]) -> bool {
        let owned = self.owned_lineages(row);
        let mut mine = owned
            .into_iter()
            .filter(|&n| self.lineages[n].client == client)
            .peekable();
        mine.peek().is_some()
            && mine.all(|n| self.tokens.values().any(|t| t.lineage == n && t.consumed))
    }

    /// 行に属する系列の番号。
    fn owned_lineages(&self, row: usize) -> Vec<usize> {
        (0..self.lineages.len())
            .filter(|&n| matches!(self.lineages[n].owner, Owner::Row(i) if i == row))
            .collect()
    }

    /// 失効の操作が系列を失効させる。`record` でなければ `jti` を記録しない。
    fn end_by_revocation(&mut self, lineages: &[usize], mode: Mode, record: bool, at: i64) {
        for &n in lineages {
            if !record {
                self.mark_lineage(n);
            } else if mode == Mode::SkipsExpiredJti {
                self.mark_lineage(n);
                let rows = self.tokens.values();
                for t in rows.filter(|t| t.lineage == n && at < t.expires) {
                    self.records.insert(t.jti.clone());
                }
            } else if mode == Mode::RecordsLatestJtiOnly {
                self.mark_lineage(n);
                let rows = self.tokens.values();
                for t in rows.filter(|t| t.lineage == n && !t.consumed) {
                    self.records.insert(t.jti.clone());
                }
            } else {
                self.end_lineage(n);
            }
            if mode == Mode::DeletesUnconsumedRows {
                self.tokens.retain(|_, t| t.lineage != n || t.consumed);
            }
        }
    }

    fn consume(&mut self, key: &[u8; 32]) {
        if let Some(t) = self.tokens.get_mut(key) {
            t.consumed = true;
        }
    }
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

/// 試験専用の摘要で、暗号用ではない。
fn digest(plain: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(plain.as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

/// 行の `SessionId`。参照実装と同じく値から導く。
fn id_of(hash: [u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// 1 回だけ Pending を返す。
fn yield_once() -> impl Future<Output = ()> + Send {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if std::mem::replace(&mut yielded, true) {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
}

fn expired() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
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
        let mut guard = self.state.lock().unwrap();
        let st = &mut *guard;
        let i = st
            .sessions
            .iter()
            .position(|s| s.hash == old && s.live(at) && s.standard())
            .ok_or_else(expired)?;
        if self.mode == Mode::RevokeAndCopy {
            let row = &mut st.sessions[i];
            row.revoked = true;
            let copy = Session {
                scope: Some(SessionScope::Standard),
                hash: new,
                stale: None,
                principal: row.principal.clone(),
                expires: row.expires,
                revoked: false,
                revoked_reads: 0,
                revoked_rotations: 0,
                renewed: false,
            };
            st.sessions.push(copy);
            return Ok(());
        }
        let row = &mut st.sessions[i];
        row.hash = new;
        row.renewed = true;
        match self.mode {
            Mode::OldStillValid => row.stale = Some(old),
            Mode::ExtendsExpiry => row.expires += 1_000_000,
            _ => {}
        }
        let owned = st
            .lineages
            .iter_mut()
            .enumerate()
            .filter(|(_, l)| matches!(l.owner, Owner::Row(o) if o == i));
        for (n, lineage) in owned {
            match self.mode {
                Mode::RevokesLineages => {
                    lineage.revoked = true;
                    for t in st.tokens.values().filter(|t| t.lineage == n) {
                        st.records.insert(t.jti.clone());
                    }
                }
                Mode::DetachesLineages => lineage.owner = Owner::Detached,
                _ => {}
            }
        }
        if self.mode == Mode::RevokesIssued {
            let old_id = id_of(old);
            for code in st
                .codes
                .values_mut()
                .filter(|c| c.session.expose() == old_id)
            {
                code.issued_live = code.issued_live.map(|_| false);
            }
        }
        Ok(())
    }

    fn rotate(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let (change, _) = rotation.into_parts();
        let key = digest(change.presented().secret().expose());
        let now = change.now_ms();
        let mut st = self.state.lock().unwrap();
        let (lineage, consumed, expires) = st
            .tokens
            .get(&key)
            .map(|t| (t.lineage, t.consumed, t.expires))
            .ok_or_else(expired)?;
        if !self.owns(&st, lineage, change.client()) {
            return Err(expired());
        }
        if consumed {
            let before = st.notice_counts();
            st.end_lineage(lineage);
            st.distort_notices(self.mode, Site::Reuse, &before);
            return Ok(RefreshRotationOutcome::ReuseDetected);
        }
        let owner_live = self.mode == Mode::RotateIgnoresRevocation || st.owner_live(lineage, now);
        let scope_allows = st.owner_scope_allows(lineage, self.mode);
        if !(owner_live && scope_allows) && self.mode == Mode::UnknownOnRevoked {
            return Err(StoreError::Unknown);
        }
        let next = || {
            let row = RefreshRow {
                jti: change.next().jti().as_bytes().to_vec(),
                lineage,
                expires: change.next().expires_at_ms(),
                consumed: false,
                revoked: false,
            };
            (digest(change.next().secret().expose()), row)
        };
        let mut seen_once = false;
        if (!owner_live && st.owner_revoked(lineage)) || !scope_allows {
            match self.mode {
                Mode::RotateSeesRevocationOnce => seen_once = st.already_rejected(lineage),
                Mode::ConsumesOnRejection => st.consume(&key),
                Mode::IssuesOnRejection => st.tokens.extend([next()]),
                Mode::RejectsDifferently => {
                    return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
                }
                _ => {}
            }
        }
        let owner_ok = (owner_live || seen_once) && scope_allows;
        let row_revoked = st.tokens.get(&key).is_some_and(|t| t.revoked);
        if st.lineages[lineage].revoked || row_revoked || !owner_ok || now >= expires {
            return Err(expired());
        }
        st.consume(&key);
        st.tokens.extend([next()]);
        Ok(RefreshRotationOutcome::Rotated)
    }

    /// 系列と未消費の refresh を 1 件置く。セッションの行が無ければ `None`。
    fn start_lineage(
        &self,
        st: &mut State,
        session: &SessionId,
        client: &AuthCodeClientId,
        first: &NewRefresh,
    ) -> Option<usize> {
        let row = st
            .sessions
            .iter()
            .position(|s| id_of(s.hash) == session.expose())?;
        let owner = if self.mode == Mode::OwnerKeyedById {
            Owner::ById(session.clone())
        } else {
            Owner::Row(row)
        };
        let lineage = st.lineages.len();
        let mut client = client.as_bytes().to_vec();
        if self.mode == Mode::ExchangeStoresOtherClient {
            client.push(0);
        }
        st.lineages.push(Lineage {
            owner,
            client,
            revoked: false,
            notices: 0,
        });
        st.tokens.insert(
            digest(first.secret().expose()),
            RefreshRow {
                jti: first.jti().as_bytes().to_vec(),
                lineage,
                expires: first.expires_at_ms(),
                consumed: false,
                revoked: false,
            },
        );
        Some(lineage)
    }

    fn owns(&self, st: &State, lineage: usize, client: &AuthCodeClientId) -> bool {
        let (owner, given) = (&st.lineages[lineage].client, client.as_bytes());
        match self.mode {
            Mode::IgnoresLineageClient => true,
            Mode::IgnoresClientCase => owner.eq_ignore_ascii_case(given),
            Mode::TrimsClient => owner == given.trim_ascii_end(),
            _ => owner == given,
        }
    }

    fn revoke(&self, revocation: Recorded<RefreshLineageRevocation>) -> Result<(), StoreError> {
        let (change, _) = revocation.into_parts();
        let key = digest(change.presented().secret().expose());
        let mut st = self.state.lock().unwrap();
        let lineage = st.tokens.get(&key).map(|t| t.lineage).ok_or_else(expired)?;
        if !self.owns(&st, lineage, change.client()) || st.lineages[lineage].revoked {
            return Err(expired());
        }
        st.end_lineage(lineage);
        Ok(())
    }

    /// 通知の宛先を残す。正しい実装は同じ組を 1 つにする。
    fn remember(&self, st: &mut State, session: &SessionId, client: &AuthCodeClientId) {
        let mut client = client.as_bytes().to_vec();
        if self.mode == Mode::RemembersOtherRecipient {
            client.push(0);
        }
        let Some(target) = st.row_of(session) else {
            return;
        };
        if self.mode == Mode::RecipientDroppedAfterRenew && st.sessions[target].renewed {
            return;
        }
        let owner = st.sessions[target].principal.clone();
        let others: Vec<_> = st
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| match self.mode {
                Mode::RecipientOnEverySession => true,
                Mode::RecipientOnPrincipalSessions => s.principal == owner,
                _ => false,
            })
            .map(|(row, _)| row)
            .collect();
        for row in others.into_iter().chain([target]) {
            let known = st
                .recipients
                .iter()
                .any(|(r, _, c)| *r == row && *c == client);
            if self.mode == Mode::DuplicatesRecipient || !known {
                let id = (self.mode == Mode::RecipientKeyedById).then(|| session.clone());
                st.recipients.push((row, id, client.clone()));
            }
        }
    }

    /// 本人の未失効のセッションを、`keep` を除いて失効させる。本人の行が無ければ拒否。
    fn revoke_principal(
        &self,
        principal: &PrincipalId,
        keep: Option<&SessionId>,
        at_ms: i64,
    ) -> Result<(), StoreError> {
        let mut st = self.state.lock().unwrap();
        let owned: Vec<_> = st
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| s.principal == principal.as_bytes())
            .map(|(row, s)| {
                let kept = keep.is_some_and(|k| k.expose() == id_of(s.hash));
                (row, s.live(at_ms) && !kept)
            })
            .collect();
        if owned.is_empty() {
            return Err(expired());
        }
        for (row, revoke) in owned {
            if !revoke {
                continue;
            }
            st.sessions[row].revoked = true;
            let owned = st.owned_lineages(row);
            let record = self.mode != Mode::PrincipalRevocationSkipsJti;
            st.end_by_revocation(&owned, self.mode, record, at_ms);
            if self.mode != Mode::PrincipalRevocationSkipsRecipients {
                let live_at = (self.mode == Mode::ExpiredExchangeRecipientDropped).then_some(at_ms);
                let mut due = st.due(row, live_at);
                if self.mode == Mode::PrincipalNotifiesOnePerSession {
                    due.truncate(1);
                }
                st.notices.extend(due);
            }
        }
        Ok(())
    }

    /// コードの再提示の失効。
    fn replay(&self, st: &mut State, key: &[u8; 32]) {
        let Some(code) = st.codes.get_mut(key) else {
            return;
        };
        code.issued_live = code.issued_live.map(|_| false);
        let (lineage, session, first) =
            (code.lineage, code.session.clone(), code.first_jti.clone());
        let Some(n) = lineage else { return };
        match self.mode {
            Mode::ReplayKeepsLineage => {}
            Mode::ReplayRevokesFirstOnly => {
                st.tokens
                    .values_mut()
                    .filter(|t| t.jti == first)
                    .for_each(|t| t.consumed = true);
                st.records.insert(first);
            }
            Mode::ReplayRevokesRowSnapshot => {
                let rows = st.tokens.iter().filter(|(_, t)| t.lineage == n);
                st.snapshot = Some(rows.map(|(k, _)| *k).collect());
            }
            Mode::ReplayRecordsFirstOnly => {
                st.mark_lineage(n);
                st.records.insert(first);
            }
            Mode::ReplayRevokesSessionLineages => {
                let owned: Vec<_> = st
                    .codes
                    .values()
                    .filter(|c| c.session.expose() == session.expose())
                    .filter_map(|c| c.lineage)
                    .collect();
                owned.into_iter().for_each(|n| st.end_lineage(n));
            }
            Mode::ReplayDropsConsumedRows => {
                st.end_lineage(n);
                st.tokens.retain(|_, t| t.lineage != n || !t.consumed);
            }
            Mode::ReplayLosesConsumedMark => {
                st.end_lineage(n);
                st.tokens
                    .values_mut()
                    .filter(|t| t.lineage == n)
                    .for_each(|t| t.consumed = false);
            }
            _ => st.end_lineage(n),
        }
    }

    fn exchange(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let (set, records) = issued.into_parts();
        let has = |kind| records.iter().any(|r| r.kind() == kind);
        if !(has(ChangeKind::Issuance) && has(ChangeKind::Revocation)) {
            return Err(StoreError::Unknown);
        }
        let first = set.refresh();
        let key = digest(code.secret().expose());
        let mut guard = self.state.lock().unwrap();
        let st = &mut *guard;
        let stored = st.codes.get_mut(&key).ok_or_else(expired)?;
        if stored.consumed {
            let ended = stored.lineage;
            if self.mode == Mode::SecondReplayFails && ended.is_some_and(|n| st.lineages[n].revoked)
            {
                return Err(StoreError::Unknown);
            }
            if self.mode == Mode::RecipientOnReplayPresented {
                let session = stored.session.clone();
                self.remember(st, &session, presented.client());
            }
            let before = st.notice_counts();
            self.replay(st, &key);
            st.distort_notices(self.mode, Site::CodeReplay, &before);
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let session = stored.session.clone();
        if now_ms >= stored.expires
            || !st
                .sessions
                .iter()
                .any(|s| id_of(s.hash) == session.expose() && s.live(now_ms))
        {
            return Err(expired());
        }
        stored.consumed = true;
        let grant = stored.grant.clone();
        let matches = presented.client() == grant.client()
            && presented.redirect_uri() == Some(grant.redirect_uri())
            && presented.pkce() == Some(grant.pkce());
        if !matches {
            match self.mode {
                Mode::LineageOnMismatch => {
                    self.start_lineage(st, &session, grant.client(), first);
                }
                Mode::RecipientOnMismatchPresented => {
                    self.remember(st, &session, presented.client());
                }
                Mode::RecipientOnMismatchStored => self.remember(st, &session, grant.client()),
                _ => {}
            }
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let taken = st.tokens.contains_key(&digest(first.secret().expose()))
            || st.tokens.values().any(|t| t.jti == first.jti().as_bytes());
        if taken && self.mode != Mode::OverwritesDuplicate {
            let stored = st.codes.get_mut(&key).ok_or(StoreError::Unknown)?;
            stored.consumed = self.mode == Mode::ConsumesOnDuplicate;
            return Err(match self.mode {
                Mode::RejectsDuplicate => StoreError::Rejected(Rejection::AlreadyRegistered),
                _ => StoreError::Unknown,
            });
        }
        if self.mode != Mode::DropsIssued {
            let lineage = match self.mode {
                Mode::ExchangeStartsNoLineage => None,
                _ => Some(
                    self.start_lineage(st, &session, grant.client(), first)
                        .ok_or(StoreError::Unknown)?,
                ),
            };
            let stored = st.codes.get_mut(&key).ok_or(StoreError::Unknown)?;
            stored.issued_live = Some(true);
            stored.lineage = lineage;
            stored.first_jti = first.jti().as_bytes().to_vec();
        }
        if self.mode != Mode::ForgetsRecipient {
            self.remember(st, &session, grant.client());
        }
        Ok(grant)
    }

    /// 正しい実装は何も残さない。壊れ方は注入点ごとに一部だけを残す。
    fn interrupt(
        &self,
        code: &AuthCodeValue,
        first: &NewRefresh,
        at: ExchangeInjection,
    ) -> StoreError {
        let mut guard = self.state.lock().unwrap();
        let st = &mut *guard;
        let Some(stored) = st.codes.get_mut(&digest(code.secret().expose())) else {
            return StoreError::Unknown;
        };
        match (self.mode, at) {
            (Mode::RecipientLeftOnFailure, ExchangeInjection::AfterIssue) => {
                let session = stored.session.clone();
                let client = stored.grant.client().clone();
                self.remember(st, &session, &client);
            }
            (Mode::LineageLeftOnFailure, ExchangeInjection::AfterLineageStart) => {
                let session = stored.session.clone();
                let client = stored.grant.client().clone();
                self.start_lineage(st, &session, &client, first);
            }
            (Mode::ConsumeLeftOnFailure, ExchangeInjection::AfterConsume) => {
                stored.consumed = true;
            }
            (Mode::RevocationLeftOnFailure, ExchangeInjection::AfterLineageRevoke) => {
                if let Some(n) = stored.lineage {
                    st.end_lineage(n);
                }
            }
            _ => {}
        }
        StoreError::Unknown
    }
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        let mut state = self.state.lock().unwrap();
        let row = state
            .sessions
            .iter_mut()
            .find(|s| id_of(s.hash) == session.expose() && !s.revoked && s.scope.is_none())
            .ok_or(StoreError::Unknown)?;
        row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        Ok(())
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(digest(presented.secret().expose()))
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        self.state.lock().unwrap().sessions.push(Session {
            scope: None,
            hash: r.value_hash().expose(),
            stale: None,
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            revoked: false,
            revoked_reads: 0,
            revoked_rotations: 0,
            renewed: false,
        });
        ready(Ok(()))
    }

    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = renewal.into_parts();
        let old = digest(presented.secret().expose());
        ready(self.renew(old, change.value_hash().expose(), change.at_ms()))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = digest(presented.secret().expose());
        let found = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .find(|s| (s.hash == want || s.stale == Some(want)) && s.live(now_ms))
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(s.hash))?,
                    PrincipalId::new(s.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut st = self.state.lock().unwrap();
        let found = st
            .sessions
            .iter()
            .position(|s| id_of(s.hash) == change.id().expose() && s.live(change.at_ms()));
        let out = found.ok_or_else(expired).map(|i| match self.mode {
            Mode::RevokeDoesNothing => {}
            Mode::RevokesAllSessions => st.sessions.iter_mut().for_each(|s| s.revoked = true),
            Mode::MarksIssuedOnly => {
                st.sessions[i].revoked = true;
                for code in st
                    .codes
                    .values_mut()
                    .filter(|c| c.session.expose() == change.id().expose())
                {
                    code.issued_live = code.issued_live.map(|_| false);
                }
            }
            _ => st.sessions[i].revoked = true,
        });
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

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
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
            .sessions
            .iter_mut()
            .find(|r| id_of(r.hash) == change.id().expose())
            .map(|r| r.scope = Some(change.scope()))
            .ok_or_else(expired);
        ready(out)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let ignores = matches!(
            self.mode,
            Mode::ReadIgnoresRevocation | Mode::MarksIssuedOnly
        );
        let once = self.mode == Mode::ReadSeesRevocationOnce;
        let found = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter_mut()
            .find(|s| id_of(s.hash) == id.expose())
            .and_then(|s| {
                let seen = if once && s.revoked {
                    s.revoked_reads += 1;
                    s.revoked_reads > 1
                } else {
                    ignores
                };
                (seen || s.live(now_ms)).then(|| SessionAuthentication::new(Some(0), s.scope))
            });
        ready(Ok(found))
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

impl TokenStore for Fake {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        ready(self.rotate(rotation))
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.revoke(revocation))
    }
}

impl SessionOwnedRefreshSeed for Fake {
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().unwrap();
        let out = self
            .start_lineage(&mut st, session, client, first)
            .map(|_| ())
            .ok_or(StoreError::Unknown);
        ready(out)
    }
}

impl RefreshReuseReadBack for Fake {
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        let st = self.state.lock().unwrap();
        let mut out = RefreshReuseEffects {
            stored: 0,
            active: 0,
            revoked_records: 0,
        };
        for jti in jtis {
            for t in st.tokens.values().filter(|t| t.jti == jti.as_bytes()) {
                out.stored += 1;
                let revoked = t.revoked || st.lineages[t.lineage].revoked;
                if !t.consumed && !revoked && now_ms < t.expires {
                    out.active += 1;
                }
            }
            out.revoked_records += usize::from(st.records.contains(jti.as_bytes()));
        }
        ready(Ok(out))
    }
}

impl RevocationStore for Fake {
    async fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        let (change, _) = revocation.into_parts();
        let live_row = |st: &State| {
            st.row_of(change.id())
                .filter(|&i| st.sessions[i].live(change.at_ms()))
                .ok_or_else(expired)
        };
        let live_at =
            (self.mode == Mode::ExpiredExchangeRecipientDropped).then_some(change.at_ms());
        let (stale, listed) = match self.mode {
            Mode::RecipientReadBeforeMark => {
                let due = {
                    let st = self.state.lock().unwrap();
                    st.due(live_row(&st)?, live_at)
                };
                yield_once().await;
                (Some(due), None)
            }
            Mode::RevocationReadsLineagesBeforeMark => {
                let owned = {
                    let st = self.state.lock().unwrap();
                    st.owned_lineages(live_row(&st)?)
                };
                yield_once().await;
                (None, Some(owned))
            }
            _ => (None, None),
        };
        let mut st = self.state.lock().unwrap();
        let row = live_row(&st)?;
        st.sessions[row].revoked = true;
        let owned = listed.unwrap_or_else(|| st.owned_lineages(row));
        let record = self.mode != Mode::RevocationSkipsExchangeJti;
        let before = st.notice_counts();
        st.end_by_revocation(&owned, self.mode, record, change.at_ms());
        st.distort_notices(self.mode, Site::SessionRevocation, &before);
        let mut due = stale.unwrap_or_else(|| st.due(row, live_at));
        if self.mode == Mode::RevocationDropsRotatedRecipient {
            due.retain(|(_, c)| !st.only_rotated(row, c));
        }
        st.notices.extend(due);
        Ok(())
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        ready(self.revoke_principal(change.principal(), None, change.at_ms()))
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        ready(self.revoke_principal(change.principal(), change.keep_session(), change.at_ms()))
    }

    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl RefreshLineageNoticeReadBack for Fake {
    fn count_lineage_notices(
        &self,
        jtis: &[RefreshJti],
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let st = self.state.lock().unwrap();
        let asked = |t: &&RefreshRow| jtis.iter().any(|j| j.as_bytes() == t.jti);
        let mut found: Vec<usize> = st
            .tokens
            .values()
            .filter(asked)
            .map(|t| t.lineage)
            .collect();
        found.sort_unstable();
        found.dedup();
        ready(Ok(found.iter().map(|&n| st.lineages[n].notices).sum()))
    }
}

impl ExchangeNoticeReadBack for Fake {
    fn session_notice_clients(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<Vec<AuthCodeClientId>, StoreError>> + Send {
        let st = self.state.lock().unwrap();
        let row = st.row_of(session);
        let out = st
            .notices
            .iter()
            .filter(|(r, _)| Some(*r) == row)
            .map(|(_, c)| AuthCodeClientId::new(c.clone()).ok_or(StoreError::Unknown))
            .collect();
        ready(out)
    }
}

impl AuthCodeStore for Fake {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().unwrap().codes.insert(
            digest(code.value().secret().expose()),
            Code {
                grant: code.grant().clone(),
                session: code.session().clone(),
                consumed: false,
                expires: code.expires_at_ms(),
                issued_live: None,
                lineage: None,
                first_jti: Vec::new(),
            },
        );
        ready(Ok(()))
    }

    async fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let out = self.exchange(code, presented, now_ms, issued);
        let snapshot = self.state.lock().unwrap().snapshot.take();
        if let Some(rows) = snapshot {
            // 写しと失効の間を空け、同時の回転を先に通す。
            yield_once().await;
            let mut guard = self.state.lock().unwrap();
            let st = &mut *guard;
            for key in rows {
                if let Some(t) = st.tokens.get_mut(&key) {
                    t.revoked = true;
                    st.records.insert(t.jti.clone());
                }
            }
        }
        out
    }
}

impl AuthCodeInterruptedExchange for Fake {
    fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        _: &AuthCodeBinding,
        _: i64,
        issued: Recorded<&IssuedTokenSet>,
        at: ExchangeInjection,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let (set, _) = issued.into_parts();
        ready(Err(self.interrupt(code, set.refresh(), at)))
    }
}

impl AuthCodeIssuedReadBack for Fake {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        let st = self.state.lock().unwrap();
        let found = st.codes.get(&digest(code.secret().expose()));
        let issued = found.and_then(|c| c.issued_live);
        let by_rows = self.mode == Mode::ReplayRevokesRowSnapshot;
        let live_refresh = found.and_then(|c| c.lineage).is_some_and(|n| {
            let left = || st.tokens.values().any(|t| t.lineage == n && !t.revoked);
            !st.lineages[n].revoked && (!by_rows || left())
        });
        ready(Ok(IssuedCounts {
            stored: usize::from(issued.is_some()),
            live_refresh: usize::from(live_refresh),
            live_access_jti: usize::from(issued == Some(true)),
        }))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &session_renewal_token_cases(),
    ))
}

fn run_revoked(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &session_revoked_token_cases(),
    ))
}

fn run_scope(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &session_scope_cases(),
    ))
}

fn run_lineage(mode: Mode) -> TableRun {
    block_on(run_cases("fake", || Fake::new(mode), &code_lineage_cases()))
}

fn run_notice(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &exchange_notice_cases(),
    ))
}

/// 通知の宛先の表（6 件。表の順）の期待。値は不合格になるケースの位置。
const NOTICE_EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::ForgetsRecipient, &[0, 1, 2, 3, 4, 5]),
    (Mode::RecipientOnMismatchPresented, &[1]),
    (Mode::RecipientOnMismatchStored, &[1]),
    (Mode::RecipientLeftOnFailure, &[2]),
    (Mode::DuplicatesRecipient, &[0, 3]),
    (Mode::RemembersOtherRecipient, &[0, 1, 2, 3, 4, 5]),
    (Mode::RecipientOnEverySession, &[0, 5]),
    (Mode::RecipientOnPrincipalSessions, &[0, 5]),
    (Mode::RecipientOnReplayPresented, &[1]),
    (Mode::RecipientKeyedById, &[3]),
    (Mode::RecipientReadBeforeMark, &[4]),
    (Mode::PrincipalRevocationSkipsRecipients, &[5]),
    (Mode::RevocationSkipsExchangeJti, &[0, 3, 4]),
    (Mode::RevocationReadsLineagesBeforeMark, &[4]),
    (Mode::ExpiredExchangeRecipientDropped, &[0, 1, 2, 3, 5]),
    (Mode::RecordsLatestJtiOnly, &[0, 5]),
    (Mode::RecipientDroppedAfterRenew, &[3]),
    (Mode::PrincipalRevocationSkipsJti, &[5]),
    (Mode::PrincipalNotifiesOnePerSession, &[5]),
    (Mode::DetachesLineages, &[3]),
    // 正しい形の対照: 行を残すことは求めない（#8304）。
    (Mode::DeletesUnconsumedRows, &[]),
    // 契約は全件の記録を求めるが、この表は期限内の分だけを見る。
    (Mode::SkipsExpiredJti, &[]),
    (Mode::RevocationDropsRotatedRecipient, &[0]),
];

#[test]
fn each_broken_store_is_detected_by_the_exchange_notice_cases() {
    for (mode, want) in NOTICE_EXPECTED {
        let r = run_notice(*mode);
        assert_eq!(r.executed(), 6, "0 件や欠けを合格と読まない（AUDB-6）");
        let failed: Vec<_> = r
            .outcomes()
            .iter()
            .enumerate()
            .filter(|(_, o)| o.failure().is_some())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(failed, *want, "{mode:?}");
    }
}

/// 宛先を残さない・不一致でも残す実装は、交換で始まる系列の表を通る（宛先の表でだけ見つかる）。
#[test]
fn recipient_faults_pass_the_code_lineage_cases() {
    for mode in [
        Mode::ForgetsRecipient,
        Mode::RecipientOnMismatchPresented,
        Mode::RecipientOnMismatchStored,
    ] {
        let r = run_lineage(mode);
        assert_eq!((r.executed(), r.failed()), (6, 0), "{mode:?}");
        let r = block_on(run_cases(
            "fake",
            || Fake::new(mode),
            &client_binding_exchange_cases(),
        ));
        assert_eq!((r.executed(), r.failed()), (1, 0), "{mode:?}");
    }
}

/// 交換で始まる系列の表（6 件。表の順）の期待。値は不合格になるケースの位置。
const LINEAGE_EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::DropsIssued, &[0, 1, 3, 4, 5]),
    (Mode::ExchangeStartsNoLineage, &[0, 1, 3, 4, 5]),
    (Mode::ReplayKeepsLineage, &[1, 3, 5]),
    (Mode::ReplayRevokesFirstOnly, &[1, 3, 5]),
    (Mode::ReplayRecordsFirstOnly, &[1, 5]),
    // 行を消す形は、行の件数の確かめでも落ちる。印だけを失う形は再提示の確かめでだけ落ちる（AUDB-18）。
    (Mode::ReplayDropsConsumedRows, &[1, 5]),
    (Mode::ReplayLosesConsumedMark, &[1]),
    (Mode::ReplayRevokesRowSnapshot, &[5]),
    (Mode::SecondReplayFails, &[1]),
    (Mode::ReplayRevokesSessionLineages, &[1]),
    (Mode::LineageOnMismatch, &[2]),
    (Mode::LineageLeftOnFailure, &[3]),
    (Mode::ConsumeLeftOnFailure, &[3]),
    (Mode::RevocationLeftOnFailure, &[3]),
    (Mode::ConsumesOnDuplicate, &[4]),
    (Mode::RejectsDuplicate, &[4]),
    (Mode::OverwritesDuplicate, &[4]),
];

#[test]
fn each_broken_store_is_detected_by_the_code_lineage_cases() {
    for (mode, want) in LINEAGE_EXPECTED {
        let r = run_lineage(*mode);
        assert_eq!(r.executed(), 6, "0 件や欠けを合格と読まない（AUDB-6）");
        let failed: Vec<_> = r
            .outcomes()
            .iter()
            .enumerate()
            .filter(|(_, o)| o.failure().is_some())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(failed, *want, "{mode:?}");
    }
}

/// 交換で始まる系列の通知の数の表（3 件。表の順: コードの再提示・refresh の再利用・セッションの失効）の期待。
const LINEAGE_NOTICE_EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::LineageNoticeSkipped(Site::CodeReplay), &[0]),
    (Mode::LineageNoticeSkipped(Site::Reuse), &[1]),
    (Mode::LineageNoticeSkipped(Site::SessionRevocation), &[2]),
    (Mode::LineageNoticeDoubled(Site::CodeReplay), &[0]),
    (Mode::LineageNoticeDoubled(Site::Reuse), &[1]),
    (Mode::LineageNoticeDoubled(Site::SessionRevocation), &[2]),
    (Mode::LineageNoticeOnSibling(Site::CodeReplay), &[0]),
    (Mode::LineageNoticeOnSibling(Site::Reuse), &[1]),
    (Mode::LineageNoticeOnSibling(Site::SessionRevocation), &[2]),
    (Mode::LineageNoticeOnSecondReplay, &[0]),
    // 2 本をまとめて失効させる口はセッションの失効だけ。
    (
        Mode::LineageNoticeOncePerOperation(Site::SessionRevocation),
        &[2],
    ),
    (Mode::LineageNoticePerJti(Site::CodeReplay), &[0]),
    (Mode::LineageNoticePerJti(Site::Reuse), &[1]),
    (Mode::LineageNoticePerJti(Site::SessionRevocation), &[2]),
];

#[test]
fn each_broken_store_is_detected_by_the_code_lineage_notice_cases() {
    for (mode, want) in LINEAGE_NOTICE_EXPECTED {
        let r = block_on(run_cases(
            "fake",
            || Fake::new(*mode),
            &code_lineage_notice_cases(),
        ));
        assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
        let failed: Vec<_> = r
            .outcomes()
            .iter()
            .enumerate()
            .filter(|(_, o)| o.failure().is_some())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(failed, *want, "{mode:?}");
    }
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
    (Mode::OwnerKeyedById, &[0, 1]),
    (Mode::RevokeAndCopy, &[0, 1]),
    // 交換で始まる系列も失効するので、発行物の表も落ちる。
    (Mode::RevokesLineages, &[0, 1, 2]),
    (Mode::DetachesLineages, &[1]),
    (Mode::ExtendsExpiry, &[1]),
    (Mode::RevokesIssued, &[2]),
    (Mode::OldStillValid, &[0]),
    (Mode::Unknown, &[0, 1, 2]),
    (Mode::RevokeDoesNothing, &[1]),
    (Mode::RevokesAllSessions, &[1]),
    (Mode::DropsIssued, &[2]),
    (Mode::ReadIgnoresRevocation, &[]),
    (Mode::RotateIgnoresRevocation, &[1]),
    (Mode::UnknownOnRevoked, &[1]),
    (Mode::MarksIssuedOnly, &[]),
    (Mode::ReadSeesRevocationOnce, &[]),
    (Mode::RotateSeesRevocationOnce, &[]),
    (Mode::ConsumesOnRejection, &[1]),
    (Mode::IssuesOnRejection, &[1]),
    (Mode::RejectsDifferently, &[1]),
    (Mode::RotateIgnoresScope, &[]),
    (Mode::RotateTreatsUnsavedAsStandard, &[]),
    (Mode::RotateAcceptsAnySavedScope, &[]),
];

/// 失効の前後を比べる表（3 件。表の順）の期待。`None` は合格、`Some` は不合格の理由の段。
const REVOKED_EXPECTED: &[(Mode, [Option<&str>; 3])] = &[
    (Mode::Correct, [None, None, None]),
    (
        Mode::RevokeDoesNothing,
        [Some(AFTER_PAIR), Some(AFTER_EACH), Some(AFTER_ROTATE)],
    ),
    (
        Mode::RevokesAllSessions,
        [
            Some("control session B changed"),
            Some("each read of control session B changed"),
            Some("refresh each of control session B changed"),
        ],
    ),
    (
        Mode::DropsIssued,
        [
            Some("session A before revocation"),
            Some("each read before revocation"),
            None,
        ],
    ),
    (
        Mode::ReadIgnoresRevocation,
        [Some(AFTER_PAIR), Some(AFTER_EACH), None],
    ),
    (
        Mode::RotateIgnoresRevocation,
        [Some(AFTER_PAIR), None, Some(AFTER_ROTATE)],
    ),
    (
        Mode::UnknownOnRevoked,
        [Some("session A lineage 0"), None, Some(FIRST_REFRESH)],
    ),
    (Mode::MarksIssuedOnly, [None, Some(AFTER_EACH), None]),
    (Mode::ReadSeesRevocationOnce, [None, Some(AFTER_EACH), None]),
    (
        Mode::RotateSeesRevocationOnce,
        [None, None, Some(AFTER_ROTATE)],
    ),
    (Mode::ConsumesOnRejection, [None, None, Some(ROWS_CHANGED)]),
    (Mode::IssuesOnRejection, [None, None, Some(ROWS_CHANGED)]),
    (Mode::RejectsDifferently, [None, None, Some(FIRST_REFRESH)]),
];

/// 持ち主のスコープと回転の表（2 件。表の順）の期待。`None` は合格、`Some` は不合格の理由の段。
const SCOPE_EXPECTED: &[(Mode, [Option<&str>; 2])] = &[
    (Mode::Correct, [None, None]),
    (
        Mode::RotateIgnoresScope,
        [Some(NOT_REJECTED), Some(NOT_REJECTED)],
    ),
    (
        Mode::RotateTreatsUnsavedAsStandard,
        [None, Some(NOT_REJECTED)],
    ),
    (Mode::RotateAcceptsAnySavedScope, [Some(NOT_REJECTED), None]),
    (Mode::ConsumesOnRejection, [Some(ROWS_CHANGED_SCOPE); 2]),
    (Mode::IssuesOnRejection, [Some(ROWS_CHANGED_SCOPE); 2]),
    (Mode::RejectsDifferently, [Some(NOT_REJECTED); 2]),
    (Mode::UnknownOnRevoked, [Some(NOT_REJECTED); 2]),
];

const NOT_REJECTED: &str = "rotation without the standard scope was not rejected";
const ROWS_CHANGED_SCOPE: &str = "rejected rotation changed stored rows";
const AFTER_PAIR: &str = "session A after revocation";
const AFTER_EACH: &str = "each read after revocation";
const AFTER_ROTATE: &str = "refresh each after revocation";
const FIRST_REFRESH: &str = "session A refresh 0";
const ROWS_CHANGED: &str = "rejected refresh rotation changed stored rows";

#[test]
fn each_broken_store_is_detected_by_the_revoked_session_cases() {
    for (mode, want) in REVOKED_EXPECTED {
        let r = run_revoked(*mode);
        assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
        let stages: Vec<_> = r
            .outcomes()
            .iter()
            .map(|o| o.failure())
            .map(|f| f.map(|f| f.split(':').next().unwrap_or(f)))
            .collect();
        assert_eq!(stages, want, "{mode:?}");
    }
}

/// 1 回の読みを 20 件に数えないので、最初の 1 回だけの無効は 1 件にしかならない。
#[test]
fn a_single_invalid_read_is_counted_once() {
    let r = run_revoked(Mode::ReadSeesRevocationOnce);
    assert_eq!(
        r.outcomes()[1].failure(),
        Some("each read after revocation: session A stored=20 valid=19 invalid=1")
    );
}

/// 20 件中 1 件だけの拒否は合格にならない。
#[test]
fn a_single_rejected_rotation_is_counted_once() {
    let r = run_revoked(Mode::RotateSeesRevocationOnce);
    assert_eq!(
        r.outcomes()[2].failure(),
        Some("refresh each after revocation: session A rotated=19 rejected=1")
    );
}

#[test]
fn each_broken_store_is_detected_by_the_scope_cases() {
    for (mode, want) in SCOPE_EXPECTED {
        let r = run_scope(*mode);
        assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
        let stages: Vec<_> = r
            .outcomes()
            .iter()
            .map(|o| o.failure())
            .map(|f| f.map(|f| f.split_once(": ").map_or(f, |(_, stage)| stage)))
            .collect();
        assert_eq!(stages, want, "{mode:?}");
    }
}

#[test]
fn each_broken_store_fails_the_expected_cases() {
    for (mode, want) in EXPECTED {
        assert_eq!(failed_at(&run(*mode)), *want, "{mode:?}");
    }
}

/// 値・ハッシュ・セッション ID はどれも長い 16 進なので、理由に 16 桁以上の 16 進が無いことで確かめる。
#[test]
fn failure_reasons_carry_no_values() {
    let mut seen = 0;
    let revoked = REVOKED_EXPECTED.iter().map(|(mode, _)| run_revoked(*mode));
    let scope = SCOPE_EXPECTED.iter().map(|(mode, _)| run_scope(*mode));
    let renewal = EXPECTED.iter().map(|(mode, _)| run(*mode));
    let lineage = LINEAGE_EXPECTED.iter().map(|(mode, _)| run_lineage(*mode));
    let notice = NOTICE_EXPECTED.iter().map(|(mode, _)| run_notice(*mode));
    for r in renewal
        .chain(revoked)
        .chain(scope)
        .chain(lineage)
        .chain(notice)
    {
        for o in r.outcomes() {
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

#[test]
fn each_broken_store_fails_the_exchange_client_binding_case() {
    for (mode, want) in [
        (Mode::Correct, 0),
        (Mode::ExchangeStoresOtherClient, 1),
        (Mode::IgnoresLineageClient, 1),
        (Mode::IgnoresClientCase, 1),
        (Mode::TrimsClient, 1),
    ] {
        let r = block_on(run_cases(
            "fake",
            || Fake::new(mode),
            &client_binding_exchange_cases(),
        ));
        assert_eq!(r.executed(), 1, "0 件や欠けを合格と読まない（AUDB-6）");
        assert_eq!(r.failed(), want, "{mode:?}");
    }
}
