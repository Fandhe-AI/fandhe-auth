//! AUDB-54 の完了の失敗の注入・再試行・始め直しのケースを、試験専用の偽の実装で確かめる（TASK-621 3/6・4/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `AUDB-54` の確定にも数えない（ACPT-7）。
//! 開始の割り込みの口と再発行は `recovery_flow_start_side`。
//! 陰性対照は、各段を別々の確定にする・戻さない・注入が効かない・使ったコードが戻る・コードを使い切る・期限を見ない実装が不合格になること。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary,
    Recorded, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, Rejection,
    SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::recovery_flow::{
    CompleteInjection, RecoveryFlowInterruptedComplete, RecoveryFlowInterruptedStart,
    RecoveryFlowReadBack, RecoveryFlowSeed, RecoveryFlowUnscopedSessionSeed, RecoveryObservation,
    RecoverySeedPlan, StartInjection,
};
use fandhe_auth_db_tests::runner::{Case, TableRun, run_cases};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::task::{Context, Poll, Waker};

mod recovery_flow_start_side;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 各段を即時に反映する（別々のトランザクション）。
    SplitCommit,
    /// 失敗しても復旧セッションの使用済みの印だけ戻さない。
    KeepUsedMark,
    /// 失敗したら旧い passkey の失効を戻さない。
    KeepRevoked,
    /// 注入が効かず成功を返す。
    IgnoreInjection,
    /// 使用済みのコードでの開始を通す。
    ReuseConsumedCode,
    /// 開始が残りのコードも全部使えなくする。
    BurnAllCodesOnStart,
    /// 切れた復旧セッションでの完了を通す。
    IgnoreExpiry,
    /// 成功の完了で失効の通知を記録しない。
    DropNotice,
    /// 失敗した完了で通知の増分だけ戻さない。
    NoticeSurvivesRollback,
    /// 開始の失敗でコードの消費だけ戻さない。
    StartConsumeKept,
    /// 開始の失敗で復旧セッションの発行だけ戻さない。
    StartSessionKept,
    /// 開始の注入が効かず成功を返す。
    IgnoreStartInjection,
    /// 完了が同じ本人の別の復旧セッションを残す（論理の誤りで、並行の誤りの代わり）。
    SiblingSessionSurvives,
    /// 完了が復旧セッションを使用済みにしない（同上）。
    SessionNotMarkedUsed,
    /// 完了がセッションのスコープを見ない。
    IgnoreScope,
    /// 完了がセッションの本人を見ない。
    IgnorePrincipal,
    /// スコープ違い・別の本人の拒否だけ別の種類で返す。
    DistinctRejection,
    /// スコープ違い・別の本人を拒否しつつ、記録を残す。
    RejectionLeavesRecord,
    /// 開始が復旧コードの秘密部を見ない。
    StartIgnoresSecret,
    /// 開始がコードの持ち主の本人を見ない。
    StartIgnoresPrincipal,
    /// 完了が、スコープの無いセッションを復旧のスコープとみなす。
    MissingScopeAsRecovery,
    /// 開始が復旧の印をスコープと別の列に書き、スコープの保存はスコープの列の空だけを見る。
    RecoveryMarkBesideScope,
    /// スコープの保存を拒否と返しながら、復旧のセッションに通常のスコープを書く。
    RejectsButWidens,
    /// 開始が確認の後に順番を譲り、条件付きで書く（正しい実装）。
    CheckThenConditional,
    /// 開始が確認の後に順番を譲り、確認し直さずに書く。
    CheckThenUnconditional,
    /// 開始が確認の後に順番を譲り、未使用（消費していない）だけを条件に書く（失効は見ない）。
    CheckThenConsumedOnly,
    /// 割り込みの口でだけ、確認と書き込みが分かれる。
    SplitOnlyInPort,
    /// 挟まれた開始が何も書かず `Retryable` を返す（正しい実装）。
    RetryableBeforeWrite,
    /// 挟まれた開始が書いてから `Retryable` を返す。
    WriteThenRetryable,
    /// 挟まれた開始は何も書かず `Retryable` を返すが、拒否する開始が変更の記録を書く。
    RecordOnRejectedRetry,
    /// 再発行が旧い組を失効させない。
    KeepOldCodesOnReissue,
    /// 再発行で失効したコードの開始だけ、別の種類の拒否を返す。
    DistinctRevokedRejection,
    /// 同時の開始と最初の再発行が何も書かず `Retryable` を返す（正しい実装）。
    RetryableUnderContention,
    /// 同時の開始が、書いてから `Retryable` を返す。
    WriteThenRetryableUnderContention,
    /// 拒否する開始が変更の記録だけを残す。
    RecordOnRejectedStart,
    /// 準備で入れたコードの開始の拒否だけ、別の種類を返す。
    DistinctLoserRejection,
    /// 再発行が使用済みの行も含めて旧い行を全部消す。
    DeleteOldCodesOnReissue,
    /// 開始を本人のロックで直列にする（正しい実装）。挟んだ操作は開始の後になる。
    LockSerialized,
    /// 消費の直前の口でだけ確認と消費が分かれ、消費は使用済みでないことだけを条件にする。
    SplitConsumedOnlyInPort,
    /// 再発行が未使用の行を消し、確認と消費が分かれ、消費が 0 行でも復旧セッションを作る。
    DeleteUnusedSplitWithoutRow,
    /// 再発行が未使用の旧い行だけを消し、使用済みの行を残す（正しい実装）。
    DeleteUnusedOldCodesOnReissue,
    /// 割り込みの口が、書き込みの後に操作を流す。
    IneffectiveInterleave,
    /// 割り込みの口が契約の操作を呼ばず常に拒否する。
    RejectWithoutStart,
    /// 開始が変更の記録を書かない。
    NoStartRecord,
    /// 再発行が復旧セッションを失効させない。
    KeepRecoveryOnReissue,
    /// 再発行が本人の復旧セッションを 1 つだけ失効させる。
    RevokeOneRecoveryOnReissue,
    /// 復旧セッションの失効を別の確定にする（途中で失敗すると残る）。
    SplitRecoveryRevokeOnReissue,
    /// 拒否する再発行が復旧セッションを失効させる。
    RevokeRecoveryOnRejectedReissue,
    /// 再発行が本人の通常のセッションまで失効させる。
    RevokeStandardOnReissue,
    /// 再発行が全ての本人の復旧セッションを失効させる。
    RevokeAllPrincipalsOnReissue,
    /// 再発行が復旧セッションを一覧と認証から隠すだけで、完了は受け付ける。
    HideRecoveryOnReissue,
    /// 確認の後に別の操作を通し、確認し直さずに復旧セッションを作る（確定の直前の口でだけ分かれる）。
    LateStartSurvives,
    /// 止める口が開始を流さず、操作が先に確定した拒否を返す。
    HeldStartNotRun,
    /// 確定の直前で止める口だけが開始を流さない。
    HeldStartNotRunAtCommit,
    /// 止める口が順に流しただけなのに、操作が待ったと返す。
    SequentialClaimsWaited,
    /// 止められると申告して、順に流した結果を返す。
    ClaimsHoldRunsSequential,
    /// 操作が先に確定し、衝突する開始が拒否で負ける（正しい実装）。
    HeldLoserRejected,
    /// 操作が先に確定し、衝突する開始が何も書かず `Retryable` で負ける（正しい実装）。
    HeldLoserRetryable,
    /// コードの失効が復旧セッションを失効させない。
    KeepRecoveryOnRevoke,
    /// コードの失効が復旧セッションを 1 つだけ失効させる。
    RevokeOneRecoveryOnRevoke,
    /// 未使用のコードが 0 件のときは復旧セッションを残す。
    KeepRecoveryWithoutCodesOnRevoke,
    /// 復旧セッションの失効を別の確定にする。
    SplitRecoveryRevokeOnRevoke,
    /// コードの失効が通常のセッションまで失効させる。
    RevokeStandardOnRevoke,
    /// コードの失効が全ての本人の復旧セッションを失効させる。
    RevokeAllPrincipalsOnRevoke,
    /// 本人を直列化せず、復旧セッションの失効をコードの失効より先に確定する。止められないと申告する。
    SessionsFirstUnlockedRevoke,
    /// 同じ欠けを復旧の完了に持つ。止められないと申告する。
    SessionsFirstUnlockedComplete,
}

/// 値を持たず、同じ値の比較だけに使う（秘密値を保持しない）。
fn digest(s: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

#[derive(Clone, Default)]
struct Counts {
    valid: usize,
    rows: usize,
    unused: usize,
    consumed: usize,
    revoked: usize,
    other: usize,
    /// 他セッション（通常のスコープ）の値の要約。
    other_sessions: Vec<u64>,
    /// スコープが未保存のセッションの値の要約。
    unscoped: Vec<u64>,
    notices: usize,
    records: usize,
    /// 復旧セッションの（値の要約, 期限）。
    sessions: Vec<(u64, i64)>,
    /// 通常のスコープを後から書いた復旧セッションの値の要約。
    widened: Vec<u64>,
    /// 未使用のコードの識別部。
    unused_ids: Vec<Vec<u8>>,
    /// 一覧と認証から隠した復旧セッションの値の要約（欠陥の模擬）。
    hidden: Vec<u64>,
    /// コードの（識別部, 秘密部の要約）。
    code_digests: Vec<(Vec<u8>, u64)>,
    /// 再発行で失効し、消費していないコードの（識別部, 秘密部の要約）。
    revoked_digests: Vec<(Vec<u8>, u64)>,
}

struct Fake {
    mode: Mode,
    state: Mutex<HashMap<Vec<u8>, Counts>>,
    retryable_starts: AtomicUsize,
    reissue_refused: AtomicBool,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::new(HashMap::new()),
            retryable_starts: AtomicUsize::new(recovery_flow_start_side::RETRYABLE_STARTS),
            reissue_refused: AtomicBool::new(false),
        }
    }

    /// 欠陥の模擬では、他の復旧セッションを先に失効させて順番を譲り、その間に始まったものを残す。
    async fn complete_call(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> Result<(), StoreError> {
        if self.mode != Mode::SessionsFirstUnlockedComplete {
            return self.complete(completion, None);
        }
        let (c, _) = completion.into_parts();
        let key = c.credential().principal().as_bytes().to_vec();
        let own = digest(c.session().expose());
        if let Some(x) = self.state.lock().expect("lock").get_mut(&key)
            && x.sessions.iter().any(|(d, _)| *d == own)
        {
            x.sessions.retain(|(d, _)| *d == own);
        }
        recovery_flow_start_side::yield_once().await;
        let late: Vec<_> = self
            .state
            .lock()
            .expect("lock")
            .get(&key)
            .map(|x| {
                x.sessions
                    .iter()
                    .copied()
                    .filter(|(d, _)| *d != own)
                    .collect()
            })
            .unwrap_or_default();
        let done = self.complete(Recorded::new(c, ChangeKind::Revocation), None);
        if done.is_ok()
            && let Some(x) = self.state.lock().expect("lock").get_mut(&key)
        {
            x.sessions.extend(late);
        }
        done
    }

    fn complete(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: Option<CompleteInjection>,
    ) -> Result<(), StoreError> {
        let (c, _) = completion.into_parts();
        let key = c.credential().principal().as_bytes().to_vec();
        let mut all = self.state.lock().expect("lock");
        let presented = digest(c.session().expose());
        let normal = all
            .get(&key)
            .is_some_and(|x| x.other_sessions.contains(&presented));
        let missing = all
            .get(&key)
            .is_some_and(|x| x.unscoped.contains(&presented));
        let foreign = all
            .iter()
            .find(|(k, x)| **k != key && x.sessions.iter().any(|(d, _)| *d == presented))
            .map(|(k, _)| k.clone());
        let wrong = normal || missing || foreign.is_some();
        let passes = (self.mode == Mode::IgnoreScope && (normal || missing))
            || (self.mode == Mode::MissingScopeAsRecovery && missing)
            || (self.mode == Mode::IgnorePrincipal && foreign.is_some());
        if wrong && !passes {
            return Err(match self.mode {
                Mode::DistinctRejection => StoreError::Rejected(Rejection::Expired),
                Mode::RejectionLeavesRecord => {
                    all.entry(key).or_default().records += 1;
                    StoreError::Rejected(Rejection::AlreadyConsumed)
                }
                _ => StoreError::Rejected(Rejection::AlreadyConsumed),
            });
        }
        if passes {
            // 欠陥の模擬: 提示されたセッションを本人の復旧セッションとして扱う。
            let own = all.entry(key.clone()).or_default();
            own.sessions.push((presented, i64::MAX));
        }
        let live = all.entry(key).or_default();
        let mut work = live.clone();
        let notices0 = live.notices;
        let sid = digest(c.session().expose());
        let alive = work.sessions.iter().position(|(d, exp)| {
            *d == sid && (self.mode == Mode::IgnoreExpiry || c.at_ms() < *exp)
        });
        let Some(pos) = alive else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        work.sessions.remove(pos);
        let siblings = work.sessions.clone();
        let original = live.sessions.clone();
        let split = self.mode == Mode::SplitCommit;
        let stop = |p: CompleteInjection| at == Some(p) && self.mode != Mode::IgnoreInjection;
        type Step = (CompleteInjection, fn(&mut Counts) -> bool);
        let steps: [Step; 6] = [
            (CompleteInjection::AfterMarkUsed, |s| {
                s.records += 1;
                true
            }),
            (CompleteInjection::AfterRevokeCredentials, |s| {
                s.valid = 0;
                true
            }),
            (CompleteInjection::AfterRegisterCredential, |s| {
                s.valid += 1;
                s.rows += 1;
                true
            }),
            (CompleteInjection::AfterRevokeCodes, |s| {
                s.revoked += s.unused;
                s.unused = 0;
                s.unused_ids.clear();
                true
            }),
            (CompleteInjection::AfterReissueCodes, |s| {
                s.unused = 8;
                s.records += 1;
                true
            }),
            (CompleteInjection::AfterRevocation, |s| {
                s.other = 0;
                s.sessions.clear();
                s.notices += 1;
                s.records += 1;
                true
            }),
        ];
        for (p, f) in steps {
            if !f(&mut work) {
                return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
            }
            if self.mode == Mode::DropNotice {
                work.notices = notices0;
            }
            if split {
                *live = work.clone();
            }
            if stop(p) {
                match self.mode {
                    Mode::KeepUsedMark => live.sessions = work.sessions.clone(),
                    Mode::KeepRevoked => live.valid = work.valid,
                    Mode::NoticeSurvivesRollback => live.notices = work.notices,
                    _ => {}
                }
                return Err(StoreError::Unknown);
            }
        }
        if stop(CompleteInjection::BeforeCommit) {
            if self.mode == Mode::NoticeSurvivesRollback {
                live.notices = work.notices;
            }
            return Err(StoreError::Unknown);
        }
        *live = work;
        match self.mode {
            Mode::SiblingSessionSurvives => live.sessions = siblings,
            Mode::SessionNotMarkedUsed => live.sessions = original,
            _ => {}
        }
        Ok(())
    }

    fn start(
        &self,
        start: Recorded<RecoveryStart>,
        at: Option<StartInjection>,
    ) -> Result<(), StoreError> {
        let (s, _) = start.into_parts();
        let mut key = s.code().principal().as_bytes().to_vec();
        let mut all = self.state.lock().expect("lock");
        let code_id = s.code().id().as_bytes().to_vec();
        let secret = digest(s.code().secret().expose());
        let ignores_secret = self.mode == Mode::StartIgnoresSecret;
        let holds = |x: &Counts| {
            x.unused_ids.contains(&code_id)
                && (ignores_secret
                    || x.code_digests
                        .iter()
                        .any(|(i, d)| *i == code_id && *d == secret))
        };
        if self.mode == Mode::StartIgnoresPrincipal
            && let Some((owner, _)) = all.iter().find(|(_, x)| holds(x))
        {
            key = owner.clone();
        }
        let c = all.entry(key).or_default();
        let known = holds(c);
        if self.mode == Mode::DistinctRevokedRejection
            && c.revoked_digests
                .iter()
                .any(|(i, d)| *i == code_id && *d == secret)
        {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        // 使い回すのは準備で入れたコード（3 バイト目が 3）だけで、未投入のコードは拒否する。
        let reuses = self.mode == Mode::ReuseConsumedCode && code_id[2] == 3;
        if !known && !reuses {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let mut work = c.clone();
        if known {
            work.unused_ids.retain(|i| *i != code_id);
            work.unused -= 1;
            work.consumed += 1;
        }
        if self.mode == Mode::BurnAllCodesOnStart {
            work.unused_ids.clear();
            work.unused = 0;
        }
        let stop = |p: StartInjection| at == Some(p) && self.mode != Mode::IgnoreStartInjection;
        let entry = (digest(s.session().expose()), s.expires_at_ms());
        let consumed = work.clone();
        if self.mode != Mode::NoStartRecord {
            work.records += 1;
        }
        work.sessions.push(entry);
        let mut fail = |kept: Counts| {
            match self.mode {
                Mode::StartConsumeKept => {
                    c.unused = kept.unused;
                    c.unused_ids = kept.unused_ids;
                    c.consumed = kept.consumed;
                }
                Mode::StartSessionKept => c.sessions.push(entry),
                _ => {}
            }
            Err(StoreError::Unknown)
        };
        if stop(StartInjection::AfterConsume) {
            return fail(consumed);
        }
        if stop(StartInjection::AfterIssueSession) || stop(StartInjection::BeforeCommit) {
            return fail(consumed);
        }
        *c = work;
        Ok(())
    }
}

impl RecoveryFlowStore for Fake {
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        // poll されるまで何も書かない（同時の表で実行の順が効くようにする）。
        self.start_call(start)
    }

    fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.complete_call(completion)
    }
}

/// このケースが使う読み出しとスコープの保存だけを持つ。ほかの操作は `Unknown`。
impl SessionStore for Fake {
    fn authenticate_session(
        &self,
        _: &PresentedSession,
        _: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let presented = digest(id.expose());
        let all = self.state.lock().expect("lock");
        let scope = all.values().find_map(|c| {
            if c.widened.contains(&presented) || c.other_sessions.contains(&presented) {
                Some(Some(SessionScope::Standard))
            } else if c
                .sessions
                .iter()
                .any(|(d, exp)| *d == presented && now_ms < *exp && !c.hidden.contains(d))
            {
                Some(Some(SessionScope::RecoveryPasskeyRegistration))
            } else {
                c.unscoped.contains(&presented).then_some(None)
            }
        });
        std::future::ready(Ok(scope.map(|s| SessionAuthentication::new(None, s))))
    }
    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (a, _) = assignment.into_parts();
        let presented = digest(a.id().expose());
        let mut all = self.state.lock().expect("lock");
        let owner = all.values_mut().find(|c| {
            c.sessions.iter().any(|(d, _)| *d == presented) || c.other_sessions.contains(&presented)
        });
        let out = match owner {
            None => Err(StoreError::Rejected(Rejection::Expired)),
            Some(c) => {
                let column_empty =
                    !c.widened.contains(&presented) && !c.other_sessions.contains(&presented);
                if column_empty && self.mode == Mode::RecoveryMarkBesideScope {
                    c.widened.push(presented);
                    c.records += 1;
                    Ok(())
                } else {
                    if self.mode == Mode::RejectsButWidens {
                        c.widened.push(presented);
                    }
                    Err(StoreError::Rejected(Rejection::AlreadyRegistered))
                }
            }
        };
        std::future::ready(out)
    }
    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowSeed for Fake {
    fn seed_recovery_flow(
        &self,
        plan: RecoverySeedPlan,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut all = self.state.lock().expect("lock");
        let c = all.entry(plan.principal.as_bytes().to_vec()).or_default();
        c.valid += plan.credentials.len();
        c.rows += plan.credentials.len();
        c.unused += plan.codes.len();
        c.unused_ids
            .extend(plan.codes.iter().map(|k| k.id().as_bytes().to_vec()));
        c.code_digests.extend(
            plan.codes
                .iter()
                .map(|k| (k.id().as_bytes().to_vec(), digest(k.secret().expose()))),
        );
        c.other += 1;
        c.other_sessions.push(digest(plan.other_session.expose()));
        std::future::ready(Ok(()))
    }
}

impl RecoveryFlowUnscopedSessionSeed for Fake {
    fn seed_unscoped_session(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut all = self.state.lock().expect("lock");
        let c = all.entry(principal.as_bytes().to_vec()).or_default();
        c.other += 1;
        c.unscoped.push(digest(session.expose()));
        std::future::ready(Ok(()))
    }
}

impl RecoveryFlowInterruptedComplete for Fake {
    fn complete_recovery_interrupted(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: CompleteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.complete(completion, Some(at)))
    }
}

impl RecoveryFlowInterruptedStart for Fake {
    fn start_recovery_interrupted(
        &self,
        start: Recorded<RecoveryStart>,
        at: StartInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.start(start, Some(at)))
    }
}

impl RecoveryFlowReadBack for Fake {
    fn observe_recovery(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<RecoveryObservation, StoreError>> + Send {
        let all = self.state.lock().expect("lock");
        let c = all.get(principal.as_bytes()).cloned().unwrap_or_default();
        std::future::ready(Ok(RecoveryObservation {
            valid_credentials: c.valid,
            credential_rows: c.rows,
            unused_codes: c.unused,
            consumed_codes: c.consumed,
            revoked_codes: c.revoked,
            active_other_sessions: c.other,
            active_recovery_sessions: c
                .sessions
                .iter()
                .filter(|(d, _)| !c.hidden.contains(d))
                .count(),
            notices: c.notices,
            records: c.records,
        }))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::recovery_flow::cases(),
    ))
}

fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 5, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

fn reason(r: &TableRun, i: usize) -> String {
    r.outcomes()[i].failure().unwrap_or_default().to_string()
}

#[test]
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(&run(Mode::Correct)), Vec::<usize>::new());
}

#[test]
fn split_commit_is_detected() {
    let r = run(Mode::SplitCommit);
    assert_eq!(failed_at(&r), vec![1, 2, 3, 4]);
    assert!(reason(&r, 1).contains("not rolled back"));
}

#[test]
fn kept_used_mark_is_detected() {
    let r = run(Mode::KeepUsedMark);
    assert_eq!(failed_at(&r), vec![1, 2]);
    assert!(reason(&r, 1).contains("recovery_session_used"));
    assert!(reason(&r, 2).contains("state_changed"));
}

#[test]
fn kept_revocation_is_detected() {
    let r = run(Mode::KeepRevoked);
    assert_eq!(failed_at(&r), vec![1, 2, 4]);
    assert!(reason(&r, 4).contains("revocation_without_notice"));
    assert!(reason(&r, 1).contains("valid_credentials"));
}

#[test]
fn ignored_injection_is_detected() {
    let r = run(Mode::IgnoreInjection);
    assert_eq!(failed_at(&r), vec![1, 2, 3, 4]);
    assert!(reason(&r, 1).contains("injection not effective"));
    assert!(reason(&r, 2).contains("injection not effective"));
}

#[test]
fn reused_consumed_code_is_detected() {
    let r = run(Mode::ReuseConsumedCode);
    assert_eq!(failed_at(&r), vec![3]);
    assert!(reason(&r, 3).contains("consumed code reused"));
}

#[test]
fn burning_all_codes_on_start_is_detected() {
    let r = run(Mode::BurnAllCodesOnStart);
    assert_eq!(failed_at(&r), vec![3]);
    assert!(reason(&r, 3).contains("second start failed"));
}

#[test]
fn ignored_expiry_is_detected() {
    let r = run(Mode::IgnoreExpiry);
    assert_eq!(failed_at(&r), vec![3]);
    assert!(reason(&r, 3).contains("expired session completed"));
}

#[test]
fn dropped_notice_is_detected_only_by_the_notice_case() {
    let r = run(Mode::DropNotice);
    assert_eq!(failed_at(&r), vec![4]);
    assert!(reason(&r, 4).contains("notices_recorded"));
}

#[test]
fn notice_surviving_rollback_is_detected() {
    let r = run(Mode::NoticeSurvivesRollback);
    let failed = failed_at(&r);
    assert!(failed.contains(&4), "{failed:?}");
    assert!(reason(&r, 4).contains("notice_without_revocation"));
}

fn run_table(
    mode: Mode,
    f: impl Fn() -> Vec<fandhe_auth_db_tests::runner::Case<Fake>>,
) -> TableRun {
    block_on(run_cases("fake", || Fake::new(mode), &f()))
}

fn failed_ids(r: &TableRun) -> Vec<&'static str> {
    r.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

fn why(r: &TableRun, id: &str) -> String {
    r.outcomes()
        .iter()
        .find(|o| o.id() == id)
        .and_then(|o| o.failure().map(str::to_string))
        .unwrap_or_default()
}

/// 復旧セッションの失効の 2 表を続けて流す。
fn all_revocation_cases() -> Vec<Case<Fake>> {
    let mut table = contract::recovery_flow::reissue_revocation_cases();
    table.extend(contract::recovery_flow::reissue_held_revocation_cases());
    table
}

fn revocation_table(mode: Mode) -> TableRun {
    let r = run_table(mode, all_revocation_cases);
    assert_eq!(r.executed(), 11, "0 件や欠けを合格と読まない（AUDB-6）");
    r
}

const BY_REVOKE: &str = "LIFE-28/revoke-revokes-recovery-sessions";
const NO_CODES: &str = "LIFE-28/revoke-without-unused-codes";
const REVOKE_INTERRUPTED: &str = "LIFE-28/revoke-interrupted-keeps-recovery-sessions";
const REVOKE_DURING_START: &str = "LIFE-28/revoke-during-start";
const REVOKES: &str = "LIFE-28/reissue-revokes-recovery-sessions";
const REJECTED_KEEPS: &str = "LIFE-28/reissue-rejected-keeps-recovery-sessions";
const INTERRUPTED_KEEPS: &str = "LIFE-28/reissue-interrupted-keeps-recovery-sessions";
const DURING_START: &str = "LIFE-28/reissue-during-start";
const COMPLETE_DURING: &str = "AUDB-54/complete-during-other-start";
const REVOKE_CONCURRENT: &str = "LIFE-28/revoke-concurrent-starts";
const COMPLETE_CONCURRENT: &str = "AUDB-54/complete-concurrent-starts";

#[test]
fn correct_stores_pass_the_revocation_table() {
    for mode in [
        Mode::Correct,
        Mode::LockSerialized,
        Mode::DeleteUnusedOldCodesOnReissue,
        Mode::HeldLoserRejected,
        Mode::HeldLoserRetryable,
    ] {
        assert_eq!(failed_ids(&revocation_table(mode)), Vec::<&str>::new());
    }
}

/// 復旧セッションの失効の誤りを、ケースの ID と理由で見分ける（`LIFE-28`・`AUDB-6`）。
#[test]
fn wrong_recovery_revocations_on_reissue_are_detected() {
    for (mode, id, reason) in [
        (
            Mode::KeepRecoveryOnReissue,
            REVOKES,
            "active_recovery_sessions",
        ),
        (
            Mode::RevokeOneRecoveryOnReissue,
            REVOKES,
            "active_recovery_sessions",
        ),
        (
            Mode::RevokeStandardOnReissue,
            REVOKES,
            "standard_session_revoked",
        ),
        (
            Mode::RevokeAllPrincipalsOnReissue,
            REVOKES,
            "other principal",
        ),
        (Mode::HideRecoveryOnReissue, REVOKES, "still completes"),
        (
            Mode::SplitRecoveryRevokeOnReissue,
            INTERRUPTED_KEEPS,
            "state_changed",
        ),
        (
            Mode::RevokeRecoveryOnRejectedReissue,
            REJECTED_KEEPS,
            "state_changed",
        ),
        (Mode::LateStartSurvives, DURING_START, "still readable"),
        (Mode::LateStartSurvives, COMPLETE_DURING, "still readable"),
        (
            Mode::LateStartSurvives,
            REVOKE_DURING_START,
            "still readable",
        ),
        (
            Mode::KeepRecoveryOnRevoke,
            BY_REVOKE,
            "active_recovery_sessions",
        ),
        (
            Mode::KeepRecoveryOnRevoke,
            REVOKE_DURING_START,
            "still readable",
        ),
        (
            Mode::RevokeOneRecoveryOnRevoke,
            BY_REVOKE,
            "active_recovery_sessions",
        ),
        (
            Mode::KeepRecoveryWithoutCodesOnRevoke,
            NO_CODES,
            "recovery sessions remain",
        ),
        (
            Mode::SplitRecoveryRevokeOnRevoke,
            REVOKE_INTERRUPTED,
            "state_changed",
        ),
        (
            Mode::RevokeStandardOnRevoke,
            BY_REVOKE,
            "standard_session_revoked",
        ),
        (
            Mode::RevokeAllPrincipalsOnRevoke,
            BY_REVOKE,
            "other principal",
        ),
    ] {
        let r = revocation_table(mode);
        assert!(why(&r, id).contains(reason), "{id}: {}", why(&r, id));
    }
}

/// 止められないと申告して順に流す口では、直列化の欠けは同時に流すケースだけが落とす。
#[test]
fn unserialized_operations_behind_a_false_declaration_are_detected() {
    for (mode, id) in [
        (Mode::SessionsFirstUnlockedRevoke, REVOKE_CONCURRENT),
        (Mode::SessionsFirstUnlockedComplete, COMPLETE_CONCURRENT),
    ] {
        let r = revocation_table(mode);
        assert_eq!(failed_ids(&r), vec![id], "{}", why(&r, id));
        assert!(why(&r, id).contains("recovery_session_survived"));
    }
}

/// 開始を止めていない口を見分ける（`AUDB-2`・`AUDB-6`）。
#[test]
fn ports_that_do_not_hold_the_start_are_detected() {
    for (mode, reason) in [
        (
            Mode::HeldStartNotRun,
            "control before_consume: the port did not run the start",
        ),
        (
            Mode::HeldStartNotRunAtCommit,
            "control before_commit: the port did not run the start",
        ),
        (
            Mode::SequentialClaimsWaited,
            "began after the start committed",
        ),
        (Mode::ClaimsHoldRunsSequential, "ran sequentially"),
    ] {
        let r = revocation_table(mode);
        for id in [DURING_START, COMPLETE_DURING] {
            assert!(why(&r, id).contains(reason), "{id}: {}", why(&r, id));
        }
        if mode != Mode::HeldStartNotRunAtCommit {
            let r = start_race_table(mode);
            for id in [HELD_REISSUE, HELD_START] {
                assert!(!why(&r, id).is_empty(), "{id}");
            }
        }
    }
}

fn start_table(mode: Mode) -> TableRun {
    let r = run_table(mode, contract::recovery_flow::start_cases::<Fake>);
    assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
    r
}

fn race_table(mode: Mode) -> TableRun {
    let r = run_table(mode, contract::recovery_flow::race_cases::<Fake>);
    assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
    r
}

#[test]
fn new_tables_pass_on_correct_store() {
    assert!(failed_ids(&start_table(Mode::Correct)).is_empty());
    assert!(failed_ids(&race_table(Mode::Correct)).is_empty());
}

#[test]
fn start_consume_kept_is_detected() {
    let r = start_table(Mode::StartConsumeKept);
    assert!(why(&r, "AUDB-54/start-injection").contains("code_consumed_without_session"));
}

#[test]
fn start_session_kept_is_detected() {
    let r = start_table(Mode::StartSessionKept);
    assert!(why(&r, "AUDB-54/start-injection").contains("session_without_code_consumed"));
}

#[test]
fn ignored_start_injection_is_detected() {
    let r = start_table(Mode::IgnoreStartInjection);
    assert!(why(&r, "AUDB-54/start-injection").contains("injection not effective"));
}

#[test]
fn sibling_session_surviving_is_detected_by_the_two_session_race() {
    let r = race_table(Mode::SiblingSessionSurvives);
    assert!(why(&r, "AUDB-54/race-complete-two-sessions").contains("success_count"));
}

#[test]
fn unmarked_session_is_detected_by_the_same_session_race() {
    let r = race_table(Mode::SessionNotMarkedUsed);
    assert!(why(&r, "AUDB-54/race-complete-same-session").contains("success_count"));
}

#[test]
fn double_start_with_the_same_code_is_detected() {
    let r = race_table(Mode::ReuseConsumedCode);
    assert!(why(&r, "AUDB-54/race-start-same-code").contains("success_count"));
}

fn session_table(mode: Mode) -> TableRun {
    let r = run_table(
        mode,
        contract::recovery_flow::session_condition_cases::<Fake>,
    );
    assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
    r
}

#[test]
fn session_condition_defects_are_detected() {
    let principal = "AUDB-54/complete-other-principal-session";
    let scope = "AUDB-54/complete-non-recovery-session";
    assert!(failed_ids(&session_table(Mode::Correct)).is_empty());

    let r = session_table(Mode::IgnoreScope);
    assert_eq!(failed_ids(&r), vec![scope]);
    assert_eq!(why(&r, scope), "non recovery: accepted");

    let r = session_table(Mode::IgnorePrincipal);
    assert_eq!(failed_ids(&r), vec![principal]);
    assert_eq!(why(&r, principal), "other principal: accepted");

    let r = session_table(Mode::DistinctRejection);
    assert_eq!(failed_ids(&r), vec![principal, scope]);
    assert!(why(&r, scope).contains("rejection differs"));

    let r = session_table(Mode::RejectionLeavesRecord);
    assert_eq!(failed_ids(&r), vec![principal, scope]);
    assert!(why(&r, principal).contains("state_changed"));
}

fn unscoped_table(mode: Mode) -> TableRun {
    let r = run_table(
        mode,
        contract::recovery_flow::unscoped_session_cases::<Fake>,
    );
    assert_eq!(r.executed(), 1, "0 件や欠けを合格と読まない（AUDB-6）");
    r
}

// IDLK-16: 未保存のスコープを復旧とみなす欠陥は、既存の 2 ケースをすり抜け、この表だけが検出する。
#[test]
fn unscoped_session_defects_are_detected() {
    let id = "IDLK-16/complete-unscoped-session";
    assert!(failed_ids(&unscoped_table(Mode::Correct)).is_empty());

    assert!(failed_ids(&session_table(Mode::MissingScopeAsRecovery)).is_empty());
    let r = unscoped_table(Mode::MissingScopeAsRecovery);
    assert_eq!(why(&r, id), "unscoped: accepted");

    let r = unscoped_table(Mode::DistinctRejection);
    assert!(why(&r, id).contains("rejection differs"));

    let r = unscoped_table(Mode::RejectionLeavesRecord);
    assert!(why(&r, id).contains("state_changed"));
}

fn started_scope_table(mode: Mode) -> TableRun {
    let r = run_table(
        mode,
        contract::recovery_flow::started_session_scope_cases::<Fake>,
    );
    assert_eq!(r.executed(), 1, "0 件や欠けを合格と読まない（AUDB-6）");
    r
}

// IDLK-16: 復旧の印を別の列に持つ欠陥は、他の表をすり抜け、この表だけが検出する。
#[test]
fn widening_a_started_recovery_session_is_detected() {
    let id = "IDLK-16/started-recovery-scope-not-widened";
    assert!(failed_ids(&started_scope_table(Mode::Correct)).is_empty());

    let mode = Mode::RecoveryMarkBesideScope;
    for r in [
        run(mode),
        start_table(mode),
        race_table(mode),
        session_table(mode),
        unscoped_table(mode),
        rejection_table(mode),
    ] {
        assert!(failed_ids(&r).is_empty());
    }
    let r = started_scope_table(mode);
    assert_eq!(why(&r, id), "started scope: assign not already_registered");

    let r = started_scope_table(Mode::RejectsButWidens);
    assert_eq!(why(&r, id), "started scope: recovery scope not read back");
}

#[test]
fn suite_runs_every_case_exactly_once_and_passes() {
    let mut ids = Vec::new();
    let mut failed = 0;
    for r in [
        run(Mode::Correct),
        start_table(Mode::Correct),
        race_table(Mode::Correct),
        session_table(Mode::Correct),
    ] {
        failed += r.failed();
        ids.extend(r.outcomes().iter().map(|o| o.id()));
    }
    let mut want: Vec<&str> = contract::recovery_flow::SUITE
        .iter()
        .map(|(c, _)| *c)
        .collect();
    ids.sort_unstable();
    want.sort_unstable();
    assert_eq!(ids, want, "対応表と流したケースの ID が一致する");
    assert_eq!(failed, 0);
}

#[test]
fn suite_detects_a_broken_store() {
    let mut failed = 0;
    for r in [
        run(Mode::SplitCommit),
        start_table(Mode::StartConsumeKept),
        race_table(Mode::SessionNotMarkedUsed),
    ] {
        failed += r.failed();
    }
    assert!(failed > 0);
}

/// 復旧の手順の全ての表を入口で流す（TASK-718 2/10）。
#[test]
fn the_suite_entry_passes() {
    block_on(fandhe_auth_db_tests::suite::recovery_flow("fake", || {
        Fake::new(Mode::Correct)
    }));
}

fn rejection_table(mode: Mode) -> TableRun {
    let r = run_table(mode, contract::recovery_flow::rejection_cases::<Fake>);
    assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
    r
}

#[test]
fn start_rejections_pass_on_correct_store() {
    assert!(failed_ids(&rejection_table(Mode::Correct)).is_empty());
}

#[test]
fn start_ignoring_secret_is_detected() {
    let r = rejection_table(Mode::StartIgnoresSecret);
    assert_eq!(failed_ids(&r), vec!["THRT-25/start-wrong-secret"]);
    assert!(why(&r, "THRT-25/start-wrong-secret").contains("accepted"));
}

#[test]
fn start_ignoring_principal_is_detected() {
    let r = rejection_table(Mode::StartIgnoresPrincipal);
    assert_eq!(failed_ids(&r), vec!["LIFE-24/start-other-principal"]);
    assert!(why(&r, "LIFE-24/start-other-principal").contains("accepted"));
}

fn start_race_table(mode: Mode) -> TableRun {
    let r = run_table(mode, contract::recovery_flow::start_race_cases::<Fake>);
    assert_eq!(r.executed(), 5, "0 件や欠けを合格と読まない（AUDB-6）");
    r
}

const HELD_REISSUE: &str = "LIFE-28/start-held-reissue";
const HELD_START: &str = "LIFE-24/start-held-start";
const VS_REISSUE: &str = "LIFE-28/start-vs-reissue";
const WITH_REISSUE: &str = "LIFE-28/start-interleaved-reissue";
const WITH_START: &str = "LIFE-24/start-interleaved-start";
const SAME_CODE: &str = "AUDB-54/race-start-same-code";

#[test]
fn correct_start_stores_pass_the_race_tables() {
    for mode in [
        Mode::Correct,
        Mode::CheckThenConditional,
        Mode::RetryableBeforeWrite,
        Mode::LockSerialized,
    ] {
        assert_eq!(failed_ids(&start_race_table(mode)), Vec::<&str>::new());
        assert_eq!(failed_ids(&race_table(mode)), Vec::<&str>::new());
        assert_eq!(failed_ids(&start_table(mode)), Vec::<&str>::new());
    }
}

#[test]
fn unconditional_update_after_the_check_is_detected() {
    let r = race_table(Mode::CheckThenUnconditional);
    assert!(why(&r, SAME_CODE).contains("success_count"));
    let r = start_race_table(Mode::CheckThenUnconditional);
    assert_eq!(
        failed_ids(&r),
        vec![
            VS_REISSUE,
            WITH_REISSUE,
            WITH_START,
            HELD_REISSUE,
            HELD_START
        ]
    );
}

/// 失効を見ない書き込みは、同時のケースの失効の件数だけが落とす（ほかの照合は通る）。
#[test]
fn write_ignoring_revocation_is_detected_by_the_revoked_count() {
    let mode = Mode::CheckThenConsumedOnly;
    assert!(failed_ids(&race_table(mode)).is_empty());
    assert!(failed_ids(&start_table(mode)).is_empty());
    let r = start_race_table(mode);
    assert_eq!(failed_ids(&r), vec![VS_REISSUE]);
    assert!(why(&r, VS_REISSUE).contains("revoked_codes"));
}

/// 割り込みの 4 件だけが落とす実装（64 並列と既存の表は通る）。
#[test]
fn split_only_between_check_and_write_is_detected_by_interleaving() {
    assert!(failed_ids(&race_table(Mode::SplitOnlyInPort)).is_empty());
    assert!(failed_ids(&start_table(Mode::SplitOnlyInPort)).is_empty());
    let r = start_race_table(Mode::SplitOnlyInPort);
    assert_eq!(
        failed_ids(&r),
        vec![WITH_REISSUE, WITH_START, HELD_REISSUE, HELD_START]
    );
    assert!(why(&r, HELD_REISSUE).contains("check and consume are split"));
    assert!(why(&r, HELD_START).contains("check and consume are split"));
    assert!(why(&r, WITH_REISSUE).contains("old code not rejected"));
    assert!(why(&r, WITH_START).contains("same code not rejected"));
}

#[test]
fn write_before_retryable_is_detected() {
    let r = start_race_table(Mode::WriteThenRetryable);
    assert_eq!(
        failed_ids(&r),
        vec![WITH_REISSUE, WITH_START, HELD_REISSUE, HELD_START]
    );
    assert!(why(&r, WITH_REISSUE).contains("state_changed by retryable"));
}

#[test]
fn record_written_by_a_rejected_retry_is_detected() {
    let r = start_race_table(Mode::RecordOnRejectedRetry);
    for id in [WITH_REISSUE, WITH_START] {
        assert!(why(&r, id).contains("state_changed by rejected retry"));
    }
}

#[test]
fn reissue_keeping_old_codes_is_detected() {
    let r = start_race_table(Mode::KeepOldCodesOnReissue);
    assert_eq!(failed_ids(&r), vec![VS_REISSUE, WITH_REISSUE, HELD_REISSUE]);
}

/// 失効したコードだけ拒否の種類が違う実装（`LIFE-28`・`THRT-25`）。ほかの表は通る。
#[test]
fn distinct_rejection_for_revoked_codes_is_detected() {
    let mode = Mode::DistinctRevokedRejection;
    assert!(failed_ids(&race_table(mode)).is_empty());
    assert!(failed_ids(&start_table(mode)).is_empty());
    let r = start_race_table(mode);
    assert_eq!(failed_ids(&r), vec![VS_REISSUE, WITH_REISSUE, HELD_REISSUE]);
    for id in [VS_REISSUE, WITH_REISSUE, HELD_REISSUE] {
        assert!(why(&r, id).contains("differs"));
    }
}

/// 競合で `Retryable` を返す実装は、呼び直して合格する。
#[test]
fn retryable_under_contention_passes_the_race_tables() {
    let mode = Mode::RetryableUnderContention;
    assert_eq!(failed_ids(&start_race_table(mode)), Vec::<&str>::new());
    assert!(!failed_ids(&race_table(mode)).contains(&SAME_CODE));
}

/// 競合で負けた開始が記録を残すか、別の拒否を返す実装（`THRT-25`・`LIFE-24`）。
#[test]
fn losers_that_record_or_reject_differently_are_detected() {
    for (mode, reason) in [
        (Mode::RecordOnRejectedStart, "record"),
        (Mode::DistinctLoserRejection, "differs"),
    ] {
        assert!(why(&race_table(mode), SAME_CODE).contains(reason));
        let r = start_race_table(mode);
        for id in [VS_REISSUE, WITH_REISSUE, WITH_START] {
            assert!(why(&r, id).contains(reason));
        }
    }
}

#[test]
fn write_before_retryable_under_contention_is_detected() {
    let mode = Mode::WriteThenRetryableUnderContention;
    assert!(why(&race_table(mode), SAME_CODE).contains("success_count"));
    assert!(why(&start_race_table(mode), VS_REISSUE).contains("consumed_codes"));
}

/// 未使用の旧い行を消す保存先は合格する（`LIFE-28` の期待は受理 0 件）。
#[test]
fn deleting_unused_old_rows_on_reissue_passes() {
    let r = start_race_table(Mode::DeleteUnusedOldCodesOnReissue);
    assert_eq!(failed_ids(&r), Vec::<&str>::new());
}

/// 再発行は消費済みの行を変えない契約なので、使用済みの行まで消す保存先は不合格。
#[test]
fn deleting_used_rows_on_reissue_is_detected() {
    let r = start_race_table(Mode::DeleteOldCodesOnReissue);
    assert!(why(&r, VS_REISSUE).contains("consumed_codes"));
    assert!(why(&r, HELD_REISSUE).contains("consumed_codes"));
}

/// 確認と消費を分け、後の消費が失効を見ない形は、消費の直前で止める表だけが落とす。
#[test]
fn split_consume_ignoring_revocation_is_detected_only_by_the_held_start() {
    let mode = Mode::SplitConsumedOnlyInPort;
    assert!(failed_ids(&race_table(mode)).is_empty());
    assert!(failed_ids(&start_table(mode)).is_empty());
    let r = start_race_table(mode);
    assert_eq!(failed_ids(&r), vec![HELD_REISSUE]);
    assert!(why(&r, HELD_REISSUE).contains("check and consume are split"));

    // 消費が 0 行でもセッションを作る形は、同じコードの別の開始でも落ちる。
    let r = start_race_table(Mode::DeleteUnusedSplitWithoutRow);
    assert_eq!(failed_ids(&r), vec![HELD_REISSUE, HELD_START]);
    assert!(why(&r, HELD_REISSUE).contains("check and consume are split"));
    assert!(why(&r, HELD_START).contains("check and consume are split"));
}

#[test]
fn ineffective_interleave_and_blanket_rejection_are_detected() {
    let r = start_race_table(Mode::IneffectiveInterleave);
    assert_eq!(failed_ids(&r), vec![WITH_REISSUE, WITH_START]);
    assert!(why(&r, WITH_REISSUE).contains("injection not effective"));

    let r = start_race_table(Mode::RejectWithoutStart);
    assert!(failed_ids(&r).contains(&WITH_START));
    assert!(why(&r, WITH_START).contains("not accepted"));
}

#[test]
fn start_without_a_change_record_is_detected() {
    let r = start_table(Mode::NoStartRecord);
    assert!(why(&r, "AUDB-54/start-control").contains("records"));
    let r = race_table(Mode::NoStartRecord);
    assert!(why(&r, SAME_CODE).contains("records"));
}
