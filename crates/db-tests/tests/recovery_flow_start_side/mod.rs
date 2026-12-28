//! 偽の実装の、開始の割り込みの口と再発行（`LIFE-24`・`LIFE-28`・`AUDB-2`）。
//! 合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。

use super::{Counts, Fake, Mode, digest};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, RecoveryStart, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::recovery_flow::{
    HeldOrder, HeldStartOutcome, RecoveryFlowInterleavedStart, RecoveryFlowReissueControl,
    ReissueInjectionPoint,
};
use std::future::Future;
use std::sync::atomic::Ordering;
use std::task::Poll;

/// 同時の競争者だけに `Retryable` を返すモードの対象（`start-vs-reissue`・`race-start-same-code` の本人の印）。
const CONTENDED_CASES: [u8; 2] = [0xDE, 0xCA];
/// 1 つの保存先で、`Retryable` を返す開始の回数。
pub(super) const RETRYABLE_STARTS: usize = 63;

/// 1 回だけ `Pending` を返し、同時に流しているほかの操作へ順番を譲る。
pub(super) async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// 競合させる本人（対象の表の識別部 0。競合の無い増分を測る本人は含めない）。
fn is_contended_principal(principal: &[u8]) -> bool {
    CONTENDED_CASES.contains(&principal[0]) && principal[1] == 0
}

impl Fake {
    /// 本人の状態の要約。挟んだ操作が開始と衝突したかの判定に使う。
    fn footprint(&self, principal: &[u8]) -> (usize, usize, usize, usize) {
        let all = self.state.lock().expect("lock");
        all.get(principal).map_or((0, 0, 0, 0), |c| {
            (c.records, c.unused, c.consumed, c.sessions.len())
        })
    }

    /// 開始を書いた後に操作を流し、その間は開始の復旧セッションを未確定として隠す（行のロックの模擬）。
    async fn hold_uncommitted(
        &self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'_>,
    ) -> (Result<(), StoreError>, Result<(), StoreError>) {
        let (s, _) = start.into_parts();
        let principal = s.code().principal().as_bytes().to_vec();
        let session = digest(s.session().expose());
        let started = self.start(Recorded::new(s, ChangeKind::Revocation), None);
        if let Some(c) = self.state.lock().expect("lock").get_mut(&principal) {
            c.hidden.push(session);
        }
        let operated = operation.await;
        if let Some(c) = self.state.lock().expect("lock").get_mut(&principal) {
            c.hidden.retain(|d| *d != session);
        }
        (started, operated)
    }

    /// 操作の後に開始を流す。
    async fn operation_then_start(
        &self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'_>,
    ) -> (Result<(), StoreError>, Result<(), StoreError>) {
        let operated = operation.await;
        (self.start(start, None), operated)
    }

    /// 確認だけを行う（ロックは戻るときに手放す）。
    fn check_code(&self, start: &RecoveryStart) -> Result<(), StoreError> {
        let all = self.state.lock().expect("lock");
        let id = start.code().id().as_bytes();
        let secret = digest(start.code().secret().expose());
        let known = all
            .get(start.code().principal().as_bytes())
            .is_some_and(|c| {
                c.unused_ids.iter().any(|i| i == id)
                    && c.code_digests.iter().any(|(i, d)| i == id && *d == secret)
            });
        if known {
            Ok(())
        } else {
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        }
    }

    /// 欠陥の模擬: 確認し直さずに消費と発行を書く。
    fn apply_unchecked(&self, start: &RecoveryStart) {
        let mut all = self.state.lock().expect("lock");
        let c: &mut Counts = all
            .entry(start.code().principal().as_bytes().to_vec())
            .or_default();
        let id = start.code().id().as_bytes();
        c.unused_ids.retain(|i| i != id);
        c.unused = c.unused.saturating_sub(1);
        c.consumed += 1;
        c.records += 1;
        c.sessions
            .push((digest(start.session().expose()), start.expires_at_ms()));
    }

    /// 欠陥の模擬: 失効を見ず、消費していないことだけを条件に書く。失効の印は残す。
    fn apply_if_unconsumed(&self, start: Recorded<RecoveryStart>) -> Result<(), StoreError> {
        let (s, _) = start.into_parts();
        let id = s.code().id().as_bytes();
        {
            let mut all = self.state.lock().expect("lock");
            let c: &mut Counts = all
                .entry(s.code().principal().as_bytes().to_vec())
                .or_default();
            if let Some(at) = c.revoked_digests.iter().position(|(i, _)| i == id) {
                c.revoked_digests.remove(at);
                c.consumed += 1;
                c.records += 1;
                c.sessions
                    .push((digest(s.session().expose()), s.expires_at_ms()));
                return Ok(());
            }
        }
        // この偽の実装は記録の種別を見ないので、組み直してよい。
        self.start(Recorded::new(s, ChangeKind::Revocation), None)
    }

    /// 欠陥の模擬: 消費が 0 行でも復旧セッションを作る。
    fn apply_ignoring_rows(&self, start: &RecoveryStart) {
        let mut all = self.state.lock().expect("lock");
        let c: &mut Counts = all
            .entry(start.code().principal().as_bytes().to_vec())
            .or_default();
        let id = start.code().id().as_bytes();
        if c.unused_ids.iter().any(|i| i == id) {
            c.unused_ids.retain(|i| i != id);
            c.unused -= 1;
            c.consumed += 1;
        }
        c.records += 1;
        c.sessions
            .push((digest(start.session().expose()), start.expires_at_ms()));
    }

    /// 対象の本人の旧いコードの開始に、残りの回数だけ `Retryable` を返すかを決める。
    fn contended(&self, start: &RecoveryStart) -> bool {
        let principal = start.code().principal().as_bytes();
        // ID の 3 バイト目が 3 のコードは準備で入れた旧いコード（基準に使う未投入のコードは除く）。
        if !is_contended_principal(principal) || start.code().id().as_bytes()[2] != 3 {
            return false;
        }
        // この偽の実装は 1 スレッドで動かすので、読みと書きを分けてよい。
        let left = self.retryable_starts.load(Ordering::Relaxed);
        self.retryable_starts
            .store(left.saturating_sub(1), Ordering::Relaxed);
        left > 0
    }

    /// 契約の開始の本体。確認と更新を分けるモードは、間で順番を譲る。
    pub(super) async fn start_call(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> Result<(), StoreError> {
        match self.mode {
            Mode::RetryableUnderContention => {
                let (s, _) = start.into_parts();
                if self.contended(&s) {
                    return Err(StoreError::Retryable);
                }
                // この偽の実装は記録の種別を見ないので、組み直してよい。
                self.start(Recorded::new(s, ChangeKind::Revocation), None)
            }
            Mode::WriteThenRetryableUnderContention => {
                let (s, _) = start.into_parts();
                let contended = is_contended_principal(s.code().principal().as_bytes())
                    && s.code().id().as_bytes()[2] == 3;
                // この偽の実装は記録の種別を見ないので、組み直してよい。
                self.start(Recorded::new(s, ChangeKind::Revocation), None)?;
                if contended {
                    return Err(StoreError::Retryable);
                }
                Ok(())
            }
            Mode::RecordOnRejectedStart | Mode::DistinctLoserRejection => {
                let (s, _) = start.into_parts();
                let principal = s.code().principal().as_bytes().to_vec();
                let seeded = s.code().id().as_bytes()[2] == 3;
                // この偽の実装は記録の種別を見ないので、組み直してよい。
                let r = self.start(Recorded::new(s, ChangeKind::Revocation), None);
                if r.is_ok() {
                    return r;
                }
                if self.mode == Mode::RecordOnRejectedStart {
                    let mut all = self.state.lock().expect("lock");
                    all.entry(principal).or_default().records += 1;
                } else if seeded {
                    return Err(StoreError::Rejected(Rejection::Expired));
                }
                r
            }
            Mode::CheckThenConditional => {
                let (s, _) = start.into_parts();
                self.check_code(&s)?;
                yield_once().await;
                // この偽の実装は記録の種別を見ないので、組み直してよい。
                let again = Recorded::new(s, ChangeKind::Revocation);
                self.start(again, None)
            }
            Mode::CheckThenUnconditional => {
                let (s, _) = start.into_parts();
                self.check_code(&s)?;
                yield_once().await;
                self.apply_unchecked(&s);
                Ok(())
            }
            Mode::CheckThenConsumedOnly => {
                let (s, _) = start.into_parts();
                self.check_code(&s)?;
                yield_once().await;
                self.apply_if_unconsumed(Recorded::new(s, ChangeKind::Revocation))
            }
            Mode::RecordOnRejectedRetry => {
                let (s, _) = start.into_parts();
                let principal = s.code().principal().as_bytes().to_vec();
                // この偽の実装は記録の種別を見ないので、組み直してよい。
                let r = self.start(Recorded::new(s, ChangeKind::Revocation), None);
                if r.is_err() {
                    let mut all = self.state.lock().expect("lock");
                    all.entry(principal).or_default().records += 1;
                }
                r
            }
            _ => self.start(start, None),
        }
    }
}

impl RecoveryFlowInterleavedStart for Fake {
    async fn start_recovery_with_interleaved_change<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let mut committed = true;
        let outcome = match self.mode {
            Mode::CheckThenUnconditional | Mode::SplitOnlyInPort => {
                let (s, _) = start.into_parts();
                let checked = self.check_code(&s);
                change.await?;
                checked.map(|()| self.apply_unchecked(&s))
            }
            Mode::RetryableBeforeWrite | Mode::RecordOnRejectedRetry => {
                change.await?;
                Err(StoreError::Retryable)
            }
            Mode::WriteThenRetryable => {
                let (s, _) = start.into_parts();
                change.await?;
                self.apply_unchecked(&s);
                Err(StoreError::Retryable)
            }
            Mode::IneffectiveInterleave => {
                committed = false;
                let r = self.start(start, None);
                change.await?;
                r
            }
            Mode::RejectWithoutStart => {
                change.await?;
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            }
            Mode::RecordOnRejectedStart | Mode::DistinctLoserRejection => {
                change.await?;
                self.start_call(start).await
            }
            _ => {
                change.await?;
                self.start(start, None)
            }
        };
        Ok(InterleavedOutcome {
            change_committed_first: committed,
            outcome,
        })
    }

    fn holds_before_consume(&self) -> bool {
        true
    }

    async fn start_recovery_held_before_consume<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'a>,
    ) -> Result<HeldStartOutcome, StoreError> {
        let mut order = HeldOrder::OperationCommittedFirst;
        let (started, operated) = match self.mode {
            // 確認の後にロックを手放し、後の書き込みで確かめ直さない・一部だけ確かめる形。
            Mode::CheckThenUnconditional
            | Mode::SplitOnlyInPort
            | Mode::SplitConsumedOnlyInPort
            | Mode::DeleteUnusedSplitWithoutRow
            | Mode::CheckThenConditional => {
                let (s, _) = start.into_parts();
                let checked = self.check_code(&s);
                let operated = operation.await;
                // この偽の実装は記録の種別を見ないので、組み直してよい。
                let started = checked.and_then(|()| match self.mode {
                    Mode::SplitConsumedOnlyInPort => {
                        self.apply_if_unconsumed(Recorded::new(s, ChangeKind::Revocation))
                    }
                    Mode::CheckThenConditional => {
                        self.start(Recorded::new(s, ChangeKind::Revocation), None)
                    }
                    Mode::DeleteUnusedSplitWithoutRow => {
                        self.apply_ignoring_rows(&s);
                        Ok(())
                    }
                    _ => {
                        self.apply_unchecked(&s);
                        Ok(())
                    }
                });
                (started, operated)
            }
            // ロックを確定まで持つ形。操作は開始の後になる。
            Mode::LockSerialized => {
                order = HeldOrder::OperationWaited;
                self.hold_uncommitted(start, operation).await
            }
            Mode::RetryableBeforeWrite | Mode::RecordOnRejectedRetry => {
                let (s, _) = start.into_parts();
                let principal = s.code().principal().as_bytes().to_vec();
                let before = self.footprint(&principal);
                let operated = operation.await;
                // 挟んだ操作が本人の状態を変えたときだけ、何も書かずに負ける。
                if self.footprint(&principal) == before {
                    let again = Recorded::new(s, ChangeKind::Revocation);
                    (self.start(again, None), operated)
                } else {
                    (Err(StoreError::Retryable), operated)
                }
            }
            Mode::HeldStartNotRun => {
                let operated = operation.await;
                (
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                    operated,
                )
            }
            Mode::SequentialClaimsWaited => {
                order = HeldOrder::OperationWaited;
                self.operation_then_start(start, operation).await
            }
            Mode::ClaimsHoldRunsSequential => {
                order = HeldOrder::Sequential;
                self.operation_then_start(start, operation).await
            }
            Mode::HeldLoserRetryable => {
                let (started, operated) = self.operation_then_start(start, operation).await;
                (started.map_err(|_| StoreError::Retryable), operated)
            }
            Mode::WriteThenRetryable => {
                let (s, _) = start.into_parts();
                let operated = operation.await;
                self.apply_unchecked(&s);
                (Err(StoreError::Retryable), operated)
            }
            Mode::RejectWithoutStart => {
                let operated = operation.await;
                (
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                    operated,
                )
            }
            Mode::RecordOnRejectedStart | Mode::DistinctLoserRejection => {
                let operated = operation.await;
                (self.start_call(start).await, operated)
            }
            _ => {
                let operated = operation.await;
                (self.start(start, None), operated)
            }
        };
        Ok(HeldStartOutcome {
            start: started,
            operation: operated,
            order,
        })
    }
}

impl RecoveryFlowReissueControl for Fake {
    fn holds_before_commit(&self) -> bool {
        matches!(
            self.mode,
            Mode::LockSerialized
                | Mode::LateStartSurvives
                | Mode::HeldStartNotRun
                | Mode::HeldStartNotRunAtCommit
                | Mode::SequentialClaimsWaited
                | Mode::ClaimsHoldRunsSequential
                | Mode::HeldLoserRejected
                | Mode::HeldLoserRetryable
        )
    }

    async fn reissue_recovery_codes_interrupted(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
        at: ReissueInjectionPoint,
    ) -> Result<(), StoreError> {
        let (change, _) = reissue.into_parts();
        if self.mode == Mode::SplitRecoveryRevokeOnReissue
            && at == ReissueInjectionPoint::AfterRevokeRecoverySessions
        {
            let mut all = self.state.lock().expect("lock");
            if let Some(c) = all.get_mut(change.principal().as_bytes()) {
                c.sessions.clear();
            }
        }
        Err(StoreError::Unknown)
    }

    async fn revoke_unused_recovery_codes_interrupted(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
        at: ReissueInjectionPoint,
    ) -> Result<(), StoreError> {
        let (change, _) = revocation.into_parts();
        if self.mode == Mode::SplitRecoveryRevokeOnRevoke
            && at == ReissueInjectionPoint::AfterRevokeRecoverySessions
        {
            let mut all = self.state.lock().expect("lock");
            if let Some(c) = all.get_mut(change.principal().as_bytes()) {
                c.sessions.clear();
            }
        }
        Err(StoreError::Unknown)
    }

    async fn start_recovery_held_before_commit<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'a>,
    ) -> Result<HeldStartOutcome, StoreError> {
        let mut order = HeldOrder::OperationCommittedFirst;
        let (started, operated) = match self.mode {
            Mode::LateStartSurvives => {
                let (s, _) = start.into_parts();
                let checked = self.check_code(&s);
                let operated = operation.await;
                (checked.map(|()| self.apply_unchecked(&s)), operated)
            }
            Mode::LockSerialized => {
                order = HeldOrder::OperationWaited;
                self.hold_uncommitted(start, operation).await
            }
            Mode::HeldStartNotRun | Mode::HeldStartNotRunAtCommit => {
                let operated = operation.await;
                (
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                    operated,
                )
            }
            Mode::HeldLoserRejected => self.operation_then_start(start, operation).await,
            Mode::HeldLoserRetryable => {
                let (started, operated) = self.operation_then_start(start, operation).await;
                (started.map_err(|_| StoreError::Retryable), operated)
            }
            Mode::SequentialClaimsWaited => {
                order = HeldOrder::OperationWaited;
                let started = self.start(start, None);
                (started, operation.await)
            }
            _ => {
                order = HeldOrder::Sequential;
                let started = self.start(start, None);
                (started, operation.await)
            }
        };
        Ok(HeldStartOutcome {
            start: started,
            operation: operated,
            order,
        })
    }
}

/// 再発行だけを持つ。ほかの操作は `Unknown`。
impl RecoveryCodeStore for Fake {
    fn consume_recovery_code(
        &self,
        _: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_recovery_code_owner(
        &self,
        _: &RecoveryCodeId,
        _: &fandhe_auth_secret::SecretString,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        let (change, _) = revocation.into_parts();
        let key = change.principal().as_bytes();
        let mut dropped_first = false;
        if self.mode == Mode::SessionsFirstUnlockedRevoke {
            if let Some(c) = self.state.lock().expect("lock").get_mut(key) {
                dropped_first = !c.sessions.is_empty();
                c.sessions.clear();
            }
            yield_once().await;
        }
        let mut all = self.state.lock().expect("lock");
        if self.mode == Mode::RevokeAllPrincipalsOnRevoke {
            all.values_mut().for_each(|c| c.sessions.clear());
        }
        let c = all.entry(key.to_vec()).or_default();
        let had_codes = c.unused > 0;
        let had_sessions = dropped_first || !c.sessions.is_empty();
        c.revoked += c.unused;
        c.unused = 0;
        let unused = std::mem::take(&mut c.unused_ids);
        let (revoked, used): (Vec<_>, Vec<_>) = std::mem::take(&mut c.code_digests)
            .into_iter()
            .partition(|(id, _)| unused.contains(id));
        c.revoked_digests.extend(revoked);
        c.code_digests = used;
        match self.mode {
            Mode::KeepRecoveryOnRevoke | Mode::SessionsFirstUnlockedRevoke => {}
            Mode::KeepRecoveryWithoutCodesOnRevoke if !had_codes => {}
            Mode::RevokeOneRecoveryOnRevoke => {
                c.sessions.pop();
            }
            _ => c.sessions.clear(),
        }
        if self.mode == Mode::RevokeStandardOnRevoke {
            c.other_sessions.clear();
            c.other = 0;
        }
        if had_codes || had_sessions {
            c.records += 1;
        }
        Ok(())
    }
    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        let (change, _) = reissue.into_parts();
        if self.mode == Mode::RetryableUnderContention
            && is_contended_principal(change.principal().as_bytes())
            && !self.reissue_refused.swap(true, Ordering::Relaxed)
        {
            return Err(StoreError::Retryable);
        }
        let acting = digest(change.acting_session().session().expose());
        let mut all = self.state.lock().expect("lock");
        let key = change.principal().as_bytes();
        if !all
            .get(key)
            .is_some_and(|c| c.other_sessions.contains(&acting))
        {
            if self.mode == Mode::RevokeRecoveryOnRejectedReissue
                && let Some(c) = all.get_mut(key)
            {
                c.sessions.clear();
            }
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let taken = change.codes().iter().any(|code| {
            let id = code.id().as_bytes();
            all.values().any(|c| {
                c.code_digests
                    .iter()
                    .chain(&c.revoked_digests)
                    .any(|(i, _)| i == id)
            })
        });
        if taken {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        if self.mode == Mode::RevokeAllPrincipalsOnReissue {
            all.values_mut().for_each(|c| c.sessions.clear());
        }
        let c = all
            .get_mut(key)
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        match self.mode {
            Mode::KeepRecoveryOnReissue => {}
            Mode::RevokeOneRecoveryOnReissue => {
                c.sessions.pop();
            }
            Mode::HideRecoveryOnReissue => {
                c.hidden = c.sessions.iter().map(|(d, _)| *d).collect();
            }
            _ => c.sessions.clear(),
        }
        if self.mode == Mode::RevokeStandardOnReissue {
            c.other_sessions.clear();
            c.other = 0;
        }
        if self.mode == Mode::DeleteOldCodesOnReissue {
            (c.unused, c.consumed, c.revoked) = (0, 0, 0);
            c.unused_ids.clear();
            c.code_digests.clear();
        } else if matches!(
            self.mode,
            Mode::DeleteUnusedOldCodesOnReissue | Mode::DeleteUnusedSplitWithoutRow
        ) {
            c.unused = 0;
            let unused = std::mem::take(&mut c.unused_ids);
            c.code_digests.retain(|(id, _)| !unused.contains(id));
        } else if self.mode != Mode::KeepOldCodesOnReissue {
            c.revoked += c.unused;
            c.unused = 0;
            // 失効するのは未使用の行だけ。
            let unused = std::mem::take(&mut c.unused_ids);
            let (revoked, used): (Vec<_>, Vec<_>) = std::mem::take(&mut c.code_digests)
                .into_iter()
                .partition(|(id, _)| unused.contains(id));
            c.revoked_digests.extend(revoked);
            c.code_digests = used;
        }
        for code in change.codes() {
            let id = code.id().as_bytes().to_vec();
            c.unused_ids.push(id.clone());
            c.code_digests.push((id, digest(code.secret().expose())));
            c.unused += 1;
        }
        c.records += 1;
        Ok(())
    }
}
