//! 偽の実装の、開始の割り込みの口と再発行（`LIFE-24`・`LIFE-28`・`AUDB-2`）。
//! 合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。

use super::{Counts, Fake, Mode, digest};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, RecoveryStart, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::recovery_flow::RecoveryFlowInterleavedStart;
use std::future::Future;
use std::task::Poll;

/// 1 回だけ `Pending` を返し、同時に流しているほかの操作へ順番を譲る。
async fn yield_once() {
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

impl Fake {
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

    /// 契約の開始の本体。確認と更新を分けるモードは、間で順番を譲る。
    pub(super) async fn start_call(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> Result<(), StoreError> {
        match self.mode {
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
    fn revoke_unused_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        let (change, _) = reissue.into_parts();
        let acting = digest(change.acting_session().session().expose());
        let mut all = self.state.lock().expect("lock");
        let c = all
            .get_mut(change.principal().as_bytes())
            .filter(|c| c.other_sessions.contains(&acting))
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        if self.mode != Mode::KeepOldCodesOnReissue {
            c.revoked += c.unused;
            c.unused = 0;
            c.unused_ids.clear();
            c.revoked_digests.append(&mut c.code_digests);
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
