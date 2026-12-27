//! 復旧の開始と、再発行・別の開始との競合（`LIFE-24`・`LIFE-28`・`AUDB-2`・`AUDB-12`）。
//!
//! 開始の確認と更新の間は、固定の待ちでなく割り込みの口で広げる（相手が確定し終わるまで窓を開け、
//! 時間に依らない）。表・口・ケースの名前は仮称で、人の確認待ち。失敗の理由は段の名前と試行の番号だけ
//! （SECR-23〜27）。合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。

use super::start::started_state;
use super::{
    EXPIRES, NEW_CODES, NOW, OLD_CODES, RecoveryFlowFixture, RecoveryFlowReadBack,
    RecoveryFlowSeed, RecoveryObservation, observe, record, runtime_secret,
};
use crate::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use crate::contract::{join_all, save_retrying};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, NewRecoveryCode, PresentedRecoveryCode, Recorded,
    RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeStore, RecoveryFlowStore, RecoveryStart,
    SessionId, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::pin::Pin;

const CASE_VS_REISSUE: u8 = 0xCF;
const CASE_INTERLEAVED_REISSUE: u8 = 0xDA;
const CASE_INTERLEAVED_START: u8 = 0xDB;
/// 再発行と並べる開始の本数と試行の回数（試験の値で要件の値ではない。AUDB-23）。
const STARTS: usize = 63;
const ROUNDS: usize = 10;
const RACE_AT: i64 = NOW + 10;

/// 開始の条件の確認の後・書き込みの前に、別の契約の操作を挟む口（試験専用。仮称）。実装の義務は
/// [`crate::contract::acting_change`]。既定の実装は置かない（HOST-23）。
pub trait RecoveryFlowInterleavedStart: Send + Sync {
    /// `start_recovery` を呼び、コードの確認の後・書き込みの前に `change` を進める。
    fn start_recovery_with_interleaved_change<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        change: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send;
}

/// 開始と再発行・別の開始との競合のケース表。[0] 開始 63 本と再発行 1 本の同時、
/// [1] 開始の確認の後の再発行、[2] 開始の確認の後の同じコードの開始。
pub fn start_race_cases<
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + RecoveryFlowInterleavedStart,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-28/start-vs-reissue",
            run: start_vs_reissue::<S>,
        },
        Case {
            id: "LIFE-28/start-interleaved-reissue",
            run: interleaved_reissue::<S>,
        },
        Case {
            id: "LIFE-24/start-interleaved-start",
            run: interleaved_start::<S>,
        },
    ]
}

/// 準備した本人と、再発行で置く新しい組。
struct Prepared {
    fx: RecoveryFlowFixture,
    acting: SessionId,
    new_secrets: Vec<SecretString>,
}

impl Prepared {
    async fn seed<S: RecoveryFlowSeed>(
        store: &S,
        case: u8,
        sub: u8,
        attempt: usize,
        label: &str,
    ) -> Result<Self, String> {
        let fx = RecoveryFlowFixture::new(case, sub, attempt);
        let plan = fx.plan().ok_or("plan")?;
        // 通常のスコープの有効なセッションを、再発行の操作中のセッションに使う。
        let acting = plan.other_session.clone();
        store
            .seed_recovery_flow(plan)
            .await
            .map_err(|_| format!("{label}: seed failed"))?;
        let new_secrets = (0..NEW_CODES as u8)
            .map(|n| runtime_secret(case, attempt, 0x90 + n))
            .collect();
        Ok(Self {
            fx,
            acting,
            new_secrets,
        })
    }

    fn new_id(&self, n: usize) -> Option<RecoveryCodeId> {
        RecoveryCodeId::new(self.fx.id(0x20, n as u8))
    }

    fn reissue(&self) -> Option<Recorded<RecoveryCodeReissue>> {
        let codes = self
            .new_secrets
            .iter()
            .enumerate()
            .map(|(n, s)| NewRecoveryCode::new(self.new_id(n)?, s.clone()))
            .collect::<Option<Vec<_>>>()?;
        let current = AuthenticatedSession::new(self.acting.clone(), self.fx.principal()?);
        let acting = ActingSessionCondition::new(current, RACE_AT);
        Some(record(RecoveryCodeReissue::new(acting, codes)?))
    }

    /// 旧いコード `code` で、番号 `session` の復旧セッションを始める入力。
    fn old_start(&self, code: usize, session: u8) -> Option<Recorded<RecoveryStart>> {
        let session = self.fx.recovery_session_n(session)?;
        self.fx.start_with(code, &session, EXPIRES, NOW)
    }

    /// 新しい組の 0 番で始める入力。
    fn new_start(&self, session: u8) -> Option<Recorded<RecoveryStart>> {
        let code = PresentedRecoveryCode::new(
            self.fx.principal()?,
            self.new_id(0)?,
            self.new_secrets.first()?.clone(),
        )?;
        let session = self.fx.recovery_session_n(session)?;
        Some(record(RecoveryStart::new(code, session, EXPIRES, RACE_AT)?))
    }

    async fn observe<S: RecoveryFlowReadBack>(
        &self,
        store: &S,
        label: &str,
    ) -> Result<RecoveryObservation, String> {
        observe(store, &self.fx.principal().ok_or("principal")?, label).await
    }

    /// 陽性対照: 新しい組のコードで開始できる（AUDB-6）。
    async fn new_code_starts<S: RecoveryFlowStore>(
        &self,
        store: &S,
        label: &str,
    ) -> Result<(), String> {
        store
            .start_recovery(self.new_start(0x70).ok_or("start")?)
            .await
            .map_err(|_| format!("{label}: new code not accepted"))
    }
}

/// 同時に流す操作の結果。
enum Raced {
    Start(Result<(), StoreError>),
    /// 再発行の結果と、その完了の後に出した旧いコードの開始の結果。
    Reissue(Result<(), StoreError>, Vec<Result<(), StoreError>>),
}

fn rejected(r: &Result<(), StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(_)))
}

fn start_vs_reissue<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack + RecoveryCodeStore,
{
    Box::pin(async move {
        for attempt in 0..ROUNDS {
            let label = format!("start vs reissue attempt {attempt}");
            let p = Prepared::seed(store, CASE_VS_REISSUE, 0, attempt, &label).await?;
            let before = p.observe(store, &label).await?;

            type Run<'a> = Pin<Box<dyn Future<Output = Raced> + Send + 'a>>;
            let mut futs: Vec<Run<'_>> = Vec::new();
            for k in 0..STARTS {
                let st = p.old_start(0, k as u8).ok_or("start")?;
                futs.push(Box::pin(async move {
                    Raced::Start(store.start_recovery(st).await)
                }));
            }
            let reissue = p.reissue().ok_or("reissue")?;
            let late = (0..OLD_CODES)
                .map(|n| p.old_start(n, 0x80 + n as u8))
                .collect::<Option<Vec<_>>>()
                .ok_or("start")?;
            // 表の順に poll するので、同期の保存先でも両方の順を通すよう、先頭と中央へ交互に置く。
            let at = if attempt % 2 == 0 { 0 } else { STARTS / 2 };
            futs.insert(
                at,
                Box::pin(async move {
                    let done = store.reissue_recovery_codes(reissue).await;
                    let mut after = Vec::new();
                    if done.is_ok() {
                        for st in late {
                            after.push(store.start_recovery(st).await);
                        }
                    }
                    Raced::Reissue(done, after)
                }),
            );

            let (mut won, mut bad) = (0, Vec::new());
            for r in join_all(futs).await {
                match r {
                    Raced::Start(Ok(())) => won += 1,
                    Raced::Start(e) if rejected(&e) => {}
                    Raced::Start(_) => bad.push("non_rejection_loser"),
                    Raced::Reissue(done, after) => {
                        if done.is_err() {
                            bad.push("reissue_failed");
                        }
                        if !after.iter().all(rejected) {
                            bad.push("old_code_after_reissue");
                        }
                    }
                }
            }
            if won > 1 {
                bad.push("success_count");
            }
            let after = p.observe(store, &label).await?;
            if after.active_recovery_sessions != before.active_recovery_sessions + won {
                bad.push("active_recovery_sessions");
            }
            if after.unused_codes != NEW_CODES {
                bad.push("unused_codes");
            }
            // 再発行は消費済みの行を変えないので、成立した分だけが使用済みで、残りの旧いコードが失効。
            // 再発行の後に失効済みの行を使う実装は、失効の件数が合わない（LIFE-28・AUDB-2）。
            if after.consumed_codes != before.consumed_codes + won {
                bad.push("consumed_codes");
            }
            if after.revoked_codes + won != before.revoked_codes + OLD_CODES {
                bad.push("revoked_codes");
            }
            if !bad.is_empty() {
                bad.dedup();
                return Err(format!("{label}: unexpected state: {}", bad.join(",")));
            }

            for n in 0..OLD_CODES {
                let st = p.old_start(n, 0x88 + n as u8).ok_or("start")?;
                if !rejected(&store.start_recovery(st).await) {
                    return Err(format!("{label}: old code accepted"));
                }
            }
            if p.observe(store, &label).await? != after {
                return Err(format!("{label}: state_changed after old codes"));
            }
            p.new_code_starts(store, &label).await?;
        }
        Ok(())
    })
}

/// 口を呼び、割り込ませた操作が先に確定したことを確かめて、書き込みの結果を返す。
async fn interleave<'a, S: RecoveryFlowInterleavedStart>(
    store: &'a S,
    start: Recorded<RecoveryStart>,
    change: InterleavedOperation<'a>,
    label: &str,
) -> Result<Result<(), StoreError>, String> {
    let got = store
        .start_recovery_with_interleaved_change(start, change)
        .await
        .map_err(|_| format!("{label}: interleaved change failed"))?;
    if !got.change_committed_first {
        return Err(format!("{label}: injection not effective"));
    }
    Ok(got.outcome)
}

/// 挟んだ開始が `Retryable` を返した後の、同じ条件の普通の開始（上限つき）。
async fn retried<S: RecoveryFlowStore>(
    store: &S,
    p: &Prepared,
    code: usize,
    session: u8,
) -> Result<(), StoreError> {
    save_retrying(|| async move {
        match p.old_start(code, session) {
            Some(st) => store.start_recovery(st).await,
            None => Err(StoreError::Unknown),
        }
    })
    .await
}

fn interleaved_reissue<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + RecoveryFlowInterleavedStart,
{
    Box::pin(async move {
        let label = "interleaved reissue";
        let p = Prepared::seed(store, CASE_INTERLEAVED_REISSUE, 0, 0, label).await?;
        let before = p.observe(store, label).await?;
        let untouched = |o: &RecoveryObservation| {
            o.active_recovery_sessions == before.active_recovery_sessions
                && o.consumed_codes == before.consumed_codes
                && o.unused_codes == NEW_CODES
        };
        let reissue = p.reissue().ok_or("reissue")?;
        let change: InterleavedOperation<'_> =
            Box::pin(async move { store.reissue_recovery_codes(reissue).await });
        let start = p.old_start(0, 0x60).ok_or("start")?;
        let mut outcome = interleave(store, start, change, label).await?;
        let mut before_retry = None;
        if outcome == Err(StoreError::Retryable) {
            let now = p.observe(store, label).await?;
            if !untouched(&now) {
                return Err(format!("{label}: state_changed by retryable"));
            }
            before_retry = Some(now);
            outcome = retried(store, &p, 0, 0x61).await;
        }
        if !rejected(&outcome) {
            return Err(format!("{label}: old code not rejected"));
        }
        let after = p.observe(store, label).await?;
        if !untouched(&after) {
            return Err(format!("{label}: unexpected state"));
        }
        if before_retry.is_some_and(|b| b != after) {
            return Err(format!("{label}: state_changed by rejected retry"));
        }
        p.new_code_starts(store, label).await
    })
}

/// 別のコードの開始を挟むと、両方が成立する（常に拒否する口を落とす陽性対照）。
/// 本人単位で直列にしない正しい保存先は待たないので、`change_committed_first` は問わない。
async fn both_codes_start<S>(store: &S) -> Result<(), String>
where
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack + RecoveryFlowInterleavedStart,
{
    let label = "interleaved other code";
    let p = Prepared::seed(store, CASE_INTERLEAVED_START, 0, 0, label).await?;
    let before = p.observe(store, label).await?;
    let other = p.old_start(1, 0x60).ok_or("start")?;
    let change: InterleavedOperation<'_> =
        Box::pin(async move { store.start_recovery(other).await });
    let start = p.old_start(0, 0x61).ok_or("start")?;
    let got = store
        .start_recovery_with_interleaved_change(start, change)
        .await
        .map_err(|_| format!("{label}: interleaved change failed"))?;
    let mut outcome = got.outcome;
    if outcome == Err(StoreError::Retryable) {
        let now = p.observe(store, label).await?;
        if now.active_recovery_sessions != before.active_recovery_sessions + 1 {
            return Err(format!("{label}: state_changed by retryable"));
        }
        outcome = retried(store, &p, 0, 0x62).await;
    }
    if outcome.is_err() {
        return Err(format!("{label}: not accepted"));
    }
    let after = p.observe(store, label).await?;
    if after.active_recovery_sessions != before.active_recovery_sessions + 2
        || after.unused_codes + 2 != before.unused_codes
    {
        return Err(format!("{label}: unexpected state"));
    }
    Ok(())
}

fn interleaved_start<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack + RecoveryFlowInterleavedStart,
{
    Box::pin(async move {
        both_codes_start(store).await?;

        let label = "interleaved same code";
        let p = Prepared::seed(store, CASE_INTERLEAVED_START, 1, 0, label).await?;
        let before = p.observe(store, label).await?;
        let other = p.old_start(0, 0x60).ok_or("start")?;
        let change: InterleavedOperation<'_> =
            Box::pin(async move { store.start_recovery(other).await });
        let start = p.old_start(0, 0x61).ok_or("start")?;
        let mut outcome = interleave(store, start, change, label).await?;
        let mut before_retry = None;
        if outcome == Err(StoreError::Retryable) {
            let now = p.observe(store, label).await?;
            if !started_state(&before, &now).is_empty() {
                return Err(format!("{label}: state_changed by retryable"));
            }
            before_retry = Some(now);
            outcome = retried(store, &p, 0, 0x62).await;
        }
        if !rejected(&outcome) {
            return Err(format!("{label}: same code not rejected"));
        }
        let after = p.observe(store, label).await?;
        let bad = started_state(&before, &after);
        if !bad.is_empty() {
            return Err(format!("{label}: unexpected state: {}", bad.join(",")));
        }
        if before_retry.is_some_and(|b| b != after) {
            return Err(format!("{label}: state_changed by rejected retry"));
        }
        Ok(())
    })
}
