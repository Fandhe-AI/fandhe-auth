//! 復旧の開始と、再発行・別の開始との競合（`LIFE-24`・`LIFE-28`・`AUDB-2`・`AUDB-12`）。
//!
//! 開始の確認と更新の間は、固定の待ちでなく割り込みの口で広げる（相手が確定し終わるまで窓を開け、
//! 時間に依らない）。再発行の後の旧いコードと、競合で負けた開始の拒否は、存在しないコードの拒否と区別できないことを
//! 見る（`THRT-25`・`LIFE-28`）。同時に出す操作の `Retryable` は、上限つきで呼び直して判定する（`AUDB-30`）。
//! 割り込みの口は 2 つ持つ。操作を先に始める形は、確認と書き込みを 2 つのトランザクションに分けた実装を必ずは
//! 見分けないので、開始を先に始めて消費の書き込みの直前で止める形でも見る（`AUDB-2`）。
//! 表・口・ケースの名前は仮称で、人の確認待ち。失敗の理由は段の名前と試行の番号だけ
//! （SECR-23〜27）。合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。

use super::held;
use super::start::started_state;
use super::{
    EXPIRES, NEW_CODES, NOW, OLD_CODES, RecoveryFlowFixture, RecoveryFlowReadBack,
    RecoveryFlowSeed, RecoveryObservation, added, observe, record, runtime_secret,
    unknown_code_rejection,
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

const CASE_VS_REISSUE: u8 = 0xDE;
const CASE_INTERLEAVED_REISSUE: u8 = 0xDF;
const CASE_INTERLEAVED_START: u8 = 0xEE;
const CASE_HELD_REISSUE: u8 = 0xEF;
const CASE_HELD_START: u8 = 0xF6;
/// 再発行と並べる開始の本数と試行の回数（試験の値で要件の値ではない。AUDB-23）。
pub(super) const STARTS: usize = 63;
pub(super) const ROUNDS: usize = 10;
const RACE_AT: i64 = NOW + 10;

/// 開始の条件の確認の後・書き込みの前に、別の契約の操作を挟む口（試験専用。仮称）。実装の義務は
/// [`crate::contract::acting_change`]。既定の実装は置かない（HOST-23）。
pub trait RecoveryFlowInterleavedStart: Send + Sync {
    /// [`Self::start_recovery_held_before_consume`] が開始を途中で止められるかの申告。
    ///
    /// `false` を返せるのは、開始が 1 つの不可分の操作で、間に別の操作が割り込む瞬間が無い保存先だけ。
    /// 申告が `false` なら口は [`HeldOrder::Sequential`] を返し、`true` ならそれ以外を返す。
    fn holds_before_consume(&self) -> bool;

    /// `start_recovery` を呼び、コードの確認の後・書き込みの前に `change` を進める。
    fn start_recovery_with_interleaved_change<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        change: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send;

    /// `start_recovery` を先に始めて、コードの確認の後・消費の書き込み（行のロックを含む）の直前で止め、
    /// `operation` を終わるか待ちに入るまで進めてから、開始を放す（仮称）。
    ///
    /// - 止めた開始は `start_recovery` と同じ文の並びを通す。止める仕掛けは `operation` の側に効かせない。
    /// - [`Self::holds_before_consume`] が `false` の保存先は、`operation` を終えてから開始を流し、
    ///   [`HeldOrder::Sequential`] を返す。
    /// - 止めるときは、`operation` を始める時点で開始は未確定で、その読み取りに開始の書き込みが見えず、
    ///   開始の確定を待たない。
    /// - 開始と `operation` の結果は、`Retryable` を含めてそのまま返す。`Retryable` を返す側は何も書かない。
    /// - 止められない・進められないときは外側の `Err`。
    fn start_recovery_held_before_consume<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<HeldStartOutcome, StoreError>> + Send;
}

/// 止めた開始と、挟んだ操作の確定の順。
///
/// 網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldOrder {
    /// 開始を止めたまま、操作が先に確定した。
    OperationCommittedFirst,
    /// 操作が開始の確定を待ち、後に終わった。
    OperationWaited,
    /// 止められないので順に流した（消費の直前の口は操作が先、確定の直前の口は開始が先）。
    Sequential,
}

/// 途中で止めた開始の結果。
///
/// non_exhaustive を付けない理由: 口の実装（crate の外）が組み立てる。
#[derive(Debug)]
pub struct HeldStartOutcome {
    /// 止めた開始の結果。
    pub start: Result<(), StoreError>,
    /// 挟んだ操作の結果。
    pub operation: Result<(), StoreError>,
    /// 確定の順。
    pub order: HeldOrder,
}

/// 開始と再発行・別の開始との競合のケース表。[0] 開始 63 本と再発行 1 本の同時、
/// [1] 開始の確認の後の再発行、[2] 開始の確認の後の同じコードの開始、[3] 消費の直前で止めた開始と再発行、
/// [4] 消費の直前で止めた開始と同じコードの開始。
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
        Case {
            id: "LIFE-28/start-held-reissue",
            run: held_reissue::<S>,
        },
        Case {
            id: "LIFE-24/start-held-start",
            run: held_start::<S>,
        },
    ]
}

/// 準備した本人と、再発行で置く新しい組。
pub(super) struct Prepared {
    pub(super) fx: RecoveryFlowFixture,
    pub(super) acting: SessionId,
    new_secrets: Vec<SecretString>,
}

impl Prepared {
    pub(super) async fn seed<S: RecoveryFlowSeed>(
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

    pub(super) fn new_id(&self, n: usize) -> Option<RecoveryCodeId> {
        RecoveryCodeId::new(self.fx.id(0x20, n as u8))
    }

    pub(super) fn reissue(&self) -> Option<Recorded<RecoveryCodeReissue>> {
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

    /// 旧いコード `code` で、番号 `session` の復旧セッションを始める入力。セッション値は呼ぶたびに変わる。
    pub(super) fn old_start(&self, code: usize, session: u8) -> Option<Recorded<RecoveryStart>> {
        let session = self.fx.recovery_session_n(session)?;
        self.old_start_in(code, &session)
    }

    /// 旧いコード `code` で、渡した値の復旧セッションを始める入力。
    pub(super) fn old_start_in(
        &self,
        code: usize,
        session: &SessionId,
    ) -> Option<Recorded<RecoveryStart>> {
        self.fx.start_with(code, session, EXPIRES, NOW)
    }

    /// 新しい組の 0 番で始める入力。
    pub(super) fn new_start(&self, session: u8) -> Option<Recorded<RecoveryStart>> {
        self.new_start_in(&self.fx.recovery_session_n(session)?)
    }

    /// 新しい組の 0 番で、渡した値の復旧セッションを始める入力。
    pub(super) fn new_start_in(&self, session: &SessionId) -> Option<Recorded<RecoveryStart>> {
        let code = PresentedRecoveryCode::new(
            self.fx.principal()?,
            self.new_id(0)?,
            self.new_secrets.first()?.clone(),
        )?;
        let start = RecoveryStart::new(code, session.clone(), EXPIRES, RACE_AT)?;
        Some(record(start))
    }

    pub(super) async fn observe<S: RecoveryFlowReadBack>(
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

pub(super) fn rejected(r: &Result<(), StoreError>) -> bool {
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
            let reference = unknown_code_rejection(store, &p.fx, &label).await?;
            let alone = uncontended(store, CASE_VS_REISSUE, 1, attempt, &label).await?;
            let before = p.observe(store, &label).await?;

            let sessions = (0..STARTS)
                .map(|k| p.fx.recovery_session_n(k as u8))
                .collect::<Option<Vec<_>>>()
                .ok_or("session")?;
            type Run<'a> = Pin<Box<dyn Future<Output = Raced> + Send + 'a>>;
            let mut futs: Vec<Run<'_>> = Vec::new();
            for session in &sessions {
                let p = &p;
                futs.push(Box::pin(async move {
                    Raced::Start(retried_in(store, p, 0, session).await)
                }));
            }
            let prepared = &p;
            // 表の順に poll するので、同期の保存先でも両方の順を通すよう、先頭と中央へ交互に置く。
            let at = if attempt % 2 == 0 { 0 } else { STARTS / 2 };
            futs.insert(
                at,
                Box::pin(async move {
                    let done = reissued(store, prepared).await;
                    let mut after = Vec::new();
                    if done.is_ok() {
                        for n in 0..OLD_CODES {
                            after.push(retried(store, prepared, n, 0x80 + n as u8).await);
                        }
                    }
                    Raced::Reissue(done, after)
                }),
            );

            let (mut won, mut bad) = (0, Vec::new());
            for r in join_all(futs).await {
                match r {
                    Raced::Start(Ok(())) => won += 1,
                    Raced::Start(e) if e == reference => {}
                    Raced::Start(e) if rejected(&e) => {
                        bad.push("rejection_differs_from_unknown_code");
                    }
                    Raced::Start(_) => bad.push("non_rejection_loser"),
                    Raced::Reissue(done, after) => {
                        if done.is_err() {
                            bad.push("reissue_failed");
                        }
                        if after.iter().any(Result::is_ok) {
                            bad.push("old_code_after_reissue");
                        }
                        if after.iter().any(|got| got.is_err() && *got != reference) {
                            bad.push("rejection_differs_from_unknown_code");
                        }
                    }
                }
            }
            if won > 1 {
                bad.push("success_count");
            }
            let after = p.observe(store, &label).await?;
            if after.active_recovery_sessions != before.active_recovery_sessions {
                bad.push("active_recovery_sessions");
            }
            for session in &sessions {
                let completion =
                    p.fx.completion_at(session, RACE_AT + 1)
                        .ok_or("complete input")?;
                if store.complete_recovery(completion).await.is_ok() {
                    bad.push("recovery_session_survived_reissue");
                    break;
                }
            }
            if after.unused_codes != NEW_CODES {
                bad.push("unused_codes");
            }
            used_rows_kept(&before, &after, won, &mut bad);
            // 負けた開始は記録も通知も残さない。
            let expected = if won == 0 {
                alone.reissue
            } else {
                alone.start_then_reissue
            };
            if added(&before, &after) != expected {
                bad.push("record_increment");
            }
            if !bad.is_empty() {
                bad.sort_unstable();
                bad.dedup();
                return Err(format!("{label}: unexpected state: {}", bad.join(",")));
            }

            old_codes_stay_rejected(store, &p, OLD_CODES, &reference, &label).await?;
            p.new_code_starts(store, &label).await?;
        }
        Ok(())
    })
}

/// `Retryable` だけを上限つきで呼び直す再発行。
pub(super) async fn reissued<S: RecoveryCodeStore>(
    store: &S,
    p: &Prepared,
) -> Result<(), StoreError> {
    save_retrying(|| {
        let reissue = p.reissue();
        async move {
            match reissue {
                Some(r) => store.reissue_recovery_codes(r).await,
                None => Err(StoreError::Unknown),
            }
        }
    })
    .await
}

/// （記録, 通知）の増分。
type Increments = (usize, usize);

/// 競合の無いときの増分。
struct Alone {
    start: Increments,
    reissue: Increments,
    start_then_reissue: Increments,
}

/// 競合の無いときの増分を、同じ状態の別の本人（識別部 `sub`・`sub + 1`）で測る。再発行の増分は失効させる本数で
/// 変わってよいので、状態ごとに測る。開始の後の再発行が使用済みの行を変えないことも見る。
async fn uncontended<S>(
    store: &S,
    case: u8,
    sub: u8,
    attempt: usize,
    label: &str,
) -> Result<Alone, String>
where
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack + RecoveryCodeStore,
{
    let p = Prepared::seed(store, case, sub, attempt, label).await?;
    let before = p.observe(store, label).await?;
    reissued(store, &p)
        .await
        .map_err(|_| format!("{label}: uncontended reissue failed"))?;
    let reissue = added(&before, &p.observe(store, label).await?);

    let p = Prepared::seed(store, case, sub + 1, attempt, label).await?;
    let before = p.observe(store, label).await?;
    retried(store, &p, 0, 0x51)
        .await
        .map_err(|_| format!("{label}: uncontended start failed"))?;
    let start = added(&before, &p.observe(store, label).await?);
    reissued(store, &p)
        .await
        .map_err(|_| format!("{label}: uncontended reissue failed"))?;
    let after = p.observe(store, label).await?;
    if after.consumed_codes != before.consumed_codes + 1 {
        return Err(format!("{label}: reissue changed consumed_codes"));
    }
    Ok(Alone {
        start,
        reissue,
        start_then_reissue: added(&before, &after),
    })
}

/// 再発行の後の件数。使用済みの行は変わらないので、増分は成立数に等しい（`reissue_recovery_codes` の契約）。
/// 未使用の旧い行は、失効の印で残すか消すかのどちらでもよい。再発行の後に失効済みの行を使う実装は件数が合わない
/// （LIFE-28・AUDB-2）。
fn used_rows_kept(
    before: &RecoveryObservation,
    after: &RecoveryObservation,
    won: usize,
    bad: &mut Vec<&'static str>,
) {
    if after.consumed_codes != before.consumed_codes + won {
        bad.push("consumed_codes");
    }
    if after.revoked_codes != before.revoked_codes
        && after.revoked_codes + won != before.revoked_codes + OLD_CODES
    {
        bad.push("revoked_codes");
    }
}

/// 旧いコードがどれも存在しないコードと同じ拒否で、何も変えない。
async fn old_codes_stay_rejected<S: RecoveryFlowStore + RecoveryFlowReadBack>(
    store: &S,
    p: &Prepared,
    codes: usize,
    reference: &Result<(), StoreError>,
    label: &str,
) -> Result<(), String> {
    let before = p.observe(store, label).await?;
    for n in 0..codes {
        let st = p.old_start(n, 0x88 + n as u8).ok_or("start")?;
        let got = store.start_recovery(st).await;
        if got.is_ok() {
            return Err(format!("{label}: old code accepted"));
        }
        if got != *reference {
            return Err(format!("{label}: rejection differs from unknown code"));
        }
    }
    if p.observe(store, label).await? != before {
        return Err(format!("{label}: state_changed after old codes"));
    }
    Ok(())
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

/// 同じ条件の普通の開始。`Retryable` だけを上限つきで呼び直す（入力は毎回作り直す）。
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

/// [`retried`] と同じで、渡した値の復旧セッションを始める。
pub(super) async fn retried_in<S: RecoveryFlowStore>(
    store: &S,
    p: &Prepared,
    code: usize,
    session: &SessionId,
) -> Result<(), StoreError> {
    save_retrying(|| async move {
        match p.old_start_in(code, session) {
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
        let reference = unknown_code_rejection(store, &p.fx, label).await?;
        let alone = uncontended(store, CASE_INTERLEAVED_REISSUE, 1, 0, label).await?;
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
        if outcome.is_ok() {
            return Err(format!("{label}: old code not rejected"));
        }
        if outcome != reference {
            return Err(format!("{label}: rejection differs from unknown code"));
        }
        let after = p.observe(store, label).await?;
        if !untouched(&after) {
            return Err(format!("{label}: unexpected state"));
        }
        if before_retry.is_some_and(|b| b != after) {
            return Err(format!("{label}: state_changed by rejected retry"));
        }
        if added(&before, &after) != alone.reissue {
            return Err(format!("{label}: record_increment"));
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
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + RecoveryFlowInterleavedStart,
{
    Box::pin(async move {
        both_codes_start(store).await?;

        let label = "interleaved same code";
        let p = Prepared::seed(store, CASE_INTERLEAVED_START, 1, 0, label).await?;
        let reference = unknown_code_rejection(store, &p.fx, label).await?;
        let alone = uncontended(store, CASE_INTERLEAVED_START, 2, 0, label).await?;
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
        if outcome.is_ok() {
            return Err(format!("{label}: same code not rejected"));
        }
        if outcome != reference {
            return Err(format!("{label}: rejection differs from unknown code"));
        }
        let after = p.observe(store, label).await?;
        let bad = started_state(&before, &after);
        if !bad.is_empty() {
            return Err(format!("{label}: unexpected state: {}", bad.join(",")));
        }
        if before_retry.is_some_and(|b| b != after) {
            return Err(format!("{label}: state_changed by rejected retry"));
        }
        if added(&before, &after) != alone.start {
            return Err(format!("{label}: record_increment"));
        }
        Ok(())
    })
}

/// 消費の直前で開始を止める口を呼び、`Retryable` を呼び直して結果を確定させる。`redo` は挟んだ操作の呼び直し。
/// 返すのは (開始の結果, 挟んだ操作の結果, 操作が開始より先に確定した)。
async fn held<'a, S>(
    store: &'a S,
    p: &Prepared,
    operation: InterleavedOperation<'a>,
    redo: impl Future<Output = Result<(), StoreError>>,
    label: &str,
) -> Result<(Result<(), StoreError>, Result<(), StoreError>, bool), String>
where
    S: RecoveryFlowStore + RecoveryFlowReadBack + RecoveryFlowInterleavedStart,
{
    let start = p.old_start(0, 0x60).ok_or("start")?;
    let principal = p.fx.principal().ok_or("principal")?;
    let got = held::held_early(store, principal, start, operation)
        .await
        .map_err(|e| format!("{label}: {e}"))?;
    let (mut started, mut operated) = (got.start, got.operation);
    // この口で順に流すときは、操作が先。
    let mut first = got.order != HeldOrder::OperationWaited;
    // 競合に負けて `Retryable` になった側は、勝った側の後に呼び直すので、順はそれで決まる。
    if operated == Err(StoreError::Retryable) {
        operated = redo.await;
        first = false;
    }
    if started == Err(StoreError::Retryable) {
        started = retried(store, p, 0, 0x62).await;
        first = true;
    }
    Ok((started, operated, first))
}

fn held_reissue<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + RecoveryFlowInterleavedStart,
{
    Box::pin(async move {
        let label = "held reissue";
        held::control_early(store, CASE_HELD_REISSUE, 0x10).await?;
        let p = Prepared::seed(store, CASE_HELD_REISSUE, 0, 0, label).await?;
        let reference = unknown_code_rejection(store, &p.fx, label).await?;
        let alone = uncontended(store, CASE_HELD_REISSUE, 1, 0, label).await?;
        let before = p.observe(store, label).await?;
        let reissue = p.reissue().ok_or("reissue")?;
        let operation: InterleavedOperation<'_> =
            Box::pin(async move { store.reissue_recovery_codes(reissue).await });
        let (started, operated, first) =
            held(store, &p, operation, reissued(store, &p), label).await?;
        if operated.is_err() {
            return Err(format!("{label}: reissue failed"));
        }
        if first && started.is_ok() {
            return Err(format!(
                "{label}: start accepted after a committed reissue (check and consume are split)"
            ));
        }
        if first && started != reference {
            return Err(format!("{label}: rejection differs from unknown code"));
        }
        if !first && started.is_err() {
            return Err(format!("{label}: start not accepted before the reissue"));
        }
        let won = usize::from(started.is_ok());
        let after = p.observe(store, label).await?;
        let mut bad = Vec::new();
        used_rows_kept(&before, &after, won, &mut bad);
        if after.active_recovery_sessions != before.active_recovery_sessions {
            bad.push("active_recovery_sessions");
        }
        if after.unused_codes != NEW_CODES {
            bad.push("unused_codes");
        }
        let expected = if first {
            alone.reissue
        } else {
            alone.start_then_reissue
        };
        if added(&before, &after) != expected {
            bad.push("record_increment");
        }
        if !bad.is_empty() {
            return Err(format!("{label}: unexpected state: {}", bad.join(",")));
        }
        old_codes_stay_rejected(store, &p, OLD_CODES, &reference, label).await?;
        p.new_code_starts(store, label).await
    })
}

fn held_start<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + RecoveryFlowInterleavedStart,
{
    Box::pin(async move {
        let label = "held same code";
        held::control_early(store, CASE_HELD_START, 0x10).await?;
        let p = Prepared::seed(store, CASE_HELD_START, 0, 0, label).await?;
        let reference = unknown_code_rejection(store, &p.fx, label).await?;
        let alone = uncontended(store, CASE_HELD_START, 1, 0, label).await?;
        let before = p.observe(store, label).await?;
        let other = p.old_start(0, 0x61).ok_or("start")?;
        let operation: InterleavedOperation<'_> =
            Box::pin(async move { store.start_recovery(other).await });
        let (started, operated, first) =
            held(store, &p, operation, retried(store, &p, 0, 0x63), label).await?;
        let (winner, loser) = if first {
            (operated, started)
        } else {
            (started, operated)
        };
        if winner.is_err() {
            return Err(format!("{label}: the earlier start not accepted"));
        }
        if loser.is_ok() {
            return Err(format!(
                "{label}: same code accepted twice (check and consume are split)"
            ));
        }
        if loser != reference {
            return Err(format!("{label}: rejection differs from unknown code"));
        }
        let after = p.observe(store, label).await?;
        let mut bad = started_state(&before, &after);
        if added(&before, &after) != alone.start {
            bad.push("record_increment");
        }
        if !bad.is_empty() {
            return Err(format!("{label}: unexpected state: {}", bad.join(",")));
        }
        old_codes_stay_rejected(store, &p, 1, &reference, label).await
    })
}
