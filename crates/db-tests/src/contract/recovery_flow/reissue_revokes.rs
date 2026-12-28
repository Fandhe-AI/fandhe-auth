//! 復旧コードの再発行・失効と復旧の完了が、始まっている復旧セッションを失効させること（`LIFE-28`・`AUDB-2`・`HOST-11`）。
//!
//! 判定は、復旧の完了が拒否されて旧い passkey が残ることと、セッションとして読めないことで行う。
//! 印を立てる形と行を消す形はどちらも合格にする。期限が切れた復旧セッションの扱いは問わない。
//! 表・口・ケースの名前は仮称で、人の確認待ち。失敗の理由は段の名前と項目名だけ（`SECR-23`〜27）。
//! 合格は組込み先の合格にも行の確定にも数えない（`ACPT-7`）。

mod concurrent;

use super::held::{self, Hold};
use super::start_race::{Prepared, reissued};
use super::{
    COMPLETE_AT, EXPIRES, HeldStartOutcome, NEW_CODES, NOW, OLD_CODES, OLD_CREDENTIALS,
    RecoveryFlowInterleavedStart, RecoveryFlowReadBack, RecoveryFlowSeed, RecoveryObservation,
    RecoverySeedPlan, record, runtime_secret, unknown_code_rejection,
};
use crate::contract::acting_change::InterleavedOperation;
use crate::contract::save_retrying;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, NewRecoveryCode,
    PresentedRecoveryCode, Recorded, RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeRevocation,
    RecoveryCodeStore, RecoveryFlowStore, RecoveryStart, Rejection, SessionId, SessionScope,
    SessionStore, StoreError,
};
use std::future::Future;

const CASE_REVOKES: u8 = 0x46;
const CASE_REJECTED: u8 = 0x47;
const CASE_INTERRUPTED: u8 = 0x48;
const CASE_DURING_START: u8 = 0x49;
const CASE_COMPLETE: u8 = 0x4A;
const CASE_REVOKE: u8 = 0x4B;
const CASE_NO_CODES: u8 = 0x4C;
/// 再発行の時点で切れている期限（試験の値）。
const ALREADY_EXPIRED: i64 = NOW + 5;
const AFTER: i64 = COMPLETE_AT + 1;

/// 再発行の失敗を注入する位置（仮称）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReissueInjectionPoint {
    /// 旧いコードの失効の後。
    AfterRevokeCodes,
    /// 復旧セッションの失効の後。
    AfterRevokeRecoverySessions,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 再発行と開始を途中で止める口（試験専用。仮称）。既定の実装は置かない（HOST-23）。
pub trait RecoveryFlowReissueControl: Send + Sync {
    /// [`Self::start_recovery_held_before_commit`] が開始を途中で止められるかの申告。
    ///
    /// `false` を返せるのは、開始が 1 つの不可分の操作で、間に別の操作が割り込む瞬間が無い保存先だけ。
    /// 申告が `false` なら口は [`HeldOrder::Sequential`](super::HeldOrder::Sequential) を返し、`true` ならそれ以外を返す。
    fn holds_before_commit(&self) -> bool;

    /// 契約の操作と同じ関数を通し、`reissue_recovery_codes` と同じ文の並びで、`at` の位置で失敗させる。成功も拒否も返さない。
    ///
    /// - 別の経路で代えない。操作を 2 つの確定に分ける保存先は、先の確定を済ませた状態で失敗する。
    /// - 1 つの原子的な操作で間に止められない保存先は、その操作の直前か直後（確定の前）で止めてよい。
    fn reissue_recovery_codes_interrupted(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
        at: ReissueInjectionPoint,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `revoke_unused_recovery_codes` を同じ関数・同じ文の並びで通し、`at` の位置で失敗させる。ほかは
    /// [`Self::reissue_recovery_codes_interrupted`] と同じ。
    fn revoke_unused_recovery_codes_interrupted(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
        at: ReissueInjectionPoint,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `start_recovery` を先に始めて、書き込みを終えた後・確定の直前で止め、`operation` を終わるか
    /// 待ちに入るまで進めてから、開始を放す。
    ///
    /// - 止めた開始は `start_recovery` と同じ文の並びを通す。止める仕掛けは `operation` の側に効かせない。
    /// - [`Self::holds_before_commit`] が `false` の保存先は、開始を確定させてから `operation` を流し、
    ///   [`HeldOrder::Sequential`](super::HeldOrder::Sequential) を返す。
    /// - 止めるときは、`operation` を始める時点で開始は未確定で、その読み取りに開始の書き込みが見えず、
    ///   開始の確定を待たない。
    /// - 読み取りが未確定の書き込みを待つ保存先（ロックで直列化する SERIALIZABLE など）は、
    ///   [`reissue_held_revocation_cases`] だけが対象外。申告を `false` にもできない。
    /// - 開始と `operation` の結果は、`Retryable` を含めてそのまま返す。`Retryable` を返す側は何も書かない。
    /// - 止められない・進められないときは外側の `Err`。
    fn start_recovery_held_before_commit<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<HeldStartOutcome, StoreError>> + Send;
}

/// 再発行・失効・完了と復旧セッションの失効のケース表。[0] 失効させる対象と変えない対象、[1] 拒否では何も変えない、
/// [2] 途中の失敗では何も変えない、[3]〜[5] はコードの失効だけの操作、[6]・[7] 止める口を使わない同時の流し
/// （コードの失効・完了）。確定の直前で止めるケースは [`reissue_held_revocation_cases`]。
pub fn reissue_revocation_cases<
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore
        + RecoveryFlowInterleavedStart
        + RecoveryFlowReissueControl,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-28/reissue-revokes-recovery-sessions",
            run: revokes::<S>,
        },
        Case {
            id: "LIFE-28/reissue-rejected-keeps-recovery-sessions",
            run: rejected_keeps::<S>,
        },
        Case {
            id: "LIFE-28/reissue-interrupted-keeps-recovery-sessions",
            run: interrupted_keeps::<S, false>,
        },
        Case {
            id: "LIFE-28/revoke-revokes-recovery-sessions",
            run: revoke_revokes::<S>,
        },
        Case {
            id: "LIFE-28/revoke-without-unused-codes",
            run: revoke_without_codes::<S>,
        },
        Case {
            id: "LIFE-28/revoke-interrupted-keeps-recovery-sessions",
            run: interrupted_keeps::<S, true>,
        },
        Case {
            id: "LIFE-28/revoke-concurrent-starts",
            run: concurrent::concurrent_starts::<S, true>,
        },
        Case {
            id: "AUDB-54/complete-concurrent-starts",
            run: concurrent::concurrent_starts::<S, false>,
        },
    ]
}

/// 開始を確定の直前などで止めて、再発行・失効・完了を挟むケース表（仮称）。[0] 再発行、[1] 完了、[2] コードの失効。
///
/// 読み取りが未確定の書き込みを待つ保存先（ロックで直列化する SERIALIZABLE など）は、この表の対象外。
/// 操作の前に開始の確定を読むので確定の直前で止めると進まず、申告を `false` にもできない。
pub fn reissue_held_revocation_cases<
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore
        + RecoveryFlowInterleavedStart
        + RecoveryFlowReissueControl,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-28/reissue-during-start",
            run: during_start::<S, false>,
        },
        Case {
            id: "AUDB-54/complete-during-other-start",
            run: complete_during_start::<S>,
        },
        Case {
            id: "LIFE-28/revoke-during-start",
            run: during_start::<S, true>,
        },
    ]
}

/// 旧いコード `code` で番号 `n` の復旧セッションを始め、そのセッションを返す。
async fn begin<S: RecoveryFlowStore>(
    store: &S,
    p: &Prepared,
    code: usize,
    n: u8,
    expires_at_ms: i64,
    label: &str,
) -> Result<SessionId, String> {
    let session = p.fx.recovery_session_n(n).ok_or("session")?;
    let start =
        p.fx.start_with(code, &session, expires_at_ms, NOW)
            .ok_or("start")?;
    store
        .start_recovery(start)
        .await
        .map_err(|_| format!("{label}: start failed"))?;
    Ok(session)
}

async fn scope_of<S: SessionStore>(
    store: &S,
    session: &SessionId,
    label: &str,
) -> Result<Option<Option<SessionScope>>, String> {
    let got = store
        .session_authentication(session, AFTER)
        .await
        .map_err(|_| format!("{label}: session read failed"))?;
    Ok(got.map(|a| a.scope()))
}

fn consumed_rejection() -> Result<(), StoreError> {
    Err(StoreError::Rejected(Rejection::AlreadyConsumed))
}

/// `session` がセッションとして読めず、完了が拒否されて何も変わらない。`k` は新しい ID が衝突しないための番号。
async fn assert_revoked<S>(
    store: &S,
    p: &Prepared,
    session: &SessionId,
    k: u8,
    label: &str,
) -> Result<(), String>
where
    S: RecoveryFlowStore + RecoveryFlowReadBack + SessionStore,
{
    if scope_of(store, session, label).await?.is_some() {
        return Err(format!("{label}: recovery session still readable"));
    }
    let before = p.observe(store, label).await?;
    let completion =
        p.fx.completion_n(session, AFTER, k)
            .ok_or("complete input")?;
    if store.complete_recovery(completion).await != consumed_rejection() {
        return Err(format!("{label}: recovery session still completes"));
    }
    if p.observe(store, label).await? != before {
        return Err(format!("{label}: state_changed by rejected complete"));
    }
    Ok(())
}

async fn completes<S: RecoveryFlowStore>(
    store: &S,
    p: &Prepared,
    session: &SessionId,
    label: &str,
) -> Result<(), String> {
    let completion =
        p.fx.completion_n(session, AFTER, 1)
            .ok_or("complete input")?;
    store
        .complete_recovery(completion)
        .await
        .map_err(|_| format!("{label}: recovery session no longer completes"))
}

/// `acting` を操作中のセッションにした再発行。新しい ID は `ids` の並び。
fn reissue_by(
    p: &Prepared,
    acting: SessionId,
    ids: &[Vec<u8>],
) -> Option<Recorded<RecoveryCodeReissue>> {
    let codes = ids
        .iter()
        .enumerate()
        .map(|(n, id)| {
            NewRecoveryCode::new(
                RecoveryCodeId::new(id.clone())?,
                runtime_secret(0x40, n, 0xC0),
            )
        })
        .collect::<Option<Vec<_>>>()?;
    let current = AuthenticatedSession::new(acting, p.fx.principal()?);
    let acting = ActingSessionCondition::new(current, COMPLETE_AT);
    Some(record(RecoveryCodeReissue::new(acting, codes)?))
}

/// 再発行の新しい ID の組（`kind` でほかの組と重ならないようにする）。
fn fresh_ids(p: &Prepared, kind: u8) -> Vec<Vec<u8>> {
    (0..NEW_CODES as u8).map(|n| p.fx.id(kind, n)).collect()
}

/// 通常のセッション 2 つと復旧セッション 3 つ（1 つは期限切れ）を持つ本人と、別の本人の復旧セッション 1 つ。
struct Seeded {
    p: Prepared,
    other: Prepared,
    second: SessionId,
    bystander: SessionId,
    first: SessionId,
    sibling: SessionId,
}

async fn seeded<S>(store: &S, case: u8, label: &str) -> Result<Seeded, String>
where
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack,
{
    let p = Prepared::seed(store, case, 0, 0, label).await?;
    let second = p.fx.recovery_session_n(0x71).ok_or("session")?;
    store
        .seed_recovery_flow(RecoverySeedPlan {
            principal: p.fx.principal().ok_or("principal")?,
            credentials: Vec::new(),
            // 開始に使わないコードを 1 本残し、失効させる対象を持たせる。
            codes: vec![
                PresentedRecoveryCode::new(
                    p.fx.principal().ok_or("principal")?,
                    RecoveryCodeId::new(p.fx.id(3, OLD_CODES as u8)).ok_or("code id")?,
                    runtime_secret(case, 0, 0xB0),
                )
                .ok_or("code")?,
            ],
            other_session: second.clone(),
            other_client: p.fx.id(5, 1),
        })
        .await
        .map_err(|_| format!("{label}: second seed failed"))?;
    // 別の本人の復旧セッション。
    let other = Prepared::seed(store, case, 1, 0, label).await?;
    let bystander = begin(store, &other, 0, 0x60, EXPIRES, label).await?;
    // 切れた復旧セッションがあっても再発行は成立する。
    begin(store, &p, 2, 0x62, ALREADY_EXPIRED, label).await?;
    let first = begin(store, &p, 0, 0x60, EXPIRES, label).await?;
    let sibling = begin(store, &p, 1, 0x61, EXPIRES, label).await?;
    let before = p.observe(store, label).await?;
    if before.active_recovery_sessions != 3
        || before.active_other_sessions != 2
        || before.unused_codes == 0
    {
        return Err(format!("{label}: precondition not met"));
    }

    Ok(Seeded {
        p,
        other,
        second,
        bystander,
        first,
        sibling,
    })
}

/// 失効の後: 期限内の復旧セッションが無く、通常のセッションと旧い passkey が残る。
async fn assert_only_recovery_revoked<S>(store: &S, s: &Seeded, label: &str) -> Result<(), String>
where
    S: RecoveryFlowStore + RecoveryFlowReadBack + SessionStore,
{
    let after = s.p.observe(store, label).await?;
    let mut bad = Vec::new();
    if after.active_recovery_sessions > 1 {
        bad.push("active_recovery_sessions");
    }
    if after.active_other_sessions != 2 {
        bad.push("active_other_sessions");
    }
    if after.valid_credentials != OLD_CREDENTIALS {
        bad.push("valid_credentials");
    }
    for session in [&s.p.acting, &s.second] {
        if scope_of(store, session, label).await? != Some(Some(SessionScope::Standard)) {
            bad.push("standard_session_revoked");
        }
    }
    if !bad.is_empty() {
        return Err(format!("{label}: unexpected state: {}", bad.join(",")));
    }
    assert_revoked(store, &s.p, &s.first, 1, label).await?;
    assert_revoked(store, &s.p, &s.sibling, 2, label).await
}

fn revocation(p: &Prepared) -> Option<Recorded<RecoveryCodeRevocation>> {
    Some(Recorded::new(
        RecoveryCodeRevocation::new(p.fx.principal()?, COMPLETE_AT),
        ChangeKind::Revocation,
    ))
}

/// `Retryable` だけを上限つきで呼び直す失効。
async fn revoked_codes<S: RecoveryCodeStore>(store: &S, p: &Prepared) -> Result<(), StoreError> {
    save_retrying(|| {
        let revocation = revocation(p);
        async move {
            match revocation {
                Some(r) => store.revoke_unused_recovery_codes(r).await,
                None => Err(StoreError::Unknown),
            }
        }
    })
    .await
}

/// `REVOKE` が真ならコードの失効だけの操作、偽なら再発行。
async fn revoking<const REVOKE: bool, S: RecoveryCodeStore>(
    store: &S,
    p: &Prepared,
) -> Result<(), StoreError> {
    if REVOKE {
        revoked_codes(store, p).await
    } else {
        reissued(store, p).await
    }
}

fn revoke_revokes<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore,
{
    Box::pin(async move {
        let label = "revoke revokes";
        let s = seeded(store, CASE_REVOKE, label).await?;
        revoked_codes(store, &s.p)
            .await
            .map_err(|_| format!("{label}: revoke failed"))?;
        assert_only_recovery_revoked(store, &s, label).await?;
        if s.p.observe(store, label).await?.unused_codes != 0 {
            return Err(format!("{label}: unused_codes"));
        }
        completes(store, &s.other, &s.bystander, "other principal").await
    })
}

/// 最後の 1 本まで開始に使った後の失効。2 回目は対象が無いので何も変えない。
fn revoke_without_codes<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore,
{
    Box::pin(async move {
        let label = "revoke without unused codes";
        let p = Prepared::seed(store, CASE_NO_CODES, 0, 0, label).await?;
        let mut sessions = Vec::new();
        for code in 0..OLD_CODES {
            let n = 0x60 + code as u8;
            sessions.push(begin(store, &p, code, n, EXPIRES, label).await?);
        }
        let before = p.observe(store, label).await?;
        if before.unused_codes != 0 || before.active_recovery_sessions != OLD_CODES {
            return Err(format!("{label}: precondition not met"));
        }
        revoked_codes(store, &p)
            .await
            .map_err(|_| format!("{label}: revoke failed"))?;
        let after = p.observe(store, label).await?;
        if after.active_recovery_sessions != 0 {
            return Err(format!("{label}: recovery sessions remain"));
        }
        if after.records <= before.records {
            return Err(format!("{label}: not recorded"));
        }
        for (k, session) in (1..).zip(&sessions) {
            assert_revoked(store, &p, session, k, label).await?;
        }
        let settled = p.observe(store, label).await?;
        revoked_codes(store, &p)
            .await
            .map_err(|_| format!("{label}: second revoke failed"))?;
        if p.observe(store, label).await? != settled {
            return Err(format!("{label}: state_changed with nothing to revoke"));
        }
        Ok(())
    })
}

fn revokes<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore,
{
    Box::pin(async move {
        let label = "reissue revokes";
        let s = seeded(store, CASE_REVOKES, label).await?;
        reissued(store, &s.p)
            .await
            .map_err(|_| format!("{label}: reissue failed"))?;
        assert_only_recovery_revoked(store, &s, label).await?;
        let Seeded {
            p,
            other,
            bystander,
            ..
        } = s;

        // 2 回目: 同じ操作中のセッションが使え、新しいコードから始まった復旧セッションも失効する。
        let new_code = p.fx.recovery_session_n(0x63).ok_or("session")?;
        let start = p.new_start_in(&new_code).ok_or("start")?;
        store
            .start_recovery(start)
            .await
            .map_err(|_| format!("{label}: new code not accepted"))?;
        let again = reissue_by(&p, p.acting.clone(), &fresh_ids(&p, 0x21)).ok_or("reissue")?;
        store
            .reissue_recovery_codes(again)
            .await
            .map_err(|_| format!("{label}: second reissue failed"))?;
        assert_revoked(store, &p, &new_code, 3, label).await?;

        completes(store, &other, &bystander, "other principal").await
    })
}

fn rejected_keeps<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore,
{
    Box::pin(async move {
        let label = "rejected reissue";
        let p = Prepared::seed(store, CASE_REJECTED, 0, 0, label).await?;
        let session = begin(store, &p, 0, 0x60, EXPIRES, label).await?;
        let before = p.observe(store, label).await?;
        let unknown = p.fx.recovery_session_n(0x72).ok_or("session")?;
        // 使用済みの旧いコードの ID を混ぜた組は、識別部の衝突になる。
        let mut collided = fresh_ids(&p, 0x22);
        collided.push(p.fx.id(3, 0));
        let attempts = [
            (
                "unknown acting session",
                reissue_by(&p, unknown, &fresh_ids(&p, 0x20)),
            ),
            (
                "recovery acting session",
                reissue_by(&p, session.clone(), &fresh_ids(&p, 0x21)),
            ),
            (
                "identifier collision",
                reissue_by(&p, p.acting.clone(), &collided),
            ),
        ];
        for (name, reissue) in attempts {
            let got = store
                .reissue_recovery_codes(reissue.ok_or("reissue")?)
                .await;
            if !matches!(got, Err(StoreError::Rejected(_))) {
                return Err(format!("{label}: {name}: not rejected"));
            }
            if p.observe(store, label).await? != before {
                return Err(format!("{label}: {name}: state_changed"));
            }
            if scope_of(store, &session, label).await?
                != Some(Some(SessionScope::RecoveryPasskeyRegistration))
            {
                return Err(format!("{label}: {name}: recovery session revoked"));
            }
        }
        completes(store, &p, &session, label).await
    })
}

fn interrupted_keeps<S, const REVOKE: bool>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryFlowReissueControl
        + SessionStore,
{
    Box::pin(async move {
        for (at, sub) in [
            (ReissueInjectionPoint::AfterRevokeCodes, 0),
            (ReissueInjectionPoint::AfterRevokeRecoverySessions, 1),
            (ReissueInjectionPoint::BeforeCommit, 2),
        ] {
            let name = if REVOKE { "revoke" } else { "reissue" };
            let label = format!("interrupted {name} {at:?}");
            let sub = if REVOKE { sub + 8 } else { sub };
            let p = Prepared::seed(store, CASE_INTERRUPTED, sub, 0, &label).await?;
            let first = begin(store, &p, 0, 0x60, EXPIRES, &label).await?;
            begin(store, &p, 1, 0x61, EXPIRES, &label).await?;
            let before = p.observe(store, &label).await?;
            let got = if REVOKE {
                let revocation = revocation(&p).ok_or("revocation")?;
                store
                    .revoke_unused_recovery_codes_interrupted(revocation, at)
                    .await
            } else {
                let reissue = p.reissue().ok_or("reissue")?;
                store.reissue_recovery_codes_interrupted(reissue, at).await
            };
            if got.is_ok() || matches!(got, Err(StoreError::Rejected(_))) {
                return Err(format!("{label}: injection not effective"));
            }
            if p.observe(store, &label).await? != before {
                return Err(format!("{label}: not rolled back: state_changed"));
            }
            completes(store, &p, &first, &label).await?;
        }
        Ok(())
    })
}

/// 完了後の観測のうち、復旧セッションと旧い passkey の項目。
fn leftovers(after: &RecoveryObservation, credentials: usize, unused: usize) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if after.active_recovery_sessions != 0 {
        bad.push("active_recovery_sessions");
    }
    if after.valid_credentials != credentials {
        bad.push("valid_credentials");
    }
    if after.unused_codes != unused {
        bad.push("unused_codes");
    }
    bad
}

fn during_start<S, const REVOKE: bool>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore
        + RecoveryFlowInterleavedStart
        + RecoveryFlowReissueControl,
{
    Box::pin(async move {
        // 2 つの操作で識別部が重ならないようにする。
        let shift = if REVOKE { 0x40 } else { 0 };
        held::control_early(store, CASE_DURING_START, 0x10 + shift).await?;
        held::control_late(store, CASE_DURING_START, 0x20 + shift).await?;
        for (hold, sub) in [(Hold::BeforeConsume, 0), (Hold::BeforeCommit, 1)] {
            let name = if REVOKE { "revoke" } else { "reissue" };
            let label = format!("{name} during start {hold:?}");
            let sub = sub + shift;
            let p = Prepared::seed(store, CASE_DURING_START, sub, 0, &label).await?;
            let reference = unknown_code_rejection(store, &p.fx, &label).await?;
            let session = p.fx.recovery_session_n(0x60).ok_or("session")?;
            let start = p.old_start_in(0, &session).ok_or("start")?;
            let operation: InterleavedOperation<'_> = if REVOKE {
                let revocation = revocation(&p).ok_or("revocation")?;
                Box::pin(async move { store.revoke_unused_recovery_codes(revocation).await })
            } else {
                let reissue = p.reissue().ok_or("reissue")?;
                Box::pin(async move { store.reissue_recovery_codes(reissue).await })
            };
            let got = run_held(store, &p, hold, start, operation, &label).await?;
            let mut operated = got.operation;
            if operated == Err(StoreError::Retryable) {
                operated = revoking::<REVOKE, S>(store, &p).await;
            }
            operated.map_err(|_| format!("{label}: {name} failed"))?;
            held::check_start_result(hold, &got, &reference)
                .map_err(|e| format!("{label}: {e}"))?;
            assert_revoked(store, &p, &session, 1, &label).await?;
            let unused = if REVOKE { 0 } else { NEW_CODES };
            let bad = leftovers(&p.observe(store, &label).await?, OLD_CREDENTIALS, unused);
            if !bad.is_empty() {
                return Err(format!("{label}: unexpected state: {}", bad.join(",")));
            }
        }
        Ok(())
    })
}

/// 指定の位置で開始を止める口を呼ぶ。
async fn run_held<'a, S>(
    store: &'a S,
    p: &Prepared,
    hold: Hold,
    start: Recorded<RecoveryStart>,
    operation: InterleavedOperation<'a>,
    label: &str,
) -> Result<HeldStartOutcome, String>
where
    S: RecoveryFlowReadBack + RecoveryFlowInterleavedStart + RecoveryFlowReissueControl,
{
    let principal = p.fx.principal().ok_or("principal")?;
    let got = match hold {
        Hold::BeforeConsume => held::held_early(store, principal, start, operation).await,
        Hold::BeforeCommit => held::held_late(store, principal, start, operation).await,
    };
    got.map_err(|e| format!("{label}: {e}"))
}

fn complete_during_start<S>(store: &S) -> CaseFuture<'_>
where
    S: RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryCodeStore
        + SessionStore
        + RecoveryFlowInterleavedStart
        + RecoveryFlowReissueControl,
{
    Box::pin(async move {
        held::control_early(store, CASE_COMPLETE, 0x10).await?;
        held::control_late(store, CASE_COMPLETE, 0x20).await?;
        for (hold, sub) in [(Hold::BeforeConsume, 0), (Hold::BeforeCommit, 1)] {
            let label = format!("complete during start {hold:?}");
            let p = Prepared::seed(store, CASE_COMPLETE, sub, 0, &label).await?;
            let reference = unknown_code_rejection(store, &p.fx, &label).await?;
            let completing = begin(store, &p, 0, 0x60, EXPIRES, &label).await?;
            let late = p.fx.recovery_session_n(0x61).ok_or("session")?;
            let start = p.old_start_in(1, &late).ok_or("start")?;
            let completion =
                p.fx.completion_n(&completing, AFTER, 1)
                    .ok_or("complete input")?;
            let operation: InterleavedOperation<'_> =
                Box::pin(async move { store.complete_recovery(completion).await });
            let got = run_held(store, &p, hold, start, operation, &label).await?;
            let mut operated = got.operation;
            if operated == Err(StoreError::Retryable) {
                operated = save_retrying(|| {
                    let completion = p.fx.completion_n(&completing, AFTER, 1);
                    async move {
                        match completion {
                            Some(c) => store.complete_recovery(c).await,
                            None => Err(StoreError::Unknown),
                        }
                    }
                })
                .await;
            }
            operated.map_err(|_| format!("{label}: complete failed"))?;
            held::check_start_result(hold, &got, &reference)
                .map_err(|e| format!("{label}: {e}"))?;
            assert_revoked(store, &p, &late, 2, &label).await?;
            let mut bad = leftovers(&p.observe(store, &label).await?, 1, NEW_CODES);
            for code in [1, 2] {
                let old = p.old_start(code, 0x62 + code as u8).ok_or("start")?;
                if store.start_recovery(old).await.is_ok() {
                    bad.push("old_code_accepted_after_complete");
                }
            }
            if !bad.is_empty() {
                return Err(format!("{label}: unexpected state: {}", bad.join(",")));
            }
        }
        Ok(())
    })
}
