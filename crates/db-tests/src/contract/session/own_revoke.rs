//! 本人が識別子で指す個別失効の契約テストの本体（TASK-231 5/8。SESS-29・LIFE-29）。
//!
//! 保存した行を識別子で失効できること、識別子の重複の拒否、一様の拒否、操作中のセッションの条件と、互いを指す 2 件の
//! 同時の失効で 1 件だけが成立することを、戻り値と `authenticate_session` の結果で確かめる。
//! 通知・記録・系列の件数は `own_session_revocation_effect_cases` が持つ。挟むケースで負けた側は、
//! 対象宛ての通知と失効の時刻の記録が増えないことも読み返す。
//! 同時の失効の負けた側は、拒否（`Rejected`）か、何も反映しない `Retryable` を許す（暫定）。`Unknown` と、成立が 0 件
//! （両方 `Retryable` を含む）は不合格にする（AUDB-28・AUDB-6）。
//! 同時の失効は同じタスクの中で順に進める形で、複数接続・複数プロセスの並行（`AUDB-15`）の代わりではない。実 DB では
//! 確認と失効を分けた実装を必ず検知するとは言えない。
//! 確認の後に操作中のセッションの失効・値の入れ替えを挟むケースは、口（[`OwnRevocationInterleavedChange`]）で
//! 確認と失効を分けた実装を落とす（`AUDB-2`）。残る限界: 口を正しい位置に挟まない実装（契約の操作を呼ばずに拒否を
//! 返す形を含む）は検知しない。`SessionId` が入れ替えで変わらない実装の分割は、値の入れ替えのケースでは検知しない
//! （失効のケースが見る）。複数接続・複数プロセスの並行（`AUDB-15`）の代わりではなく、実装の試験が持つ。
//! 個別失効（`RevocationStore::revoke_own_session_with_notice`）が未対応の実装は不合格になる（任意の操作のほかの表と同じ扱い）。
//! 失敗の理由は段の名前だけで、提示値・識別子・セッション ID・本人を出さない（SECR-23〜27）。
//! 名前は仮称で人の確認待ち。合格は組込み先の合格にも `SESS-29` の確定にも数えない（ACPT-7）。

use super::authenticate::presented;
use super::{
    SessionNoticeTargetSeed, SessionRecoveryScopeSeed, SessionRevocationEffects,
    SessionRevocationReadBack, SessionValueHashSource, assign_standard_scope, seed_recovery_scope,
};
use crate::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use crate::contract::acting_idle::{IdleScene, acting_in_scene, idle_scenes};
use crate::contract::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, OwnSessionRevocation, OwnSessionRevoked, PresentedSession,
    PrincipalId, PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore, SessionHandle,
    SessionId, SessionLineageId, SessionRecord, SessionRenewal, SessionRevocation, SessionStore,
    StoreError,
};
use std::future::Future;
use std::time::Duration;

// 時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = 1_000;
const AT: i64 = 6_000;
/// 期限切れにする操作中の行の絶対期限。失効の時刻をここに置く。
const SHORT_EXPIRES: i64 = AT;
const EXPIRES: i64 = 3_600_000;
/// 互いを指す失効を繰り返す回数（試験の値で、要件の値ではない）。
const MUTUAL_TRIALS: u8 = 20;
const TAG: u8 = 0xEA;
/// 失効させられる側の無操作の期限の長さ。操作する時刻の前に切れる。
const TARGET_IDLE: Duration = Duration::from_secs(60);
const IDLE_OWN: u8 = 0x2D;
const IDLE_OTHERS: u8 = 0x2E;
const VALIDITY_OTHERS: u8 = 0x30;
/// 条件のケースの操作の時刻の起点。記録の件数は時刻で数えるので、同じ保存先を使うほかのケースの時刻と重ねない。
const VALIDITY_AT: i64 = 777_000;
const REFUSED_IDLE: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);
const P: u8 = 1;
const Q: u8 = 2;

/// 個別失効の途中に別の契約の操作を挟む口（試験専用。仮称・人の確認待ち）。実装の義務は
/// [`crate::contract::acting_change`]。既定の実装は置かない（HOST-23）。
pub trait OwnRevocationInterleavedChange: Send + Sync {
    /// `revoke_own_session_with_notice` を呼び、条件の確認の後・書き込みの前に `change` を進める。
    fn revoke_own_session_with_interleaved_change<'a>(
        &'a self,
        revocation: Recorded<OwnSessionRevocation>,
        change: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<OwnSessionRevoked>, StoreError>> + Send;
}

/// 個別失効の契約のケース表（SESS-29）。
/// [0] 指した 1 件だけが失効し、操作中を指したかを返す、[1] 識別子の重複の保存を拒否する、
/// [2] 値の回転で作る行も識別子を保存し重複を拒否する、[3] 他の本人・未知・失効済みは同じ拒否、
/// [4] 操作中のセッションが条件を満たさなければ同じ拒否、[5] 値の入れ替えの前の操作中では取り違えない、
/// [6] 互いを指す 2 件を同時に出すと、ちょうど 1 件だけが成立する、
/// [7] 確認の後の操作中の失効を挟んでも失効させない、
/// [8] 確認の後の操作中の値の入れ替えを挟んでも取り違えない（`AUDB-2`）、
/// [9] 1 件の失効は、操作中の無操作の期限が切れていれば拒否し、対象の期限切れは問わない（`SESS-19`）、
/// [10] 他の端末の失効（`revoke_principal_sessions_with_notice`）も同じ、
/// [11] 他の端末の失効は、残す行の絶対期限が切れているか通常のスコープでなければ全体を拒否する（`SESS-28`）。
pub fn own_session_revocation_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + OwnRevocationInterleavedChange
        + SessionRevocationReadBack
        + SessionNoticeTargetSeed,
{
    vec![
        Case {
            id: "SESS-29/revokes-only-the-pointed-session",
            run: revokes_pointed::<S>,
        },
        Case {
            id: "SESS-29/duplicate-handle-is-not-stored",
            run: duplicate_handle::<S>,
        },
        Case {
            id: "SESS-29/rotation-stores-the-handle",
            run: rotation_handle::<S>,
        },
        Case {
            id: "SESS-29/refusals-are-uniform",
            run: uniform_refusal::<S>,
        },
        Case {
            id: "SESS-29/current-session-must-hold",
            run: current_must_hold::<S>,
        },
        Case {
            id: "SESS-29/replaced-current-value",
            run: replaced_current::<S>,
        },
        Case {
            id: "SESS-29/mutual-revocation-ends-only-one",
            run: mutual_revocation::<S>,
        },
        Case {
            id: "SESS-29/interleaved-current-revocation",
            run: interleaved_current_revocation::<S>,
        },
        Case {
            id: "SESS-29/interleaved-current-renewal",
            run: interleaved_current_renewal::<S>,
        },
        Case {
            id: "SESS-19/revoke-own-acting-idle",
            run: acting_idle_own::<S>,
        },
        Case {
            id: "SESS-19/revoke-others-acting-idle",
            run: acting_idle_others::<S>,
        },
        Case {
            id: "SESS-28/revoke-others-acting-validity",
            run: acting_validity_others::<S>,
        },
    ]
}

/// 作った行。
struct Login {
    value: PresentedSession,
    /// 認証で得たセッション ID。
    id: SessionId,
}

fn principal(case: u8, who: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, who]).ok_or_else(|| "principal".to_owned())
}

fn handle(case: u8, n: u8) -> Result<SessionHandle, String> {
    // 本体が作る形（22 文字の正準な base64url）に合わせる。
    let text = format!("{:0>21}A", format!("own-{TAG}-{case}-{n}"));
    SessionHandle::new(text).ok_or_else(|| "handle".to_owned())
}

fn value(case: u8, n: u8) -> Result<PresentedSession, String> {
    presented(TAG, usize::from(case), n).ok_or_else(|| "presented".to_owned())
}

/// 識別子 `n` を持つログイン直後の行の記録。
fn record<S: SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    n: u8,
    handle_n: u8,
    value: &PresentedSession,
    expires_at_ms: i64,
) -> Result<SessionRecord, String> {
    Ok(SessionRecord::at_login(
        SessionLineageId::new(vec![TAG, case, n]).ok_or("lineage")?,
        principal(case, who)?,
        store.session_value_hash(value),
        CREATED,
        expires_at_ms,
        crate::contract::SEED_IDLE_TIMEOUT,
        CREATED,
    )
    .map_err(|_| "record".to_owned())?
    .with_handle(handle(case, handle_n)?))
}

async fn id_of<S: SessionStore>(store: &S, value: &PresentedSession) -> Result<SessionId, String> {
    match store.authenticate_session(value, CREATED).await {
        Ok(Some(a)) => Ok(a.session().clone()),
        _ => Err("authenticate not ok".to_owned()),
    }
}

/// スコープを保存しない行を作る。
async fn insert<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    n: u8,
    expires_at_ms: i64,
) -> Result<Login, String> {
    let value = value(case, n)?;
    let record = record(store, case, who, n, n, &value, expires_at_ms)?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "insert not ok".to_owned())?;
    let id = id_of(store, &value).await?;
    Ok(Login { value, id })
}

/// 通常のスコープの行を作る。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    n: u8,
) -> Result<Login, String> {
    let login = insert(store, case, who, n, EXPIRES).await?;
    assign_standard_scope(store, &login.value, CREATED).await?;
    Ok(login)
}

async fn revoke<S: RevocationStore>(
    store: &S,
    case: u8,
    who: u8,
    handle_n: u8,
    current: &SessionId,
) -> Result<Result<OwnSessionRevoked, StoreError>, String> {
    let target = OwnSessionRevocation::new(
        principal(case, who)?,
        handle(case, handle_n)?,
        current.clone(),
        AT,
    );
    Ok(store
        .revoke_own_session_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await)
}

/// `now_ms == AT` で認証が通るかを `want` と比べる。`Err` は不合格（AUDB-28）。
async fn expect_live<S: SessionStore>(
    store: &S,
    login: &Login,
    want: bool,
    stage: &str,
) -> Result<(), String> {
    match store.authenticate_session(&login.value, AT).await {
        Ok(found) if found.is_some() == want => Ok(()),
        Ok(_) => Err(format!("{stage}: unexpected validity")),
        Err(_) => Err(format!("{stage}: indeterminate")),
    }
}

fn expect_refused(
    got: Result<OwnSessionRevoked, StoreError>,
    stage: &str,
) -> Result<StoreError, String> {
    match got {
        Err(e @ StoreError::Rejected(_)) => Ok(e),
        Ok(_) => Err(format!("{stage}: revoked")),
        Err(_) => Err(format!("{stage}: indeterminate")),
    }
}

fn revokes_pointed<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        let current = login(store, 0, P, 1).await?;
        let target = login(store, 0, P, 2).await?;
        let other = login(store, 0, Q, 3).await?;
        let got = revoke(store, 0, P, 2, &current.id).await?;
        if got != Ok(OwnSessionRevoked::Other) {
            return Err("other: not revoked as other".to_owned());
        }
        expect_live(store, &target, false, "target").await?;
        expect_live(store, &current, true, "current stays").await?;
        expect_live(store, &other, true, "other principal stays").await?;
        let got = revoke(store, 0, P, 1, &current.id).await?;
        if got != Ok(OwnSessionRevoked::Current) {
            return Err("current: not revoked as current".to_owned());
        }
        expect_live(store, &current, false, "current").await?;
        expect_live(store, &other, true, "other principal stays after").await
    })
}

fn duplicate_handle<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        let first = login(store, 1, P, 1).await?;
        // 別の行に 1 と同じ識別子を付ける（本人が違っても重複）。
        let value = value(1, 2)?;
        let record = record(store, 1, Q, 2, 1, &value, EXPIRES)?;
        let got = store
            .insert_session(Recorded::new(record, ChangeKind::Issuance))
            .await;
        if got != Err(StoreError::Rejected(Rejection::AlreadyRegistered)) {
            return Err("duplicate: not rejected".to_owned());
        }
        match store.authenticate_session(&value, AT).await {
            Ok(None) => expect_live(store, &first, true, "first stays").await,
            _ => Err("duplicate: stored".to_owned()),
        }
    })
}

fn rotation(record: SessionRecord) -> Recorded<SessionRecord> {
    Recorded::new(record, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

fn rotation_handle<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        let presented_row = login(store, 2, P, 1).await?;
        let holder = login(store, 2, P, 2).await?;
        let next = value(2, 3)?;
        let duplicate = record(store, 2, P, 3, 2, &next, EXPIRES)?;
        let got = store
            .rotate_session_with_notice(&presented_row.value, rotation(duplicate))
            .await;
        if got != Err(StoreError::Rejected(Rejection::AlreadyRegistered)) {
            return Err("duplicate: not rejected".to_owned());
        }
        expect_live(store, &presented_row, true, "old stays after rejection").await?;
        let fresh = record(store, 2, P, 3, 3, &next, EXPIRES)?;
        store
            .rotate_session_with_notice(&presented_row.value, rotation(fresh))
            .await
            .map_err(|_| "rotate not ok".to_owned())?;
        let id = id_of(store, &next).await?;
        let rotated = Login { value: next, id };
        let got = revoke(store, 2, P, 3, &holder.id).await?;
        if got != Ok(OwnSessionRevoked::Other) {
            return Err("rotated: not revoked".to_owned());
        }
        expect_live(store, &rotated, false, "rotated").await
    })
}

fn uniform_refusal<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        let current = login(store, 3, P, 1).await?;
        let revoked = login(store, 3, P, 2).await?;
        let other = login(store, 3, Q, 3).await?;
        let revocation = SessionRevocation::new(revoked.id.clone(), CREATED);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "revoke not ok".to_owned())?;
        let unknown = expect_refused(revoke(store, 3, P, 9, &current.id).await?, "unknown")?;
        for (handle_n, stage) in [(3, "other principal"), (2, "already revoked")] {
            let got = expect_refused(revoke(store, 3, P, handle_n, &current.id).await?, stage)?;
            if got != unknown {
                return Err(format!("{stage}: differs from unknown"));
            }
        }
        expect_live(store, &other, true, "other principal stays").await?;
        expect_live(store, &current, true, "current stays").await
    })
}

fn current_must_hold<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource + SessionRecoveryScopeSeed,
{
    Box::pin(async move {
        let good = login(store, 4, P, 1).await?;
        let target = login(store, 4, P, 2).await?;
        let other = login(store, 4, Q, 3).await?;
        let revoked = login(store, 4, P, 4).await?;
        let revocation = SessionRevocation::new(revoked.id.clone(), CREATED);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "revoke not ok".to_owned())?;
        let expired = insert(store, 4, P, 5, SHORT_EXPIRES).await?;
        assign_standard_scope(store, &expired.value, CREATED).await?;
        let recovery = insert(store, 4, P, 6, EXPIRES).await?;
        seed_recovery_scope(store, &recovery.id, CREATED).await?;
        let unassigned = insert(store, 4, P, 7, EXPIRES).await?;

        let unknown = expect_refused(revoke(store, 4, P, 9, &good.id).await?, "unknown")?;
        for (current, stage) in [
            (&revoked, "current revoked"),
            (&expired, "current expired"),
            (&other, "current of other principal"),
            (&recovery, "current of recovery scope"),
            (&unassigned, "current without scope"),
        ] {
            let got = expect_refused(revoke(store, 4, P, 2, &current.id).await?, stage)?;
            if got != unknown {
                return Err(format!("{stage}: differs from unknown"));
            }
            expect_live(store, &target, true, stage).await?;
        }
        // 陽性対照: 同じ対象は、条件を満たす操作中からは失効する。
        if revoke(store, 4, P, 2, &good.id).await? != Ok(OwnSessionRevoked::Other) {
            return Err("control: not revoked".to_owned());
        }
        expect_live(store, &target, false, "control").await
    })
}

/// 値の入れ替えの前に得た `current` で操作中の行を指しても、「操作中でない」にしない（`LGUI-22`）。
///
/// `SessionId` が値につながる実装は拒否し、入れ替えをまたいで `SessionId` が変わらない実装は「操作中」を返す。
fn replaced_current<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        let before = login(store, 5, P, 1).await?;
        let next = value(5, 2)?;
        let renewal = SessionRenewal::new(store.session_value_hash(&next), CREATED + 1);
        store
            .renew_session_value(
                &before.value,
                Recorded::new(renewal, ChangeKind::Reauthentication),
            )
            .await
            .map_err(|_| "renew not ok".to_owned())?;
        let id = id_of(store, &next).await?;
        let after = Login { value: next, id };
        let got = revoke(store, 5, P, 1, &before.id).await?;
        // `SessionId` が変わらない実装だけが成功でき、そのときは「操作中」でなければならない。
        if got == Ok(OwnSessionRevoked::Current) {
            return expect_live(store, &after, false, "stable id").await;
        }
        expect_refused(got, "replaced id")?;
        expect_live(store, &after, true, "replaced id").await
    })
}

/// 確認と失効を別の操作にした実装は、両方が成立する（`AUDB-2`）。
///
/// 競合で再試行が尽きた実装は負けた側に `Retryable` を返せる（`StoreError` の扱い。AUDB-30）。そのときも負けた側の対象が
/// 残ること（未反映）と、勝った側の対象だけが失効した最終状態を確かめる。
fn mutual_revocation<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        for trial in 0..MUTUAL_TRIALS {
            let (n_a, n_b) = (trial * 2 + 1, trial * 2 + 2);
            let a = login(store, 6, P, n_a).await?;
            let b = login(store, 6, P, n_b).await?;
            let got = join_all(vec![
                Box::pin(revoke(store, 6, P, n_b, &a.id)),
                Box::pin(revoke(store, 6, P, n_a, &b.id)),
            ])
            .await;
            let mut outcomes = Vec::new();
            for outcome in got {
                outcomes.push(outcome?);
            }
            let other = Ok(OwnSessionRevoked::Other);
            let (a_won, stage) = match outcomes.as_slice() {
                [x, Err(StoreError::Rejected(_) | StoreError::Retryable)] if *x == other => {
                    (true, "first won")
                }
                [Err(StoreError::Rejected(_) | StoreError::Retryable), y] if *y == other => {
                    (false, "second won")
                }
                _ => return Err(format!("mutual {trial}: not exactly one")),
            };
            let stage = format!("mutual {trial}: {stage}");
            expect_live(store, &a, a_won, &stage).await?;
            expect_live(store, &b, !a_won, &stage).await?;
        }
        Ok(())
    })
}

/// `current` を操作中として識別子 `handle_n` の失効に `change` を挟む。注入が効かなければ不合格。
async fn revoke_interleaved<S: OwnRevocationInterleavedChange>(
    store: &S,
    case: u8,
    handle_n: u8,
    current: &SessionId,
    change: InterleavedOperation<'_>,
) -> Result<Result<OwnSessionRevoked, StoreError>, String> {
    let target = OwnSessionRevocation::new(
        principal(case, P)?,
        handle(case, handle_n)?,
        current.clone(),
        AT,
    );
    let got = store
        .revoke_own_session_with_interleaved_change(
            Recorded::new(target, ChangeKind::Revocation),
            change,
        )
        .await
        .map_err(|_| "setup: interleave failed".to_owned())?;
    if !got.change_committed_first {
        return Err("injection not effective".to_owned());
    }
    Ok(got.outcome)
}

/// 競合で負けた側の結果: 未知の対象と同じ拒否か、何も反映しない `Retryable`。
fn expect_lost(
    got: Result<OwnSessionRevoked, StoreError>,
    unknown: &StoreError,
    stage: &str,
) -> Result<(), String> {
    match got {
        Err(StoreError::Retryable) => Ok(()),
        other => {
            if expect_refused(other, stage)? == *unknown {
                Ok(())
            } else {
                Err(format!("{stage}: differs from unknown"))
            }
        }
    }
}

/// `target` 宛ての通知と、失効の時刻の記録の件数。
async fn effects<S: SessionRevocationReadBack>(
    store: &S,
    target: &SessionId,
) -> Result<SessionRevocationEffects, String> {
    store
        .revocation_effects(std::slice::from_ref(target), AT)
        .await
        .map_err(|_| "read back failed".to_owned())
}

/// 失効させなかった結果（拒否と `Retryable`）が、記録・通知を増やしていないこと。
async fn expect_nothing_written<S: SessionRevocationReadBack>(
    store: &S,
    target: &SessionId,
    got: &Result<OwnSessionRevoked, StoreError>,
    before: &SessionRevocationEffects,
    stage: &str,
) -> Result<(), String> {
    if got.is_err() && effects(store, target).await? != *before {
        return Err(format!("{stage}: refusal wrote records or notices"));
    }
    Ok(())
}

/// 確認と失効を分けた実装は、確認の後に確定した操作中の失効を見落とす（`AUDB-2`）。
fn interleaved_current_revocation<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + OwnRevocationInterleavedChange
        + SessionRevocationReadBack
        + SessionNoticeTargetSeed,
{
    Box::pin(async move {
        let current = login(store, 7, P, 1).await?;
        let target = login(store, 7, P, 2).await?;
        let control = login(store, 7, P, 3).await?;
        store
            .seed_notice_target(&target.id)
            .await
            .map_err(|_| "setup: notice target not ok".to_owned())?;
        let unknown = expect_refused(revoke(store, 7, P, 9, &control.id).await?, "unknown")?;
        let revocation = SessionRevocation::new(current.id.clone(), CREATED);
        let change: InterleavedOperation<'_> = Box::pin(async move {
            store
                .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                .await
        });
        // 挟む操作は失効の時刻の記録も、対象宛ての通知も書かない。
        let before = effects(store, &target.id).await?;
        let got = revoke_interleaved(store, 7, 2, &current.id, change).await?;
        expect_nothing_written(store, &target.id, &got, &before, "interleaved refusal").await?;
        let stage = "interleaved revocation";
        expect_live(store, &target, true, stage).await?;
        expect_lost(got, &unknown, stage)?;
        expect_live(store, &current, false, "revoked current").await?;
        if revoke(store, 7, P, 2, &control.id).await? != Ok(OwnSessionRevoked::Other) {
            return Err("control: not revoked".to_owned());
        }
        expect_live(store, &target, false, "control").await
    })
}

/// 確認の後に操作中の値の入れ替えが確定しても、行を指さなくなった `SessionId` では失効させない。
/// 入れ替えをまたいで同じ行を指し続ける実装だけは成功を許す。
fn interleaved_current_renewal<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + OwnRevocationInterleavedChange
        + SessionRevocationReadBack
        + SessionNoticeTargetSeed,
{
    Box::pin(async move {
        let current = login(store, 8, P, 1).await?;
        let target = login(store, 8, P, 2).await?;
        let control = login(store, 8, P, 3).await?;
        store
            .seed_notice_target(&target.id)
            .await
            .map_err(|_| "setup: notice target not ok".to_owned())?;
        let unknown = expect_refused(revoke(store, 8, P, 9, &control.id).await?, "unknown")?;
        let next = value(8, 4)?;
        let renewal = SessionRenewal::new(store.session_value_hash(&next), CREATED + 1);
        let old = &current.value;
        let change: InterleavedOperation<'_> = Box::pin(async move {
            store
                .renew_session_value(old, Recorded::new(renewal, ChangeKind::Reauthentication))
                .await
        });
        // 挟む操作は失効の時刻の記録も、対象宛ての通知も書かない。
        let before = effects(store, &target.id).await?;
        let got = revoke_interleaved(store, 8, 2, &current.id, change).await?;
        expect_nothing_written(store, &target.id, &got, &before, "interleaved refusal").await?;
        expect_live(store, &current, false, "renewed value").await?;
        if got == Ok(OwnSessionRevoked::Other) {
            let revocation = SessionRevocation::new(current.id.clone(), CREATED + 1);
            store
                .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                .await
                .map_err(|_| "stable id: revoke not ok".to_owned())?;
            expect_live(store, &target, false, "stable id target").await?;
            return match store.authenticate_session(&next, AT).await {
                Ok(None) => Ok(()),
                _ => Err("interleaved replaced id: revoked".to_owned()),
            };
        }
        let stage = "interleaved renewal";
        expect_live(store, &target, true, stage).await?;
        expect_lost(got, &unknown, stage)?;
        let id = id_of(store, &next).await?;
        if revoke(store, 8, P, 2, &id).await? != Ok(OwnSessionRevoked::Other) {
            return Err("control: not revoked".to_owned());
        }
        expect_live(store, &target, false, "control").await
    })
}

/// 無操作の期限の場面の行。
struct IdleRows {
    acting: AuthenticatedSession,
    target: Login,
    /// 別の本人の行。`CREATED` の時点で読む。
    bystander: Login,
}

/// 操作中の行を `scene` の形で、対象を 1 分で切れる形で置く。
async fn idle_rows<S>(store: &S, case: u8, scene: &IdleScene) -> Result<IdleRows, String>
where
    S: SessionStore + SessionValueHashSource + SessionNoticeTargetSeed,
{
    let n = scene.n;
    let current = value(case, n)?;
    let lineage = vec![TAG, case, 0x80, n];
    let acting = acting_in_scene(store, &current, lineage, principal(case, n)?, scene).await?;
    let target_value = value(case, 0x10 + n)?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![TAG, case, n]).ok_or("lineage")?,
        principal(case, n)?,
        store.session_value_hash(&target_value),
        scene.created,
        scene.expires,
        TARGET_IDLE,
        scene.created,
    )
    .map_err(|_| "setup: record".to_owned())?
    .with_handle(handle(case, n)?);
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup: insert not ok".to_owned())?;
    let Ok(Some(found)) = store
        .authenticate_session(&target_value, scene.created)
        .await
    else {
        return Err("setup: target not accepted".to_owned());
    };
    let target = Login {
        value: target_value,
        id: found.session().clone(),
    };
    store
        .seed_notice_target(&target.id)
        .await
        .map_err(|_| "setup: notice target not ok".to_owned())?;
    let bystander = insert(store, case, 0x40 + n, 0x20 + n, EXPIRES).await?;
    Ok(IdleRows {
        acting,
        target,
        bystander,
    })
}

/// 拒否した後: 対象・操作中の行は失効せず、記録も通知も無く、別の本人は変わらない。
async fn expect_untouched<S>(
    store: &S,
    rows: &IdleRows,
    created: i64,
    at_ms: i64,
    stage: &str,
) -> Result<(), String>
where
    S: SessionStore + SessionRevocationReadBack,
{
    let ids = [rows.target.id.clone(), rows.acting.session().clone()];
    let got = store
        .revocation_effects(&ids, at_ms)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    let nothing = SessionRevocationEffects {
        records: 0,
        notices: 0,
        revoked_at: vec![None, None],
    };
    if got != nothing {
        return Err(format!("{stage}: refusal wrote"));
    }
    match store
        .authenticate_session(&rows.target.value, created)
        .await
    {
        Ok(Some(_)) => {}
        _ => return Err(format!("{stage}: refusal revoked the target")),
    }
    match store
        .authenticate_session(&rows.bystander.value, CREATED)
        .await
    {
        Ok(Some(_)) => Ok(()),
        _ => Err(format!("{stage}: bystander changed")),
    }
}

/// 成立した後: 対象だけがその時刻で失効し、操作中の行は失効していない。
async fn expect_target_revoked<S>(
    store: &S,
    rows: &IdleRows,
    at_ms: i64,
    stage: &str,
) -> Result<(), String>
where
    S: SessionStore + SessionRevocationReadBack,
{
    let ids = [rows.target.id.clone(), rows.acting.session().clone()];
    let got = store
        .revocation_effects(&ids, at_ms)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    if got.revoked_at != [Some(at_ms), None] {
        return Err(format!("{stage}: success without revoking only the target"));
    }
    match store
        .authenticate_session(&rows.bystander.value, CREATED)
        .await
    {
        Ok(Some(_)) => Ok(()),
        _ => Err(format!("{stage}: bystander changed")),
    }
}

/// `SESS-19`: 1 件の失効は操作している側だけに無操作の期限を求める。ちょうどは期限切れ。
fn acting_idle_own<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionRevocationReadBack
        + SessionNoticeTargetSeed,
{
    Box::pin(async move {
        for scene in idle_scenes() {
            let stage = scene.name;
            let rows = idle_rows(store, IDLE_OWN, &scene).await?;
            let revocation = |at_ms| -> Result<_, String> {
                let target = OwnSessionRevocation::new(
                    principal(IDLE_OWN, scene.n)?,
                    handle(IDLE_OWN, scene.n)?,
                    rows.acting.session().clone(),
                    at_ms,
                );
                Ok(Recorded::new(target, ChangeKind::Revocation))
            };
            for at in scene.refused_at {
                let got = store.revoke_own_session_with_notice(revocation(at)?).await;
                if got != Err(REFUSED_IDLE) {
                    return Err(format!("{stage}: not refused"));
                }
                expect_untouched(store, &rows, scene.created, at, stage).await?;
            }
            if let Some(at) = scene.accepted_at {
                let got = store.revoke_own_session_with_notice(revocation(at)?).await;
                if got != Ok(OwnSessionRevoked::Other) {
                    return Err(format!("{stage}: not ok before the deadline"));
                }
                expect_target_revoked(store, &rows, at, stage).await?;
            }
        }
        Ok(())
    })
}

/// `SESS-19`: 他の端末の失効も、残す（操作している）行だけに無操作の期限を求める。
fn acting_idle_others<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionRevocationReadBack
        + SessionNoticeTargetSeed,
{
    Box::pin(async move {
        for scene in idle_scenes() {
            let stage = scene.name;
            let rows = idle_rows(store, IDLE_OTHERS, &scene).await?;
            let revocation = |at_ms| -> Result<_, String> {
                let target = PrincipalSessionsRevocation::new(
                    principal(IDLE_OTHERS, scene.n)?,
                    Some(rows.acting.session().clone()),
                    at_ms,
                );
                Ok(Recorded::new(target, ChangeKind::Revocation))
            };
            for at in scene.refused_at {
                let got = store
                    .revoke_principal_sessions_with_notice(revocation(at)?)
                    .await;
                if got != Err(REFUSED_IDLE) {
                    return Err(format!("{stage}: not refused"));
                }
                expect_untouched(store, &rows, scene.created, at, stage).await?;
            }
            if let Some(at) = scene.accepted_at {
                let got = store
                    .revoke_principal_sessions_with_notice(revocation(at)?)
                    .await;
                if got != Ok(()) {
                    return Err(format!("{stage}: not ok before the deadline"));
                }
                expect_target_revoked(store, &rows, at, stage).await?;
            }
        }
        Ok(())
    })
}

/// 残す行のスコープ。
#[derive(Clone, Copy)]
enum SeedScope {
    Standard,
    Recovery,
    Unassigned,
}

/// 残す行として何を渡すか。
#[derive(Clone, Copy, PartialEq)]
enum Keep {
    /// 本人の未失効の行。
    Live,
    /// 渡さない。
    None,
    /// 本人の失効済みの行。
    Revoked,
    /// 他の本人の行。
    Other,
}

/// 通知の宛先を持つ行を、指定の絶対期限とスコープで作る。無操作の期限は切れない形にする。
async fn scoped<S>(
    store: &S,
    who: u8,
    n: u8,
    expires_at_ms: i64,
    scope: SeedScope,
) -> Result<Login, String>
where
    S: SessionStore + SessionValueHashSource + SessionRecoveryScopeSeed + SessionNoticeTargetSeed,
{
    let row = insert(store, VALIDITY_OTHERS, who, n, expires_at_ms).await?;
    match scope {
        SeedScope::Standard => assign_standard_scope(store, &row.value, CREATED).await?,
        SeedScope::Recovery => seed_recovery_scope(store, &row.id, CREATED).await?,
        SeedScope::Unassigned => {}
    }
    store
        .seed_notice_target(&row.id)
        .await
        .map_err(|_| "setup: notice target not ok".to_owned())?;
    Ok(row)
}

/// `SESS-28`: 他の端末の失効は、残す行の絶対期限（ちょうどは期限切れ）と通常のスコープを、失効と同じ操作で求める。
/// 残す行を渡さない・失効済み・他の本人の行のときは条件が無く、失効させられる側にも条件を足さない。
/// 無操作の期限はどの行も切れていないので、拒否の理由はこの 2 つの条件だけになる。
fn acting_validity_others<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + SessionRevocationReadBack
        + SessionNoticeTargetSeed,
{
    Box::pin(async move {
        use SeedScope::{Recovery, Standard, Unassigned};
        // (場面, 残す指定, 残す行の期限の失効時刻からの差〔`None` は十分先〕, スコープ, 拒否するか)
        let stages: [(&str, Keep, Option<i64>, SeedScope, bool); 7] = [
            ("expired", Keep::Live, Some(0), Standard, true),
            ("recovery scope", Keep::Live, None, Recovery, true),
            ("without scope", Keep::Live, None, Unassigned, true),
            ("within deadline", Keep::Live, Some(1), Standard, false),
            ("no kept session", Keep::None, Some(0), Recovery, false),
            (
                "kept already revoked",
                Keep::Revoked,
                Some(0),
                Recovery,
                false,
            ),
            (
                "kept of other principal",
                Keep::Other,
                Some(0),
                Recovery,
                false,
            ),
        ];
        for (i, (stage, kind, delta, scope, refused)) in (0u8..).zip(stages) {
            let at = VALIDITY_AT + i64::from(i) * 10;
            let first = i * 4;
            let expires = delta.map_or(EXPIRES, |d| at + d);
            let acting = scoped(store, i, first + 1, expires, scope).await?;
            let expired = scoped(store, i, first + 2, at, Standard).await?;
            let recovery = scoped(store, i, first + 3, EXPIRES, Recovery).await?;
            let other = scoped(store, 0x40 + i, first + 4, expires, scope).await?;
            if kind == Keep::Revoked {
                let revocation = SessionRevocation::new(acting.id.clone(), CREATED);
                store
                    .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                    .await
                    .map_err(|_| "setup: revoke not ok".to_owned())?;
            }
            let keep = match kind {
                Keep::None => None,
                Keep::Other => Some(other.id.clone()),
                Keep::Live | Keep::Revoked => Some(acting.id.clone()),
            };
            let target = PrincipalSessionsRevocation::new(principal(VALIDITY_OTHERS, i)?, keep, at);
            let got = store
                .revoke_principal_sessions_with_notice(Recorded::new(
                    target,
                    ChangeKind::Revocation,
                ))
                .await;
            let targets = [expired.id.clone(), recovery.id.clone()];
            let ids = if kind == Keep::Revoked {
                targets.to_vec()
            } else {
                vec![targets[0].clone(), targets[1].clone(), acting.id.clone()]
            };
            let effects = store
                .revocation_effects(&ids, at)
                .await
                .map_err(|_| "read back failed".to_owned())?;
            if refused {
                if got != Err(REFUSED_IDLE) {
                    return Err(format!("{stage}: not refused"));
                }
                let nothing = SessionRevocationEffects {
                    records: 0,
                    notices: 0,
                    revoked_at: vec![None; 3],
                };
                if effects != nothing {
                    return Err(format!("{stage}: refusal wrote"));
                }
            } else {
                if got != Ok(()) {
                    return Err(format!("{stage}: not ok"));
                }
                let mut want = vec![Some(at); ids.len()];
                // 本人の未失効の残す行だけが残る。
                if kind == Keep::Live {
                    want[2] = None;
                }
                if effects.revoked_at != want {
                    return Err(format!("{stage}: unexpected revocation"));
                }
            }
            match store.authenticate_session(&other.value, CREATED).await {
                Ok(Some(_)) => {}
                _ => return Err(format!("{stage}: another principal changed")),
            }
        }
        Ok(())
    })
}
