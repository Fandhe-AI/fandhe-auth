//! 本人が識別子で指す個別失効の契約テストの本体（TASK-231 5/8。SESS-29・LIFE-29）。
//!
//! 保存した行を識別子で失効できること、識別子の重複の拒否、一様の拒否、操作中のセッションの条件と、互いを指す 2 件の
//! 同時の失効で 1 件だけが成立することを、戻り値と `authenticate_session` の結果で確かめる。
//! 通知・記録・系列の件数は `own_session_revocation_effect_cases` が持つ。
//! 同時の失効の負けた側は、拒否（`Rejected`）か、何も反映しない `Retryable` を許す（暫定）。`Unknown` と、成立が 0 件
//! （両方 `Retryable` を含む）は不合格にする（AUDB-28・AUDB-6）。
//! 同時の失効は同じタスクの中で順に進める形で、複数接続・複数プロセスの並行（`AUDB-15`）の代わりではない。実 DB では
//! 確認と失効を分けた実装を必ず検知するとは言えない。値の入れ替えとの競合は実装の試験が持つ。
//! 個別失効（`RevocationStore::revoke_own_session_with_notice`）が未対応の実装は不合格になる（任意の操作のほかの表と同じ扱い）。
//! 失敗の理由は段の名前だけで、提示値・識別子・セッション ID・本人を出さない（SECR-23〜27）。
//! 名前は仮称で人の確認待ち。合格は組込み先の合格にも `SESS-29` の確定にも数えない（ACPT-7）。

use super::authenticate::presented;
use super::{SessionValueHashSource, assign_standard_scope};
use crate::contract::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalId, Recorded,
    Rejection, RevocationStore, SessionHandle, SessionId, SessionLineageId, SessionRecord,
    SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    StoreError,
};

// 時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = 1_000;
const AT: i64 = 6_000;
/// 期限切れにする操作中の行の絶対期限。失効の時刻をここに置く。
const SHORT_EXPIRES: i64 = AT;
const EXPIRES: i64 = 3_600_000;
/// 互いを指す失効を繰り返す回数（試験の値で、要件の値ではない）。
const MUTUAL_TRIALS: u8 = 20;
const TAG: u8 = 0xEA;
const P: u8 = 1;
const Q: u8 = 2;

/// 個別失効の契約のケース表（SESS-29）。
/// [0] 指した 1 件だけが失効し、操作中を指したかを返す、[1] 識別子の重複の保存を拒否する、
/// [2] 値の回転で作る行も識別子を保存し重複を拒否する、[3] 他の本人・未知・失効済みは同じ拒否、
/// [4] 操作中のセッションが条件を満たさなければ同じ拒否、[5] 値の入れ替えの前の操作中では取り違えない、
/// [6] 互いを指す 2 件を同時に出すと、ちょうど 1 件だけが成立する（`AUDB-2`）。
pub fn own_session_revocation_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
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
    S: SessionStore + RevocationStore + SessionValueHashSource,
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
        let scope = SessionScopeAssignment::new(
            recovery.id.clone(),
            SessionScope::RecoveryPasskeyRegistration,
            CREATED,
        );
        store
            .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
            .await
            .map_err(|_| "scope not ok".to_owned())?;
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
