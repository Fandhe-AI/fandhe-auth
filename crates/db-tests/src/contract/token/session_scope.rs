//! 持ち主のセッションが通常のスコープでない refresh は回転できないことの契約テスト（TASK-232 残り。LIFE-29）。
//!
//! 復旧スコープと、スコープ未保存の持ち主を見る。合格は一様の拒否（未知の値と同じ `Rejected`）で行が変わらないことだけ（AUDB-28・AUDB-30）。
//! 回転にスコープを求める形は仮置き・人の確認待ち（Claude の案）。参照実装の合格は組込み先の合格にも
//! `AUDB-48`・`LIFE-29`・`SESS-30` の確定にも数えない（ACPT-7）。時刻は引数で渡し（AUDB-16）、理由は段の名前・試行・件数だけ（SECR-23〜27）。

use super::session_renewal::insert_session_row;
use super::session_validity::{SessionOwnedRefreshSeed, baseline, count};
use super::{ATTEMPTS, Refresh, RefreshReuseReadBack, T, client, rotate, runtime_secret};
use crate::contract::session::{
    SessionRecoveryScopeSeed, SessionValueHashSource, assign_standard_scope, seed_recovery_scope,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    PresentedSession, RefreshRotationOutcome, SessionId, SessionScope, SessionStore, TokenStore,
};

/// このケース群の印。
const TAG: u8 = 0xCB;
const CREATED: i64 = T - 10;
const LONG: i64 = T + 1_000_000;
const REFRESH_EXP: i64 = T + 10_000;

/// 持ち主のスコープと回転の契約のケース表。[0] 復旧スコープ、[1] スコープ未保存（どちらも LIFE-29）。
/// 0 件を合格と読まない（AUDB-6）。
pub fn session_scope_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + TokenStore
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    vec![
        Case {
            id: "LIFE-29/rotate-recovery-scope",
            run: recovery_scope::<S>,
        },
        Case {
            id: "LIFE-29/rotate-unsaved-scope",
            run: unsaved_scope::<S>,
        },
    ]
}

fn recovery_scope<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + TokenStore
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(rejected_under(
        store,
        0,
        Some(SessionScope::RecoveryPasskeyRegistration),
    ))
}

fn unsaved_scope<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + TokenStore
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(rejected_under(store, 1, None))
}

/// ログインの行を置く（スコープは保存しない）。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    role: u8,
    attempt: u32,
) -> Result<(PresentedSession, SessionId), String> {
    let p = PresentedSession::new(runtime_secret(TAG, role, attempt)).ok_or("presented")?;
    let mut id = vec![TAG, case, role];
    id.extend_from_slice(&attempt.to_be_bytes());
    let (_, session) = insert_session_row(store, &p, id, attempt, CREATED, LONG).await?;
    Ok((p, session))
}

/// 対象の回転は一様の拒否で行が変わらず、通常のスコープの対照は回転できる（陽性対照。AUDB-6）。
/// 未保存のケースは、通常のスコープの保存の後に同じ値が回転できることも見る。
async fn rejected_under<S>(store: &S, case: u8, scope: Option<SessionScope>) -> Result<(), String>
where
    S: SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + TokenStore
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    let base = baseline(store, TAG, case).await?;
    for n in 0..ATTEMPTS {
        let ctx = |what: &str| format!("attempt {n}: {what}");
        let role = |r: u8| case * 0x10 + r;
        let (p, target) = login(store, case, role(0), n).await?;
        let (control, other) = login(store, case, role(1), n).await?;
        match scope {
            Some(SessionScope::RecoveryPasskeyRegistration) => {
                seed_recovery_scope(store, &target, CREATED + 1)
                    .await
                    .map_err(|e| ctx(&e))?;
            }
            None => {}
            Some(_) => panic!("unexpected scope in setup"),
        }
        assign_standard_scope(store, &control, CREATED + 1)
            .await
            .map_err(|e| ctx(&e))?;

        let rf = |r| Refresh::numbered(TAG, role(r), n);
        let (a0, a1, b0, b1) = (rf(2), rf(3), rf(4), rf(5));
        for (session, first) in [(&target, &a0), (&other, &b0)] {
            store
                .seed_session_refresh(session, &first.issue(REFRESH_EXP)?, &client()?)
                .await
                .map_err(|_| ctx("setup: seed refresh failed"))?;
        }

        // 失効・期限切れでなくスコープが理由であることを、回転の前に確かめる。
        match store.session_authentication(&target, T).await {
            Ok(Some(a)) if a.scope() == scope => {}
            _ => return Err(ctx("target session state before the rotation")),
        }
        if store
            .authenticate_session(&p, T)
            .await
            .ok()
            .flatten()
            .is_none()
        {
            return Err(ctx("target session is not valid"));
        }
        let all = [&a0, &a1];
        let before = count(store, &all, T).await?;
        if (before.stored, before.active, before.revoked_records) != (1, 1, 0) {
            return Err(ctx("state before the rotation"));
        }

        if rotate(store, &a0, &a1, REFRESH_EXP, T)?.await != Err(base) {
            return Err(ctx("rotation without the standard scope was not rejected"));
        }
        if count(store, &all, T).await? != before {
            return Err(ctx("rejected rotation changed stored rows"));
        }
        if rotate(store, &b0, &b1, REFRESH_EXP, T)?.await != Ok(RefreshRotationOutcome::Rotated) {
            return Err(ctx("control session rotation was not Rotated"));
        }
        if scope.is_none() {
            assign_standard_scope(store, &p, T)
                .await
                .map_err(|e| ctx(&e))?;
            if rotate(store, &a0, &a1, REFRESH_EXP, T)?.await != Ok(RefreshRotationOutcome::Rotated)
            {
                return Err(ctx(
                    "rotation after saving the standard scope was not Rotated",
                ));
            }
        }
    }
    Ok(())
}
