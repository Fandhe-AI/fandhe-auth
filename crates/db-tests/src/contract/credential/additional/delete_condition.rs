//! passkey の削除の書き込みの、操作中のセッションの条件の契約テスト（`SESS-38`・`AUDB-2`。`D-2026-12-26-1` の (3)(l)）。
//!
//! 有効の条件は [`ActingSessionCondition`] の定義に従い、本人の他のセッションを残すかによらず掛かる。
//! 拒否は一様で、認証手段とほかの有効なセッションを変えないことを、一覧とセッションの照会で見る。
//! 通知と変更の記録が変わらないことは `revocation::credential_delete` と `ledger_backed` の表が見る。
//! 複数接続の並行（`AUDB-15`）の代わりではない。失敗の理由は段の名前だけで、ID や提示値を出さない（SECR-23〜27）。
//! ケースの id は仮称で人の確認待ち。合格は組込み先の合格にも `SESS-38` の確定にも数えない（ACPT-7）。

use super::{
    AT, CREATED, EXPIRES, P, Q, SHORT_EXPIRES, TAG, add, credential, enrolled, insert, login,
    owned, principal, revoked_login, rotated_out, unknown_session,
};
use crate::contract::acting_idle::{acting_in_scene, idle_scenes};
use crate::contract::enrollment::EnrollmentSeed;
use crate::contract::session::{
    SessionRecoveryScopeSeed, SessionValueHashSource, assign_standard_scope, presented,
    seed_recovery_scope,
};
use crate::contract::{join_all, save_retrying};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, CredentialStore, EnrollmentStore, PresentedSession, Recorded, Rejection,
    RevocationStore, SessionId, SessionStore, StoreError,
};
use std::future::Future;
use std::pin::Pin;

const AFTERS: [ActingSessionAfter; 2] = [ActingSessionAfter::Keep, ActingSessionAfter::Revoke];
/// 並行の 2 つの削除を繰り返す回数（試験の値で要件の値ではない）。
const ATTEMPTS: u8 = 20;

/// 削除の書き込みが操作中のセッションの条件を守ることのケース表。
/// [0] 条件を満たさないセッションは同じ拒否で何も変えない、[1] 無操作の期限（ちょうどは期限切れ）、
/// [2] 順の 2 つの削除で、先の削除が失効させたセッションの削除は拒否、[3] 重ねた 2 つの削除は 1 つだけ成立する。
pub fn delete_condition_cases<S>() -> Vec<Case<S>>
where
    S: CredentialStore
        + RevocationStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + EnrollmentStore
        + EnrollmentSeed,
{
    vec![
        Case {
            id: "SESS-38/delete-invalid-session-is-refused",
            run: invalid_session_refused::<S>,
        },
        Case {
            id: "SESS-19/delete-acting-idle",
            run: acting_idle::<S>,
        },
        Case {
            id: "SESS-38/delete-after-revoked-by-a-delete",
            run: sequential_deletes::<S>,
        },
        Case {
            id: "SESS-38/delete-concurrent-sessions",
            run: concurrent_deletes::<S>,
        },
    ]
}

async fn delete<S: RevocationStore>(
    store: &S,
    current: AuthenticatedSession,
    id: &CredentialId,
    after: ActingSessionAfter,
    at_ms: i64,
) -> Result<(), StoreError> {
    let acting = ActingSessionCondition::new(current, at_ms);
    let change = CredentialRevocation::new(acting, id.clone(), after);
    store
        .revoke_credential_with_notice(Recorded::new(change, ChangeKind::Revocation))
        .await
}

fn refused(got: Result<(), StoreError>, stage: &str) -> Result<(), String> {
    match got {
        Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => Ok(()),
        Ok(()) => Err(format!("{stage}: deleted")),
        Err(_) => Err(format!("{stage}: not the uniform refusal")),
    }
}

async fn alive<S: SessionStore>(store: &S, value: &PresentedSession) -> Result<bool, String> {
    let found = store.authenticate_session(value, CREATED).await;
    Ok(found
        .map_err(|_| "authenticate not ok".to_owned())?
        .is_some())
}

fn invalid_session_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore
        + RevocationStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + EnrollmentStore
        + EnrollmentSeed,
{
    const CASE: u8 = 0x60;
    Box::pin(async move {
        enrolled(store, CASE, P).await?;
        let other_credential = enrolled(store, CASE, Q).await?;
        let (good_value, good) = insert(store, CASE, P, 1, EXPIRES).await?;
        assign_standard_scope(store, &good_value, CREATED).await?;
        let target = credential(CASE, 1)?;
        if add(store, CASE, P, good.session(), &target).await?.is_err() {
            return Err("setup: second credential".to_owned());
        }
        let revoked = revoked_login(store, CASE, P, 2).await?;
        let expired = login(store, CASE, P, 3, SHORT_EXPIRES).await?;
        let other = login(store, CASE, Q, 4, EXPIRES).await?;
        let (_, recovery) = insert(store, CASE, P, 5, EXPIRES).await?;
        seed_recovery_scope(store, recovery.session(), CREATED).await?;
        let (_, unassigned) = insert(store, CASE, P, 6, EXPIRES).await?;
        let rotated = rotated_out(store, CASE, P, 7).await?;
        let unknown = unknown_session()?;

        let who = principal(CASE, P)?;
        let invalid: [(&SessionId, &str); 7] = [
            (revoked.session(), "revoked"),
            (expired.session(), "at the expiry"),
            (other.session(), "session of other principal"),
            (recovery.session(), "recovery scope"),
            (unassigned.session(), "without scope"),
            (&rotated, "rotated session"),
            (&unknown, "unknown session"),
        ];
        for (session, stage) in invalid {
            for after in AFTERS {
                let current = AuthenticatedSession::new(session.clone(), who.clone());
                refused(delete(store, current, &target, after, AT).await, stage)?;
                // 2 件の本人の認証手段と、他の本人の 1 件が残る。
                let listed = (
                    owned(store, &who).await?,
                    owned(store, &principal(CASE, Q)?).await?,
                );
                if listed != (2, 1) || !alive(store, &good_value).await? {
                    return Err(format!("{stage}: refusal changed the state"));
                }
            }
        }
        // 他の本人の認証手段は、本人の有効なセッションでも消えない。
        let current = good.clone();
        let keep = ActingSessionAfter::Keep;
        let got = delete(store, current, &other_credential, keep, AT).await;
        if !matches!(got, Err(StoreError::Rejected(_))) {
            return Err("other principal's credential: deleted".to_owned());
        }
        // 陽性対照。
        if delete(store, good, &target, keep, AT).await.is_err() {
            return Err("control: not deleted".to_owned());
        }
        if owned(store, &who).await? != 1 || !alive(store, &good_value).await? {
            return Err("control: unexpected state".to_owned());
        }
        Ok(())
    })
}

fn acting_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore
        + RevocationStore
        + SessionStore
        + SessionValueHashSource
        + EnrollmentStore
        + EnrollmentSeed,
{
    const CASE: u8 = 0x61;
    Box::pin(async move {
        for scene in idle_scenes() {
            let (n, stage) = (scene.n, scene.name);
            let target = enrolled(store, CASE, n).await?;
            let who = principal(CASE, n)?;
            let value = presented(TAG, usize::from(CASE), n).ok_or("presented")?;
            let lineage = vec![TAG, CASE, n];
            let current = acting_in_scene(store, &value, lineage, who.clone(), &scene).await?;
            let (bystander, _) = insert(store, CASE, n, n + 40, EXPIRES).await?;
            for at in scene.refused_at {
                for after in AFTERS {
                    let got = delete(store, current.clone(), &target, after, at).await;
                    refused(got, stage)?;
                    if owned(store, &who).await? != 1 || !alive(store, &bystander).await? {
                        return Err(format!("{stage}: refusal changed the state"));
                    }
                }
            }
            if let Some(at) = scene.accepted_at {
                let keep = ActingSessionAfter::Keep;
                if delete(store, current, &target, keep, at).await.is_err() {
                    return Err(format!("{stage}: not ok before the deadline"));
                }
                if owned(store, &who).await? != 0 {
                    return Err(format!("{stage}: success without a write"));
                }
            }
        }
        Ok(())
    })
}

/// 3 件の認証手段と 2 本のセッションを持つ本人。
struct TwoSessions {
    first: CredentialId,
    targets: [CredentialId; 2],
    sessions: [(PresentedSession, AuthenticatedSession); 2],
}

async fn two_sessions<S>(store: &S, case: u8) -> Result<TwoSessions, String>
where
    S: CredentialStore + SessionStore + SessionValueHashSource + EnrollmentSeed,
{
    let first = enrolled(store, case, P).await?;
    let mut sessions = Vec::new();
    for n in [1, 2] {
        let (value, found) = insert(store, case, P, n, EXPIRES).await?;
        assign_standard_scope(store, &value, CREATED).await?;
        sessions.push((value, found));
    }
    let sessions: [_; 2] = sessions.try_into().map_err(|_| "setup: sessions")?;
    let targets = [credential(case, 1)?, credential(case, 2)?];
    for id in &targets {
        if add(store, case, P, sessions[0].1.session(), id)
            .await?
            .is_err()
        {
            return Err("setup: additional credential".to_owned());
        }
    }
    Ok(TwoSessions {
        first,
        targets,
        sessions,
    })
}

/// `winner` の削除だけが成立した状態。負けた側の認証手段が残り、勝った側のセッションだけが有効。
async fn expect_one<S>(store: &S, case: u8, set: &TwoSessions, winner: usize) -> Result<(), String>
where
    S: CredentialStore + SessionStore,
{
    let listed = store
        .list_credentials(&principal(case, P)?)
        .await
        .map_err(|_| "list not ok".to_owned())?;
    let has = |id: &CredentialId| listed.iter().any(|c| c.credential_id() == id);
    let loser = 1 - winner;
    if listed.len() != 2 || !has(&set.first) || !has(&set.targets[loser]) {
        return Err("unexpected credentials after the two deletes".to_owned());
    }
    if !alive(store, &set.sessions[winner].0).await? || alive(store, &set.sessions[loser].0).await?
    {
        return Err("unexpected sessions after the two deletes".to_owned());
    }
    Ok(())
}

fn sequential_deletes<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore
        + RevocationStore
        + SessionStore
        + SessionValueHashSource
        + EnrollmentStore
        + EnrollmentSeed,
{
    const CASE: u8 = 0x62;
    Box::pin(async move {
        let set = two_sessions(store, CASE).await?;
        let keep = ActingSessionAfter::Keep;
        let current = set.sessions[0].1.clone();
        if delete(store, current, &set.targets[0], keep, AT)
            .await
            .is_err()
        {
            return Err("first delete not ok".to_owned());
        }
        for after in AFTERS {
            let current = set.sessions[1].1.clone();
            let got = delete(store, current, &set.targets[1], after, AT).await;
            refused(got, "delete from the revoked session")?;
            expect_one(store, CASE, &set, 0).await?;
        }
        Ok(())
    })
}

type Delete<'a> = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;

fn concurrent_deletes<S>(store: &S) -> CaseFuture<'_>
where
    S: CredentialStore
        + RevocationStore
        + SessionStore
        + SessionValueHashSource
        + EnrollmentStore
        + EnrollmentSeed,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let case = 0x70 + n;
            let set = two_sessions(store, case).await?;
            let deletes: Vec<Delete<'_>> = set
                .sessions
                .iter()
                .zip(&set.targets)
                .map(|((_, current), target)| {
                    let keep = ActingSessionAfter::Keep;
                    let fut =
                        save_retrying(move || delete(store, current.clone(), target, keep, AT));
                    Box::pin(fut) as Delete<'_>
                })
                .collect();
            let results = join_all(deletes).await;
            let winner = match (&results[0], &results[1]) {
                (Ok(()), Err(StoreError::Rejected(Rejection::AlreadyConsumed))) => 0,
                (Err(StoreError::Rejected(Rejection::AlreadyConsumed)), Ok(())) => 1,
                _ => return Err("not exactly one delete".to_owned()),
            };
            expect_one(store, case, &set, winner).await?;
        }
        Ok(())
    })
}
