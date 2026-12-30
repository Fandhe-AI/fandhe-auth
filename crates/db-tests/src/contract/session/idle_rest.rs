//! 無操作の期限（`SESS-19`）が切れた行を、再認証の記録・スコープの保存・認証時刻の読み取り・値の入れ替え・
//! 本人の一覧が受け付けないことのケース（`D-2026-12-27-2` の (3)(a)）。場面は [`idle_scenes`]。
//!
//! 期限ちょうどとその 1 ミリ秒後の 2 回を呼ぶので、拒否で最後の操作の時刻を進める実装は 2 回目で落ちる。
//! 失効の操作には条件が無いので、ここでは扱わない。

use super::SessionValueHashSource;
use super::authenticate::presented;
use crate::contract::acting_idle::{IdleScene, idle_scenes, scene_row};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, Recorded, Rejection,
    SessionAuthentication, SessionId, SessionRenewal, SessionScope, SessionScopeAssignment,
    SessionStore, StoreError,
};

/// ほかの表の本人・系譜と重ねない番号。
const TAG: u8 = 0xFD;
/// 再認証の記録のケース（`reauth.rs`）の番号。
pub(super) const REAUTH: u8 = 1;
const ASSIGN: u8 = 2;
const READ: u8 = 3;
const RENEW: u8 = 4;
const LIST: u8 = 5;

pub(super) struct IdleRowRef {
    value: PresentedSession,
    who: PrincipalId,
    found: AuthenticatedSession,
}

impl IdleRowRef {
    pub(super) fn id(&self) -> &SessionId {
        self.found.session()
    }
}

pub(super) fn principal(case: u8, n: u8, k: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, n, k]).ok_or_else(|| "setup: principal".to_owned())
}

fn value(case: u8, n: u8) -> Result<PresentedSession, String> {
    presented(TAG, usize::from(case), n).ok_or_else(|| "setup: presented".to_owned())
}

/// 本人 `who` の行を `scene` の形で置く。`k` は同じ場面の中の行の番号。
pub(super) async fn place<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    k: u8,
    who: PrincipalId,
    scene: &IdleScene,
    scoped: bool,
) -> Result<IdleRowRef, String> {
    let value = value(case, scene.n * 8 + k)?;
    let lineage = vec![TAG, case, scene.n, k];
    let found = scene_row(store, &value, lineage, who.clone(), scene, scoped).await?;
    Ok(IdleRowRef { value, who, found })
}

pub(super) fn check(name: &str, ok: bool, what: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("{name}: {what}"))
    }
}

pub(super) fn expired(result: &Result<(), StoreError>) -> bool {
    matches!(result, Err(StoreError::Rejected(Rejection::Expired)))
}

pub(super) async fn read<S: SessionStore>(
    store: &S,
    id: &SessionId,
    now_ms: i64,
) -> Result<Option<SessionAuthentication>, String> {
    store
        .session_authentication(id, now_ms)
        .await
        .map_err(|_| "session_authentication not ok".to_owned())
}

async fn assign<S: SessionStore>(store: &S, id: &SessionId, at_ms: i64) -> Result<(), StoreError> {
    let change = SessionScopeAssignment::standard(id.clone(), at_ms);
    store
        .assign_session_scope(Recorded::new(change, ChangeKind::Issuance))
        .await
}

pub(super) fn scope_idle<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for scene in idle_scenes() {
            let name = scene.name;
            let bare = place(
                store,
                ASSIGN,
                0,
                principal(ASSIGN, scene.n, 0)?,
                &scene,
                false,
            )
            .await?;
            let taken = place(
                store,
                ASSIGN,
                1,
                principal(ASSIGN, scene.n, 1)?,
                &scene,
                true,
            )
            .await?;
            for at in scene.refused_at {
                let got = assign(store, bare.id(), at).await;
                check(name, expired(&got), "expired assignment not rejected")?;
                // 保存済みの行でも、切れていれば「登録済み」ではなく期限切れの拒否にする。
                let got = assign(store, taken.id(), at).await;
                check(
                    name,
                    expired(&got),
                    "expired scoped session not rejected as expired",
                )?;
            }
            let Some(at) = scene.accepted_at else {
                continue;
            };
            let before = read(store, bare.id(), at).await?;
            check(
                name,
                before.is_some_and(|a| a.scope().is_none()),
                "refusal saved a scope",
            )?;
            let got = assign(store, bare.id(), at).await;
            check(
                name,
                got.is_ok(),
                "assignment within the idle timeout rejected",
            )?;
            let after = read(store, bare.id(), at).await?.and_then(|a| a.scope());
            check(
                name,
                after == Some(SessionScope::Standard),
                "scope not saved",
            )?;
            let got = assign(store, taken.id(), at).await;
            let registered = matches!(got, Err(StoreError::Rejected(Rejection::AlreadyRegistered)));
            check(
                name,
                registered,
                "second assignment not reported as registered",
            )?;
        }
        Ok(())
    })
}

pub(super) fn read_idle<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for scene in idle_scenes() {
            let name = scene.name;
            let row = place(store, READ, 0, principal(READ, scene.n, 0)?, &scene, true).await?;
            // 期限内の読み取りを先に置く。読み取りで時刻が進んでいないことは、後の拒否で見る。
            if let Some(at) = scene.accepted_at {
                let got = read(store, row.id(), at).await?;
                let same = got.is_some_and(|a| {
                    a.auth_time_ms() == Some(scene.created)
                        && a.scope() == Some(SessionScope::Standard)
                });
                check(name, same, "session within the idle timeout not read")?;
            }
            for at in scene.refused_at {
                let got = read(store, row.id(), at).await?;
                check(name, got.is_none(), "expired session read")?;
            }
        }
        Ok(())
    })
}

async fn renew<S: SessionStore + SessionValueHashSource>(
    store: &S,
    old: &PresentedSession,
    new: &PresentedSession,
    at_ms: i64,
) -> Result<(), StoreError> {
    let renewal = SessionRenewal::new(store.session_value_hash(new), at_ms);
    store
        .renew_session_value(old, Recorded::new(renewal, ChangeKind::Reauthentication))
        .await
}

async fn accepted<S: SessionStore>(
    store: &S,
    value: &PresentedSession,
    now_ms: i64,
) -> Result<bool, String> {
    let got = store.authenticate_session(value, now_ms).await;
    let found = got.map_err(|_| "authenticate_session not ok".to_owned())?;
    Ok(found.is_some())
}

pub(super) fn renew_idle<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for scene in idle_scenes() {
            let name = scene.name;
            let row = place(store, RENEW, 0, principal(RENEW, scene.n, 0)?, &scene, true).await?;
            let new = value(RENEW, scene.n * 8 + 1)?;
            for at in scene.refused_at {
                let got = renew(store, &row.value, &new, at).await;
                check(name, expired(&got), "expired renewal not rejected")?;
            }
            let Some(at) = scene.accepted_at else {
                continue;
            };
            let old_kept = accepted(store, &row.value, at).await?;
            let new_unknown = !accepted(store, &new, at).await?;
            check(name, old_kept && new_unknown, "refusal changed the value")?;
            let got = renew(store, &row.value, &new, at).await;
            check(
                name,
                got.is_ok(),
                "renewal within the idle timeout rejected",
            )?;
            let replaced =
                accepted(store, &new, at).await? && !accepted(store, &row.value, at).await?;
            check(name, replaced, "value not replaced")?;
        }
        Ok(())
    })
}

/// 一覧の件数と、操作中の印が付いた件数。
async fn listed<S: SessionStore>(
    store: &S,
    row: &IdleRowRef,
    current: &SessionId,
    now_ms: i64,
) -> Result<(usize, usize), String> {
    let got = store
        .list_principal_sessions(&row.who, Some(current), now_ms)
        .await
        .map_err(|_| "list_principal_sessions not ok".to_owned())?;
    let marked = got.iter().filter(|s| s.is_current()).count();
    Ok((got.len(), marked))
}

pub(super) fn list_idle<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let scenes = idle_scenes();
        for scene in &scenes {
            let name = scene.name;
            let row = place(store, LIST, 0, principal(LIST, scene.n, 0)?, scene, true).await?;
            // 期限内の一覧を先に置く。一覧で時刻が進んでいないことは、後の拒否で見る。
            if let Some(at) = scene.accepted_at {
                let got = listed(store, &row, row.id(), at).await?;
                check(
                    name,
                    got == (1, 1),
                    "session within the idle timeout not listed",
                )?;
            }
            for at in scene.refused_at {
                let got = listed(store, &row, row.id(), at).await?;
                check(name, got == (0, 0), "expired session listed")?;
            }
        }
        // 同じ本人の 30 分の行と 10 分の行。切れた行だけが外れる。
        let [long, short, _, _] = &scenes;
        let who = principal(LIST, 0, 0)?;
        let kept = place(store, LIST, 2, who.clone(), long, true).await?;
        let gone = place(store, LIST, 3, who, short, true).await?;
        let at = short.refused_at[0];
        let got = listed(store, &kept, gone.id(), at).await?;
        check(
            "mixed rows",
            got == (1, 0),
            "expired current session listed or marked",
        )?;
        let got = listed(store, &kept, kept.id(), at).await?;
        check("mixed rows", got == (1, 1), "live session not listed")?;
        Ok(())
    })
}
