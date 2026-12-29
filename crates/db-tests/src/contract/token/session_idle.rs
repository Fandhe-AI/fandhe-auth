//! refresh の回転と持ち主のセッションの無操作の期限の契約テスト（TASK-224 4/8。`SESS-19`・`SESS-20`・`SESS-21`・`AUDB-2`・`AUDB-18`）。
//!
//! 判定は、戻り値・refresh の件数の読み返し・本人の一覧の「最後の操作の時刻」・提示値の照会だけで行う。
//! 拒否の時刻は、絶対期限・失効・refresh の期限では拒否にならない所を選ぶ。
//! 発行の記録と失効の通知の件数は共通の読み返しに無いので、この表では見ない（各実装の試験で確かめる）。
//! 失敗の理由は段の名前と試行の番号だけで、値・ID・本人を出さない（SECR-23〜27）。
//! 名前・定数は仮称で人の確認待ち。この合格で行を確定にしない（ACPT-7）。

use super::agent_reuse::AgentLineageSeed;
use super::session_validity::{SessionOwnedRefreshSeed, baseline, count};
use super::{
    ATTEMPTS, POINTS, Refresh, RefreshInterruptedRotate, RefreshReuseEffects, RefreshReuseReadBack,
    T, client, client_of, recorded, rotate, rotate_as,
};
use crate::contract::join_all;
use crate::contract::session::{
    ONE_MINUTE_INTERVAL, SessionValueHashSource, assign_standard_scope, presented, touch_interval,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, ChangeKind, PresentedSession, PrincipalId, Recorded,
    RefreshRotationOutcome, SessionId, SessionLineageId, SessionRecord, SessionRevocation,
    SessionStore, SessionTouchOutcome, StoreError, TokenStore,
};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

// 時刻と長さは試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = T;
const MINUTE_MS: i64 = 60_000;
const IDLE: Duration = Duration::from_secs(30 * 60);
/// 作成直後の行の無操作の期限（ちょうどは期限切れ）。
const DEADLINE: i64 = CREATED + 30 * MINUTE_MS;
const DAY_EXPIRES: i64 = CREATED + 24 * 60 * MINUTE_MS;
const REFRESH_EXP: i64 = CREATED + 10 * 60 * MINUTE_MS;

// jti と行の印。ほかの表と重ならない値。
const TAG_BOUNDARY: u8 = 0x4F;
const TAG_ACTIVITY: u8 = 0xFA;
const TAG_REUSE: u8 = 0xFB;
const TAG_CONCURRENT: u8 = 0xFC;

/// 回転と無操作の期限の契約のケース表。0 件を合格と読まない（AUDB-6）。
pub fn session_idle_rotation_cases<S>() -> Vec<Case<S>>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack
        + RefreshInterruptedRotate
        + AgentLineageSeed,
{
    vec![
        Case {
            id: "SESS-19/rotate-idle-boundary",
            run: boundary::<S>,
        },
        Case {
            id: "SESS-21/rotate-idle-stays-dead",
            run: stays_dead::<S>,
        },
        Case {
            id: "SESS-20/rotate-records-every-time",
            run: records_every_time::<S>,
        },
        Case {
            id: "SESS-19/rotate-extends-idle",
            run: extends_idle::<S>,
        },
        Case {
            id: "SESS-18/rotate-keeps-absolute-expiry",
            run: absolute_expiry::<S>,
        },
        Case {
            id: "SESS-19/rotate-never-rewinds",
            run: never_rewinds::<S>,
        },
        Case {
            id: "AUDB-2/rotate-failure-keeps-activity",
            run: failure_keeps_activity::<S>,
        },
        Case {
            id: "AUDB-18/reuse-under-idle-expiry",
            run: reuse_under_idle_expiry::<S>,
        },
        Case {
            id: "SESS-19/rotate-concurrent-activity",
            run: concurrent::<S>,
        },
        Case {
            id: "SESS-19/agent-lineage-has-no-idle",
            run: agent_has_no_idle::<S>,
        },
    ]
}

/// 置いたセッションと、その持ち主の系列の最初の refresh。
struct Owned {
    presented: PresentedSession,
    principal: (u8, u8),
    id: SessionId,
    first: Refresh,
}

fn principal_of((tag, role): (u8, u8)) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![tag, role, 0x4F, 0xA7]).ok_or_else(|| "principal".to_owned())
}

/// 作成時刻 `CREATED`・無操作の期限 30 分の行を置き、未消費の refresh を 1 件結ぶ。
async fn place<S: SessionStore + SessionValueHashSource + SessionOwnedRefreshSeed>(
    store: &S,
    tag: u8,
    role: u8,
    expires_at_ms: i64,
) -> Result<Owned, String> {
    let p = presented(tag, usize::from(role), 0x4F).ok_or("presented")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![tag, role, 0x4F, 0x5B]).ok_or("lineage")?,
        principal_of((tag, role))?,
        store.session_value_hash(&p),
        CREATED,
        expires_at_ms,
        IDLE,
        CREATED,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup: insert failed".to_owned())?;
    let id = match store.authenticate_session(&p, CREATED).await {
        Ok(Some(found)) => found.session().clone(),
        _ => return Err("setup: placed session not accepted".to_owned()),
    };
    assign_standard_scope(store, &p, CREATED).await?;
    let first = Refresh::numbered(tag, role, 0);
    store
        .seed_session_refresh(&id, &first.issue(REFRESH_EXP)?, &client()?)
        .await
        .map_err(|_| "setup: seed refresh failed".to_owned())?;
    Ok(Owned {
        presented: p,
        principal: (tag, role),
        id,
        first,
    })
}

/// 本人の行の（最後の操作の時刻、絶対期限）。絶対期限の内・未失効の行だけが読める。
async fn row<S: SessionStore>(store: &S, owned: &Owned, stage: &str) -> Result<(i64, i64), String> {
    let principal = principal_of(owned.principal)?;
    let rows = store
        .list_principal_sessions(&principal, None, CREATED + 1)
        .await
        .map_err(|_| format!("{stage}: list not ok"))?;
    match rows.as_slice() {
        [r] => Ok((r.last_active_at_ms(), r.expires_at_ms())),
        _ => Err(format!("{stage}: {} rows", rows.len())),
    }
}

async fn expect_activity<S: SessionStore>(
    store: &S,
    owned: &Owned,
    want: i64,
    stage: &str,
) -> Result<(), String> {
    if row(store, owned, stage).await?.0 == want {
        Ok(())
    } else {
        Err(format!("{stage}: unexpected last activity"))
    }
}

async fn expect_rotated<S: TokenStore>(
    store: &S,
    from: &Refresh,
    to: &Refresh,
    now_ms: i64,
    stage: &str,
) -> Result<(), String> {
    match rotate(store, from, to, REFRESH_EXP, now_ms)?.await {
        Ok(RefreshRotationOutcome::Rotated) => Ok(()),
        _ => Err(format!("{stage}: not Rotated")),
    }
}

async fn expect_uniform<S: TokenStore>(
    store: &S,
    from: &Refresh,
    to: &Refresh,
    now_ms: i64,
    base: StoreError,
    stage: &str,
) -> Result<(), String> {
    match rotate(store, from, to, REFRESH_EXP, now_ms)?.await {
        Err(e) if e == base => Ok(()),
        _ => Err(format!("{stage}: not the uniform rejection")),
    }
}

async fn effects<S: RefreshReuseReadBack>(
    store: &S,
    jtis: &[&Refresh],
) -> Result<RefreshReuseEffects, String> {
    count(store, jtis, CREATED).await
}

fn next(tag: u8, role: u8, n: u32) -> Refresh {
    Refresh::numbered(tag, role, n)
}

/// 別々の行で、期限の 1 ms 前は成立して時刻を進め、ちょうどと 1 ms 後は拒否して何も変えない。
fn boundary<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_BOUNDARY, 0).await?;
        let early = place(store, TAG_BOUNDARY, 1, DAY_EXPIRES).await?;
        let r1 = next(TAG_BOUNDARY, 1, 1);
        expect_rotated(store, &early.first, &r1, DEADLINE - 1, "before deadline").await?;
        expect_activity(store, &early, DEADLINE - 1, "before deadline").await?;

        for (role, at, stage) in [
            (2, DEADLINE, "at deadline"),
            (3, DEADLINE + 1, "after deadline"),
        ] {
            let owned = place(store, TAG_BOUNDARY, role, DAY_EXPIRES).await?;
            let r1 = next(TAG_BOUNDARY, role, 1);
            let before = effects(store, &[&owned.first, &r1]).await?;
            if before.stored != 1 || before.active != 1 {
                return Err(format!("{stage}: state before the rotation"));
            }
            expect_uniform(store, &owned.first, &r1, at, base, stage).await?;
            if effects(store, &[&owned.first, &r1]).await? != before {
                return Err(format!("{stage}: rejected rotation changed stored rows"));
            }
            expect_activity(store, &owned, CREATED, stage).await?;
        }
        Ok(())
    })
}

/// 切れたセッションは、回転を試した後も照会・延長・回転で復活しない。
fn stays_dead<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_BOUNDARY, 1).await?;
        let owned = place(store, TAG_BOUNDARY, 0x10, DAY_EXPIRES).await?;
        let r1 = next(TAG_BOUNDARY, 0x10, 1);
        expect_uniform(store, &owned.first, &r1, DEADLINE, base, "first try").await?;
        for at in [DEADLINE, DEADLINE + 1] {
            if !matches!(
                store.authenticate_session(&owned.presented, at).await,
                Ok(None)
            ) {
                return Err("revived: authenticated after rejected rotation".to_owned());
            }
        }
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        if !matches!(
            store.touch_session(&owned.id, DEADLINE, interval).await,
            Err(StoreError::Rejected(_))
        ) {
            return Err("revived: touched after rejected rotation".to_owned());
        }
        expect_uniform(store, &owned.first, &r1, DEADLINE + 1, base, "second try").await?;
        expect_activity(store, &owned, CREATED, "after rejected rotations").await
    })
}

/// 回転は延長の間引きを受けず毎回書き、ほかのセッションの時刻は変えない。
fn records_every_time<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + SessionOwnedRefreshSeed,
{
    Box::pin(async move {
        let a = place(store, TAG_ACTIVITY, 1, DAY_EXPIRES).await?;
        let b = place(store, TAG_ACTIVITY, 2, DAY_EXPIRES).await?;
        let (r1, r2) = (next(TAG_ACTIVITY, 1, 1), next(TAG_ACTIVITY, 1, 2));
        expect_rotated(store, &a.first, &r1, CREATED + 1, "first").await?;
        expect_activity(store, &a, CREATED + 1, "first").await?;
        expect_activity(store, &b, CREATED, "sibling after first").await?;
        expect_rotated(store, &r1, &r2, CREATED + 2, "second").await?;
        expect_activity(store, &a, CREATED + 2, "second").await?;
        expect_activity(store, &b, CREATED, "sibling after second").await
    })
}

/// 2 回続けた回転で期限が延び、延びた期限の境界で照会が変わる。
fn extends_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + SessionOwnedRefreshSeed,
{
    Box::pin(async move {
        let owned = place(store, TAG_ACTIVITY, 3, DAY_EXPIRES).await?;
        let (r1, r2) = (next(TAG_ACTIVITY, 3, 1), next(TAG_ACTIVITY, 3, 2));
        let first = CREATED + 20 * MINUTE_MS;
        // 作成直後の期限（30 分）を過ぎているが、1 回目の回転で延びた期限の内。
        let second = CREATED + 45 * MINUTE_MS;
        expect_rotated(store, &owned.first, &r1, first, "first").await?;
        expect_rotated(store, &r1, &r2, second, "second").await?;
        let deadline = second + 30 * MINUTE_MS;
        if !matches!(
            store
                .authenticate_session(&owned.presented, deadline - 1)
                .await,
            Ok(Some(_))
        ) {
            return Err("extended session not accepted before the new deadline".to_owned());
        }
        if !matches!(
            store.authenticate_session(&owned.presented, deadline).await,
            Ok(None)
        ) {
            return Err("accepted at the new deadline".to_owned());
        }
        Ok(())
    })
}

/// 回転は絶対期限を延ばさない。
fn absolute_expiry<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_ACTIVITY, 0).await?;
        let expires = CREATED + 40 * MINUTE_MS;
        let owned = place(store, TAG_ACTIVITY, 4, expires).await?;
        let (r1, r2, r3) = (
            next(TAG_ACTIVITY, 4, 1),
            next(TAG_ACTIVITY, 4, 2),
            next(TAG_ACTIVITY, 4, 3),
        );
        let first = CREATED + 20 * MINUTE_MS;
        expect_rotated(store, &owned.first, &r1, first, "first").await?;
        expect_rotated(store, &r1, &r2, expires - 1, "before expiry").await?;
        if row(store, &owned, "after rotations").await? != (expires - 1, expires) {
            return Err("absolute expiry or last activity moved".to_owned());
        }
        expect_uniform(store, &r2, &r3, expires, base, "at absolute expiry").await
    })
}

/// 記録より古い時刻の回転は成立しても時刻を戻さない。
fn never_rewinds<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + SessionOwnedRefreshSeed,
{
    Box::pin(async move {
        let owned = place(store, TAG_ACTIVITY, 5, DAY_EXPIRES).await?;
        let r1 = next(TAG_ACTIVITY, 5, 1);
        let later = CREATED + 20 * MINUTE_MS;
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        if store.touch_session(&owned.id, later, interval).await
            != Ok(SessionTouchOutcome::Recorded)
        {
            return Err("setup: touch not recorded".to_owned());
        }
        expect_rotated(store, &owned.first, &r1, CREATED + 10 * MINUTE_MS, "older").await?;
        expect_activity(store, &owned, later, "after older rotation").await
    })
}

/// 途中の失敗・新しい値の衝突では時刻が進まない。成功すれば進む（陽性対照）。
fn failure_keeps_activity<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshInterruptedRotate,
{
    Box::pin(async move {
        let owned = place(store, TAG_ACTIVITY, 6, DAY_EXPIRES).await?;
        let other = place(store, TAG_ACTIVITY, 7, DAY_EXPIRES).await?;
        let r1 = next(TAG_ACTIVITY, 6, 1);
        let at = CREATED + 10 * MINUTE_MS;
        for (point, _) in POINTS {
            let rotation = recorded(&owned.first, &r1, REFRESH_EXP, at)?;
            if store
                .rotate_refresh_interrupted(rotation, point)
                .await
                .is_ok()
            {
                return Err("interrupted rotation succeeded".to_owned());
            }
            expect_activity(store, &owned, CREATED, "after interrupted rotation").await?;
        }
        // 新しい値が、ほかの系列の保存済みの値と同じ。
        if rotate(store, &owned.first, &other.first, REFRESH_EXP, at)?
            .await
            .is_ok()
        {
            return Err("colliding rotation succeeded".to_owned());
        }
        expect_activity(store, &owned, CREATED, "after colliding rotation").await?;
        expect_rotated(store, &owned.first, &r1, at, "control").await?;
        expect_activity(store, &owned, at, "control").await
    })
}

/// 発行先の消費済みの提示は無操作の期限が切れていても再利用として扱い、発行先でない提示は何も変えない。
/// 未消費の提示は一様の拒否。どれも時刻を進めない。
fn reuse_under_idle_expiry<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_REUSE, 0).await?;
        let other = client_of(b"idle-other-client")?;
        let used = CREATED + 10 * MINUTE_MS;
        let dead = used + 30 * MINUTE_MS;
        for (role, at, stage) in [
            (1, dead, "at deadline"),
            (2, dead + 1, "after deadline"),
            (3, used + 1, "while valid"),
        ] {
            let owned = place(store, TAG_REUSE, role, DAY_EXPIRES).await?;
            let (r1, r2) = (next(TAG_REUSE, role, 1), next(TAG_REUSE, role, 2));
            expect_rotated(store, &owned.first, &r1, used, stage).await?;
            let all = [&owned.first, &r1, &r2];
            let before = effects(store, &all).await?;
            if rotate_as(store, &other, &owned.first, &r2, REFRESH_EXP, at)?.await != Err(base) {
                return Err(format!("{stage}: other client was not rejected uniformly"));
            }
            if effects(store, &all).await? != before {
                return Err(format!("{stage}: other client changed stored rows"));
            }
            if at >= dead {
                expect_uniform(store, &r1, &r2, at, base, stage).await?;
                if effects(store, &all).await? != before {
                    return Err(format!("{stage}: idle rejection changed stored rows"));
                }
            }
            if rotate(store, &owned.first, &r2, REFRESH_EXP, at)?.await
                != Ok(RefreshRotationOutcome::ReuseDetected)
            {
                return Err(format!("{stage}: reuse was not detected"));
            }
            let after = effects(store, &all).await?;
            if after.stored != 2 || after.active != 0 || after.revoked_records != 2 {
                return Err(format!("{stage}: lineage was not revoked"));
            }
            expect_activity(store, &owned, used, stage).await?;
        }
        Ok(())
    })
}

type Step<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// 同時の回転と延長は、どちらの順でも新しい方の時刻を残す。同時の失効では、失効の後に成立しない。
fn concurrent<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + SessionOwnedRefreshSeed,
{
    Box::pin(async move {
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        let base = baseline(store, TAG_CONCURRENT, 0).await?;
        let (older, newer) = (CREATED + 20 * MINUTE_MS, CREATED + 25 * MINUTE_MS);
        for n in 0..ATTEMPTS {
            let role = u8::try_from(n).map_err(|_| "role".to_owned())?;
            let owned = place(store, TAG_CONCURRENT, role, DAY_EXPIRES).await?;
            let r1 = next(TAG_CONCURRENT, role, 1);
            let odd = n % 2 == 1;
            let (rotate_at, touch_at) = if odd { (older, newer) } else { (newer, older) };
            // 保存先の呼び出しは async の中で行い、並べた順に始まるようにする。
            let rotation = recorded(&owned.first, &r1, REFRESH_EXP, rotate_at)?;
            let rotation: Step<'_> = Box::pin(async move {
                store.rotate_refresh(rotation).await == Ok(RefreshRotationOutcome::Rotated)
            });
            let id = owned.id.clone();
            let touch: Step<'_> =
                Box::pin(async move { store.touch_session(&id, touch_at, interval).await.is_ok() });
            let steps = if odd {
                vec![touch, rotation]
            } else {
                vec![rotation, touch]
            };
            if join_all(steps).await != [true, true] {
                return Err(format!("attempt {n}: concurrent touch or rotation failed"));
            }
            expect_activity(store, &owned, newer, "concurrent touch").await?;

            // 失効との同時。回転は成立か一様の拒否で、失効の後は認証も回転も通らない。
            let r2 = next(TAG_CONCURRENT, role, 2);
            let rotation = recorded(&r1, &r2, REFRESH_EXP, newer + 1)?;
            let rotation: Step<'_> = Box::pin(async move {
                match store.rotate_refresh(rotation).await {
                    Ok(RefreshRotationOutcome::Rotated) => true,
                    Err(e) => e == base,
                    Ok(_) => false,
                }
            });
            let revocation = SessionRevocation::new(owned.id.clone(), newer + 1);
            let revocation = Recorded::new(revocation, ChangeKind::Revocation);
            let revoke: Step<'_> =
                Box::pin(async move { store.revoke_session(revocation).await.is_ok() });
            if join_all(vec![rotation, revoke]).await != [true, true] {
                return Err(format!("attempt {n}: concurrent revocation failed"));
            }
            if !matches!(
                store
                    .authenticate_session(&owned.presented, newer + 2)
                    .await,
                Ok(None)
            ) {
                return Err(format!("attempt {n}: revived after revocation"));
            }
        }
        Ok(())
    })
}

/// 登録が持ち主の系列には無操作の期限が無い。
fn agent_has_no_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + AgentLineageSeed,
{
    Box::pin(async move {
        let registration = AgentRegistrationId::new(vec![TAG_ACTIVITY, 8, 0x4F])
            .ok_or_else(|| "registration".to_owned())?;
        store
            .seed_agent(
                &registration,
                &principal_of((TAG_ACTIVITY, 8))?,
                b"idle-agent-client",
            )
            .await
            .map_err(|_| "setup: seed agent failed".to_owned())?;
        let owner = client_of(b"idle-agent-client")?;
        let (r0, r1) = (next(TAG_ACTIVITY, 8, 0), next(TAG_ACTIVITY, 8, 1));
        store
            .seed_agent_lineage(&registration, &r0.issue(REFRESH_EXP)?, &owner)
            .await
            .map_err(|_| "setup: seed agent lineage failed".to_owned())?;
        match rotate_as(store, &owner, &r0, &r1, REFRESH_EXP, REFRESH_EXP - 1)?.await {
            Ok(RefreshRotationOutcome::Rotated) => Ok(()),
            _ => Err("agent lineage rotation was not Rotated".to_owned()),
        }
    })
}
