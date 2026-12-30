//! refresh の回転と持ち主のセッションの無操作の期限の契約テスト（TASK-224 4/8。`SESS-19`・`SESS-20`・`SESS-21`・`AUDB-2`・`AUDB-18`）。
//!
//! 判定は、戻り値・refresh の件数の読み返し・本人の一覧の行の全欄・認証時刻とスコープの読み取り・提示値の照会だけで行う。
//! 無操作の期限の長さは読み返せないので、照会の境界で見る。失効した行は一覧に出ず、失効後の時刻は読めない。
//! 拒否の時刻は、絶対期限・失効・refresh の期限では拒否にならない所を選ぶ。
//! 認可コードの交換と、交換で始まる系列は、環境が要るので別の表（[`session_idle_exchange_cases`]）。
//! 成立した交換が最後の操作の時刻を進めるかは見ない（契約が定めていない）。
//! 発行の記録と失効の通知の件数は共通の読み返しに無いので、この表では見ない（各実装の試験で確かめる）。
//! 失敗の理由は段の名前と試行の番号だけで、値・ID・本人を出さない（SECR-23〜27）。
//! 名前・定数は仮称で人の確認待ち。この合格で行を確定にしない（ACPT-7）。

use super::agent_reuse::AgentLineageSeed;
use super::session_validity::{SessionOwnedRefreshSeed, baseline, count};
use super::{
    ATTEMPTS, POINTS, Refresh, RefreshInterruptedRotate, RefreshReuseEffects, RefreshReuseReadBack,
    T, client, client_of, recorded, revoke_as, rotate, rotate_as,
};
use crate::contract::auth_code::{binding_for, recorded_issued, test_grant};
use crate::contract::session::{
    ONE_MINUTE_INTERVAL, SessionRecoveryScopeSeed, SessionValueHashSource, assign_standard_scope,
    presented, seed_recovery_scope, touch_interval,
};
use crate::contract::{join_all, yield_once};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AgentRegistrationId, AuthCodeClientId, AuthCodeGrantId, AuthCodeStore,
    AuthCodeValue, ChangeKind, IssuedTokenSet, NewAuthCode, PresentedSession, PrincipalId,
    PrincipalSessionSummary, Recorded, RefreshRotationOutcome, Rejection, SessionAuthentication,
    SessionHandle, SessionId, SessionLineageId, SessionRecord, SessionRevocation, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError, TokenStore,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

// 時刻と長さは試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = T;
const MINUTE_MS: i64 = 60_000;
const IDLE: Duration = Duration::from_secs(30 * 60);
/// 作成直後の行の無操作の期限（ちょうどは期限切れ）。
const DEADLINE: i64 = CREATED + 30 * MINUTE_MS;
const DAY_EXPIRES: i64 = CREATED + 24 * 60 * MINUTE_MS;
const REFRESH_EXP: i64 = CREATED + 10 * 60 * MINUTE_MS;
/// 同時の操作の `Retryable` のやり直しの上限（`AUDB-29`・`AUDB-30`）。競争者の数より多い。
const RETRIES: u32 = 16;

// jti と行の印。ほかの表と重ならない値。
const TAG_BOUNDARY: u8 = 0x4F;
const TAG_ACTIVITY: u8 = 0xFA;
const TAG_REUSE: u8 = 0xFB;
const TAG_CONCURRENT: u8 = 0xFC;
const TAG_EXCHANGE: u8 = 0x2D;

/// 回転と無操作の期限の契約のケース表。0 件を合格と読まない（AUDB-6）。
pub fn session_idle_rotation_cases<S>() -> Vec<Case<S>>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack
        + RefreshInterruptedRotate
        + AgentLineageSeed
        + SessionRecoveryScopeSeed,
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
            id: "SESS-18/rotate-changes-only-activity",
            run: changes_only_activity::<S>,
        },
        Case {
            id: "SESS-19/rotate-rejections-keep-rows",
            run: rejections_keep_rows::<S>,
        },
        Case {
            id: "SESS-19/rotate-unrepresentable-deadline",
            run: unrepresentable_deadline::<S>,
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

/// 認可コードの交換と持ち主のセッションの無操作の期限の表（`SESS-19`）。交換で始まる系列の回転も見る。
/// 0 件を合格と読まない（AUDB-6）。
pub fn session_idle_exchange_cases<S>() -> Vec<Case<S>>
where
    S: TokenStore + SessionStore + SessionValueHashSource + AuthCodeStore + RefreshReuseReadBack,
{
    vec![
        Case {
            id: "SESS-19/rotate-exchanged-lineage-idle",
            run: exchanged_lineage::<S>,
        },
        Case {
            id: "SESS-19/exchange-idle-boundary",
            run: exchange_boundary::<S>,
        },
        Case {
            id: "SESS-19/exchange-idle-unrepresentable",
            run: exchange_unrepresentable::<S>,
        },
        Case {
            id: "SESS-19/exchange-idle-keeps-replay-revocation",
            run: exchange_replay::<S>,
        },
        Case {
            id: "SESS-19/exchange-idle-precedes-binding-and-scope",
            run: exchange_precedence::<S>,
        },
        Case {
            id: "SESS-19/exchange-idle-after-extension",
            run: exchange_extended::<S>,
        },
    ]
}

/// 置いたセッションと、その持ち主の系列の最初の refresh。
struct Owned {
    presented: PresentedSession,
    principal: (u8, u8),
    id: SessionId,
    /// 置いた直後の一覧の行。以後に変わってよいのは最後の操作の時刻だけ。
    row: PrincipalSessionSummary,
    first: Refresh,
}

/// 置く行の形。`scoped` が `false` の行は、スコープを保存しない。
#[derive(Clone, Copy)]
struct Shape {
    principal: (u8, u8),
    created: i64,
    expires: i64,
    idle: Duration,
    scoped: bool,
}

impl Shape {
    fn of(tag: u8, role: u8, expires: i64) -> Self {
        Self {
            principal: (tag, role),
            created: CREATED,
            expires,
            idle: IDLE,
            scoped: true,
        }
    }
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
    place_shaped(store, tag, role, Shape::of(tag, role, expires_at_ms)).await
}

/// 行を置く。refresh は結ばない。
async fn place_session<S: SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    role: u8,
    shape: Shape,
) -> Result<(PresentedSession, SessionId), String> {
    let p = presented(tag, usize::from(role), 0x4F).ok_or("presented")?;
    // 個別失効の識別子も置き、回転で変わらないことを見る。行ごとに違う値にする。
    let handle = SessionHandle::new(format!("{tag:02x}{role:02x}{}", "A".repeat(18)))
        .ok_or_else(|| "handle".to_owned())?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![tag, role, 0x4F, 0x5B]).ok_or("lineage")?,
        principal_of(shape.principal)?,
        store.session_value_hash(&p),
        shape.created,
        shape.expires,
        shape.idle,
        shape.created,
    )
    .map_err(|_| "record".to_owned())?
    .with_handle(handle);
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup: insert failed".to_owned())?;
    let id = match store.authenticate_session(&p, shape.created).await {
        Ok(Some(found)) => found.session().clone(),
        _ => return Err("setup: placed session not accepted".to_owned()),
    };
    if shape.scoped {
        assign_standard_scope(store, &p, shape.created).await?;
    }
    Ok((p, id))
}

async fn place_shaped<S: SessionStore + SessionValueHashSource + SessionOwnedRefreshSeed>(
    store: &S,
    tag: u8,
    role: u8,
    shape: Shape,
) -> Result<Owned, String> {
    let (p, id) = place_session(store, tag, role, shape).await?;
    let first = Refresh::numbered(tag, role, 0);
    store
        .seed_session_refresh(&id, &first.issue(REFRESH_EXP)?, &client()?)
        .await
        .map_err(|_| "setup: seed refresh failed".to_owned())?;
    let row = row_of(store, shape.principal, shape.created, "setup").await?;
    Ok(Owned {
        presented: p,
        principal: shape.principal,
        id,
        row,
        first,
    })
}

/// 行を置き、認可コードの交換で始まる系列を結ぶ。交換は期限の内で行う。返すクライアントは系列の発行先。
async fn place_exchanged<S: SessionStore + SessionValueHashSource + AuthCodeStore>(
    store: &S,
    role: u8,
    idle: Duration,
) -> Result<(Owned, AuthCodeClientId), String> {
    let shape = Shape {
        idle,
        ..Shape::of(TAG_ACTIVITY, role, DAY_EXPIRES)
    };
    let (p, id) = place_session(store, TAG_ACTIVITY, role, shape).await?;
    let mut grant_id = vec![TAG_ACTIVITY, role];
    grant_id.resize(32, TAG_ACTIVITY);
    let grant_id = AuthCodeGrantId::new(grant_id).ok_or("grant id")?;
    let grant = test_grant(grant_id, 1).ok_or("grant")?;
    let client = grant.client().clone();
    let value =
        AuthCodeValue::new(super::runtime_secret(TAG_ACTIVITY, role, 0)).ok_or("code value")?;
    let binding = binding_for(&grant);
    let code = NewAuthCode::new(value, grant, id.clone(), CREATED + MINUTE_MS);
    store
        .issue_auth_code(&code)
        .await
        .map_err(|_| "setup: issue code failed".to_owned())?;
    let first = Refresh::numbered(TAG_ACTIVITY, role, 0);
    let mut jti = vec![0xA9];
    jti.extend_from_slice(&first.jti);
    let set = IssuedTokenSet::new(
        first.issue(REFRESH_EXP)?,
        AccessTokenJti::new(jti).ok_or("access jti")?,
        REFRESH_EXP,
    );
    store
        .exchange_auth_code(code.value(), &binding, CREATED + 1, recorded_issued(&set))
        .await
        .map_err(|_| "setup: exchange failed".to_owned())?;
    let row = row_of(store, shape.principal, shape.created, "setup").await?;
    let owned = Owned {
        presented: p,
        principal: shape.principal,
        id,
        row,
        first,
    };
    Ok((owned, client))
}

/// 本人の一覧。作成時刻の順にする。絶対期限の内・未失効の行だけが読める。
async fn rows<S: SessionStore>(
    store: &S,
    principal: (u8, u8),
    stage: &str,
) -> Result<Vec<PrincipalSessionSummary>, String> {
    let principal = principal_of(principal)?;
    let mut rows = store
        .list_principal_sessions(&principal, None, CREATED + 10)
        .await
        .map_err(|_| format!("{stage}: list not ok"))?;
    rows.sort_by_key(PrincipalSessionSummary::created_at_ms);
    Ok(rows)
}

/// 作成時刻で 1 行を選ぶ。
async fn row_of<S: SessionStore>(
    store: &S,
    principal: (u8, u8),
    created: i64,
    stage: &str,
) -> Result<PrincipalSessionSummary, String> {
    let rows = rows(store, principal, stage).await?;
    let mut found = rows.into_iter().filter(|r| r.created_at_ms() == created);
    match (found.next(), found.next()) {
        (Some(r), None) => Ok(r),
        _ => Err(format!("{stage}: row not found once")),
    }
}

/// 最後の操作の時刻だけを置き換えた行。
fn with_activity(row: &PrincipalSessionSummary, at_ms: i64) -> PrincipalSessionSummary {
    let next = PrincipalSessionSummary::new(
        row.created_at_ms(),
        row.auth_time_ms(),
        at_ms,
        row.expires_at_ms(),
        row.is_current(),
    );
    match row.handle() {
        Some(h) => next.with_handle(h.clone()),
        None => next,
    }
}

/// 行の全欄が、置いた時と同じで、最後の操作の時刻だけが `want`。
async fn expect_activity<S: SessionStore>(
    store: &S,
    owned: &Owned,
    want: i64,
    stage: &str,
) -> Result<(), String> {
    let now = row_of(store, owned.principal, owned.row.created_at_ms(), stage).await?;
    if now == with_activity(&owned.row, want) {
        Ok(())
    } else {
        Err(format!("{stage}: unexpected row"))
    }
}

/// 読み返せる状態の全部: 本人の行・各行の認証時刻とスコープと本人・系列ごとの件数。
#[derive(PartialEq)]
struct View {
    rows: Vec<PrincipalSessionSummary>,
    auth: Vec<(Option<SessionAuthentication>, bool)>,
    refresh: Vec<RefreshReuseEffects>,
}

/// `lineages` は系列の refresh とその期限。期限の前後の件数で期限の変化も見る。
async fn view<S: SessionStore + RefreshReuseReadBack>(
    store: &S,
    principal: (u8, u8),
    sessions: &[&Owned],
    lineages: &[(&Refresh, i64)],
    stage: &str,
) -> Result<View, String> {
    let at = CREATED + 10;
    let mut auth = Vec::new();
    for owned in sessions {
        let read = store
            .session_authentication(&owned.id, at)
            .await
            .map_err(|_| format!("{stage}: authentication not ok"))?;
        let same_principal = match store.authenticate_session(&owned.presented, at).await {
            Ok(Some(found)) => *found.principal() == principal_of(owned.principal)?,
            _ => false,
        };
        auth.push((read, same_principal));
    }
    let mut refresh = Vec::new();
    for (r, expires) in lineages {
        for now in [expires - 1, *expires] {
            refresh.push(count(store, &[r], now).await?);
        }
    }
    Ok(View {
        rows: rows(store, principal, stage).await?,
        auth,
        refresh,
    })
}

/// 照会が `deadline` の 1 ms 前は通り、ちょうどは通らない。
async fn expect_deadline<S: SessionStore>(
    store: &S,
    owned: &Owned,
    deadline: i64,
    stage: &str,
) -> Result<(), String> {
    let before = store
        .authenticate_session(&owned.presented, deadline - 1)
        .await;
    let at = store.authenticate_session(&owned.presented, deadline).await;
    match (before, at) {
        (Ok(Some(_)), Ok(None)) => Ok(()),
        _ => Err(format!("{stage}: unexpected idle deadline")),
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
            expect_deadline(store, &owned, DEADLINE, stage).await?;
        }

        // 期限の長さは行の値で、固定の長さで判定しない（SESS-24）。
        for (role, minutes, after, stage) in [
            (4, 45_u32, -1, "longer, before deadline"),
            (5, 45, 0, "longer, at deadline"),
            (6, 20, -1, "shorter, before deadline"),
            (7, 20, 0, "shorter, at deadline"),
        ] {
            let shape = Shape {
                idle: Duration::from_secs(u64::from(minutes) * 60),
                ..Shape::of(TAG_BOUNDARY, role, DAY_EXPIRES)
            };
            let owned = place_shaped(store, TAG_BOUNDARY, role, shape).await?;
            let r1 = next(TAG_BOUNDARY, role, 1);
            let at = CREATED + i64::from(minutes) * MINUTE_MS + after;
            if after < 0 {
                expect_rotated(store, &owned.first, &r1, at, stage).await?;
                expect_activity(store, &owned, at, stage).await?;
                expect_deadline(store, &owned, at + i64::from(minutes) * MINUTE_MS, stage).await?;
            } else {
                expect_uniform(store, &owned.first, &r1, at, base, stage).await?;
                expect_activity(store, &owned, CREATED, stage).await?;
                let deadline = CREATED + i64::from(minutes) * MINUTE_MS;
                expect_deadline(store, &owned, deadline, stage).await?;
            }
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

        // 延長で延びた期限も回転が使う。作成直後の期限を過ぎた回転が成立する。
        let owned = place(store, TAG_ACTIVITY, 0x0B, DAY_EXPIRES).await?;
        let r1 = next(TAG_ACTIVITY, 0x0B, 1);
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        if store
            .touch_session(&owned.id, CREATED + 20 * MINUTE_MS, interval)
            .await
            != Ok(SessionTouchOutcome::Recorded)
        {
            return Err("setup: touch not recorded".to_owned());
        }
        let at = CREATED + 40 * MINUTE_MS;
        expect_rotated(store, &owned.first, &r1, at, "after touch").await?;
        expect_activity(store, &owned, at, "after touch").await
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
        expect_activity(store, &owned, expires - 1, "after rotations").await?;
        expect_uniform(store, &r2, &r3, expires, base, "at absolute expiry").await?;
        expect_activity(store, &owned, expires - 1, "at absolute expiry").await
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

/// 回転で変わるのは持ち主の行の最後の操作の時刻だけ。同じ本人の別のセッションと別の系列は何も変わらない（`SESS-18`）。
fn changes_only_activity<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        let principal = (TAG_ACTIVITY, 0x20);
        let owner = place(store, TAG_ACTIVITY, 0x20, DAY_EXPIRES).await?;
        let sibling_shape = Shape {
            principal,
            created: CREATED + 1,
            expires: DAY_EXPIRES - MINUTE_MS,
            idle: Duration::from_secs(45 * 60),
            scoped: true,
        };
        let sibling = place_shaped(store, TAG_ACTIVITY, 0x21, sibling_shape).await?;
        // 持ち主のセッションの 2 本目の系列。
        let second = next(TAG_ACTIVITY, 0x22, 0);
        let second_expires = REFRESH_EXP - MINUTE_MS;
        store
            .seed_session_refresh(&owner.id, &second.issue(second_expires)?, &client()?)
            .await
            .map_err(|_| "setup: seed second refresh failed".to_owned())?;
        let sessions = [&owner, &sibling];
        let lineages = [(&second, second_expires), (&sibling.first, REFRESH_EXP)];
        let mut want = view(store, principal, &sessions, &lineages, "before").await?;

        let r1 = next(TAG_ACTIVITY, 0x20, 1);
        let at = CREATED + 10 * MINUTE_MS;
        expect_rotated(store, &owner.first, &r1, at, "rotation").await?;
        match want.rows.first_mut() {
            Some(first) => *first = with_activity(first, at),
            None => return Err("no rows".to_owned()),
        }
        if view(store, principal, &sessions, &lineages, "after").await? != want {
            return Err("rotation changed something else".to_owned());
        }
        let issued = [(&r1, REFRESH_EXP)];
        let live = view(store, principal, &[], &issued, "issued").await?;
        if live.refresh.iter().map(|e| e.active).ne([1, 0]) {
            return Err("issued refresh has another expiry".to_owned());
        }
        expect_deadline(store, &owner, at + 30 * MINUTE_MS, "owner").await?;
        expect_deadline(store, &sibling, CREATED + 1 + 45 * MINUTE_MS, "sibling").await
    })
}

/// 次の拒否した回転は何も変えない: 知らない値・refresh の期限切れ・系列の失効・スコープ未保存・復旧スコープ・
/// 失効したセッション・絶対期限・無操作の期限・別のクライアント・新しい値の衝突。
fn rejections_keep_rows<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack
        + SessionRecoveryScopeSeed,
{
    Box::pin(async move {
        let base = baseline(store, TAG_ACTIVITY, 9).await?;
        let principal = (TAG_ACTIVITY, 0x30);
        let at = CREATED + 10 * MINUTE_MS;
        let main = place(store, TAG_ACTIVITY, 0x30, DAY_EXPIRES).await?;
        let short_shape = Shape {
            principal,
            created: CREATED + 1,
            expires: CREATED + 20 * MINUTE_MS,
            idle: IDLE,
            scoped: true,
        };
        let short = place_shaped(store, TAG_ACTIVITY, 0x31, short_shape).await?;
        let unscoped_shape = Shape {
            principal,
            created: CREATED + 2,
            expires: DAY_EXPIRES,
            idle: IDLE,
            scoped: false,
        };
        let unscoped = place_shaped(store, TAG_ACTIVITY, 0x32, unscoped_shape).await?;
        let ended_shape = Shape {
            principal,
            created: CREATED + 3,
            expires: DAY_EXPIRES,
            idle: IDLE,
            scoped: true,
        };
        let ended = place_shaped(store, TAG_ACTIVITY, 0x37, ended_shape).await?;
        store
            .revoke_session(Recorded::new(
                SessionRevocation::new(ended.id.clone(), at),
                ChangeKind::Revocation,
            ))
            .await
            .map_err(|_| "setup: revoke session failed".to_owned())?;
        let recovery_shape = Shape {
            principal,
            created: CREATED + 4,
            expires: DAY_EXPIRES,
            idle: IDLE,
            scoped: false,
        };
        let recovery = place_shaped(store, TAG_ACTIVITY, 0x38, recovery_shape).await?;
        seed_recovery_scope(store, &recovery.id, recovery_shape.created).await?;
        // 持ち主のセッションの系列を 2 本足す。期限の短いものと、系列だけを失効させるもの。
        let (stale, gone) = (next(TAG_ACTIVITY, 0x33, 0), next(TAG_ACTIVITY, 0x34, 0));
        let stale_expires = CREATED + 5 * MINUTE_MS;
        for (r, expires) in [(&stale, stale_expires), (&gone, REFRESH_EXP)] {
            store
                .seed_session_refresh(&main.id, &r.issue(expires)?, &client()?)
                .await
                .map_err(|_| "setup: seed refresh failed".to_owned())?;
        }
        revoke_as(store, &client()?, &gone, ChangeKind::Revocation, at)?
            .await
            .map_err(|_| "setup: revoke lineage failed".to_owned())?;

        let sessions = [&main, &short, &unscoped, &ended, &recovery];
        let lineages = [
            (&ended.first, REFRESH_EXP),
            (&recovery.first, REFRESH_EXP),
            (&main.first, REFRESH_EXP),
            (&short.first, REFRESH_EXP),
            (&unscoped.first, REFRESH_EXP),
            (&stale, stale_expires),
            (&gone, REFRESH_EXP),
        ];
        let want = view(store, principal, &sessions, &lineages, "before").await?;

        let unknown = next(TAG_ACTIVITY, 0x35, 0);
        let fresh = next(TAG_ACTIVITY, 0x30, 1);
        for (from, now, stage) in [
            (&unknown, at, "unknown value"),
            (&stale, at, "expired refresh"),
            (&gone, at, "revoked lineage"),
            (&unscoped.first, at, "unsaved scope"),
            (&recovery.first, at, "recovery scope"),
            (&ended.first, at, "revoked session"),
            (&short.first, CREATED + 25 * MINUTE_MS, "absolute expiry"),
            (&main.first, DEADLINE, "idle expiry"),
        ] {
            expect_uniform(store, from, &fresh, now, base, stage).await?;
            if view(store, principal, &sessions, &lineages, stage).await? != want {
                return Err(format!("{stage}: rejection changed something"));
            }
        }
        let other = client_of(b"idle-other-client")?;
        if rotate_as(store, &other, &main.first, &fresh, REFRESH_EXP, at)?.await != Err(base) {
            return Err("other client: not the uniform rejection".to_owned());
        }
        if view(store, principal, &sessions, &lineages, "other client").await? != want {
            return Err("other client: rejection changed something".to_owned());
        }
        // 新しい値が保存済みの値と同じ。
        if rotate(store, &main.first, &short.first, REFRESH_EXP, at)?
            .await
            .is_ok()
        {
            return Err("colliding value: succeeded".to_owned());
        }
        if view(store, principal, &sessions, &lineages, "colliding value").await? != want {
            return Err("colliding value: rejection changed something".to_owned());
        }
        // 復旧の行は、準備の口が期限の長さを決めうるので見ない。
        for (owned, stage) in [(&main, "main"), (&unscoped, "unscoped")] {
            let deadline = owned.row.last_active_at_ms() + 30 * MINUTE_MS;
            expect_deadline(store, owned, deadline, stage).await?;
        }
        // 陽性対照: 同じ時刻の正しい回転は成立する。
        expect_rotated(store, &main.first, &fresh, at, "control").await
    })
}

/// 途中の失敗・新しい値の衝突では何も変わらない。成功すれば時刻が進む（陽性対照）。
fn failure_keeps_activity<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack
        + RefreshInterruptedRotate,
{
    Box::pin(async move {
        let principal = (TAG_ACTIVITY, 6);
        let owned = place(store, TAG_ACTIVITY, 6, DAY_EXPIRES).await?;
        let other_shape = Shape {
            principal,
            created: CREATED + 1,
            ..Shape::of(TAG_ACTIVITY, 7, DAY_EXPIRES)
        };
        let other = place_shaped(store, TAG_ACTIVITY, 7, other_shape).await?;
        let r1 = next(TAG_ACTIVITY, 6, 1);
        let sessions = [&owned, &other];
        let lineages = [
            (&owned.first, REFRESH_EXP),
            (&r1, REFRESH_EXP),
            (&other.first, REFRESH_EXP),
        ];
        let want = view(store, principal, &sessions, &lineages, "before").await?;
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
            if view(store, principal, &sessions, &lineages, "interrupted").await? != want {
                return Err("interrupted rotation changed something".to_owned());
            }
        }
        // 新しい値が、ほかの系列の保存済みの値と同じ。
        if rotate(store, &owned.first, &other.first, REFRESH_EXP, at)?
            .await
            .is_ok()
        {
            return Err("colliding rotation succeeded".to_owned());
        }
        if view(store, principal, &sessions, &lineages, "colliding").await? != want {
            return Err("colliding rotation changed something".to_owned());
        }
        expect_deadline(store, &owned, DEADLINE, "owner").await?;
        expect_deadline(store, &other, DEADLINE + 1, "sibling").await?;
        expect_rotated(store, &owned.first, &r1, at, "control").await?;
        expect_activity(store, &owned, at, "control").await
    })
}

/// 発行先の消費済みの提示は無操作の期限が切れていても再利用として扱い、発行先でない提示は何も変えない。
/// 未消費の提示は一様の拒否。どれも時刻を進めず、再利用は別のセッションの行と系列を変えない。
/// 同じセッションの別の系列を再利用が失効させるかは、契約の文が決めていないので見ない。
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
            // 同じ本人の別のセッションと、持ち主のセッションの別の系列（後者は拒否でだけ見る）。
            let sibling_shape = Shape {
                principal: owned.principal,
                created: CREATED + 1,
                ..Shape::of(TAG_REUSE, 0x10 + role, DAY_EXPIRES)
            };
            let sibling = place_shaped(store, TAG_REUSE, 0x10 + role, sibling_shape).await?;
            let second = next(TAG_REUSE, 0x20 + role, 0);
            store
                .seed_session_refresh(&owned.id, &second.issue(REFRESH_EXP)?, &client()?)
                .await
                .map_err(|_| "setup: seed second refresh failed".to_owned())?;
            let (r1, r2) = (next(TAG_REUSE, role, 1), next(TAG_REUSE, role, 2));
            expect_rotated(store, &owned.first, &r1, used, stage).await?;
            let sessions = [&owned, &sibling];
            let rest = [(&sibling.first, REFRESH_EXP)];
            let lineages = [(&r1, REFRESH_EXP), (&second, REFRESH_EXP), rest[0]];
            let principal = owned.principal;
            let want = view(store, principal, &sessions, &lineages, stage).await?;
            let want_rest = view(store, principal, &sessions, &rest, stage).await?;
            let all = [&owned.first, &r1, &r2];
            let before = effects(store, &all).await?;
            if rotate_as(store, &other, &owned.first, &r2, REFRESH_EXP, at)?.await != Err(base) {
                return Err(format!("{stage}: other client was not rejected uniformly"));
            }
            if effects(store, &all).await? != before
                || view(store, principal, &sessions, &lineages, stage).await? != want
            {
                return Err(format!("{stage}: other client changed stored rows"));
            }
            if at >= dead {
                expect_uniform(store, &r1, &r2, at, base, stage).await?;
                if effects(store, &all).await? != before
                    || view(store, principal, &sessions, &lineages, stage).await? != want
                {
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
            if view(store, principal, &sessions, &rest, stage).await? != want_rest {
                return Err(format!("{stage}: reuse changed something else"));
            }
            expect_deadline(store, &owned, used + 30 * MINUTE_MS, stage).await?;
            expect_deadline(store, &sibling, CREATED + 1 + 30 * MINUTE_MS, stage).await?;
        }
        Ok(())
    })
}

type Step<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// 回転。`Retryable` だけを上限つきでやり直す（`AUDB-29`・`AUDB-30`）。
async fn rotate_retrying<S: TokenStore>(
    store: &S,
    from: &Refresh,
    to: &Refresh,
    now_ms: i64,
) -> Result<Result<RefreshRotationOutcome, StoreError>, String> {
    for _ in 0..RETRIES {
        let out = rotate(store, from, to, REFRESH_EXP, now_ms)?.await;
        if out != Err(StoreError::Retryable) {
            return Ok(out);
        }
        yield_once().await;
    }
    Ok(Err(StoreError::Retryable))
}

async fn touch_retrying<S: SessionStore>(
    store: &S,
    id: &SessionId,
    now_ms: i64,
    interval: SessionTouchInterval,
) -> bool {
    for _ in 0..RETRIES {
        match store.touch_session(id, now_ms, interval).await {
            Err(StoreError::Retryable) => yield_once().await,
            out => return out.is_ok(),
        }
    }
    false
}

async fn revoke_retrying<S: SessionStore>(store: &S, id: &SessionId, at_ms: i64) -> bool {
    for _ in 0..RETRIES {
        let revocation = SessionRevocation::new(id.clone(), at_ms);
        let revocation = Recorded::new(revocation, ChangeKind::Revocation);
        match store.revoke_session(revocation).await {
            Err(StoreError::Retryable) => yield_once().await,
            out => return out.is_ok(),
        }
    }
    false
}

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
            let (from, to) = (&owned.first, &r1);
            let rotation: Step<'_> = Box::pin(async move {
                rotate_retrying(store, from, to, rotate_at).await
                    == Ok(Ok(RefreshRotationOutcome::Rotated))
            });
            let id = &owned.id;
            let touch: Step<'_> =
                Box::pin(async move { touch_retrying(store, id, touch_at, interval).await });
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
            let (from, to) = (&r1, &r2);
            let rotated = AtomicBool::new(false);
            let won = &rotated;
            let rotation: Step<'_> = Box::pin(async move {
                match rotate_retrying(store, from, to, newer + 1).await {
                    Ok(Ok(RefreshRotationOutcome::Rotated)) => {
                        won.store(true, Ordering::SeqCst);
                        true
                    }
                    Ok(Err(e)) => e == base,
                    _ => false,
                }
            });
            let revoke: Step<'_> =
                Box::pin(async move { revoke_retrying(store, id, newer + 1).await });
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
            // 残った未消費の refresh も回転できない。
            let left = if rotated.load(Ordering::SeqCst) {
                &r2
            } else {
                &r1
            };
            let r3 = next(TAG_CONCURRENT, role, 3);
            if rotate_retrying(store, left, &r3, newer + 2).await? != Err(base) {
                return Err(format!("attempt {n}: rotation after revocation"));
            }
        }
        Ok(())
    })
}

/// 登録が持ち主の系列には無操作の期限が無く、回転は本人のセッションを変えない。
fn agent_has_no_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack
        + AgentLineageSeed,
{
    Box::pin(async move {
        let base = baseline(store, TAG_ACTIVITY, 12).await?;
        // 登録の本人のセッション。
        let principal = (TAG_ACTIVITY, 8);
        let owned = place(store, TAG_ACTIVITY, 8, DAY_EXPIRES).await?;
        let registration = AgentRegistrationId::new(vec![TAG_ACTIVITY, 8, 0x4F])
            .ok_or_else(|| "registration".to_owned())?;
        store
            .seed_agent(
                &registration,
                &principal_of(principal)?,
                b"idle-agent-client",
            )
            .await
            .map_err(|_| "setup: seed agent failed".to_owned())?;
        let owner = client_of(b"idle-agent-client")?;
        let (r0, r1) = (next(TAG_ACTIVITY, 0x36, 0), next(TAG_ACTIVITY, 0x36, 1));
        store
            .seed_agent_lineage(&registration, &r0.issue(REFRESH_EXP)?, &owner)
            .await
            .map_err(|_| "setup: seed agent lineage failed".to_owned())?;
        let lineages = [(&owned.first, REFRESH_EXP)];
        let want = view(store, principal, &[&owned], &lineages, "before").await?;
        let other = client_of(b"idle-other-client")?;
        for (client, now, stage) in [
            (&other, REFRESH_EXP - 1, "agent other client"),
            (&owner, REFRESH_EXP, "agent expired refresh"),
        ] {
            if rotate_as(store, client, &r0, &r1, REFRESH_EXP + 1, now)?.await != Err(base) {
                return Err(format!("{stage}: not the uniform rejection"));
            }
            if view(store, principal, &[&owned], &lineages, stage).await? != want {
                return Err(format!("{stage}: rejection changed a session"));
            }
        }
        match rotate_as(store, &owner, &r0, &r1, REFRESH_EXP, REFRESH_EXP - 1)?.await {
            Ok(RefreshRotationOutcome::Rotated) => {}
            _ => return Err("agent lineage rotation was not Rotated".to_owned()),
        }
        if view(store, principal, &[&owned], &lineages, "after").await? != want {
            return Err("agent rotation changed a session".to_owned());
        }
        let r2 = next(TAG_ACTIVITY, 0x36, 2);
        if rotate_as(store, &owner, &r0, &r2, REFRESH_EXP, REFRESH_EXP - 1)?.await
            != Ok(RefreshRotationOutcome::ReuseDetected)
        {
            return Err("agent lineage reuse was not detected".to_owned());
        }
        if view(store, principal, &[&owned], &lineages, "after reuse").await? != want {
            return Err("agent reuse changed a session".to_owned());
        }
        expect_deadline(store, &owned, DEADLINE, "agent").await?;
        Ok(())
    })
}

/// 無操作の期限の和を表せない行の回転は成立しない（`rotate_refresh` の契約）。
/// 延長の間引きの間隔との和を表せない行の延長も成功にしない（`touch_session` の契約）。
fn unrepresentable_deadline<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionValueHashSource
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        // 作成の時は和を表せる。回転で最後の操作の時刻が進むと表せなくなる。
        let created = i64::MAX - 60 * MINUTE_MS;
        let shape = Shape {
            created,
            ..Shape::of(TAG_BOUNDARY, 0x20, i64::MAX)
        };
        let (_, id) = place_session(store, TAG_BOUNDARY, 0x20, shape).await?;
        let r: Vec<Refresh> = (0..4).map(|n| next(TAG_BOUNDARY, 0x20, n)).collect();
        let [r0, r1, r2, r3] = r.as_slice() else {
            return Err("refresh values".to_owned());
        };
        store
            .seed_session_refresh(&id, &r0.issue(i64::MAX)?, &client()?)
            .await
            .map_err(|_| "setup: seed refresh failed".to_owned())?;
        for (from, to, minutes) in [(r0, r1, 20), (r1, r2, 40)] {
            let at = created + minutes * MINUTE_MS;
            if rotate(store, from, to, i64::MAX, at)?.await != Ok(RefreshRotationOutcome::Rotated) {
                return Err("while representable: not Rotated".to_owned());
            }
        }
        let at = created + 45 * MINUTE_MS;
        let before = count(store, &[r2, r3], at).await?;
        if rotate(store, r2, r3, i64::MAX, at)?.await.is_ok() {
            return Err("unrepresentable deadline: rotation succeeded".to_owned());
        }
        if count(store, &[r2, r3], at).await? != before {
            return Err("unrepresentable deadline: stored rows changed".to_owned());
        }

        // 期限の和は表せ、間引きの間隔との和だけを表せない行。
        let created = i64::MAX - 45_000;
        let shape = Shape {
            created,
            idle: Duration::from_secs(30),
            ..Shape::of(TAG_BOUNDARY, 0x21, i64::MAX)
        };
        let (_, id) = place_session(store, TAG_BOUNDARY, 0x21, shape).await?;
        let principal = principal_of(shape.principal)?;
        let before = store
            .list_principal_sessions(&principal, None, created + 1)
            .await
            .map_err(|_| "unrepresentable interval: list failed".to_owned())?;
        if before.len() != 1 {
            return Err("setup: unrepresentable interval row not listed".to_owned());
        }
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        if store
            .touch_session(&id, created + 1, interval)
            .await
            .is_ok()
        {
            return Err("unrepresentable interval: touch succeeded".to_owned());
        }
        if store
            .list_principal_sessions(&principal, None, created + 1)
            .await
            .map_err(|_| "unrepresentable interval: list failed".to_owned())?
            != before
        {
            return Err("unrepresentable interval: stored row changed".to_owned());
        }
        Ok(())
    })
}

/// 交換で始まる系列も、持ち主のセッションの無操作の期限の内だけ回転でき、回転が時刻を進める。
/// 交換が時刻を進めるかは見ず、交換の後に読んだ時刻から期限を数える。
fn exchanged_lineage<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + AuthCodeStore + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_ACTIVITY, 11).await?;
        let idle = 30 * MINUTE_MS;

        let (early, client) = place_exchanged(store, 0x50, IDLE).await?;
        let (r1, r2) = (next(TAG_ACTIVITY, 0x50, 1), next(TAG_ACTIVITY, 0x50, 2));
        let at = early.row.last_active_at_ms() + idle - 1;
        if rotate_as(store, &client, &early.first, &r1, REFRESH_EXP, at)?.await
            != Ok(RefreshRotationOutcome::Rotated)
        {
            return Err("exchanged, before deadline: not Rotated".to_owned());
        }
        expect_activity(store, &early, at, "exchanged, before deadline").await?;

        // 回転した後も同じ期限が掛かる。
        let deadline = at + idle;
        let lineages = [(&r1, REFRESH_EXP)];
        let want = view(store, early.principal, &[&early], &lineages, "rotated").await?;
        if rotate_as(store, &client, &r1, &r2, REFRESH_EXP, deadline)?.await != Err(base) {
            return Err("exchanged, at next deadline: not the uniform rejection".to_owned());
        }
        if view(store, early.principal, &[&early], &lineages, "rejected").await? != want {
            return Err("exchanged, at next deadline: rejection changed something".to_owned());
        }
        expect_deadline(store, &early, deadline, "exchanged, after rotation").await?;

        let (late, client) = place_exchanged(store, 0x51, IDLE).await?;
        let r1 = next(TAG_ACTIVITY, 0x51, 1);
        let deadline = late.row.last_active_at_ms() + idle;
        let lineages = [(&late.first, REFRESH_EXP)];
        let want = view(store, late.principal, &[&late], &lineages, "exchanged").await?;
        if rotate_as(store, &client, &late.first, &r1, REFRESH_EXP, deadline)?.await != Err(base) {
            return Err("exchanged, at deadline: not the uniform rejection".to_owned());
        }
        if view(store, late.principal, &[&late], &lineages, "rejected").await? != want {
            return Err("exchanged, at deadline: rejection changed something".to_owned());
        }
        expect_deadline(store, &late, deadline, "exchanged, at deadline").await?;

        // 行の長さが 30 分でない系列。期限が切れた後の消費済みの値の再提示は再利用のまま。
        let (short, client) = place_exchanged(store, 0x52, Duration::from_secs(20 * 60)).await?;
        let (r1, r2) = (next(TAG_ACTIVITY, 0x52, 1), next(TAG_ACTIVITY, 0x52, 2));
        let at = short.row.last_active_at_ms() + 20 * MINUTE_MS - 1;
        if rotate_as(store, &client, &short.first, &r1, REFRESH_EXP, at)?.await
            != Ok(RefreshRotationOutcome::Rotated)
        {
            return Err("exchanged 20 minutes: not Rotated".to_owned());
        }
        let deadline = at + 20 * MINUTE_MS;
        if rotate_as(store, &client, &r1, &r2, REFRESH_EXP, deadline)?.await != Err(base) {
            return Err("exchanged 20 minutes, at deadline: not the uniform rejection".to_owned());
        }
        if rotate_as(store, &client, &short.first, &r2, REFRESH_EXP, deadline)?.await
            != Ok(RefreshRotationOutcome::ReuseDetected)
        {
            return Err("exchanged 20 minutes, after deadline: reuse was not detected".to_owned());
        }
        Ok(())
    })
}

/// 交換の場面の行と、未消費のコード。
struct Pending {
    id: SessionId,
    code: NewAuthCode,
    set: IssuedTokenSet,
    first: Refresh,
}

/// 行を置き、期限の長いコードを発行する。
async fn pending<S: SessionStore + SessionValueHashSource + AuthCodeStore>(
    store: &S,
    role: u8,
    shape: Shape,
) -> Result<Pending, String> {
    let (_, id) = place_session(store, TAG_EXCHANGE, role, shape).await?;
    let mut grant_id = vec![TAG_EXCHANGE, role];
    grant_id.resize(32, TAG_EXCHANGE);
    let grant = test_grant(AuthCodeGrantId::new(grant_id).ok_or("grant id")?, 1).ok_or("grant")?;
    let value = super::runtime_secret(TAG_EXCHANGE, role, 0);
    let value = AuthCodeValue::new(value).ok_or("code value")?;
    let code = NewAuthCode::new(value, grant, id.clone(), shape.expires);
    store
        .issue_auth_code(&code)
        .await
        .map_err(|_| "setup: issue code failed".to_owned())?;
    let first = Refresh::numbered(TAG_EXCHANGE, role, 0);
    let mut jti = vec![0xA9];
    jti.extend_from_slice(&first.jti);
    let set = IssuedTokenSet::new(
        first.issue(shape.expires)?,
        AccessTokenJti::new(jti).ok_or("access jti")?,
        shape.expires,
    );
    Ok(Pending {
        id,
        code,
        set,
        first,
    })
}

async fn exchange<S: AuthCodeStore>(store: &S, p: &Pending, at_ms: i64) -> Result<(), StoreError> {
    let binding = binding_for(p.code.grant());
    store
        .exchange_auth_code(p.code.value(), &binding, at_ms, recorded_issued(&p.set))
        .await
        .map(|_| ())
}

const REFUSED_EXCHANGE: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::Expired));

/// 30 分と 10 分の行。期限ちょうどとその後は何も変えずに拒否し、直前は成立する（コードは消費されていない）。
fn exchange_boundary<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + AuthCodeStore + RefreshReuseReadBack,
{
    Box::pin(async move {
        // 別の本人の行は、交換の拒否と成立で変わらない。
        let bystander = Shape::of(TAG_EXCHANGE, 0x09, DAY_EXPIRES);
        place_session(store, TAG_EXCHANGE, 0x09, bystander).await?;
        let other = row_of(store, bystander.principal, CREATED, "setup").await?;
        for (role, minutes) in [(0x01u8, 30u32), (0x02, 10)] {
            let idle = Duration::from_secs(u64::from(minutes) * 60);
            let shape = Shape {
                idle,
                ..Shape::of(TAG_EXCHANGE, role, DAY_EXPIRES)
            };
            let p = pending(store, role, shape).await?;
            let deadline = CREATED + i64::from(minutes) * MINUTE_MS;
            let row = row_of(store, shape.principal, CREATED, "setup").await?;
            let held = count(store, &[&p.first], CREATED).await?;
            for at in [deadline, deadline + 1] {
                if exchange(store, &p, at).await != REFUSED_EXCHANGE {
                    return Err(format!("{minutes} minutes: not refused at the deadline"));
                }
                if row_of(store, shape.principal, CREATED, "refused").await? != row {
                    return Err(format!("{minutes} minutes: refusal changed the row"));
                }
                if count(store, &[&p.first], CREATED).await? != held {
                    return Err(format!("{minutes} minutes: refusal started a lineage"));
                }
            }
            if exchange(store, &p, deadline - 1).await != Ok(()) {
                return Err(format!("{minutes} minutes: not ok before the deadline"));
            }
        }
        if row_of(store, bystander.principal, CREATED, "bystander").await? != other {
            return Err("bystander row changed".to_owned());
        }
        Ok(())
    })
}

/// 期限の和を表せない行は成立させない。
fn exchange_unrepresentable<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + AuthCodeStore + RefreshReuseReadBack,
{
    Box::pin(async move {
        let created = i64::MAX - 60 * MINUTE_MS;
        let shape = Shape {
            created,
            ..Shape::of(TAG_EXCHANGE, 0x11, i64::MAX)
        };
        let p = pending(store, 0x11, shape).await?;
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        for at in [created + 29 * MINUTE_MS, i64::MAX - 2 * MINUTE_MS] {
            if store.touch_session(&p.id, at, interval).await != Ok(SessionTouchOutcome::Recorded) {
                return Err("setup: touch not recorded".to_owned());
            }
        }
        let held = count(store, &[&p.first], created).await?;
        if exchange(store, &p, i64::MAX - MINUTE_MS).await != REFUSED_EXCHANGE {
            return Err("unrepresentable deadline: not refused".to_owned());
        }
        if count(store, &[&p.first], created).await? != held {
            return Err("unrepresentable deadline: refusal started a lineage".to_owned());
        }
        Ok(())
    })
}

/// 消費済みのコードの再提示は、持ち主の無操作の期限が切れた後でも再利用として系列を失効させる。
fn exchange_replay<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + AuthCodeStore + RefreshReuseReadBack,
{
    Box::pin(async move {
        let shape = Shape::of(TAG_EXCHANGE, 0x21, DAY_EXPIRES);
        let p = pending(store, 0x21, shape).await?;
        if exchange(store, &p, CREATED + 1).await != Ok(()) {
            return Err("setup: exchange failed".to_owned());
        }
        if exchange(store, &p, DEADLINE + 60 * MINUTE_MS).await
            != Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        {
            return Err("replay after the deadline: not treated as consumed".to_owned());
        }
        let client = p.code.grant().client().clone();
        let next = next(TAG_EXCHANGE, 0x21, 1);
        if rotate_as(store, &client, &p.first, &next, REFRESH_EXP, CREATED + 2)?.await
            == Ok(RefreshRotationOutcome::Rotated)
        {
            return Err("replay after the deadline: lineage still rotates".to_owned());
        }
        Ok(())
    })
}

/// 期限切れのセッションの未消費のコードは、提示の不一致でもスコープ未保存でも、セッションが無効なときの拒否で
/// 消費しない。
fn exchange_precedence<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + AuthCodeStore + RefreshReuseReadBack,
{
    Box::pin(async move {
        let p = pending(store, 0x31, Shape::of(TAG_EXCHANGE, 0x31, DAY_EXPIRES)).await?;
        let grant_id = vec![TAG_EXCHANGE; 32];
        let other =
            test_grant(AuthCodeGrantId::new(grant_id).ok_or("grant id")?, 2).ok_or("grant")?;
        let got = store
            .exchange_auth_code(
                p.code.value(),
                &binding_for(&other),
                DEADLINE,
                recorded_issued(&p.set),
            )
            .await
            .map(|_| ());
        if got != REFUSED_EXCHANGE {
            return Err("mismatch after the deadline: not the session refusal".to_owned());
        }
        if exchange(store, &p, DEADLINE - 1).await != Ok(()) {
            return Err("mismatch after the deadline: code was consumed".to_owned());
        }
        let shape = Shape {
            scoped: false,
            ..Shape::of(TAG_EXCHANGE, 0x32, DAY_EXPIRES)
        };
        let p = pending(store, 0x32, shape).await?;
        if exchange(store, &p, DEADLINE).await != REFUSED_EXCHANGE {
            return Err("unscoped after the deadline: not the session refusal".to_owned());
        }
        Ok(())
    })
}

/// 延長した行は、元の期限の後でも成立し、延びた期限ちょうどとその後は何も変えずに拒否する。
/// 作成時刻や認証時刻を起点にする実装は、直前の成立で落ちる。
fn exchange_extended<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionStore + SessionValueHashSource + AuthCodeStore + RefreshReuseReadBack,
{
    Box::pin(async move {
        let shape = Shape {
            idle: Duration::from_secs(10 * 60),
            ..Shape::of(TAG_EXCHANGE, 0x41, DAY_EXPIRES)
        };
        let p = pending(store, 0x41, shape).await?;
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        let touched = CREATED + 9 * MINUTE_MS;
        if store.touch_session(&p.id, touched, interval).await != Ok(SessionTouchOutcome::Recorded)
        {
            return Err("setup: touch not recorded".to_owned());
        }
        let deadline = touched + 10 * MINUTE_MS;
        let held = count(store, &[&p.first], CREATED).await?;
        for at in [deadline, deadline + 1] {
            if exchange(store, &p, at).await != REFUSED_EXCHANGE {
                return Err("extended: not refused at the extended deadline".to_owned());
            }
            if count(store, &[&p.first], CREATED).await? != held {
                return Err("extended: refusal started a lineage".to_owned());
            }
        }
        if exchange(store, &p, deadline - 1).await != Ok(()) {
            return Err("extended: not ok after the original deadline".to_owned());
        }
        Ok(())
    })
}
