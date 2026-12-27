//! 領域「認証セッション」の一覧の契約テストの本体（TASK-231 1/8・3/8。SESS-37・SESS-36）。
//!
//! `list_principal_sessions` の戻り値で、本人の有効な行だけが出ることと、各項目の時刻・操作中の印を確かめる。
//! 識別子は、付けて保存した行では同じ値が返り（`None` は不合格）、付けていない行では `None` であることを見る（SESS-29）。
//! 返した識別子はその行だけを失効させることも見る（個別失効に未対応なら不合格）。
//! 並び順は契約に無いため、作成時刻で行を見分けて整列して比べる。
//! 無操作の期限（SESS-19）・復旧セッションの除外は見ない（未決）。
//! 失敗の理由は段の名前と件数だけで、提示値・ハッシュ・識別子・セッション ID・本人を出さない（SECR-23〜27）。
//! 名前は仮称で人の確認待ち。合格は組込み先の合格にも `SESS-36`・`SESS-37` の確定にも数えない（ACPT-7）。

use super::authenticate::presented;
use super::{SessionValueHashSource, assign_standard_scope};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalId,
    PrincipalSessionsRevocation, Recorded, RevocationStore, SessionHandle, SessionId,
    SessionLineageId, SessionRecord, SessionRevocation, SessionStore,
};

// 時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
/// 作成時刻は行ごとに変え、行の見分けに使う。
const CREATED_A: i64 = 1_000;
const CREATED_B: i64 = 2_000;
const CREATED_REVOKED: i64 = 3_000;
const CREATED_EXPIRED: i64 = 4_000;
const CREATED_OTHER: i64 = 5_000;
/// 識別子を保存しない行。
const CREATED_UNNAMED: i64 = 3_000;
/// どの行も未失効・期限内である時刻。
const BEFORE: i64 = 6_000;
const REVOKED_AT: i64 = 7_000;
/// 失効の後の照会の時刻。
const AFTER_REVOKE: i64 = 8_000;
/// 期限切れにする行の絶対期限。照会の時刻をここに置く。
const SHORT_EXPIRES: i64 = 10_000;
const EXPIRES: i64 = 3_600_000;
/// 延長の時刻。他の本人の値を小さくして、本人の延長が他の本人へ漏れると値が変わるようにする。
const TOUCHED_A: i64 = 601_000;
const TOUCHED_OTHER: i64 = 301_000;
/// 延長の後の照会の時刻。
const LISTED: i64 = 1_203_000;
const TAG: u8 = 0xE9;

/// 一覧の契約のケース表（SESS-37・SESS-36）。
/// [0] 本人の有効な行だけが出る、[1] 操作中の印は本人の有効な行だけに付く、[2] 他のセッションの失効の後は 1 件だけ残る、
/// [3] 各項目の作成時刻・最後の操作の時刻・操作中の印、
/// [4] 識別子を保存した行はその値が返り、返った識別子はその行だけを失効させる（`SESS-29`）。
pub fn session_list_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    vec![
        Case {
            id: "SESS-37/only-own-valid-sessions",
            run: only_own_valid::<S>,
        },
        Case {
            id: "SESS-37/current-mark-only-on-own-valid-session",
            run: current_mark::<S>,
        },
        Case {
            id: "SESS-36/revoking-others-leaves-one",
            run: revoking_others::<S>,
        },
        Case {
            id: "SESS-37/item-times-and-current-mark",
            run: item_values::<S>,
        },
        Case {
            id: "SESS-37/listed-handle-is-the-stored-one",
            run: listed_handles::<S>,
        },
    ]
}

fn principal(case: u8, who: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, who]).ok_or_else(|| "principal".to_owned())
}

/// ログイン直後の行を 1 件作り、認証で得るセッション ID を返す。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    created_at_ms: i64,
    expires_at_ms: i64,
) -> Result<SessionId, String> {
    let (_, id) = login_with(store, case, who, created_at_ms, expires_at_ms, None).await?;
    Ok(id)
}

/// [`login`] に、行に保存する個別失効の識別子を付ける口を足したもの。提示値も返す（呼ぶたびに違う値になる）。
async fn login_with<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    who: u8,
    created_at_ms: i64,
    expires_at_ms: i64,
    handle: Option<&SessionHandle>,
) -> Result<(PresentedSession, SessionId), String> {
    // 行ごとに違う値にするため、作成時刻の千の位を番号に使う。
    let n = u8::try_from(created_at_ms / 1_000).map_err(|_| "row number")?;
    let p = presented(TAG, usize::from(case), n).ok_or("presented")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![TAG, case, who, n]).ok_or("lineage")?,
        principal(case, who)?,
        store.session_value_hash(&p),
        created_at_ms,
        expires_at_ms,
        created_at_ms,
    )
    .map_err(|_| "record".to_owned())?;
    let record = match handle {
        Some(h) => record.with_handle(h.clone()),
        None => record,
    };
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "insert not ok".to_owned())?;
    assign_standard_scope(store, &p, created_at_ms).await?;
    match store.authenticate_session(&p, created_at_ms).await {
        Ok(Some(a)) => Ok((p, a.session().clone())),
        _ => Err("authenticate not ok".to_owned()),
    }
}

/// 本人 P（有効 2・失効させる 1・期限切れにする 1）と本人 Q（有効 1）の行の ID。
struct Ids {
    a: SessionId,
    b: SessionId,
    revoked: SessionId,
    expired: SessionId,
    other: SessionId,
}

const P: u8 = 1;
const Q: u8 = 2;
const UNKNOWN: u8 = 3;

/// 行を置き、失効の前は本人の 4 行が出ることを確かめてから 1 件を失効させる（空の合格を防ぐ。AUDB-6）。
async fn mixed<S>(store: &S, case: u8) -> Result<Ids, String>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    let ids = Ids {
        a: login(store, case, P, CREATED_A, EXPIRES).await?,
        b: login(store, case, P, CREATED_B, EXPIRES).await?,
        revoked: login(store, case, P, CREATED_REVOKED, EXPIRES).await?,
        expired: login(store, case, P, CREATED_EXPIRED, SHORT_EXPIRES).await?,
        other: login(store, case, Q, CREATED_OTHER, EXPIRES).await?,
    };
    let all = [
        (CREATED_A, false),
        (CREATED_B, false),
        (CREATED_REVOKED, false),
        (CREATED_EXPIRED, false),
    ];
    expect(store, &principal(case, P)?, None, BEFORE, &all, "control").await?;
    let revocation = SessionRevocation::new(ids.revoked.clone(), REVOKED_AT);
    store
        .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
        .await
        .map_err(|_| "revoke not ok".to_owned())?;
    Ok(ids)
}

/// 一覧の（作成時刻, 操作中の印）を整列したものが `want` と一致すること。`Err` は空と読まない（AUDB-28）。
async fn expect<S: SessionStore>(
    store: &S,
    who: &PrincipalId,
    current: Option<&SessionId>,
    now_ms: i64,
    want: &[(i64, bool)],
    stage: &str,
) -> Result<(), String> {
    let rows = store
        .list_principal_sessions(who, current, now_ms)
        .await
        .map_err(|_| format!("{stage}: list failed"))?;
    let mut got: Vec<(i64, bool)> = rows
        .iter()
        .map(|r| (r.created_at_ms(), r.is_current()))
        .collect();
    got.sort_unstable();
    if got != want {
        let marked = got.iter().filter(|r| r.1).count();
        return Err(format!(
            "{stage}: unexpected rows: got {} ({marked} current), want {}",
            got.len(),
            want.len()
        ));
    }
    Ok(())
}

const VALID: [(i64, bool); 2] = [(CREATED_A, false), (CREATED_B, false)];
const OTHER_VALID: [(i64, bool); 1] = [(CREATED_OTHER, false)];

fn only_own_valid<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        mixed(store, 0).await?;
        let (p, q) = (principal(0, P)?, principal(0, Q)?);
        expect(store, &p, None, SHORT_EXPIRES, &VALID, "own").await?;
        expect(store, &q, None, SHORT_EXPIRES, &OTHER_VALID, "other").await?;
        let unknown = principal(0, UNKNOWN)?;
        expect(store, &unknown, None, SHORT_EXPIRES, &[], "unknown").await
    })
}

fn current_mark<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        let ids = mixed(store, 1).await?;
        let p = principal(1, P)?;
        let mark_a = [(CREATED_A, true), (CREATED_B, false)];
        let mark_b = [(CREATED_A, false), (CREATED_B, true)];
        for (current, want, stage) in [
            (Some(&ids.a), &mark_a, "current first"),
            (Some(&ids.b), &mark_b, "current second"),
            (None, &VALID, "no current"),
            (Some(&ids.other), &VALID, "current of other principal"),
            (Some(&ids.revoked), &VALID, "current revoked"),
            (Some(&ids.expired), &VALID, "current expired"),
        ] {
            expect(store, &p, current, SHORT_EXPIRES, want, stage).await?;
        }
        Ok(())
    })
}

fn revoking_others<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        let keep = login(store, 2, P, CREATED_A, EXPIRES).await?;
        login(store, 2, P, CREATED_B, EXPIRES).await?;
        login(store, 2, Q, CREATED_OTHER, EXPIRES).await?;
        let (p, q) = (principal(2, P)?, principal(2, Q)?);
        let before = [(CREATED_A, true), (CREATED_B, false)];
        expect(store, &p, Some(&keep), BEFORE, &before, "before").await?;

        let revocation =
            PrincipalSessionsRevocation::new(principal(2, P)?, Some(keep.clone()), REVOKED_AT);
        store
            .revoke_principal_sessions_with_notice(Recorded::new(
                revocation,
                ChangeKind::Revocation,
            ))
            .await
            .map_err(|_| "revoke others not ok".to_owned())?;

        let after = [(CREATED_A, true)];
        expect(store, &p, Some(&keep), AFTER_REVOKE, &after, "after").await?;
        expect(store, &q, None, AFTER_REVOKE, &OTHER_VALID, "other after").await
    })
}

/// 一覧の（作成時刻, 最後の操作の時刻, 操作中の印）を整列したものが `want` と一致すること。
async fn expect_items<S: SessionStore>(
    store: &S,
    who: &PrincipalId,
    current: Option<&SessionId>,
    now_ms: i64,
    want: &[(i64, i64, bool)],
    stage: &str,
) -> Result<(), String> {
    let rows = store
        .list_principal_sessions(who, current, now_ms)
        .await
        .map_err(|_| format!("{stage}: list failed"))?;
    let mut got: Vec<(i64, i64, bool)> = rows
        .iter()
        .map(|r| (r.created_at_ms(), r.last_active_at_ms(), r.is_current()))
        .collect();
    got.sort_unstable();
    if got != want {
        return Err(format!(
            "{stage}: unexpected items: got {}, want {}",
            got.len(),
            want.len()
        ));
    }
    Ok(())
}

fn item_values<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        let a = login(store, 3, P, CREATED_A, EXPIRES).await?;
        let b = login(store, 3, P, CREATED_B, EXPIRES).await?;
        let other = login(store, 3, Q, CREATED_OTHER, EXPIRES).await?;
        let (p, q) = (principal(3, P)?, principal(3, Q)?);

        let before = [(CREATED_A, CREATED_A, false), (CREATED_B, CREATED_B, true)];
        expect_items(store, &p, Some(&b), BEFORE, &before, "items before touch").await?;

        for (id, at) in [(&a, TOUCHED_A), (&other, TOUCHED_OTHER)] {
            store
                .touch_session(id, at)
                .await
                .map_err(|_| "touch not ok".to_owned())?;
        }

        // 操作中の行と最後に操作した行が違う場合と、同じ場合の両方を見る。
        let current_b = [(CREATED_A, TOUCHED_A, false), (CREATED_B, CREATED_B, true)];
        let stage = "items after touch";
        expect_items(store, &p, Some(&b), LISTED, &current_b, stage).await?;
        let current_a = [(CREATED_A, TOUCHED_A, true), (CREATED_B, CREATED_B, false)];
        let stage = "items after touch, current touched";
        expect_items(store, &p, Some(&a), LISTED, &current_a, stage).await?;
        let others = [(CREATED_OTHER, TOUCHED_OTHER, false)];
        expect_items(store, &q, None, LISTED, &others, "items of other").await
    })
}

/// 本体が作る形（22 文字の正準な base64url）の試験用の識別子。
fn handle(case: u8, n: u8) -> Result<SessionHandle, String> {
    let text = format!("{:0>21}A", format!("list-{TAG}-{case}-{n}"));
    SessionHandle::new(text).ok_or_else(|| "handle".to_owned())
}

/// 一覧の行が `want`（作成時刻の昇順。行に保存した識別子つき）と対応すること。
///
/// 識別子を保存した行はその値、保存していない行は `None` だけを許す。返った識別子を（作成時刻, 値）で返す。
async fn expect_handles<S: SessionStore>(
    store: &S,
    who: &PrincipalId,
    current: Option<&SessionId>,
    want: &[(i64, Option<&SessionHandle>)],
    stage: &str,
) -> Result<Vec<(i64, SessionHandle)>, String> {
    let mut rows = store
        .list_principal_sessions(who, current, BEFORE)
        .await
        .map_err(|_| format!("{stage}: list failed"))?;
    rows.sort_by_key(|r| r.created_at_ms());
    if !rows
        .iter()
        .map(|r| r.created_at_ms())
        .eq(want.iter().map(|w| w.0))
    {
        return Err(format!(
            "{stage}: unexpected rows: got {}, want {}",
            rows.len(),
            want.len()
        ));
    }
    let mut returned = Vec::new();
    for (row, (created, stored)) in rows.iter().zip(want) {
        match (row.handle(), *stored) {
            (None, None) => {}
            (Some(got), Some(want)) if got == want => returned.push((*created, got.clone())),
            (None, Some(_)) => return Err(format!("{stage}: stored handle not listed")),
            _ => return Err(format!("{stage}: handle not stored on the row")),
        }
    }
    Ok(returned)
}

fn listed_handles<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + RevocationStore + SessionValueHashSource,
{
    Box::pin(async move {
        const CASE: u8 = 4;
        let (ha, hb, hq) = (handle(CASE, 1)?, handle(CASE, 2)?, handle(CASE, 5)?);
        let (va, _) = login_with(store, CASE, P, CREATED_A, EXPIRES, Some(&ha)).await?;
        let (vb, _) = login_with(store, CASE, P, CREATED_B, EXPIRES, Some(&hb)).await?;
        let (vc, current) = login_with(store, CASE, P, CREATED_UNNAMED, EXPIRES, None).await?;
        let (vq, _) = login_with(store, CASE, Q, CREATED_OTHER, EXPIRES, Some(&hq)).await?;
        let values = [
            (CREATED_A, va),
            (CREATED_B, vb),
            (CREATED_UNNAMED, vc),
            (CREATED_OTHER, vq),
        ];
        let (p, q) = (principal(CASE, P)?, principal(CASE, Q)?);

        let want = [
            (CREATED_A, Some(&ha)),
            (CREATED_B, Some(&hb)),
            (CREATED_UNNAMED, None),
        ];
        let returned = expect_handles(store, &p, Some(&current), &want, "own handles").await?;
        let other = [(CREATED_OTHER, Some(&hq))];
        expect_handles(store, &q, None, &other, "other handles").await?;

        // 返った識別子は、その行のセッションだけを切る。
        let mut ended = Vec::new();
        for (created, listed) in returned {
            let target =
                OwnSessionRevocation::new(principal(CASE, P)?, listed, current.clone(), REVOKED_AT);
            let got = store
                .revoke_own_session_with_notice(Recorded::new(target, ChangeKind::Revocation))
                .await;
            if got != Ok(OwnSessionRevoked::Other) {
                return Err("listed handle: not revoked".to_owned());
            }
            ended.push(created);
            for (created, value) in &values {
                match store.authenticate_session(value, AFTER_REVOKE).await {
                    Ok(found) if found.is_some() != ended.contains(created) => {}
                    Ok(_) => return Err("listed handle: unexpected validity".to_owned()),
                    Err(_) => return Err("listed handle: indeterminate".to_owned()),
                }
            }
        }
        Ok(())
    })
}
