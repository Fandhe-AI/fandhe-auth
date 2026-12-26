//! 領域「認証セッション」の入れ替え（`rotate_session_with_notice`）の契約テストの本体（TASK-218。SESS-10・SESS-11・AUDB-2・AUDB-62）。
//!
//! 旧い行の失効・失効の記録・通知・新しい行の保存・発行の記録が 1 つの操作であることを、戻り値と試験専用の読み返しで判定する。
//! 通知の件数は渡したセッション宛てだけを数え、系列宛ての通知は含めない。
//! 保証しないこと: 本体の確定の後に発行の記録だけを別に書く実装は、注入の位置が本体の確定の前なら検知できない。
//! 一致なしは戻り値で区別しない契約（THRT-25）なので、新しい行が別々の並行の呼び出しは全て `Ok` になる。
//! `Unknown`・`Retryable`・読み返しの `Err` は不合格（AUDB-28・AUDB-30）。時計は読まない（AUDB-16）。
//! 失敗の理由は段の名前・試行の番号・件数だけ（SECR-23〜27）。名前・ケース id は仮称で人の確認待ち。
//! この合格は組込み先の合格にも `SESS-10`・`SESS-11`・`AUDB-2`・`AUDB-62` の確定にも数えない（ACPT-7）。

use super::authenticate::presented;
use super::{SessionLineageSeed, SessionRevocationReadBack, SessionValueHashSource};
use crate::contract::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, Rejection, SessionId, SessionLineageId,
    SessionRecord, SessionStore, StoreError,
};
use std::future::Future;

/// 繰り返す試行の回数と同時に出す本数（試験の値で、要件の値ではない）。
const ATTEMPTS: u16 = 100;
const PARALLEL: usize = 8;
/// 旧い行の作成時刻と、生きた行の絶対期限。
const EXPIRES: i64 = 86_000_000;
/// 旧い行の作成から入れ替えまでの間。無操作の期限の中で、ほかの試行の時刻とも重ならない値。
const SEEDED_BEFORE: i64 = 59_999;
const TAG: u8 = 0xB7;

/// 通知の宛先の準備専用の口（仮称・人の確認待ち。契約の操作ではない）。
///
/// 宛先が無いと通知の件数が常に 0 になるため必須。既定の実装は置かない（HOST-23）。
pub trait SessionNoticeTargetSeed: Send + Sync {
    /// 置いたセッションでトークンを交換したクライアントを 1 件置く。
    fn seed_notice_target(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 発行の記録の試験専用の読み返し（仮称・人の確認待ち・観測専用）。既定の実装は置かない（HOST-23）。
pub trait SessionIssuanceReadBack: Send + Sync {
    /// `at_ms` の発行の記録の数。状態は変えない。
    fn issuance_records(
        &self,
        at_ms: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 入れ替えの途中で失敗させる位置（仮称）。文の順ではなく契約の意味で決める。
///
/// `non_exhaustive` を付けない理由: 足したときに実装する側が網羅の誤りで気付けるようにするため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRotateInjection {
    /// 旧い行の失効の後、通知の記録の前。
    AfterRevoke,
    /// 通知の記録の後。
    AfterNotice,
    /// 新しい行と発行の記録の保存の後、確定の前。
    AfterSave,
}

/// 入れ替えの失敗の注入の口（仮称・人の確認待ち。試験専用で、契約の操作ではない）。
///
/// 契約の操作と同じ処理を通り、`at` の位置で失敗して何も確定せず、成功でも拒否でもない誤りを返すこと。
/// 既定の実装は置かない（HOST-23）。
pub trait SessionInterruptedRotate: Send + Sync {
    /// `at` で止める入れ替え。
    fn rotate_session_with_notice_interrupted(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        at: SessionRotateInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 入れ替えのケースが求める口の束。個々の trait を実装すれば自動で満たす。
pub trait SessionRotationFixture:
    SessionStore
    + SessionValueHashSource
    + SessionLineageSeed
    + SessionRevocationReadBack
    + SessionIssuanceReadBack
    + SessionNoticeTargetSeed
    + SessionInterruptedRotate
{
}

impl<T> SessionRotationFixture for T where
    T: SessionStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionRevocationReadBack
        + SessionIssuanceReadBack
        + SessionNoticeTargetSeed
        + SessionInterruptedRotate
{
}

/// 入れ替えの契約のケース表。
/// [0] 旧い値は拒否され新しい値だけが通る、[1] 一致なしは新しい行だけ、[2] 重複は旧い行も変えない、
/// [3] 途中の失敗は何も変えない、[4] 同じ旧い値の並行の呼び出し、[5] 追加の記録を持つ入れ替えも成功する、
/// [6] `auth_time` の無い新しい行は、旧い行の時刻や作成時刻で埋めない（`IDLK-24`）。
/// [5] が見るのは受け付けと発行・失効の効果だけで、追加の記録が残ることは読み返しの口が無いので確かめない。
pub fn session_rotation_cases<S: SessionRotationFixture>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "SESS-10/rotate-old-rejected-new-accepted",
            run: old_rejected_new_accepted::<S>,
        },
        Case {
            id: "SESS-10/rotate-without-live-match",
            run: without_live_match::<S>,
        },
        Case {
            id: "SESS-10/rotate-duplicate-keeps-old",
            run: duplicate_keeps_old::<S>,
        },
        Case {
            id: "AUDB-2/rotate-injection",
            run: injection::<S>,
        },
        Case {
            id: "SESS-10/rotate-concurrent",
            run: concurrent::<S>,
        },
        Case {
            id: "HOST-11/rotate-extra-record",
            run: extra_record::<S>,
        },
        Case {
            id: "SESS-10/rotate-absent-auth-time-stays-absent",
            run: absent_auth_time::<S>,
        },
    ]
}

/// ケース・試行・束ごとに一意な印。本人と系譜 ID に使う。
fn mark(case: u8, n: u16, sub: u8) -> Vec<u8> {
    let [hi, lo] = n.to_be_bytes();
    vec![TAG, case, hi, lo, sub]
}

/// 新しい行の作成時刻。失効の記録を時刻で数えるので、ケースと試行で一意にする。
fn rotate_at(case: u8, n: u16) -> i64 {
    10_000_000 + i64::from(case) * 1_000_000 + i64::from(n) * 1_000
}

fn owner(case: u8, n: u16, sub: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(mark(case, n, sub)).ok_or_else(|| "principal".to_owned())
}

fn value(case: u8, n: u16, sub: u8) -> Result<PresentedSession, String> {
    presented(TAG ^ case, usize::from(n), sub).ok_or_else(|| "presented".to_owned())
}

/// ログイン直後の行。`lineage` は系譜 ID の印。
fn row<S: SessionValueHashSource>(
    store: &S,
    lineage: Vec<u8>,
    who: &PrincipalId,
    p: &PresentedSession,
    created_at_ms: i64,
    expires_at_ms: i64,
) -> Result<SessionRecord, String> {
    SessionRecord::at_login(
        SessionLineageId::new(lineage).ok_or("lineage")?,
        who.clone(),
        store.session_value_hash(p),
        created_at_ms,
        expires_at_ms,
        crate::contract::SEED_IDLE_TIMEOUT,
        created_at_ms,
    )
    .map_err(|_| "record".to_owned())
}

/// 入れ替えに渡す組。呼び出し側の義務どおり発行と失効の記録を持つ。
fn rotation(record: SessionRecord) -> Recorded<SessionRecord> {
    Recorded::new(record, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

/// 期限内の認証で本人が一致することを確かめ、セッション ID を返す。
async fn accepted<S: SessionStore>(
    store: &S,
    stage: &str,
    p: &PresentedSession,
    who: &PrincipalId,
    now_ms: i64,
) -> Result<SessionId, String> {
    match store.authenticate_session(p, now_ms).await {
        Ok(Some(a)) if a.principal().as_bytes() == who.as_bytes() => Ok(a.session().clone()),
        Ok(_) => Err(format!("{stage}: not accepted")),
        Err(_) => Err(format!("{stage}: indeterminate")),
    }
}

async fn denied<S: SessionStore>(
    store: &S,
    stage: &str,
    p: &PresentedSession,
    now_ms: i64,
) -> Result<(), String> {
    match store.authenticate_session(p, now_ms).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(format!("{stage}: still accepted")),
        Err(_) => Err(format!("{stage}: indeterminate")),
    }
}

/// `at_ms` の失効の記録の数、`ids` 宛ての通知の数、`ids` の順の失効時刻を照合する。
async fn effects<S: SessionRevocationReadBack>(
    store: &S,
    stage: &str,
    ids: &[SessionId],
    at_ms: i64,
    records: usize,
    notices: usize,
    revoked_at: &[Option<i64>],
) -> Result<(), String> {
    let e = store
        .revocation_effects(ids, at_ms)
        .await
        .map_err(|_| format!("{stage}: read indeterminate"))?;
    if e.records != records || e.notices != notices {
        return Err(format!(
            "{stage}: records={} want={records} notices={} want={notices}",
            e.records, e.notices
        ));
    }
    if e.revoked_at != revoked_at {
        return Err(format!("{stage}: unexpected revoked_at"));
    }
    Ok(())
}

/// `at_ms` の発行の記録の数を照合する。
async fn issued<S: SessionIssuanceReadBack>(
    store: &S,
    stage: &str,
    at_ms: i64,
    want: usize,
) -> Result<(), String> {
    match store.issuance_records(at_ms).await {
        Ok(n) if n == want => Ok(()),
        Ok(n) => Err(format!("{stage}: issuance={n} want={want}")),
        Err(_) => Err(format!("{stage}: issuance indeterminate")),
    }
}

async fn lineage_is<S: SessionLineageSeed>(
    store: &S,
    stage: &str,
    id: &SessionId,
    revoked: bool,
) -> Result<(), String> {
    match store.lineage_credential_revoked(id).await {
        Ok(r) if r == revoked => Ok(()),
        Ok(_) => Err(format!("{stage}: unexpected lineage state")),
        Err(_) => Err(format!("{stage}: lineage indeterminate")),
    }
}

/// 準備した旧いセッション。
struct Old {
    value: PresentedSession,
    who: PrincipalId,
    id: SessionId,
    created_at_ms: i64,
}

/// 系列と通知の宛先を持つ行を 1 件置き、認証が通ることを確かめる（陽性対照）。
async fn seed<S: SessionRotationFixture>(
    store: &S,
    case: u8,
    n: u16,
    sub: u8,
    who: PrincipalId,
    expires_at_ms: i64,
) -> Result<Old, String> {
    let p = value(case, n, sub)?;
    let created_at_ms = rotate_at(case, n) - SEEDED_BEFORE;
    let record = row(
        store,
        mark(case, n, sub),
        &who,
        &p,
        created_at_ms,
        expires_at_ms,
    )?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| format!("attempt {n}: setup insert not ok"))?;
    let id = accepted(store, "control before rotate", &p, &who, created_at_ms + 1).await?;
    store
        .seed_lineage_credential(&id)
        .await
        .map_err(|_| format!("attempt {n}: setup lineage not ok"))?;
    store
        .seed_notice_target(&id)
        .await
        .map_err(|_| format!("attempt {n}: setup notice target not ok"))?;
    Ok(Old {
        value: p,
        who,
        id,
        created_at_ms,
    })
}

/// 旧い行が操作の前のままで、この時刻の発行・失効の記録と通知が無いこと。
async fn untouched<S: SessionRotationFixture>(
    store: &S,
    stage: &str,
    old: &Old,
    at_ms: i64,
) -> Result<(), String> {
    // 認証が返した ID で系列を読むので、別の行にすり替わっていれば系列の準備が無く不合格になる。
    let id = accepted(store, stage, &old.value, &old.who, old.created_at_ms + 1).await?;
    effects(
        store,
        stage,
        std::slice::from_ref(&old.id),
        at_ms,
        0,
        0,
        &[None],
    )
    .await?;
    lineage_is(store, stage, &id, false).await?;
    issued(store, stage, at_ms, 0).await
}

/// 旧い行の失効の効果がちょうど 1 回分あること。
async fn revoked_once<S: SessionRotationFixture>(
    store: &S,
    stage: &str,
    old: &Old,
    at_ms: i64,
) -> Result<(), String> {
    denied(store, stage, &old.value, at_ms).await?;
    effects(
        store,
        stage,
        std::slice::from_ref(&old.id),
        at_ms,
        1,
        1,
        &[Some(at_ms)],
    )
    .await?;
    lineage_is(store, stage, &old.id, true).await
}

fn old_rejected_new_accepted<S: SessionRotationFixture>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const CASE: u8 = 0;
        for n in 0..ATTEMPTS {
            let at = rotate_at(CASE, n);
            let new_who = owner(CASE, n, 0)?;
            // 奇数回は、旧い行の本人を新しい行の本人と別にする。
            let old_who = owner(CASE, n, u8::from(n % 2 == 1))?;
            let old = seed(store, CASE, n, 0, old_who.clone(), EXPIRES).await?;
            let other = seed(store, CASE, n, 1, old_who, EXPIRES).await?;
            effects(
                store,
                "before rotate",
                std::slice::from_ref(&old.id),
                at,
                0,
                0,
                &[None],
            )
            .await?;
            lineage_is(store, "before rotate", &old.id, false).await?;
            issued(store, "before rotate", at, 0).await?;

            let new = value(CASE, n, 2)?;
            let record = row(store, mark(CASE, n, 2), &new_who, &new, at, EXPIRES)?;
            store
                .rotate_session_with_notice(&old.value, rotation(record))
                .await
                .map_err(|_| format!("attempt {n}: rotate not ok"))?;

            issued(store, "after rotate", at, 1).await?;
            revoked_once(store, "old after rotate", &old, at).await?;
            accepted(store, "new after rotate", &new, &new_who, at).await?;
            let ids = [old.id.clone(), other.id.clone()];
            effects(store, "both", &ids, at, 1, 1, &[Some(at), None]).await?;
            accepted(store, "other after rotate", &other.value, &other.who, at).await?;
            lineage_is(store, "other after rotate", &other.id, false).await?;
        }
        Ok(())
    })
}

fn without_live_match<S: SessionRotationFixture>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const CASE: u8 = 1;

        // 未知の値。
        let at = rotate_at(CASE, 0);
        let who = owner(CASE, 0, 0)?;
        let new = value(CASE, 0, 1)?;
        let record = row(store, mark(CASE, 0, 1), &who, &new, at, EXPIRES)?;
        store
            .rotate_session_with_notice(&value(CASE, 0, 0)?, rotation(record))
            .await
            .map_err(|_| "unknown value: rotate not ok".to_owned())?;
        accepted(store, "unknown value: new", &new, &who, at).await?;
        effects(store, "unknown value", &[], at, 0, 0, &[]).await?;
        issued(store, "unknown value", at, 1).await?;

        // 失効済み。先に入れ替えで失効させ、通知が 1 件ある状態にする。
        let at = rotate_at(CASE, 1);
        let revoked_time = at - 500;
        let who = owner(CASE, 1, 0)?;
        let old = seed(store, CASE, 1, 0, who.clone(), EXPIRES).await?;
        let first = value(CASE, 1, 1)?;
        let record = row(store, mark(CASE, 1, 1), &who, &first, revoked_time, EXPIRES)?;
        store
            .rotate_session_with_notice(&old.value, rotation(record))
            .await
            .map_err(|_| "revoked: first rotate not ok".to_owned())?;
        revoked_once(store, "revoked: first", &old, revoked_time).await?;
        issued(store, "revoked: first", revoked_time, 1).await?;
        let new = value(CASE, 1, 2)?;
        let record = row(store, mark(CASE, 1, 2), &who, &new, at, EXPIRES)?;
        store
            .rotate_session_with_notice(&old.value, rotation(record))
            .await
            .map_err(|_| "revoked: rotate not ok".to_owned())?;
        accepted(store, "revoked: new", &new, &who, at).await?;
        denied(store, "revoked: old", &old.value, at).await?;
        let ids = std::slice::from_ref(&old.id);
        effects(store, "revoked", ids, at, 0, 1, &[Some(revoked_time)]).await?;
        issued(store, "revoked", at, 1).await?;

        // 期限ちょうど・期限後は一致せず、期限の 1ms 前は一致する（対照）。
        for (n, offset, live, stage) in [
            (2u16, 0i64, false, "at expiry"),
            (3, -1_000, false, "after expiry"),
            (4, 1, true, "before expiry"),
        ] {
            let at = rotate_at(CASE, n);
            let who = owner(CASE, n, 0)?;
            let old = seed(store, CASE, n, 0, who.clone(), at + offset).await?;
            let new = value(CASE, n, 1)?;
            let record = row(store, mark(CASE, n, 1), &who, &new, at, EXPIRES)?;
            store
                .rotate_session_with_notice(&old.value, rotation(record))
                .await
                .map_err(|_| format!("{stage}: rotate not ok"))?;
            accepted(store, stage, &new, &who, at).await?;
            issued(store, stage, at, 1).await?;
            let ids = std::slice::from_ref(&old.id);
            if live {
                revoked_once(store, stage, &old, at).await?;
            } else {
                effects(store, stage, ids, at, 0, 0, &[None]).await?;
                lineage_is(store, stage, &old.id, false).await?;
            }
        }
        Ok(())
    })
}

fn duplicate_keeps_old<S: SessionRotationFixture>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const CASE: u8 = 2;
        for (n, stage) in [
            (0u16, "existing hash"),
            (1, "existing lineage"),
            (2, "presented value hash"),
        ] {
            let at = rotate_at(CASE, n);
            let who = owner(CASE, n, 0)?;
            let old = seed(store, CASE, n, 0, who.clone(), EXPIRES).await?;
            let other = seed(store, CASE, n, 1, who.clone(), EXPIRES).await?;
            let fresh = value(CASE, n, 2)?;
            let (hash_of, lineage) = match n {
                0 => (&other.value, mark(CASE, n, 2)),
                1 => (&fresh, mark(CASE, n, 1)),
                _ => (&old.value, mark(CASE, n, 2)),
            };
            let record = row(store, lineage, &who, hash_of, at, EXPIRES)?;
            let r = store
                .rotate_session_with_notice(&old.value, rotation(record))
                .await;
            if !matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered))) {
                return Err(format!("{stage}: not rejected as already registered"));
            }
            untouched(store, stage, &old, at).await?;
            denied(store, stage, &fresh, at).await?;
            let ids = std::slice::from_ref(&other.id);
            effects(store, stage, ids, at, 0, 0, &[None]).await?;
            lineage_is(store, stage, &other.id, false).await?;
        }
        Ok(())
    })
}

fn injection<S: SessionRotationFixture>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const CASE: u8 = 3;
        for (point, at_point, stage) in [
            (0u16, SessionRotateInjection::AfterRevoke, "after revoke"),
            (1, SessionRotateInjection::AfterNotice, "after notice"),
            (2, SessionRotateInjection::AfterSave, "after save"),
        ] {
            for i in 0..ATTEMPTS {
                let n = point * ATTEMPTS + i;
                let at = rotate_at(CASE, n);
                let who = owner(CASE, n, 0)?;
                let old = seed(store, CASE, n, 0, who.clone(), EXPIRES).await?;
                let new = value(CASE, n, 1)?;
                let record = || row(store, mark(CASE, n, 1), &who, &new, at, EXPIRES);
                let r = store
                    .rotate_session_with_notice_interrupted(
                        &old.value,
                        rotation(record()?),
                        at_point,
                    )
                    .await;
                if matches!(r, Ok(()) | Err(StoreError::Rejected(_))) {
                    return Err(format!("{stage} attempt {i}: interrupted not an error"));
                }
                untouched(store, stage, &old, at).await?;
                denied(store, stage, &new, at).await?;
                // 続く通常の操作は、途中の失敗が無かったのと同じ結果になる。
                store
                    .rotate_session_with_notice(&old.value, rotation(record()?))
                    .await
                    .map_err(|_| format!("{stage} attempt {i}: rotate not ok"))?;
                revoked_once(store, stage, &old, at).await?;
                issued(store, stage, at, 1).await?;
                accepted(store, stage, &new, &who, at).await?;
            }
        }
        Ok(())
    })
}

fn concurrent<S: SessionRotationFixture>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const CASE: u8 = 4;
        // `same` は全本が同じ新しい行を渡す形。
        for (shape, same, stage) in [(0u16, false, "distinct rows"), (1, true, "same row")] {
            for i in 0..ATTEMPTS {
                let n = shape * ATTEMPTS + i;
                let at = rotate_at(CASE, n);
                let who = owner(CASE, n, 0)?;
                let old = seed(store, CASE, n, 0, who.clone(), EXPIRES).await?;
                let mut news = Vec::with_capacity(PARALLEL);
                let mut records = Vec::with_capacity(PARALLEL);
                for k in 0..PARALLEL {
                    let sub = if same {
                        1
                    } else {
                        u8::try_from(k + 1).map_err(|_| "sub")?
                    };
                    let new = value(CASE, n, sub)?;
                    // 同じ行の形は、提示値の生成が実行ごとに違うので 1 件目の値を使い回す。
                    let hashed = if same { news.first() } else { None };
                    let record = row(
                        store,
                        mark(CASE, n, sub),
                        &who,
                        hashed.unwrap_or(&new),
                        at,
                        EXPIRES,
                    )?;
                    records.push(rotation(record));
                    news.push(new);
                }
                let futs: Vec<StoreFuture<'_>> = records
                    .into_iter()
                    .map(|r| -> StoreFuture<'_> {
                        Box::pin(store.rotate_session_with_notice(&old.value, r))
                    })
                    .collect();
                let results = join_all(futs).await;
                let ok = results.iter().filter(|r| r.is_ok()).count();
                let dup = results
                    .iter()
                    .filter(|r| {
                        matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered)))
                    })
                    .count();
                let (want_ok, want_dup) = if same {
                    (1, PARALLEL - 1)
                } else {
                    (PARALLEL, 0)
                };
                if ok != want_ok || dup != want_dup {
                    return Err(format!(
                        "{stage} attempt {i}: ok={ok} duplicate={dup} of {PARALLEL}"
                    ));
                }
                revoked_once(store, stage, &old, at).await?;
                let live = if same { 1 } else { PARALLEL };
                issued(store, stage, at, live).await?;
                for new in news.iter().take(live) {
                    accepted(store, stage, new, &who, at).await?;
                }
            }
        }
        Ok(())
    })
}

/// 必須の 2 種別に記録を足した入れ替え。一致ありと一致なしの両方を流す。
fn extra_record<S: SessionRotationFixture>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const CASE: u8 = 5;
        for (n, matched, stage) in [(0u16, true, "matched"), (1, false, "without match")] {
            let at = rotate_at(CASE, n);
            let who = owner(CASE, n, 0)?;
            let old = if matched {
                Some(seed(store, CASE, n, 0, who.clone(), EXPIRES).await?)
            } else {
                None
            };
            // 一致なしの側で渡す、どの行にも無い値。
            let unknown = value(CASE, n, 2)?;
            let new = value(CASE, n, 1)?;
            let record = row(store, mark(CASE, n, 1), &who, &new, at, EXPIRES)?;
            let target = old.as_ref().map_or(&unknown, |o| &o.value);
            store
                .rotate_session_with_notice(target, rotation(record).with_kind(ChangeKind::Link))
                .await
                .map_err(|_| format!("{stage}: rotate not ok"))?;
            accepted(store, stage, &new, &who, at).await?;
            issued(store, stage, at, 1).await?;
            match &old {
                Some(old) => revoked_once(store, stage, old, at).await?,
                None => effects(store, stage, &[], at, 0, 0, &[]).await?,
            }
        }
        Ok(())
    })
}

/// IDLK-24: 旧い行に認証時刻があっても、能動的な認証の無い新しい行の `auth_time` は無いまま。
/// 認証時刻を持つ行の入れ替えを対照にして、常に値なしを返す実装を合格させない。
fn absent_auth_time<S: SessionRotationFixture>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        const CASE: u8 = 6;
        for (n, active, stage) in [(0u16, false, "absent"), (1, true, "present")] {
            let at = rotate_at(CASE, n);
            let who = owner(CASE, n, 0)?;
            let old = seed(store, CASE, n, 0, who.clone(), EXPIRES).await?;
            let new = value(CASE, n, 1)?;
            let record = if active {
                row(store, mark(CASE, n, 1), &who, &new, at, EXPIRES)?
            } else {
                SessionRecord::at_login_without_active_auth(
                    SessionLineageId::new(mark(CASE, n, 1)).ok_or("lineage")?,
                    who.clone(),
                    store.session_value_hash(&new),
                    at,
                    EXPIRES,
                    crate::contract::SEED_IDLE_TIMEOUT,
                    at,
                )
                .map_err(|_| "record".to_owned())?
            };
            store
                .rotate_session_with_notice(&old.value, rotation(record))
                .await
                .map_err(|_| format!("{stage}: rotate not ok"))?;
            let id = accepted(store, stage, &new, &who, at).await?;
            let auth = store
                .session_authentication(&id, at)
                .await
                .map_err(|_| format!("{stage}: read indeterminate"))?
                .ok_or_else(|| format!("{stage}: no authentication"))?;
            if auth.auth_time_ms() != active.then_some(at) {
                return Err(format!("{stage}: unexpected auth time"));
            }
        }
        Ok(())
    })
}
