//! 領域「認証セッション」の 4 つの時刻の契約テストの本体（TASK-213 6/8。SESS-13・SESS-18）。
//!
//! `insert_session` で作った同じセッションを再認証し、前後の作成・`auth_time`・最後の操作・絶対期限を
//! 契約の戻り値だけで比べる。拒否の種別・記録の種別は今の trait の記述に合わせた仮置きで未決（決める人は利用者）。
//! 鮮度の窓と `max_age` の判定は範囲外（TASK-236・TASK-237）。
//! 失敗の理由は段の名前・件数だけで、提示値・ハッシュ・セッション ID・本人を出さない（SECR-23〜27）。
//! 参照実装・偽の実装の合格は、組込み先の合格にも `SESS-13` の確定にも数えない（ACPT-7）。

use super::assign_standard_scope;
use crate::contract::session::{ONE_MINUTE_INTERVAL, touch_interval};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded, Rejection,
    SessionId, SessionLineageId, SessionReauthentication, SessionRecord, SessionStore,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_secret::SecretString;

// 時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = 1_000;
const CREATED_OTHER: i64 = CREATED + 60_000;
const TOUCHED: i64 = CREATED + 600_000;
const REAUTHENTICATED: i64 = CREATED + 1_800_000;
const EXPIRES: i64 = CREATED + 3_600_000;
const TAG_FLOW: u8 = 0xE6;
const TAG_OTHER: u8 = 0xE7;
const TAG_ABSENT: u8 = 0xEC;

/// 試験の準備専用（仮称・人の確認待ち。契約の操作ではない）。
///
/// 提示値に対応する保存用のハッシュを返す。`authenticate_session` が引ける形にする。
/// ハッシュ化の置き場と、値と `SessionId` の関係（未決。TASK-213・TASK-504）は決めない。
/// 既定の実装は置かない（HOST-23）。
pub trait SessionValueHashSource: Send + Sync {
    /// 提示値の保存用のハッシュ。
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash;
}

/// 4 つの時刻の契約のケース表（SESS-13）。
/// [0] ログイン直後の一致と、再認証で `auth_time` だけが変わること、[1] 同じ本人の別のセッションが変わらないこと、
/// [2] `auth_time` の無い行は通常のスコープの再認証でその時刻になること（`IDLK-24`）。
pub fn session_times_cases<S: SessionStore + SessionValueHashSource>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "SESS-13/login-then-reauth-same-session",
            run: login_then_reauth::<S>,
        },
        Case {
            id: "SESS-13/reauth-leaves-other-session-unchanged",
            run: other_session::<S>,
        },
        Case {
            id: "SESS-13/reauth-sets-absent-auth-time",
            run: reauth_sets_absent::<S>,
        },
    ]
}

/// 実行時に作る提示値（SECR-26・SECR-27）。試験専用の疑似乱数で、暗号用ではない。
fn presented(tag: u8, n: u8) -> Option<PresentedSession> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_u8(n);
        h.write_u64(salt);
        h.finish()
    };
    let v = format!("{:016x}{:016x}{:016x}", part(1), part(2), part(3));
    PresentedSession::new(SecretString::new(v))
}

fn principal(tag: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![tag, 0xA5]).ok_or_else(|| "principal".to_owned())
}

/// 作成時刻 `created_at_ms` でログイン直後のセッションを 1 件作り、提示値を返す。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    n: u8,
    who: &PrincipalId,
    created_at_ms: i64,
) -> Result<PresentedSession, String> {
    let p = presented(tag, n).ok_or("presented")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![tag, n, 0x5A]).ok_or("lineage")?,
        who.clone(),
        store.session_value_hash(&p),
        created_at_ms,
        EXPIRES,
        crate::contract::SEED_IDLE_TIMEOUT,
        created_at_ms,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "insert not ok".to_owned())?;
    assign_standard_scope(store, &p, created_at_ms).await?;
    Ok(p)
}

/// 提示値の認証で得るセッション ID。本人が一致しなければ失敗。
async fn session_of<S: SessionStore>(
    store: &S,
    p: &PresentedSession,
    who: &PrincipalId,
    now_ms: i64,
) -> Result<SessionId, String> {
    match store.authenticate_session(p, now_ms).await {
        Ok(Some(a)) if a.principal().as_bytes() == who.as_bytes() => Ok(a.session().clone()),
        _ => Err("authenticate not ok".to_owned()),
    }
}

async fn reauth<S: SessionStore>(store: &S, id: &SessionId, at_ms: i64) -> Result<(), StoreError> {
    let change = SessionReauthentication::new(id.clone(), at_ms);
    store
        .record_session_reauthentication(Recorded::new(change, ChangeKind::Issuance))
        .await
}

async fn list<S: SessionStore>(
    store: &S,
    who: &PrincipalId,
    now_ms: i64,
) -> Result<Vec<PrincipalSessionSummary>, String> {
    store
        .list_principal_sessions(who, None, now_ms)
        .await
        .map_err(|_| "list failed".to_owned())
}

/// 作成・`auth_time`・最後の操作・絶対期限。`auth_time` の他は常に `Some`。
fn times(row: &PrincipalSessionSummary) -> [Option<i64>; 4] {
    [
        Some(row.created_at_ms()),
        row.auth_time_ms(),
        Some(row.last_active_at_ms()),
        Some(row.expires_at_ms()),
    ]
}

/// 本人の一覧がちょうど 1 行で、4 時刻が `want` であること。
async fn expect_only<S: SessionStore>(
    store: &S,
    who: &PrincipalId,
    now_ms: i64,
    want: [i64; 4],
    stage: &str,
) -> Result<(), String> {
    let rows = list(store, who, now_ms).await?;
    let [row] = rows.as_slice() else {
        return Err(format!("{stage}: expected 1 row, got {}", rows.len()));
    };
    if times(row) != want.map(Some) {
        return Err(format!("{stage}: unexpected times"));
    }
    Ok(())
}

/// 作成時刻で行を特定する（一覧の順は契約に無い）。
fn expect_row(rows: &[PrincipalSessionSummary], want: [i64; 4], stage: &str) -> Result<(), String> {
    match rows.iter().filter(|r| times(r) == want.map(Some)).count() {
        1 => Ok(()),
        n => Err(format!("{stage}: {n} of {} rows match", rows.len())),
    }
}

fn login_then_reauth<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_FLOW)?;
        let p = login(store, TAG_FLOW, 0, &who, CREATED).await?;
        let at_login = [CREATED, CREATED, CREATED, EXPIRES];
        expect_only(store, &who, CREATED + 1, at_login, "after login").await?;
        let id = session_of(store, &p, &who, CREATED + 1).await?;

        // 4 時刻を全て違う値にして、列の取り違えと最後の操作の巻き戻しを見えるようにする。
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        if store.touch_session(&id, TOUCHED, interval).await != Ok(SessionTouchOutcome::Recorded) {
            return Err("touch not recorded".to_owned());
        }
        let touched = [CREATED, CREATED, TOUCHED, EXPIRES];
        expect_only(store, &who, TOUCHED, touched, "after touch").await?;

        if reauth(store, &id, REAUTHENTICATED).await.is_err() {
            return Err("reauth not ok".to_owned());
        }
        let after = [CREATED, REAUTHENTICATED, TOUCHED, EXPIRES];
        expect_only(store, &who, REAUTHENTICATED, after, "after reauth").await?;

        // 再認証は絶対期限を延ばさず、期限ちょうどの再認証は何も書かない（SESS-18）。
        if !matches!(
            reauth(store, &id, EXPIRES).await,
            Err(StoreError::Rejected(Rejection::Expired))
        ) {
            return Err("reauth at expiry was not rejected as expired".to_owned());
        }
        expect_only(store, &who, EXPIRES - 1, after, "after rejected reauth").await?;
        let n = list(store, &who, EXPIRES).await?.len();
        if n != 0 {
            return Err(format!("at expiry: {n} rows"));
        }
        if !matches!(store.authenticate_session(&p, EXPIRES).await, Ok(None)) {
            return Err("at expiry: authenticate not denied".to_owned());
        }
        Ok(())
    })
}

fn other_session<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_OTHER)?;
        let p = login(store, TAG_OTHER, 0, &who, CREATED).await?;
        login(store, TAG_OTHER, 1, &who, CREATED_OTHER).await?;
        let a = [CREATED, CREATED, CREATED, EXPIRES];
        let b = [CREATED_OTHER, CREATED_OTHER, CREATED_OTHER, EXPIRES];
        let rows = list(store, &who, CREATED_OTHER + 1).await?;
        if rows.len() != 2 {
            return Err(format!("after login: expected 2 rows, got {}", rows.len()));
        }
        expect_row(&rows, a, "after login, first")?;
        expect_row(&rows, b, "after login, second")?;

        let id = session_of(store, &p, &who, CREATED_OTHER + 1).await?;
        if reauth(store, &id, REAUTHENTICATED).await.is_err() {
            return Err("reauth not ok".to_owned());
        }
        let rows = list(store, &who, REAUTHENTICATED).await?;
        if rows.len() != 2 {
            return Err(format!("after reauth: expected 2 rows, got {}", rows.len()));
        }
        let a_after = [CREATED, REAUTHENTICATED, CREATED, EXPIRES];
        expect_row(&rows, a_after, "after reauth, target")?;
        expect_row(&rows, b, "after reauth, other")
    })
}

/// IDLK-24: 能動的な認証の無い行は、作成時刻で埋めず、再認証で初めて時刻を持つ。
fn reauth_sets_absent<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let who = principal(TAG_ABSENT)?;
        let p = presented(TAG_ABSENT, 0).ok_or("presented")?;
        let record = SessionRecord::at_login_without_active_auth(
            SessionLineageId::new(vec![TAG_ABSENT, 0, 0x5A]).ok_or("lineage")?,
            who.clone(),
            store.session_value_hash(&p),
            CREATED,
            EXPIRES,
            crate::contract::SEED_IDLE_TIMEOUT,
            CREATED,
        )
        .map_err(|_| "record".to_owned())?;
        store
            .insert_session(Recorded::new(record, ChangeKind::Issuance))
            .await
            .map_err(|_| "insert not ok".to_owned())?;
        assign_standard_scope(store, &p, CREATED).await?;
        let id = session_of(store, &p, &who, CREATED + 1).await?;
        let absent = [Some(CREATED), None, Some(CREATED), Some(EXPIRES)];
        let rows = list(store, &who, CREATED + 1).await?;
        if rows.iter().map(times).collect::<Vec<_>>() != [absent] {
            return Err("after insert: unexpected times".to_owned());
        }
        match store.session_authentication(&id, CREATED + 1).await {
            Ok(Some(a)) if a.auth_time_ms().is_none() => {}
            _ => return Err("after insert: auth time is not absent".to_owned()),
        }
        if reauth(store, &id, REAUTHENTICATED).await.is_err() {
            return Err("reauth not ok".to_owned());
        }
        let after = [CREATED, REAUTHENTICATED, CREATED, EXPIRES];
        expect_only(store, &who, REAUTHENTICATED, after, "after reauth").await?;
        match store.session_authentication(&id, REAUTHENTICATED).await {
            Ok(Some(a)) if a.auth_time_ms() == Some(REAUTHENTICATED) => Ok(()),
            _ => Err("after reauth: auth time differs".to_owned()),
        }
    })
}
