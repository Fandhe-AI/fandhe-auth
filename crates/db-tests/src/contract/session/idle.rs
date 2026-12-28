//! 領域「認証セッション」の無操作の期限の契約テストの本体（TASK-224 1/8。SESS-19・SESS-24）。
//!
//! 行が持つ長さで切れること、延長で起点が移ること、絶対期限を越えないこと、入れ替えで作る行も
//! 渡した長さを持つこと、値の入れ替えで行の長さと起点が変わらないことを、契約の戻り値だけで判定する。
//! 延長は期限の中でだけ呼ぶ（期限の後の延長の拒否は後続の段）。
//! 失敗の理由は段の名前だけで、提示値・ハッシュ・セッション ID・本人を出さない（SECR-23〜27）。
//! 参照実装・偽の実装の合格は、組込み先の合格にも `SESS-19` の確定にも数えない（ACPT-7）。

use super::{SessionValueHashSource, assign_standard_scope};
use crate::contract::session::{ONE_MINUTE_INTERVAL, touch_interval};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionId, SessionLineageId,
    SessionRecord, SessionRenewal, SessionStore, SessionTouchOutcome,
};
use fandhe_auth_secret::SecretString;
use std::time::Duration;

// 時刻と長さは試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const MINUTE_MS: i64 = 60_000;
const CREATED: i64 = 1_000;
const DAY_EXPIRES: i64 = CREATED + 24 * 60 * MINUTE_MS;
const TAG_ROW_VALUE: u8 = 0x71;
const TAG_TOUCH: u8 = 0x72;
const TAG_ABSOLUTE: u8 = 0x73;
const TAG_ROTATE: u8 = 0x74;
const TAG_RENEW: u8 = 0x75;

/// 無操作の期限の契約のケース表（名前・id は仮称で人の確認待ち）。
pub fn session_idle_cases<S: SessionStore + SessionValueHashSource>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "SESS-19/idle-boundary-uses-row-value",
            run: boundary_uses_row_value::<S>,
        },
        Case {
            id: "SESS-19/touch-moves-idle-deadline",
            run: touch_moves_deadline::<S>,
        },
        Case {
            id: "SESS-19/idle-does-not-extend-absolute",
            run: does_not_extend_absolute::<S>,
        },
        Case {
            id: "SESS-19/rotate-new-row-keeps-idle",
            run: rotated_row_keeps_idle::<S>,
        },
        Case {
            id: "SESS-19/renew-value-keeps-idle",
            run: renewed_value_keeps_idle::<S>,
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

/// 作成時刻 `CREATED` の行を 1 件置き、提示値を返す。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    n: u8,
    expires_at_ms: i64,
    idle_minutes: u64,
) -> Result<PresentedSession, String> {
    let p = presented(tag, n).ok_or("presented")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![tag, n, 0x5A]).ok_or("lineage")?,
        PrincipalId::new(vec![tag, n, 0xA5]).ok_or("principal")?,
        store.session_value_hash(&p),
        CREATED,
        expires_at_ms,
        Duration::from_secs(idle_minutes * 60),
        CREATED,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "insert not ok".to_owned())?;
    Ok(p)
}

/// `now_ms` の認証が通るかを確かめ、通ればセッション ID を返す。成否不明は不合格（AUDB-28）。
async fn expect<S: SessionStore>(
    store: &S,
    stage: &str,
    p: &PresentedSession,
    now_ms: i64,
    live: bool,
) -> Result<Option<SessionId>, String> {
    match store.authenticate_session(p, now_ms).await {
        Ok(found) if found.is_some() == live => Ok(found.map(|a| a.session().clone())),
        Ok(_) if live => Err(format!("{stage}: not accepted")),
        Ok(_) => Err(format!("{stage}: accepted")),
        Err(_) => Err(format!("{stage}: indeterminate")),
    }
}

/// 期限の 1 ms 前は通り、ちょうどと 1 ms 後は拒否する。
async fn expect_boundary<S: SessionStore>(
    store: &S,
    stage: &str,
    p: &PresentedSession,
    deadline_ms: i64,
) -> Result<(), String> {
    expect(store, stage, p, deadline_ms - 1, true).await?;
    expect(store, stage, p, deadline_ms, false).await?;
    expect(store, stage, p, deadline_ms + 1, false).await?;
    Ok(())
}

fn boundary_uses_row_value<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let short = login(store, TAG_ROW_VALUE, 0, DAY_EXPIRES, 30).await?;
        let long = login(store, TAG_ROW_VALUE, 1, DAY_EXPIRES, 60).await?;
        expect_boundary(store, "30 minutes", &short, CREATED + 30 * MINUTE_MS).await?;
        expect_boundary(store, "60 minutes", &long, CREATED + 60 * MINUTE_MS).await
    })
}

fn touch_moves_deadline<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let touched_at = CREATED + 50 * MINUTE_MS;
        let p = login(store, TAG_TOUCH, 0, DAY_EXPIRES, 60).await?;
        let id = expect(store, "before touch", &p, touched_at, true)
            .await?
            .ok_or("session")?;
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        let touched = store.touch_session(&id, touched_at, interval).await;
        if touched != Ok(SessionTouchOutcome::Recorded) {
            return Err("touch not recorded".to_owned());
        }
        expect_boundary(store, "after touch", &p, touched_at + 60 * MINUTE_MS).await
    })
}

fn does_not_extend_absolute<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let expires = CREATED + 30 * MINUTE_MS;
        let p = login(store, TAG_ABSOLUTE, 0, expires, 60).await?;
        expect_boundary(store, "absolute", &p, expires).await
    })
}

/// 旧い値を提示した入れ替えで作る行は、旧い行の長さや固定値でなく、渡した記録の長さで切れる。
fn rotated_row_keeps_idle<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let rotated_at = CREATED + 10 * MINUTE_MS;
        let old = login(store, TAG_ROTATE, 0, DAY_EXPIRES, 60).await?;
        let new = presented(TAG_ROTATE, 1).ok_or("presented")?;
        let record = SessionRecord::at_login(
            SessionLineageId::new(vec![TAG_ROTATE, 1, 0x5A]).ok_or("lineage")?,
            PrincipalId::new(vec![TAG_ROTATE, 1, 0xA5]).ok_or("principal")?,
            store.session_value_hash(&new),
            rotated_at,
            DAY_EXPIRES,
            Duration::from_secs(30 * 60),
            rotated_at,
        )
        .map_err(|_| "record".to_owned())?;
        let record = Recorded::new(record, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        store
            .rotate_session_with_notice(&old, record)
            .await
            .map_err(|_| "rotate not ok".to_owned())?;
        expect_boundary(store, "after rotate", &new, rotated_at + 30 * MINUTE_MS).await
    })
}

/// 値の入れ替え（`renew_session_value`）の後も、行の長さと最後の操作の時刻は変わらない。
/// 長さは固定値とも「絶対期限 − 作成時刻」とも違う 30 分にして、付け直しを区別する。
fn renewed_value_keeps_idle<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let renewed_at = CREATED + 10 * MINUTE_MS + 7;
        let old = login(store, TAG_RENEW, 0, DAY_EXPIRES, 30).await?;
        assign_standard_scope(store, &old, CREATED).await?;
        let new = presented(TAG_RENEW, 1).ok_or("presented")?;
        let renewal = SessionRenewal::new(store.session_value_hash(&new), renewed_at);
        store
            .renew_session_value(&old, Recorded::new(renewal, ChangeKind::Reauthentication))
            .await
            .map_err(|_| "renew not ok".to_owned())?;
        expect_boundary(store, "after renew", &new, CREATED + 30 * MINUTE_MS).await
    })
}
