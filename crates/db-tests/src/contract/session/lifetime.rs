//! 作成時刻と絶対期限の関係を保存先でも守ることの契約テストの本体（TASK-223。SESS-18・HOST-17・AUDB-16）。
//!
//! - 行を作る関数は範囲外の行を作れないので、試験専用の準備の口 [`SessionPresentedSeed`] で生の時刻を渡す。
//! - 拒否は `Rejected` だけを数え、種別は問わない。`Unknown`・`Retryable` は不合格（AUDB-28・AUDB-30）。
//! - 失敗の理由は段の名前と件数だけで、提示値・本人・ID を出さない（SECR-23〜27）。
//! - 未来の作成時刻は見ない（保存先の時計が要るため）。名前は仮称で、合格で行を確定にしない（ACPT-7）。

use super::authenticate::{SessionPresentedSeed, presented};
use super::{ONE_MINUTE_INTERVAL, SessionValueHashSource, touch_interval};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded, SessionLineageId,
    SessionRecord, SessionStore, StoreError,
};

/// 作成から絶対期限までの上限（24 時間）。core の行を作る関数の境界と照らして試験する。
const LIMIT_MS: i64 = 86_400_000;
/// 固定の作成時刻（時計は読まない）。
const CREATED: i64 = 1_700_000_000_000;
/// 無操作の期限（`SESS-19`）で先に切れないように延長する間隔。
const KEEP_ALIVE_MS: i64 = 600_000;
const TAG_NOT_AFTER: u8 = 0x91;
const TAG_OVER: u8 = 0x92;
const TAG_WITHIN: u8 = 0x93;

/// 期限の範囲の契約のケース表。
/// [0] 期限が作成時刻以前の行の拒否、[1] 上限を超える行の拒否、[2] 上限ちょうどと 1ms の行は通る。
pub fn session_lifetime_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore + SessionPresentedSeed + SessionValueHashSource,
{
    vec![
        Case {
            id: "SESS-18/expiry-not-after-creation-rejected",
            run: not_after_creation::<S>,
        },
        Case {
            id: "SESS-18/lifetime-over-limit-rejected",
            run: over_limit::<S>,
        },
        Case {
            id: "SESS-18/lifetime-within-limit-accepted",
            run: within_limit::<S>,
        },
    ]
}

fn principal(tag: u8, n: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![tag, n, 0x4C]).ok_or_else(|| "principal".to_owned())
}

async fn listed<S: SessionStore>(
    store: &S,
    who: &PrincipalId,
    now_ms: i64,
) -> Result<Vec<PrincipalSessionSummary>, String> {
    store
        .list_principal_sessions(who, None, now_ms)
        .await
        .map_err(|_| "list failed".to_owned())
}

fn times_are(row: &PrincipalSessionSummary, created_at_ms: i64, expires_at_ms: i64) -> bool {
    row.created_at_ms() == created_at_ms
        && row.auth_time_ms() == Some(created_at_ms)
        && row.expires_at_ms() == expires_at_ms
}

fn not_after_creation<S: SessionStore + SessionPresentedSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(rejected_rows(store, TAG_NOT_AFTER, [CREATED, CREATED - 1]))
}

fn over_limit<S: SessionStore + SessionPresentedSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(rejected_rows(
        store,
        TAG_OVER,
        [CREATED + LIMIT_MS + 1, i64::MAX],
    ))
}

/// 各期限の行が拒否され、何も残らないことを確かめる。
///
/// 読み返しは、期限の 1ms 前と作成時刻の早い方（書かれてしまった行が有効に見える時刻）で行い、続けて同じ提示値・本人で
/// 正しい行を置く。作成時刻より後で読むと、無操作の期限（`SESS-19`）で先に拒否され、確認にならない。
async fn rejected_rows<S: SessionStore + SessionPresentedSeed>(
    store: &S,
    tag: u8,
    bad_expiries: [i64; 2],
) -> Result<(), String> {
    // 正しい行は上限の境界に置かない（境界の誤りは [2] だけで落とす）。
    let expires = CREATED + LIMIT_MS / 2;
    let other = principal(tag, 0)?;
    let other_value = presented(tag, 0, 0).ok_or("presented")?;
    store
        .seed_presented_session(&other_value, &other, CREATED, CREATED, expires)
        .await
        .map_err(|_| "setup: valid row not saved".to_owned())?;
    let before = listed(store, &other, CREATED).await?;
    if before.len() != 1 {
        return Err(format!("setup: {} rows listed", before.len()));
    }
    for (n, bad) in (1u8..).zip(bad_expiries) {
        let who = principal(tag, n)?;
        let value = presented(tag, usize::from(n), 0).ok_or("presented")?;
        let saved = store
            .seed_presented_session(&value, &who, CREATED, CREATED, bad)
            .await;
        if !matches!(saved, Err(StoreError::Rejected(_))) {
            return Err(format!("stage {n}: row was not rejected"));
        }
        let visible_at = (bad - 1).min(CREATED);
        if !matches!(
            store.authenticate_session(&value, visible_at).await,
            Ok(None)
        ) {
            return Err(format!("stage {n}: value not denied after rejection"));
        }
        let left = listed(store, &who, visible_at).await?.len();
        if left != 0 {
            return Err(format!("stage {n}: {left} rows left after rejection"));
        }
        store
            .seed_presented_session(&value, &who, CREATED, CREATED, expires)
            .await
            .map_err(|_| format!("stage {n}: valid row not saved after rejection"))?;
        let rows = listed(store, &who, CREATED).await?.len();
        if rows != 1 {
            return Err(format!("stage {n}: {rows} rows after valid save"));
        }
    }
    if listed(store, &other, CREATED).await? != before {
        return Err("other row changed".to_owned());
    }
    Ok(())
}

/// 上限ちょうどと 1ms は通り、渡した時刻のまま期限の直前まで一覧に出る。上限ちょうどは契約の保存でも通る。
/// 一覧は無操作の期限が切れた行を出さないので、期限の直前まで延長して保つ。
fn within_limit<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionPresentedSeed + SessionValueHashSource,
{
    Box::pin(async move {
        let longest = CREATED + LIMIT_MS;
        for (n, expires) in (1u8..).zip([longest, CREATED + 1]) {
            let who = principal(TAG_WITHIN, n)?;
            let value = presented(TAG_WITHIN, usize::from(n), 0).ok_or("presented")?;
            store
                .seed_presented_session(&value, &who, CREATED, CREATED, expires)
                .await
                .map_err(|_| format!("stage {n}: row not saved"))?;
            visible_until_expiry(store, &value, &who, expires, n).await?;
        }
        let who = principal(TAG_WITHIN, 3)?;
        let value = presented(TAG_WITHIN, 3, 0).ok_or("presented")?;
        let record = SessionRecord::at_login(
            SessionLineageId::new(vec![TAG_WITHIN, 3]).ok_or("lineage")?,
            who.clone(),
            store.session_value_hash(&value),
            CREATED,
            longest,
            crate::contract::SEED_IDLE_TIMEOUT,
            CREATED,
        )
        .map_err(|e| format!("record: {e}"))?;
        store
            .insert_session(Recorded::new(record, ChangeKind::Issuance))
            .await
            .map_err(|_| "insert not ok".to_owned())?;
        visible_until_expiry(store, &value, &who, longest, 3).await
    })
}

/// 作成から `until` の直前まで、行を無操作の期限の内に保つ。
async fn keep_alive<S: SessionStore>(
    store: &S,
    value: &PresentedSession,
    until: i64,
    stage: u8,
) -> Result<(), String> {
    if until - CREATED <= KEEP_ALIVE_MS {
        return Ok(());
    }
    let Ok(Some(found)) = store.authenticate_session(value, CREATED).await else {
        return Err(format!("stage {stage}: value not accepted"));
    };
    let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
    let mut at = CREATED;
    while until - at > KEEP_ALIVE_MS {
        at += KEEP_ALIVE_MS;
        if store
            .touch_session(found.session(), at, interval)
            .await
            .is_err()
        {
            return Err(format!("stage {stage}: touch not ok"));
        }
    }
    Ok(())
}

async fn visible_until_expiry<S: SessionStore>(
    store: &S,
    value: &PresentedSession,
    who: &PrincipalId,
    expires: i64,
    stage: u8,
) -> Result<(), String> {
    keep_alive(store, value, expires - 1, stage).await?;
    let rows = listed(store, who, expires - 1).await?;
    let [row] = rows.as_slice() else {
        return Err(format!("stage {stage}: {} rows before expiry", rows.len()));
    };
    if !times_are(row, CREATED, expires) {
        return Err(format!("stage {stage}: times are not the given times"));
    }
    match listed(store, who, expires).await?.len() {
        0 => Ok(()),
        n => Err(format!("stage {stage}: {n} rows at expiry")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_auth_core::db_contract::{SessionRecordError, SessionValueHash};

    fn at_login(expires_at_ms: i64) -> Result<(), SessionRecordError> {
        SessionRecord::at_login(
            SessionLineageId::new(vec![1]).expect("lineage"),
            PrincipalId::new(vec![1]).expect("principal"),
            SessionValueHash::new([0; 32]),
            CREATED,
            expires_at_ms,
            crate::contract::SEED_IDLE_TIMEOUT,
            CREATED,
        )
        .map(|_| ())
    }

    /// 契約の上限が、行を作る関数の上限と同じであること。
    #[test]
    fn limit_matches_the_record_constructor() {
        assert_eq!(at_login(CREATED + LIMIT_MS), Ok(()));
        assert_eq!(
            at_login(CREATED + LIMIT_MS + 1),
            Err(SessionRecordError::LifetimeTooLong)
        );
    }
}
