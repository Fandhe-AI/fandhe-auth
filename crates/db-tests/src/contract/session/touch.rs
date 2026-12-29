//! 延長（`touch_session`）の有効の判定と間引きの契約（TASK-224 3/8。`SESS-19`・`SESS-20`・`THRT-25`）。
//!
//! 戻り値と、本人の一覧の「最後の操作の時刻」だけで判定する。一覧は期限の内の時刻で読む。
//! 失敗の理由は段の名前と件数だけで、値・ID・本人を出さない（`SECR-23`〜`27`）。
//! 名前・id・定数は仮称で人の確認待ち。この合格で `SESS-19`・`SESS-20`・`AUDB-21` を確定にしない（`ACPT-7`）。
//! 書き込みの回数は戻り値の自己申告で数えるので、保存先の実際の書き込みは各実装の試験で確かめる。

use super::authenticate::presented;
use super::{ONE_MINUTE_INTERVAL, SessionValueHashSource, assign_standard_scope, touch_interval};
use crate::contract::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, Rejection, SessionId, SessionLineageId,
    SessionRecord, SessionRevocation, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    StoreError,
};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

// 時刻と長さは試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = 1_000_000;
const MINUTE_MS: i64 = 60_000;
const DAY_EXPIRES: i64 = CREATED + 24 * 60 * MINUTE_MS;
const IDLE: Duration = Duration::from_secs(30 * 60);
const IDLE_MS: i64 = 30 * MINUTE_MS;
/// 間引きの間隔（1 分）より短い無操作の期限。
const SHORT_IDLE: Duration = Duration::from_secs(30);
const SHORT_IDLE_MS: i64 = 30_000;
/// 同時に出す延長の本数（`AUDB-21` の 8 並列）。
const PARALLEL: usize = 8;
/// 同時の延長の試行の回数（試験の値で、要件の値ではない）。
const ATTEMPTS: usize = 20;

const TAG_BOUNDARY: u8 = 0x51;
const TAG_BETWEEN: u8 = 0x52;
const TAG_WINDOW: u8 = 0x53;
const TAG_THIN: u8 = 0x54;
const TAG_CONCURRENT: u8 = 0x55;
const TAG_UNIFORM: u8 = 0x56;

type Touched = Result<SessionTouchOutcome, StoreError>;
type TouchFuture<'a> = Pin<Box<dyn Future<Output = Touched> + Send + 'a>>;

/// 延長の有効の判定と間引きの契約のケース表。
pub fn session_touch_cases<S: SessionStore + SessionValueHashSource>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "SESS-19/touch-idle-boundary",
            run: idle_boundary::<S>,
        },
        Case {
            id: "SESS-19/expired-between-check-and-touch",
            run: expired_between_check_and_touch::<S>,
        },
        Case {
            id: "SESS-19/expired-inside-thin-window",
            run: expired_inside_thin_window::<S>,
        },
        Case {
            id: "SESS-20/thin-boundary",
            run: thin_boundary::<S>,
        },
        Case {
            id: "SESS-20/concurrent-single-write",
            run: concurrent_single_write::<S>,
        },
        Case {
            id: "THRT-25/touch-uniform-rejection",
            run: uniform_rejection::<S>,
        },
    ]
}

struct PlacedSession {
    presented: PresentedSession,
    principal: PrincipalId,
    id: SessionId,
}

/// 作成時刻 `CREATED` の行を 1 件置く。
async fn place<S: SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    n: usize,
    expires_at_ms: i64,
    idle: Duration,
) -> Result<PlacedSession, String> {
    let p = presented(tag, n, 0).ok_or("presented")?;
    let row = u8::try_from(n).map_err(|_| "row".to_owned())?;
    let principal = PrincipalId::new(vec![tag, row, 0xA7]).ok_or("principal")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![tag, row, 0x5B]).ok_or("lineage")?,
        PrincipalId::new(vec![tag, row, 0xA7]).ok_or("principal")?,
        store.session_value_hash(&p),
        CREATED,
        expires_at_ms,
        idle,
        CREATED,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "insert not ok".to_owned())?;
    let id = match store.authenticate_session(&p, CREATED).await {
        Ok(Some(found)) => found.session().clone(),
        _ => return Err("placed session not accepted".to_owned()),
    };
    assign_standard_scope(store, &p, CREATED).await?;
    Ok(PlacedSession {
        presented: p,
        principal,
        id,
    })
}

/// 本人の 1 件の行の最後の操作の時刻。`now_ms` は行の期限の内にする。
async fn last_active<S: SessionStore>(
    store: &S,
    placed: &PlacedSession,
    now_ms: i64,
    stage: &str,
) -> Result<i64, String> {
    let rows = store
        .list_principal_sessions(&placed.principal, None, now_ms)
        .await
        .map_err(|_| format!("{stage}: list not ok"))?;
    match rows.as_slice() {
        [row] => Ok(row.last_active_at_ms()),
        _ => Err(format!("{stage}: {} rows", rows.len())),
    }
}

async fn expect_record<S: SessionStore>(
    store: &S,
    placed: &PlacedSession,
    now_ms: i64,
    want: i64,
    stage: &str,
) -> Result<(), String> {
    if last_active(store, placed, now_ms, stage).await? == want {
        Ok(())
    } else {
        Err(format!("{stage}: unexpected last activity"))
    }
}

fn expect_outcome(got: Touched, want: SessionTouchOutcome, stage: &str) -> Result<(), String> {
    match got {
        Ok(outcome) if outcome == want => Ok(()),
        Ok(_) => Err(format!("{stage}: wrong outcome")),
        Err(_) => Err(format!("{stage}: not ok")),
    }
}

fn expect_expired(got: Touched, stage: &str) -> Result<(), String> {
    match got {
        Err(StoreError::Rejected(Rejection::Expired)) => Ok(()),
        Ok(_) => Err(format!("{stage}: accepted")),
        Err(StoreError::Rejected(_)) => Err(format!("{stage}: other rejection")),
        Err(_) => Err(format!("{stage}: indeterminate")),
    }
}

async fn revoke<S: SessionStore>(store: &S, id: &SessionId) -> Result<(), String> {
    let revocation = SessionRevocation::new(id.clone(), CREATED + 1);
    store
        .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
        .await
        .map_err(|_| "revoke not ok".to_owned())
}

fn one_minute() -> Result<SessionTouchInterval, String> {
    touch_interval(ONE_MINUTE_INTERVAL)
}

/// 別々の行で、無操作の期限の 1 ms 前は書き、ちょうどと 1 ms 後は拒否して記録を変えない。
fn idle_boundary<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = one_minute()?;
        let deadline = CREATED + IDLE_MS;
        let before = place(store, TAG_BOUNDARY, 0, DAY_EXPIRES, IDLE).await?;
        let got = store
            .touch_session(&before.id, deadline - 1, interval)
            .await;
        expect_outcome(got, SessionTouchOutcome::Recorded, "before deadline")?;
        expect_record(
            store,
            &before,
            deadline - 1,
            deadline - 1,
            "before deadline",
        )
        .await?;

        for (n, at, stage) in [
            (1, deadline, "at deadline"),
            (2, deadline + 1, "after deadline"),
        ] {
            let row = place(store, TAG_BOUNDARY, n, DAY_EXPIRES, IDLE).await?;
            expect_expired(store.touch_session(&row.id, at, interval).await, stage)?;
            expect_record(store, &row, CREATED + 1, CREATED, stage).await?;
        }
        Ok(())
    })
}

/// 判定の後、延長の前に期限が切れた場合も、延長せず復活もしない。
fn expired_between_check_and_touch<S: SessionStore + SessionValueHashSource>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = one_minute()?;
        let deadline = CREATED + IDLE_MS;
        let row = place(store, TAG_BETWEEN, 0, DAY_EXPIRES, IDLE).await?;
        match store
            .authenticate_session(&row.presented, deadline - 1)
            .await
        {
            Ok(Some(_)) => {}
            _ => return Err("check before deadline not accepted".to_owned()),
        }
        let got = store.touch_session(&row.id, deadline, interval).await;
        expect_expired(got, "touch at deadline")?;
        expect_record(store, &row, CREATED + 1, CREATED, "after rejected touch").await?;
        match store.authenticate_session(&row.presented, deadline).await {
            Ok(None) => Ok(()),
            _ => Err("revived after rejected touch".to_owned()),
        }
    })
}

/// 間引きの範囲の内でも、切れた・失効した行は成功にしない。
fn expired_inside_thin_window<S: SessionStore + SessionValueHashSource>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = one_minute()?;
        let idle = place(store, TAG_WINDOW, 0, DAY_EXPIRES, SHORT_IDLE).await?;
        let edge = CREATED + SHORT_IDLE_MS;
        let got = store.touch_session(&idle.id, edge - 1, interval).await;
        expect_outcome(got, SessionTouchOutcome::Thinned, "live inside window")?;
        let got = store.touch_session(&idle.id, edge, interval).await;
        expect_expired(got, "idle expired")?;

        let expires = CREATED + 20_000;
        let absolute = place(store, TAG_WINDOW, 1, expires, IDLE).await?;
        let got = store.touch_session(&absolute.id, expires, interval).await;
        expect_expired(got, "absolute expired")?;
        // 拒否した延長は行を変えない。一覧は期限の内の時刻で読む。
        let stage = "after absolute rejection";
        expect_record(store, &absolute, CREATED + 1, CREATED, stage).await?;

        let revoked = place(store, TAG_WINDOW, 2, DAY_EXPIRES, IDLE).await?;
        revoke(store, &revoked.id).await?;
        let got = store
            .touch_session(&revoked.id, CREATED + 2, interval)
            .await;
        expect_expired(got, "revoked")
    })
}

/// 間隔の 1 ms 前は書かず、ちょうどは書く。記録より前の時刻では巻き戻さない。
fn thin_boundary<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = one_minute()?;
        let row = place(store, TAG_THIN, 0, DAY_EXPIRES, IDLE).await?;
        let due = CREATED + MINUTE_MS;
        for (at, want, record, stage) in [
            (
                due - 1,
                SessionTouchOutcome::Thinned,
                CREATED,
                "before interval",
            ),
            (due, SessionTouchOutcome::Recorded, due, "at interval"),
            (
                CREATED + 1,
                SessionTouchOutcome::Thinned,
                due,
                "older than record",
            ),
        ] {
            let got = store.touch_session(&row.id, at, interval).await;
            expect_outcome(got, want, stage)?;
            expect_record(store, &row, due, record, stage).await?;
        }
        Ok(())
    })
}

/// 時刻の違う延長を同時に出すと、書くのは 1 本だけで、記録はその要求の時刻になる。
fn concurrent_single_write<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = one_minute()?;
        let base = CREATED + 2 * MINUTE_MS;
        for attempt in 0..ATTEMPTS {
            let row = place(store, TAG_CONCURRENT, attempt, DAY_EXPIRES, IDLE).await?;
            let times: Vec<i64> = (0_i64..).take(PARALLEL).map(|i| base + i).collect();
            let futs: Vec<TouchFuture<'_>> = times
                .iter()
                .map(|at| -> TouchFuture<'_> {
                    Box::pin(store.touch_session(&row.id, *at, interval))
                })
                .collect();
            let results = join_all(futs).await;
            let mut written = Vec::new();
            let mut thinned = 0;
            for (at, result) in times.iter().zip(&results) {
                match result {
                    Ok(SessionTouchOutcome::Recorded) => written.push(*at),
                    Ok(SessionTouchOutcome::Thinned) => thinned += 1,
                    _ => {}
                }
            }
            let [at] = written[..] else {
                return Err(format!(
                    "attempt {attempt}: recorded={} thinned={thinned}",
                    written.len()
                ));
            };
            if thinned != PARALLEL - 1 {
                return Err(format!("attempt {attempt}: thinned={thinned}"));
            }
            expect_record(store, &row, base + MINUTE_MS, at, "after concurrent").await?;
        }
        Ok(())
    })
}

/// 未知・失効済み・絶対期限切れ・無操作の期限切れは、同じ 1 種類の拒否になる。
fn uniform_rejection<S: SessionStore + SessionValueHashSource>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = one_minute()?;
        let at = CREATED + 2 * MINUTE_MS;
        let unknown = SessionId::new("tst-unknown-session").ok_or("id")?;
        expect_expired(store.touch_session(&unknown, at, interval).await, "unknown")?;

        let revoked = place(store, TAG_UNIFORM, 0, DAY_EXPIRES, IDLE).await?;
        revoke(store, &revoked.id).await?;
        let got = store.touch_session(&revoked.id, at, interval).await;
        expect_expired(got, "revoked")?;

        let absolute = place(store, TAG_UNIFORM, 1, CREATED + MINUTE_MS, IDLE).await?;
        let got = store.touch_session(&absolute.id, at, interval).await;
        expect_expired(got, "absolute expired")?;
        let stage = "after absolute rejection";
        expect_record(store, &absolute, CREATED + 1, CREATED, stage).await?;

        let idle = place(store, TAG_UNIFORM, 2, DAY_EXPIRES, SHORT_IDLE).await?;
        let got = store.touch_session(&idle.id, at, interval).await;
        expect_expired(got, "idle expired")
    })
}
