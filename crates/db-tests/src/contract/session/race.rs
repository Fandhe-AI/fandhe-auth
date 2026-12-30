//! 領域「認証セッション」の契約テストの本体（TASK-598 3/4。骨組みは 1/4）。
//!
//! 失効と延長の競合（ADB-12・AUDB-21）を戻り値だけで判定する。行の確認は参照実装の試験が持つ。
//!
//! - 「認証」の操作（`authenticate_session`）は契約にあるが、この試験では使わない（確認は `revoked_authentication_cases`。TASK-625 4/6）。有効かどうかは `touch_session` の成功で代理する
//!   （SESS-20 は失効後に更新が成功する件数 0 を AUDB-21 に預けている）。セッション値による認証そのものはここでは未確認。
//! - 拒否の種別は問わず `Rejected(_)` を拒否に数える（種別は `session_touch_cases` が見る）。`Unknown`・`Retryable` は不合格（AUDB-28・AUDB-30）。
//! - 失敗の理由は段の名前・試行の番号・件数だけで、セッション値を出さない（SECR-23〜27）。
//! - 名前・定数は仮称で人の確認待ち。無操作の期限（SESS-19）と間引き（SESS-20）は `session_touch_cases` が見る。

use crate::contract::pause::PauseGate;
use crate::contract::session::{SHORTEST_INTERVAL, touch_interval};
use crate::contract::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Recorded, SessionId, SessionRevocation, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
};
use std::future::Future;
use std::sync::Mutex;

/// 繰り返す試行の回数（ADB-12 の PoC に合わせた試験の値で、要件の値ではない）。
const ATTEMPTS: usize = 100;
/// 失効の commit の後に同時に出す要求の本数（AUDB-21 の 8 並列）。
const PARALLEL: usize = 8;
/// 失効と同時に出す延長の本数。
const RACE_TOUCHES: usize = 8;
/// 固定の時刻（AUDB-16。時計は読まない）。
/// 陽性対照は 1 ms 前に延長し、競合の延長が間引かれず書き込みになるようにする。
const NOW: i64 = 1_700_000_000_000;
/// 十分先の絶対期限。
const EXPIRES: i64 = NOW + 3_600_000;
const TAG_RACE: u8 = 0xC1;
const TAG_PAUSED: u8 = 0xC2;
const TAG_AFTER: u8 = 0xC3;

/// 試験の準備専用の登録（仮称・人の確認待ち。契約の操作ではない）。
///
/// 絶対期限つきの未失効のセッションを 1 件置く。既定の実装は置かない（HOST-23）。
///
/// 置く行の無操作の期限の長さは上限（1 時間）にし、絶対期限までの長さで丸めない（`SESS-19`）。丸めると、
/// 絶対期限の条件が欠けた実装でも無操作の期限で拒否して合格する。
pub trait SessionExpirySeed: Send + Sync {
    /// 未失効のセッションを 1 件保存する。
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 止められる延長の試験専用の口（仮称・人の確認待ち。契約の操作ではない）。
///
/// 延長の有効の条件（未失効かつ両方の期限の内）を 1 回読み、結果によらず [`TouchPause::arrive`] を呼ぶ。
/// [`TouchPause::released`] が済むまで待ち、その後に契約の操作 `touch_session` と同じ 1 回の条件付き更新で延長する。
/// 読みと更新を 1 つのトランザクション・ロックで包まず、待つ間に接続を握らない。
/// 読みで対象外なら、待った後に `Rejected` を返してよい。既定の実装は置かない（HOST-23）。
pub trait SessionPausedTouch: Send + Sync {
    /// 判定を読んだ後で止まり、解放されてから延長する。
    fn touch_session_paused(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
        pause: &TouchPause,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send;
}

/// 止めの合図（仮称）。
pub struct TouchPause(PauseGate);

impl TouchPause {
    fn new() -> Self {
        Self(PauseGate::new())
    }

    /// 実装側が、延長の判定を読み終えたときに必ず 1 回呼ぶ。
    pub fn arrive(&self) {
        self.0.arrive();
    }

    /// 実装側が、更新の前に待つ future。解放されると終わる。
    pub fn released(&self) -> impl Future<Output = ()> + Send + '_ {
        self.0.released()
    }

    /// 到達したら `true`、到達しないまま延長が終わったら `false`（ハングさせない）。
    async fn arrived_or_finished(&self) -> bool {
        self.0.arrived_or_finished().await
    }

    fn release(&self) {
        self.0.release();
    }

    fn finish(&self) {
        self.0.finish();
    }
}

/// 失効と延長の競合のケース表。[0] 同時に出す、[1] 延長を止めて失効する、[2] 失効の commit の後に 8 並列（どれも ADB-12・AUDB-21）。
pub fn revocation_race_cases<S: SessionStore + SessionExpirySeed + SessionPausedTouch>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-12",
            run: concurrent_revoke_and_touch::<S>,
        },
        Case {
            id: "ADB-12",
            run: paused_touch_then_revoke::<S>,
        },
        Case {
            id: "ADB-12",
            run: requests_after_revoke_commit::<S>,
        },
    ]
}

/// 実行時に作るセッション値（SECR-26・SECR-27）。ソースにコミットしない。試験専用の疑似乱数で、暗号用ではない。
fn session_id(tag: u8, attempt: usize) -> Option<SessionId> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_u64(salt);
        h.finish()
    };
    SessionId::new(format!("{:016x}{:016x}{:016x}", part(1), part(2), part(3)))
}

fn revocation(id: &SessionId) -> Recorded<SessionRevocation> {
    Recorded::new(
        SessionRevocation::new(id.clone(), NOW),
        ChangeKind::Revocation,
    )
}

/// 結果の分類。`Unknown`・`Retryable` は成功にも拒否にも数えない（AUDB-28・AUDB-30）。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Ok,
    Rejected,
    Other,
}

fn verdict<T>(r: &Result<T, StoreError>) -> Verdict {
    match r {
        Ok(_) => Verdict::Ok,
        Err(StoreError::Rejected(_)) => Verdict::Rejected,
        Err(_) => Verdict::Other,
    }
}

/// 準備して、失効の前に延長が成功することを確かめる（空の合格を防ぐ陽性対照）。
async fn seed_and_control<S: SessionStore + SessionExpirySeed>(
    store: &S,
    tag: u8,
    attempt: usize,
) -> Result<SessionId, String> {
    let id = session_id(tag, attempt).ok_or("id")?;
    if store
        .seed_session_with_expiry(&id, NOW - 1_000, NOW - 1_000, EXPIRES)
        .await
        .is_err()
    {
        return Err(format!("attempt {attempt}: seed failed"));
    }
    let control = store
        .touch_session(&id, NOW - 1, touch_interval(SHORTEST_INTERVAL)?)
        .await;
    if control != Ok(SessionTouchOutcome::Recorded) {
        return Err(format!(
            "attempt {attempt}: control touch before revoke not recorded"
        ));
    }
    Ok(id)
}

/// ADB-12（AUDB-21）: 失効 1 本と延長 8 本を同時に出す試行を 100 回行う。失効は成功、延長は成功か拒否で、
/// 終わった後の延長は拒否（有効なまま残る件数 0）。失効の前の延長は全試行で成功する（陽性対照）。
fn concurrent_revoke_and_touch<S: SessionStore + SessionExpirySeed + SessionPausedTouch>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = touch_interval(SHORTEST_INTERVAL)?;
        for attempt in 0..ATTEMPTS {
            let id = seed_and_control(store, TAG_RACE, attempt).await?;

            // 失効の位置を先頭と末尾で入れ替える。
            let revoke_first = attempt % 2 == 0;
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(RACE_TOUCHES + 1);
            if revoke_first {
                futs.push(Box::pin(store.revoke_session(revocation(&id))));
            }
            for _ in 0..RACE_TOUCHES {
                let touch = store.touch_session(&id, NOW, interval);
                futs.push(Box::pin(async move { touch.await.map(|_| ()) }));
            }
            if !revoke_first {
                futs.push(Box::pin(store.revoke_session(revocation(&id))));
            }
            let results = join_all(futs).await;
            let revoke_at = if revoke_first { 0 } else { RACE_TOUCHES };
            for (i, r) in results.iter().enumerate() {
                let v = verdict(r);
                let good = if i == revoke_at {
                    v == Verdict::Ok
                } else {
                    v != Verdict::Other
                };
                if !good {
                    return Err(format!("attempt {attempt}: racing call {i} bad result"));
                }
            }

            if verdict(&store.touch_session(&id, NOW, interval).await) != Verdict::Rejected {
                return Err(format!(
                    "attempt {attempt}: session still live after revoke"
                ));
            }
        }
        Ok(())
    })
}

/// ADB-12（AUDB-21）: 延長が判定を読んだ後で止まり、その間に失効して commit し、解放する試行を 100 回行う。
/// 止まっていた延長は拒否で、その後の延長も拒否（延長が失効を打ち消して有効なまま残る件数 0）。
fn paused_touch_then_revoke<S: SessionStore + SessionExpirySeed + SessionPausedTouch>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = touch_interval(SHORTEST_INTERVAL)?;
        for attempt in 0..ATTEMPTS {
            let id = seed_and_control(store, TAG_PAUSED, attempt).await?;
            let pause = TouchPause::new();
            let touch_result: Mutex<Option<Result<SessionTouchOutcome, StoreError>>> =
                Mutex::new(None);
            let failure: Mutex<Option<String>> = Mutex::new(None);
            let (id_ref, pause_ref, touch_ref, fail_ref) = (&id, &pause, &touch_result, &failure);

            let touch: StoreFuture<'_> = Box::pin(async move {
                let r = store
                    .touch_session_paused(id_ref, NOW, interval, pause_ref)
                    .await;
                pause_ref.finish();
                *touch_ref.lock().expect("touch result") = Some(r);
                Ok(())
            });
            let revoke: StoreFuture<'_> = Box::pin(async move {
                if !pause_ref.arrived_or_finished().await {
                    *fail_ref.lock().expect("failure") =
                        Some(format!("attempt {attempt}: touch never reached pause"));
                    return Ok(());
                }
                let r = store.revoke_session(revocation(id_ref)).await;
                pause_ref.release();
                if verdict(&r) != Verdict::Ok {
                    *fail_ref.lock().expect("failure") =
                        Some(format!("attempt {attempt}: revoke while paused not ok"));
                }
                Ok(())
            });
            join_all(vec![touch, revoke]).await;

            if let Some(msg) = failure.into_inner().expect("failure") {
                return Err(msg);
            }
            let paused = touch_result.into_inner().expect("touch result");
            if paused.as_ref().map(verdict) != Some(Verdict::Rejected) {
                return Err(format!("attempt {attempt}: paused touch not rejected"));
            }
            if verdict(&store.touch_session(&id, NOW, interval).await) != Verdict::Rejected {
                return Err(format!(
                    "attempt {attempt}: session live after paused touch"
                ));
            }
        }
        Ok(())
    })
}

/// ADB-12（AUDB-21）: 失効が成功した（commit 済み）後に、延長を 8 本同時に出す試行を 100 回行い、成功が 0 件で全て拒否であること。
/// 失効の前の延長は全試行で成功する（陽性対照）。「認証」はこの試験では延長で代理する。
/// セッション値による認証の確認は `revoked_authentication_cases`（TASK-625 4/6。AUDB-59）が持つ。
fn requests_after_revoke_commit<S: SessionStore + SessionExpirySeed + SessionPausedTouch>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = touch_interval(SHORTEST_INTERVAL)?;
        for attempt in 0..ATTEMPTS {
            let id = seed_and_control(store, TAG_AFTER, attempt).await?;
            if verdict(&store.revoke_session(revocation(&id)).await) != Verdict::Ok {
                return Err(format!("attempt {attempt}: revoke not ok"));
            }
            let futs: Vec<StoreFuture<'_>> = (0..PARALLEL)
                .map(|_| -> StoreFuture<'_> {
                    let touch = store.touch_session(&id, NOW, interval);
                    Box::pin(async move { touch.await.map(|_| ()) })
                })
                .collect();
            let results = join_all(futs).await;
            let rejected = results
                .iter()
                .filter(|r| verdict(r) == Verdict::Rejected)
                .count();
            if rejected != PARALLEL {
                return Err(format!(
                    "attempt {attempt}: rejected={rejected} of {PARALLEL} after revoke commit"
                ));
            }
        }
        Ok(())
    })
}
