//! 領域「認証セッション」の契約テストの本体（TASK-625 4/6。AUDB-59・AUDB-21・ADB-12）。
//!
//! 失効したセッションの値の認証（`authenticate_session`）の成功が 0 件であることを戻り値だけで判定する。
//! `race.rs` は認証を延長（`touch_session`）で代理しており、本表がその持ち越しを引き取る。
//!
//! - 認証は `Ok(Some)` が成功、`Ok(None)` が拒否。`Err(_)` は成否不明で不合格（AUDB-28・AUDB-30）。延長は `race.rs` と同じ分類。
//! - 失効と延長に使う ID は、陽性対照の認証が返した `AuthenticatedSession::session()`。提示値と `SessionId` の関係は未決（TASK-213・TASK-504）。
//! - 止める口の認証版は置かない（認証は読み取りだけの 1 回の操作で、失効を打ち消す書き込みが無い）。
//! - 失敗の理由は段の名前・試行の番号・件数だけで、提示値・セッション ID・本人を出さない（SECR-23〜27）。
//! - 名前・定数は仮称で人の確認待ち。この合格で AUDB-59・AUDB-21 を確定にしない（ACPT-7）。

use crate::contract::join_all;
use crate::contract::session::{SHORTEST_INTERVAL, touch_interval};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionId, SessionRevocation,
    SessionStore, SessionTouchOutcome, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::pin::Pin;

/// 繰り返す試行の回数（試験の値で、要件の値ではない）。
const ATTEMPTS: usize = 100;
/// 失効の commit の後に同時に出す認証の本数（AUDB-21 の 8 並列）。
const PARALLEL: usize = 8;
/// 失効と同時に出す認証・延長の本数。
const RACE_EACH: usize = 4;
/// 固定の時刻（AUDB-16。時計は読まない）。
const NOW: i64 = 1_700_000_000_000;
/// 十分先の絶対期限。
const EXPIRES: i64 = NOW + 3_600_000;
const TAG_AFTER: u8 = 0xD1;
const TAG_RACE: u8 = 0xD2;
const TAG_AGREE: u8 = 0xD3;

/// 試験の準備専用の登録（仮称・人の確認待ち。契約の操作ではない）。
///
/// 提示値に対応するセッションを、本人つき・未失効で 1 件置く。提示値から `SessionId` を導く方法は実装に任せる。
/// 行を作る関数を通らない書き込みの代わりにも使う（[`super::session_lifetime_cases`]）。保存先が持つ期限の検査が
/// 掛かる書き込みにし、この口の中だけで検査を真似ない。
/// 既定の実装は置かない（HOST-23）。
///
/// 置く行の無操作の期限の長さは上限（1 時間）以下にし、ケースが認証の通りを期待する時刻で切れないようにする（`SESS-19`）。
/// [`super::session_lifetime_cases`] は 10 分おきに延長して行を保つので、長さは 10 分より長くする。
pub trait SessionPresentedSeed: Send + Sync {
    /// 未失効のセッションを 1 件保存する。
    fn seed_presented_session(
        &self,
        presented: &PresentedSession,
        principal: &PrincipalId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 失効したセッションの値の認証のケース表。
/// [0] 失効の commit の後に 8 並列で認証（`race.rs` の [2] に対応）、[1] 失効と認証・延長を同時に出す（同 [0] に対応）、
/// [2] 認証と延長の判定がそろう（失効の前・期限の境界・失効の後・未知の値）。
pub fn revoked_authentication_cases<S: SessionStore + SessionPresentedSeed>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-59/after-commit",
            run: after_commit::<S>,
        },
        Case {
            id: "AUDB-59/concurrent",
            run: concurrent::<S>,
        },
        Case {
            id: "AUDB-59/agrees-with-touch",
            run: agrees_with_touch::<S>,
        },
    ]
}

/// 実行時に作る提示値（SECR-26・SECR-27）。ソースにコミットしない。試験専用の疑似乱数で、暗号用ではない。
pub(crate) fn presented(tag: u8, attempt: usize, sub: u8) -> Option<PresentedSession> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_u8(sub);
        h.write_u64(salt);
        h.finish()
    };
    let v = format!("{:016x}{:016x}{:016x}", part(1), part(2), part(3));
    PresentedSession::new(SecretString::new(v))
}

fn principal_bytes(tag: u8, attempt: usize, sub: u8) -> Vec<u8> {
    vec![tag, u8::try_from(attempt).unwrap_or(u8::MAX), sub]
}

fn revocation(id: &SessionId) -> Recorded<SessionRevocation> {
    Recorded::new(
        SessionRevocation::new(id.clone(), NOW),
        ChangeKind::Revocation,
    )
}

/// 認証の分類。`Err` は成功にも拒否にも数えない。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Auth {
    Granted,
    Denied,
    Other,
}

fn auth_of<T>(r: &Result<Option<T>, StoreError>) -> Auth {
    match r {
        Ok(Some(_)) => Auth::Granted,
        Ok(None) => Auth::Denied,
        Err(_) => Auth::Other,
    }
}

/// 延長（や失効）の分類。`race.rs` と同じ。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Touch {
    Ok,
    Rejected,
    Other,
}

fn touch_of<T>(r: &Result<T, StoreError>) -> Touch {
    match r {
        Ok(_) => Touch::Ok,
        Err(StoreError::Rejected(_)) => Touch::Rejected,
        Err(_) => Touch::Other,
    }
}

/// 同時に出した呼び出しの結果。
enum Done {
    Revoke(Touch),
    Auth(Auth),
    Touch(Touch),
}

type DoneFuture<'a> = Pin<Box<dyn Future<Output = Done> + Send + 'a>>;

/// 準備して、失効の前に認証と延長が成功することを確かめる（空の合格を防ぐ陽性対照）。
/// 認証が返したセッションの ID と、置いた本人との一致も確かめる。確認は期限の 1ms 前の時刻で行う。
async fn seed_and_control<S: SessionStore + SessionPresentedSeed>(
    store: &S,
    tag: u8,
    attempt: usize,
    sub: u8,
    expires_at_ms: i64,
) -> Result<(PresentedSession, SessionId), String> {
    let p = presented(tag, attempt, sub).ok_or("presented")?;
    let who_bytes = principal_bytes(tag, attempt, sub);
    let who = PrincipalId::new(who_bytes.clone()).ok_or("principal")?;
    if store
        .seed_presented_session(&p, &who, NOW - 1_000, NOW - 1_000, expires_at_ms)
        .await
        .is_err()
    {
        return Err(format!("attempt {attempt}: seed failed"));
    }
    let control = NOW - 1;
    let a = match store.authenticate_session(&p, control).await {
        Ok(Some(a)) => a,
        _ => {
            return Err(format!(
                "attempt {attempt}: control auth before revoke not ok"
            ));
        }
    };
    if a.principal().as_bytes() != who_bytes.as_slice() {
        return Err(format!(
            "attempt {attempt}: control auth principal mismatch"
        ));
    }
    let interval = touch_interval(SHORTEST_INTERVAL)?;
    let touched = store.touch_session(a.session(), control, interval).await;
    if touched != Ok(SessionTouchOutcome::Recorded) {
        return Err(format!(
            "attempt {attempt}: control touch before revoke not recorded"
        ));
    }
    Ok((p, a.session().clone()))
}

/// AUDB-59（AUDB-21）: 失効が成功した（commit 済み）後に、認証を 8 本同時に出す試行を 100 回行い、成功が 0 件で全て拒否であること。
/// 続く延長も拒否。失効の前の認証・延長は全試行で成功する（陽性対照）。
fn after_commit<S: SessionStore + SessionPresentedSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = touch_interval(SHORTEST_INTERVAL)?;
        for attempt in 0..ATTEMPTS {
            let (p, id) = seed_and_control(store, TAG_AFTER, attempt, 0, EXPIRES).await?;
            if touch_of(&store.revoke_session(revocation(&id)).await) != Touch::Ok {
                return Err(format!("attempt {attempt}: revoke not ok"));
            }
            let futs: Vec<Pin<Box<dyn Future<Output = Auth> + Send + '_>>> = (0..PARALLEL)
                .map(|_| -> Pin<Box<dyn Future<Output = Auth> + Send + '_>> {
                    let p = &p;
                    Box::pin(async move { auth_of(&store.authenticate_session(p, NOW).await) })
                })
                .collect();
            let results = join_all(futs).await;
            let granted = results.iter().filter(|a| **a == Auth::Granted).count();
            let denied = results.iter().filter(|a| **a == Auth::Denied).count();
            if granted != 0 || denied != PARALLEL {
                return Err(format!(
                    "attempt {attempt}: granted={granted} denied={denied} of {PARALLEL} after revoke commit"
                ));
            }
            if touch_of(&store.touch_session(&id, NOW, interval).await) != Touch::Rejected {
                return Err(format!(
                    "attempt {attempt}: touch not rejected after revoke"
                ));
            }
        }
        Ok(())
    })
}

/// AUDB-59（AUDB-21）: 失効 1 本と認証 4 本・延長 4 本を同時に出す試行を 100 回行う。失効は成功、認証は成功か拒否、延長は成功か拒否で、
/// 終わった後の認証と延長は拒否（有効なまま残る件数 0）。
fn concurrent<S: SessionStore + SessionPresentedSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = touch_interval(SHORTEST_INTERVAL)?;
        for attempt in 0..ATTEMPTS {
            let (p, id) = seed_and_control(store, TAG_RACE, attempt, 0, EXPIRES).await?;

            // 失効の位置を先頭と末尾で入れ替える。
            let revoke_first = attempt % 2 == 0;
            let (p_ref, id_ref) = (&p, &id);
            let revoke = || -> DoneFuture<'_> {
                Box::pin(async move {
                    Done::Revoke(touch_of(&store.revoke_session(revocation(id_ref)).await))
                })
            };
            let auth = || -> DoneFuture<'_> {
                Box::pin(async move {
                    Done::Auth(auth_of(&store.authenticate_session(p_ref, NOW).await))
                })
            };
            let touch = || -> DoneFuture<'_> {
                Box::pin(async move {
                    Done::Touch(touch_of(&store.touch_session(id_ref, NOW, interval).await))
                })
            };
            let mut futs: Vec<DoneFuture<'_>> = Vec::with_capacity(RACE_EACH * 2 + 1);
            if revoke_first {
                futs.push(revoke());
            }
            for _ in 0..RACE_EACH {
                futs.push(auth());
                futs.push(touch());
            }
            if !revoke_first {
                futs.push(revoke());
            }
            for (i, d) in join_all(futs).await.iter().enumerate() {
                let good = match d {
                    Done::Revoke(t) => *t == Touch::Ok,
                    Done::Auth(a) => *a != Auth::Other,
                    Done::Touch(t) => *t != Touch::Other,
                };
                if !good {
                    return Err(format!("attempt {attempt}: racing call {i} bad result"));
                }
            }

            if auth_of(&store.authenticate_session(&p, NOW).await) != Auth::Denied {
                return Err(format!("attempt {attempt}: auth succeeds after revoke"));
            }
            if touch_of(&store.touch_session(&id, NOW, interval).await) != Touch::Rejected {
                return Err(format!("attempt {attempt}: touch live after revoke"));
            }
        }
        Ok(())
    })
}

/// AUDB-59（AUDB-21）: 認証の `Some`・`None` と延長の `Ok`・`Rejected` が、同じ状態で食い違わないこと。
/// 未失効（`Some` と `Ok`）、期限の境界 `now == expires`（`None` と `Rejected`。SESS-21・AUDB-16）、失効の後（同）、未知の値（`None`）。
/// 延長は最終の活動時刻だけを変え、失効と絶対期限の判定を変えない。無操作の期限の中では、認証の後に延長を呼んでも結果は
/// 変わらない。無操作の期限が切れた行と延長の関係は `session_touch_cases` が見る。
fn agrees_with_touch<S: SessionStore + SessionPresentedSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let interval = touch_interval(SHORTEST_INTERVAL)?;
        for attempt in 0..ATTEMPTS {
            let (live_p, live_id) = seed_and_control(store, TAG_AGREE, attempt, 0, EXPIRES).await?;
            let (edge_p, edge_id) = seed_and_control(store, TAG_AGREE, attempt, 1, NOW).await?;
            let (gone_p, gone_id) = seed_and_control(store, TAG_AGREE, attempt, 2, EXPIRES).await?;
            if touch_of(&store.revoke_session(revocation(&gone_id)).await) != Touch::Ok {
                return Err(format!("attempt {attempt}: revoke not ok"));
            }
            for (stage, p, id, want_live) in [
                ("live", &live_p, &live_id, true),
                ("edge", &edge_p, &edge_id, false),
                ("revoked", &gone_p, &gone_id, false),
            ] {
                let a = auth_of(&store.authenticate_session(p, NOW).await);
                let t = touch_of(&store.touch_session(id, NOW, interval).await);
                let (want_a, want_t) = if want_live {
                    (Auth::Granted, Touch::Ok)
                } else {
                    (Auth::Denied, Touch::Rejected)
                };
                if a != want_a || t != want_t {
                    return Err(format!(
                        "attempt {attempt}: {stage}: auth and touch disagree"
                    ));
                }
            }
            let unknown = presented(TAG_AGREE, attempt, 9).ok_or("presented")?;
            if auth_of(&store.authenticate_session(&unknown, NOW).await) != Auth::Denied {
                return Err(format!("attempt {attempt}: unknown value not denied"));
            }
        }
        Ok(())
    })
}
