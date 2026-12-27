//! 領域「復旧コード」の契約テストの本体（TASK-590 3/4・4/4）。
//!
//! 同時消費と再提示のケース（ADB-4・AUDB-12）と、照合と消費の間に遅延（5 ms・50 ms）を入れたケースは戻り値だけで判定する。行数の確認は参照実装の試験が持つ。
//! 別の本人の提示と秘密部の不一致の一様な拒否は [`rejection_cases`]（TASK-718。LIFE-24・THRT-25）。
//! 失敗の理由は試行の番号と件数だけで、識別部・本人・秘密部を出さない（SECR-23〜27）。

mod acting_session;
mod rejection;

pub use acting_session::{
    RecoveryCodeInterleavedReissue, RecoveryCodeRecordCounts, RecoveryCodeRecordReadBack,
    reissue_condition_cases,
};
pub use rejection::rejection_cases;

use super::session::SessionValueHashSource;
use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use acting_session::acting_of;
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, ChangeKind, NewRecoveryCode, PresentedRecoveryCode, PrincipalId,
    Recorded, RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore,
    Rejection, SessionStore, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 同じ復旧コードに同時に出す消費の本数。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数。
const ATTEMPTS: usize = 100;
/// 試行ごとに回す本人の数（LIFE-24 の 10 本人に合わせる）。
const PRINCIPALS: usize = 10;
/// ケースごとの識別部の先頭の印。同じ表を使うケースどうしで衝突させない。
const TAG_PLAIN: u8 = 0xA4;
const TAG_DELAY_5: u8 = 0xA5;
const TAG_DELAY_50: u8 = 0xA6;

/// 試験の準備専用の登録（仮称・人の確認待ち）。
///
/// 発行の契約の操作ではない（発行は TASK-505・TASK-257）。既定の実装は置かない（HOST-23）。
pub trait RecoveryCodeSeed: Send + Sync {
    /// 未消費の復旧コードを 1 件保存する。
    fn seed_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験の準備専用の消費（仮称・人の確認待ち。契約の操作ではない）。
///
/// 照合（本人・識別部・秘密部の一致と未消費）を済ませ、`delay` 以上待ってから、契約の操作と同じ条件付きの更新
/// （未消費のときだけ消費済みにする）で消費する。照合と更新を 1 つのトランザクションやロックで包まない。
/// 拒否は契約の操作と同じ `Rejected(AlreadyConsumed)`。待ち方は実装が決める。既定の実装は置かない（HOST-23）。
pub trait RecoveryCodeDelayedConsume: Send + Sync {
    /// 照合の後に `delay` 待ってから消費する。
    fn consume_recovery_code_after_delay(
        &self,
        code: &PresentedRecoveryCode,
        delay: Duration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 復旧コードの契約のケース表。[0] 同時消費と再提示、[1] 遅延 5 ms、[2] 遅延 50 ms（どれも ADB-4・AUDB-12）。
pub fn cases<S: RecoveryCodeStore + RecoveryCodeSeed + RecoveryCodeDelayedConsume>() -> Vec<Case<S>>
{
    vec![
        Case {
            id: "ADB-4",
            run: concurrent_consume_and_replay::<S>,
        },
        Case {
            id: "ADB-4",
            run: delayed_consume::<S, 5>,
        },
        Case {
            id: "ADB-4",
            run: delayed_consume::<S, 50>,
        },
    ]
}

/// 実行時に生成する秘密部（SECR-26・SECR-27）。ソースにコミットしない。
/// 試行番号とプロセス内の乱数鍵（`RandomState`）から決まる疑似の秘密部で、暗号用の乱数ではない（試験専用）。
fn runtime_secret(tag: u8, attempt: usize) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

fn code_for(tag: u8, attempt: usize) -> Option<PresentedRecoveryCode> {
    let mut raw = vec![tag; 32];
    raw[24..].copy_from_slice(&(attempt as u64).to_be_bytes());
    let principal = PrincipalId::new(vec![(attempt % PRINCIPALS + 1) as u8; 16])?;
    let id = RecoveryCodeId::new(raw)?;
    let secret = SecretString::new(runtime_secret(tag, attempt));
    PresentedRecoveryCode::new(principal, id, secret)
}

async fn consume_parallel<S: RecoveryCodeStore>(
    store: &S,
    code: &PresentedRecoveryCode,
) -> Vec<Result<(), StoreError>> {
    let futs: Vec<StoreFuture<'_>> = (0..PARALLEL)
        .map(|_| -> StoreFuture<'_> { Box::pin(store.consume_recovery_code(code)) })
        .collect();
    join_all(futs).await
}

fn count(results: &[Result<(), StoreError>]) -> (usize, usize) {
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let used = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed))))
        .count();
    (ok, used)
}

/// ADB-4（AUDB-12）: 同じ復旧コードを 64 本で同時に消費する試行を 100 回行い、成功がちょうど 1 件、
/// 残りは全て「消費済み」であること。消費の後の再提示（1 本・64 本の同時）は成功 0 件で、全て「消費済み」であること。
/// `Retryable`・`Unknown`・ほかの拒否は「消費済み」に数えず不合格にする（AUDB-6・AUDB-28・AUDB-30）。
fn concurrent_consume_and_replay<
    S: RecoveryCodeStore + RecoveryCodeSeed + RecoveryCodeDelayedConsume,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let code = code_for(TAG_PLAIN, attempt).ok_or("code")?;
            if store.seed_recovery_code(&code).await.is_err() {
                return Err(format!("attempt {attempt}: seed failed"));
            }

            let results = consume_parallel(store, &code).await;
            let (ok, used) = count(&results);
            if ok != 1 || used != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }

            let one = store.consume_recovery_code(&code).await;
            let (ok, used) = count(std::slice::from_ref(&one));
            if ok != 0 || used != 1 {
                return Err(format!(
                    "attempt {attempt} replay: success={ok} already_consumed={used} of 1"
                ));
            }
            let replay = consume_parallel(store, &code).await;
            let (ok, used) = count(&replay);
            if ok != 0 || used != PARALLEL {
                return Err(format!(
                    "attempt {attempt} replay parallel: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }
        }
        Ok(())
    })
}

/// ADB-4（AUDB-12）: 照合と消費の間に `MS` ms の遅延を入れた 64 本の同時消費を 100 回行い、成功がちょうど 1 件、
/// 残りは全て「消費済み」であること。遅延を無視した実装（経過が `MS` ms 未満）は不合格にする。
/// 消費の後の契約の操作での再提示（1 本・64 本の同時）は全て「消費済み」であること。
/// 1 件に絞るのは照合でなく未消費を条件にした更新で、このケースはその条件を確かめる。
fn delayed_consume<
    S: RecoveryCodeStore + RecoveryCodeSeed + RecoveryCodeDelayedConsume,
    const MS: u64,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let delay = Duration::from_millis(MS);
        let tag = if MS == 5 { TAG_DELAY_5 } else { TAG_DELAY_50 };
        for attempt in 0..ATTEMPTS {
            let code = code_for(tag, attempt).ok_or("code")?;
            if store.seed_recovery_code(&code).await.is_err() {
                return Err(format!("attempt {attempt}: seed failed"));
            }

            // 各消費を個別に計時し、最短の経過を遅延と比べる（1 本だけ待つ実装も不合格にする）。
            let shortest = AtomicU64::new(u64::MAX);
            let shortest = &shortest;
            let code_ref = &code;
            let futs: Vec<StoreFuture<'_>> = (0..PARALLEL)
                .map(|_| -> StoreFuture<'_> {
                    Box::pin(async move {
                        let started = Instant::now();
                        let r = store
                            .consume_recovery_code_after_delay(code_ref, delay)
                            .await;
                        let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                        shortest.fetch_min(nanos, Ordering::Relaxed);
                        r
                    })
                })
                .collect();
            let results = join_all(futs).await;
            let elapsed = Duration::from_nanos(shortest.load(Ordering::Relaxed));
            let (ok, used) = count(&results);
            if ok != 1 || used != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt} delay {MS}ms: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }
            if elapsed < delay {
                return Err(format!("attempt {attempt} delay {MS}ms: delay not applied"));
            }

            let one = store.consume_recovery_code(&code).await;
            let (ok, used) = count(std::slice::from_ref(&one));
            if ok != 0 || used != 1 {
                return Err(format!(
                    "attempt {attempt} delay {MS}ms replay: success={ok} already_consumed={used} of 1"
                ));
            }
            let replay = consume_parallel(store, &code).await;
            let (ok, used) = count(&replay);
            if ok != 0 || used != PARALLEL {
                return Err(format!(
                    "attempt {attempt} delay {MS}ms replay parallel: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }
        }
        Ok(())
    })
}

// ---- 再発行・失効のケース（TASK-610 6/8。AUDB-49）----

/// 逐次のケースの試行回数。
const REISSUE_ATTEMPTS: usize = 20;
/// 同時のケースの試行回数。
const REISSUE_CONCURRENT_ATTEMPTS: usize = 10;
/// 1 組の本数（LIFE-24・LIFE-28 に合わせる。本数の検査は契約に入れない）。
const SET_SIZE: u8 = 8;
/// 同時に出す再発行の本数。
const REISSUERS: u8 = 8;
const NOW: i64 = 2_000;
const TAG_REISSUE: u8 = 0xA7;
const TAG_COLLISION: u8 = 0xA8;
const TAG_REVOKE: u8 = 0xA9;
const TAG_RACE_SETS: u8 = 0xAA;
const TAG_RACE_CONSUME: u8 = 0xAB;

/// 再発行・失効の契約のケース表。[0] 旧い組の失効、[1] 衝突での全体の拒否、[2] 未使用の失効、[3] 同時の再発行（AUDB-49）。
/// 準備も契約の操作（最初の発行も再発行の操作。AUDB-2）で行い、準備専用の口を持たない。
/// 再発行には有効なセッションが要るので、セッションの契約の操作も使う（条件のケースは [`reissue_condition_cases`]）。
pub fn reissue_cases<S: RecoveryCodeStore + SessionStore + SessionValueHashSource>() -> Vec<Case<S>>
{
    vec![
        Case {
            id: "AUDB-49/reissue-revokes-all-old",
            run: reissue_revokes_all_old::<S>,
        },
        Case {
            id: "AUDB-49/reissue-collision-keeps-old",
            run: reissue_collision_keeps_old::<S>,
        },
        Case {
            id: "AUDB-49/revoke-unused",
            run: revoke_unused::<S>,
        },
        Case {
            id: "AUDB-49/reissue-concurrent",
            run: reissue_concurrent::<S>,
        },
    ]
}

/// 本人（ケースの印 `tag`・役割 `who`・試行 `attempt`）。ケースどうしで本人を共有しない。16 バイト以外の長さで、消費のケースの本人と重ならない。
fn owner_id(tag: u8, who: u8, attempt: usize) -> Option<PrincipalId> {
    let mut v = vec![0xD1, who, tag, 0];
    v.extend_from_slice(&(attempt as u32).to_be_bytes());
    PrincipalId::new(v)
}

/// 識別部。本人の役割・組・番号まで含めて全体で一意にする。
fn set_code_id(tag: u8, who: u8, attempt: usize, set: u8, idx: u8) -> Option<RecoveryCodeId> {
    let mut v = vec![tag, who, set, idx];
    v.extend_from_slice(&(attempt as u32).to_be_bytes());
    RecoveryCodeId::new(v)
}

/// 秘密部は実行時に決まる疑似の値で、プロセス内の乱数鍵から作り直す（保持しない。SECR-26・SECR-27）。
fn set_secret(tag: u8, who: u8, attempt: usize, set: u8, idx: u8) -> SecretString {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static KEYS: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    let (k1, k2) = KEYS.get_or_init(|| (RandomState::new(), RandomState::new()));
    let part = |k: &RandomState| {
        let mut h = k.build_hasher();
        h.write(&[tag, who, set, idx]);
        h.write_usize(attempt);
        h.finish()
    };
    SecretString::new(format!("{:016x}{:016x}", part(k1), part(k2)))
}

fn new_code(tag: u8, who: u8, attempt: usize, set: u8, idx: u8) -> Option<NewRecoveryCode> {
    NewRecoveryCode::new(
        set_code_id(tag, who, attempt, set, idx)?,
        set_secret(tag, who, attempt, set, idx),
    )
}

fn presented(tag: u8, who: u8, attempt: usize, set: u8, idx: u8) -> Option<PresentedRecoveryCode> {
    PresentedRecoveryCode::new(
        owner_id(tag, who, attempt)?,
        set_code_id(tag, who, attempt, set, idx)?,
        set_secret(tag, who, attempt, set, idx),
    )
}

fn reissue_of(
    acting: ActingSessionCondition,
    codes: Vec<NewRecoveryCode>,
) -> Result<Recorded<RecoveryCodeReissue>, String> {
    let r = RecoveryCodeReissue::new(acting, codes).ok_or("reissue")?;
    Ok(Recorded::new(r, ChangeKind::Revocation).with_kind(ChangeKind::Issuance))
}

async fn set_reissue<S: SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    set: u8,
    n: u8,
) -> Result<Recorded<RecoveryCodeReissue>, String> {
    let acting = acting_of(store, tag, who, attempt).await?;
    let codes = (0..n)
        .map(|i| new_code(tag, who, attempt, set, i).ok_or("code"))
        .collect::<Result<Vec<_>, _>>()?;
    reissue_of(acting, codes)
}

async fn issue<S: RecoveryCodeStore + SessionStore + SessionValueHashSource>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    set: u8,
    n: u8,
) -> Result<(), String> {
    let r = set_reissue(store, tag, who, attempt, set, n).await?;
    match store.reissue_recovery_codes(r).await {
        Ok(()) => Ok(()),
        Err(_) => Err(format!("attempt {attempt}: reissue set {set} not ok")),
    }
}

/// 所有者を引く。成否不明などは不合格にする（AUDB-28）。
async fn owner_of<S: RecoveryCodeStore>(
    store: &S,
    code: &PresentedRecoveryCode,
) -> Result<Option<PrincipalId>, String> {
    store
        .find_recovery_code_owner(code.id(), code.secret())
        .await
        .map_err(|_| "find owner failed".to_owned())
}

/// 使えること: 所有者が `who` の本人。状態は変えない。
async fn is_live<S: RecoveryCodeStore>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    set: u8,
    idx: u8,
) -> Result<bool, String> {
    let c = presented(tag, who, attempt, set, idx).ok_or("code")?;
    let expect = owner_id(tag, who, attempt).ok_or("principal")?;
    Ok(owner_of(store, &c).await? == Some(expect))
}

/// 使えないこと: 所有者が無く、消費も「消費済み」で拒否される（THRT-25。理由を区別しない）。
/// 消費が通ったとき、または別の結果のときは不合格。
async fn is_dead<S: RecoveryCodeStore>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    set: u8,
    idx: u8,
) -> Result<bool, String> {
    let c = presented(tag, who, attempt, set, idx).ok_or("code")?;
    if owner_of(store, &c).await?.is_some() {
        return Ok(false);
    }
    match store.consume_recovery_code(&c).await {
        Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => Ok(true),
        Ok(()) => Ok(false),
        Err(_) => Err("consume result unexpected".to_owned()),
    }
}

async fn consume_ok<S: RecoveryCodeStore>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    set: u8,
    idx: u8,
) -> Result<(), String> {
    let c = presented(tag, who, attempt, set, idx).ok_or("code")?;
    match store.consume_recovery_code(&c).await {
        Ok(()) => Ok(()),
        Err(_) => Err(format!("attempt {attempt}: consume set {set} not ok")),
    }
}

/// 組の全部が使える（`want` = true）か、全部が使えない（false）か。混在は不合格。
async fn whole_set<S: RecoveryCodeStore>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    set: u8,
    n: u8,
    want_live: bool,
) -> Result<bool, String> {
    for i in 0..n {
        let ok = if want_live {
            is_live(store, tag, who, attempt, set, i).await?
        } else {
            is_dead(store, tag, who, attempt, set, i).await?
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

/// AUDB-49（LIFE-26・LIFE-28）: 再発行で旧い組が全部使えなくなる（消費済みも生き返らない）。
/// 新しい組は全部使え、消費は 1 回だけ。別の本人の組は変わらない。再発行を重ねても旧い組が残らない。
fn reissue_revokes_all_old<S: RecoveryCodeStore + SessionStore + SessionValueHashSource>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..REISSUE_ATTEMPTS {
            let t = TAG_REISSUE;
            issue(store, t, 1, a, 0, SET_SIZE).await?;
            issue(store, t, 2, a, 0, 2).await?;
            consume_ok(store, t, 1, a, 0, 0).await?;
            issue(store, t, 1, a, 1, SET_SIZE).await?;
            if !whole_set(store, t, 1, a, 0, SET_SIZE, false).await? {
                return Err(format!("attempt {a}: old set still accepted"));
            }
            if !whole_set(store, t, 1, a, 1, SET_SIZE, true).await? {
                return Err(format!("attempt {a}: new set not usable"));
            }
            if !whole_set(store, t, 2, a, 0, 2, true).await? {
                return Err(format!("attempt {a}: other principal changed"));
            }
            issue(store, t, 1, a, 2, SET_SIZE).await?;
            if !whole_set(store, t, 1, a, 1, SET_SIZE, false).await? {
                return Err(format!("attempt {a}: second old set still accepted"));
            }
            for i in 0..SET_SIZE {
                consume_ok(store, t, 1, a, 2, i).await?;
                let again = presented(t, 1, a, 2, i).ok_or("code")?;
                match store.consume_recovery_code(&again).await {
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => {}
                    _ => return Err(format!("attempt {a}: replay not already_consumed")),
                }
            }
            consume_ok(store, t, 2, a, 0, 1).await?;
        }
        Ok(())
    })
}

/// AUDB-49: 新しい識別部が既存の行と衝突したら操作全体が `AlreadyRegistered` で、旧い組は失効せず、
/// 新しい組の衝突しない分も保存されない。衝突先が別の本人の行でも、同じ本人の旧い行でも同じ。
/// 衝突の拒否の値は未決の項（trait の doc）で、今の記述に合わせる（決める人は利用者）。
fn reissue_collision_keeps_old<S: RecoveryCodeStore + SessionStore + SessionValueHashSource>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..REISSUE_ATTEMPTS / 2 {
            let t = TAG_COLLISION;
            issue(store, t, 1, a, 0, SET_SIZE).await?;
            issue(store, t, 2, a, 0, 1).await?;
            for victim in [(2u8, 0u8, 0u8), (1, 0, 0)] {
                let acting = acting_of(store, t, 1, a).await?;
                let mut codes = vec![
                    new_code(t, 1, a, 1, 0).ok_or("code")?,
                    new_code(t, 1, a, 1, 1).ok_or("code")?,
                ];
                let clash = set_code_id(t, victim.0, a, victim.1, victim.2).ok_or("id")?;
                codes.push(NewRecoveryCode::new(clash, set_secret(t, 1, a, 1, 2)).ok_or("code")?);
                let r = reissue_of(acting, codes)?;
                match store.reissue_recovery_codes(r).await {
                    Err(StoreError::Rejected(Rejection::AlreadyRegistered)) => {}
                    _ => return Err(format!("attempt {a}: collision not already_registered")),
                }
                if !whole_set(store, t, 1, a, 0, SET_SIZE, true).await? {
                    return Err(format!("attempt {a}: old set revoked by rejected reissue"));
                }
                for i in 0..2 {
                    if !is_dead(store, t, 1, a, 1, i).await? {
                        return Err(format!("attempt {a}: part of rejected set saved"));
                    }
                }
                if !is_live(store, t, 2, a, 0, 0).await? {
                    return Err(format!("attempt {a}: other principal changed"));
                }
            }
        }
        Ok(())
    })
}

/// AUDB-49（LIFE-26）: 未使用の失効で、本人の未使用の全部が使えなくなる。消費済みは消費済みのまま、別の本人は変わらない。
/// 対象が 0 件のときの戻り値は未決のため、ここでは確かめない。
fn revoke_unused<S: RecoveryCodeStore + SessionStore + SessionValueHashSource>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..REISSUE_ATTEMPTS / 2 {
            let t = TAG_REVOKE;
            issue(store, t, 1, a, 0, SET_SIZE).await?;
            issue(store, t, 2, a, 0, 1).await?;
            consume_ok(store, t, 1, a, 0, 0).await?;
            let p = owner_id(t, 1, a).ok_or("principal")?;
            let rec = Recorded::new(RecoveryCodeRevocation::new(p, NOW), ChangeKind::Revocation);
            if store.revoke_unused_recovery_codes(rec).await.is_err() {
                return Err(format!("attempt {a}: revoke not ok"));
            }
            if !whole_set(store, t, 1, a, 0, SET_SIZE, false).await? {
                return Err(format!("attempt {a}: revoked set still accepted"));
            }
            if !is_live(store, t, 2, a, 0, 0).await? {
                return Err(format!("attempt {a}: other principal changed"));
            }
        }
        Ok(())
    })
}

/// 組の全部が使える本人の組の数（部分的に使える組は `Err`）。
async fn live_sets<S: RecoveryCodeStore>(
    store: &S,
    tag: u8,
    who: u8,
    attempt: usize,
    sets: u8,
) -> Result<usize, String> {
    let mut live = 0;
    for set in 0..sets {
        if whole_set(store, tag, who, attempt, set, SET_SIZE, true).await? {
            live += 1;
        } else if !whole_set(store, tag, who, attempt, set, SET_SIZE, false).await? {
            return Err(format!("attempt {attempt}: set {set} partly usable"));
        }
    }
    Ok(live)
}

/// AUDB-49・AUDB-15: (a) 同じ本人への再発行 8 本の同時で、使える組がちょうど 1 組（8 本とも）で、ほかは全部使えない。
/// (b) 旧い組の 1 本への消費 63 本と再発行 1 本の同時で、消費の成功は 0 か 1 件、残りは「消費済み」。
/// その後、旧い組は全部使えず、新しい組は全部使える。`Retryable`・`Unknown` は不合格（AUDB-6・AUDB-28）。
fn reissue_concurrent<S: RecoveryCodeStore + SessionStore + SessionValueHashSource>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..REISSUE_CONCURRENT_ATTEMPTS {
            let t = TAG_RACE_SETS;
            let mut futs: Vec<StoreFuture<'_>> = Vec::new();
            for set in 0..REISSUERS {
                let r = set_reissue(store, t, 1, a, set, SET_SIZE).await?;
                futs.push(Box::pin(store.reissue_recovery_codes(r)));
            }
            if join_all(futs).await.iter().any(|r| r.is_err()) {
                return Err(format!("attempt {a}: concurrent reissue not ok"));
            }
            let live = live_sets(store, t, 1, a, REISSUERS).await?;
            if live != 1 {
                return Err(format!("attempt {a}: usable sets={live} of {REISSUERS}"));
            }
        }
        for a in 0..REISSUE_CONCURRENT_ATTEMPTS {
            let t = TAG_RACE_CONSUME;
            issue(store, t, 1, a, 0, SET_SIZE).await?;
            let mut futs: Vec<StoreFuture<'_>> = Vec::new();
            for _ in 0..PARALLEL - 1 {
                let c = presented(t, 1, a, 0, 0).ok_or("code")?;
                futs.push(Box::pin(
                    async move { store.consume_recovery_code(&c).await },
                ));
            }
            let r = set_reissue(store, t, 1, a, 1, SET_SIZE).await?;
            futs.push(Box::pin(store.reissue_recovery_codes(r)));
            let results = join_all(futs).await;
            let (consumes, reissue) = results.split_at(PARALLEL - 1);
            let (ok, used) = count(consumes);
            if ok > 1 || ok + used != PARALLEL - 1 || reissue[0].is_err() {
                return Err(format!(
                    "attempt {a}: success={ok} already_consumed={used} of {}",
                    PARALLEL - 1
                ));
            }
            if !whole_set(store, t, 1, a, 0, SET_SIZE, false).await?
                || !whole_set(store, t, 1, a, 1, SET_SIZE, true).await?
            {
                return Err(format!("attempt {a}: old or new set state wrong"));
            }
        }
        Ok(())
    })
}
