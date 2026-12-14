//! 領域「招待」の契約テストの本体（TASK-592 3/4。ADB-6・AUDB-14）。
//!
//! 失敗の注入（3 注入点 × 100 回）と同時消費（64 本 × 100 回）を、戻り値と読み返しで判定する。
//! 失敗の理由は試行の番号・注入点・件数だけで、ID・招待の値を出さない（SECR-23〜27）。
//! 連絡先・role・冪等の記録まで広げる拡張は TASK-620（AUDB-53）、複数プロセスは TASK-593。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-14` の確定にも数えない（ACPT-7）。

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, Rejection, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

/// 同じ招待に同時に出す消費の本数。
const PARALLEL: usize = 64;
/// 繰り返す試行の回数（注入点ごと・同時消費ごと）。
const ATTEMPTS: usize = 100;
/// 固定の時刻と期限（期限の境界は別の TASK が持つ）。
const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;
/// ケースごとの ID の先頭の印。
const CASE_INJECT: u8 = 0xB1;
const CASE_CONCURRENT: u8 = 0xB2;

/// 失敗を注入する位置（仮称・人の確認待ち）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemInjection {
    /// 招待の消費の後。
    AfterConsume,
    /// 本人の作成の後。
    AfterPrincipal,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

const POINTS: [(RedeemInjection, u8); 3] = [
    (RedeemInjection::AfterConsume, 0),
    (RedeemInjection::AfterPrincipal, 1),
    (RedeemInjection::BeforeCommit, 2),
];

/// 試験の準備専用の招待の保存（仮称）。招待の発行の契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait InvitationSeed: Send + Sync {
    /// 未消費の招待を 1 件保存する。
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の注入つきの消費（仮称）。契約の操作と同じ文の並びを同じトランザクションで流し、
/// `at` の位置で失敗させて commit しない。文を写した別の経路で代えない。既定の実装は置かない（HOST-23）。
pub trait InvitationInterruptedRedeem: Send + Sync {
    /// `at` で失敗させる消費。成功を返さず、全てを無かったことにする。
    fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: RedeemInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 消費で残る行の数（観測用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedemptionEffects {
    /// 本人の行。
    pub principals: usize,
    /// 本人が持つ credential の行。
    pub credentials: usize,
    /// 本人に結び付く記録の行。
    pub records: usize,
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait InvitationReadBack: Send + Sync {
    /// 指定した本人の行・credential・記録の数。
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send;
}

const NONE: RedemptionEffects = RedemptionEffects {
    principals: 0,
    credentials: 0,
    records: 0,
};
const ONE: RedemptionEffects = RedemptionEffects {
    principals: 1,
    credentials: 1,
    records: 1,
};

/// 招待の契約のケース表。[0] 失敗の注入、[1] 同時消費（どちらも ADB-6・AUDB-14）。
pub fn cases<
    S: InvitationStore + InvitationSeed + InvitationInterruptedRedeem + InvitationReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-6/injection",
            run: failure_injection::<S>,
        },
        Case {
            id: "ADB-6/concurrent",
            run: concurrent_redeem::<S>,
        },
    ]
}

/// 実行時に生成する招待の値（SECR-23・SECR-26）。リテラルを書かない。
fn runtime_secret(tag: u8, attempt: usize) -> SecretString {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_u64(salt);
        h.finish()
    };
    SecretString::new(format!("{:016x}{:016x}", part(1), part(2)))
}

/// 招待は複製できないので、値から入れ物を作り直す。`expose` は作り直しの直前だけ（SECR-16）。
fn invitation(secret: &SecretString) -> Option<PresentedInvitation> {
    PresentedInvitation::new(SecretString::new(secret.expose().to_owned()))
}

fn id16(case: u8, sub: u8, attempt: usize, worker: usize, kind: u8) -> Vec<u8> {
    let mut v = vec![case, sub, kind, 0];
    v.extend_from_slice(&(attempt as u32).to_be_bytes());
    v.extend_from_slice(&(worker as u32).to_be_bytes());
    v.extend_from_slice(&[0; 4]);
    v
}

struct Ids {
    principal: PrincipalId,
    credential: CredentialId,
}

fn ids(case: u8, sub: u8, attempt: usize, worker: usize) -> Option<Ids> {
    Some(Ids {
        principal: PrincipalId::new(id16(case, sub, attempt, worker, 1))?,
        credential: CredentialId::new(id16(case, sub, attempt, worker, 2))?,
    })
}

fn redemption(secret: &SecretString, ids: &Ids) -> Option<Recorded<InvitationRedemption>> {
    Some(Recorded::new(
        InvitationRedemption::new(
            invitation(secret)?,
            ids.principal.clone(),
            ids.credential.clone(),
        ),
        ChangeKind::PrincipalCreation,
    ))
}

fn already_consumed(r: &Result<(), StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed)))
}

/// ADB-6（AUDB-14）: 注入点（消費の後・本人の作成の後・commit の直前）ごとに 100 回、
/// 注入つきの消費が成功も拒否も返さず、部分的に残る行が 0 件であること。
/// 続けて同じ招待・同じ ID で契約の操作が成功し（未消費のまま残った証拠）、全部が 1 件ずつ残り、再提示が「消費済み」になること。
fn failure_injection<
    S: InvitationStore + InvitationSeed + InvitationInterruptedRedeem + InvitationReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, sub) in POINTS {
            for attempt in 0..ATTEMPTS {
                let label = format!("{at:?} attempt {attempt}");
                let secret = runtime_secret(CASE_INJECT ^ sub, attempt);
                let inv = invitation(&secret).ok_or("invitation")?;
                let ids = ids(CASE_INJECT, sub, attempt, 0).ok_or("ids")?;
                if store.seed_invitation(&inv, EXPIRES).await.is_err() {
                    return Err(format!("{label}: seed failed"));
                }

                let interrupted = store
                    .redeem_invitation_interrupted(
                        redemption(&secret, &ids).ok_or("redemption")?,
                        NOW,
                        at,
                    )
                    .await;
                if interrupted.is_ok() || matches!(interrupted, Err(StoreError::Rejected(_))) {
                    return Err(format!("{label}: injection not effective"));
                }
                let left = store
                    .count_redemption_effects(std::slice::from_ref(&ids.principal))
                    .await
                    .map_err(|_| format!("{label}: read back failed"))?;
                if left != NONE {
                    return Err(format!(
                        "{label}: partial rows principals={} credentials={} records={}",
                        left.principals, left.credentials, left.records
                    ));
                }

                let retry = store
                    .redeem_invitation(redemption(&secret, &ids).ok_or("redemption")?, NOW)
                    .await;
                if retry.is_err() {
                    return Err(format!("{label}: retry after injection failed"));
                }
                let after = store
                    .count_redemption_effects(std::slice::from_ref(&ids.principal))
                    .await
                    .map_err(|_| format!("{label}: read back failed"))?;
                if after != ONE {
                    return Err(format!("{label}: rows after retry not one each"));
                }
                let other = ids_other(CASE_INJECT, sub, attempt).ok_or("ids")?;
                let replay = store
                    .redeem_invitation(redemption(&secret, &other).ok_or("redemption")?, NOW)
                    .await;
                if !already_consumed(&replay) {
                    return Err(format!("{label}: replay not already_consumed"));
                }
            }
        }
        Ok(())
    })
}

/// 再提示用の別の本人・credential（worker 番号を使い分ける）。
fn ids_other(case: u8, sub: u8, attempt: usize) -> Option<Ids> {
    ids(case, sub, attempt, PARALLEL + 1)
}

/// ADB-6（AUDB-14）: 同じ招待を 64 本で同時に消費する試行を 100 回行い、成功がちょうど 1 件、
/// 残りは全て「消費済み」で、作られる本人がちょうど 1 件であること。再提示は「消費済み」で何も残さないこと。
/// `Retryable`・`Unknown`・ほかの拒否は「消費済み」に数えず不合格にする（AUDB-6・AUDB-28）。
fn concurrent_redeem<
    S: InvitationStore + InvitationSeed + InvitationInterruptedRedeem + InvitationReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let secret = runtime_secret(CASE_CONCURRENT, attempt);
            let inv = invitation(&secret).ok_or("invitation")?;
            if store.seed_invitation(&inv, EXPIRES).await.is_err() {
                return Err(format!("attempt {attempt}: seed failed"));
            }

            let all: Vec<Ids> = (0..PARALLEL)
                .map(|w| ids(CASE_CONCURRENT, 0, attempt, w).ok_or("ids"))
                .collect::<Result<_, _>>()?;
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
            for i in &all {
                let r = redemption(&secret, i).ok_or("redemption")?;
                futs.push(Box::pin(store.redeem_invitation(r, NOW)));
            }
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let used = results.iter().filter(|r| already_consumed(r)).count();
            if ok != 1 || used != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_consumed={used} of {PARALLEL}"
                ));
            }

            let principals: Vec<PrincipalId> = all.iter().map(|i| i.principal.clone()).collect();
            let made = store
                .count_redemption_effects(&principals)
                .await
                .map_err(|_| format!("attempt {attempt}: read back failed"))?;
            if made != ONE {
                return Err(format!(
                    "attempt {attempt}: principals={} credentials={} records={}",
                    made.principals, made.credentials, made.records
                ));
            }

            let other = ids_other(CASE_CONCURRENT, 0, attempt).ok_or("ids")?;
            let replay = store
                .redeem_invitation(redemption(&secret, &other).ok_or("redemption")?, NOW)
                .await;
            if !already_consumed(&replay) {
                return Err(format!("attempt {attempt}: replay not already_consumed"));
            }
            let extra = store
                .count_redemption_effects(std::slice::from_ref(&other.principal))
                .await
                .map_err(|_| format!("attempt {attempt}: read back failed"))?;
            if extra != NONE {
                return Err(format!("attempt {attempt}: replay left rows"));
            }
        }
        Ok(())
    })
}
