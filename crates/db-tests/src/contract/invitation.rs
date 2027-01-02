//! 領域「招待」の契約テストの本体（TASK-592 3/4。ADB-6・AUDB-14）。
//!
//! 失敗の注入（3 注入点 × 100 回）と同時消費（64 本 × 100 回）を、戻り値と読み返しで判定する。
//! 失敗の理由は試行の番号・注入点・件数だけで、ID・招待の値を出さない（SECR-23〜27）。
//! 連絡先・role・冪等の記録を含む全文の後と commit の直前の失敗の注入と再試行は `AUDB-53/injection-retry`（TASK-620 3/4）が見る。複数プロセスは TASK-593。
//! 連絡先つきの招待の同時消費（64 本 × 100 回）は `AUDB-53/concurrent`（TASK-620 4/4）が見る。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-14` の確定にも数えない（ACPT-7）。
//! 登録の再送の照合は [`replay::replay_cases`]、照会は [`lookup::lookup_cases`]。
//! 発行した本人の失格は [`issuer::issuer_cases`]、取り消しと一覧は [`revoke::revoke_cases`]（一覧の続き読みを含む）。

pub mod lookup;
pub mod replay;

pub mod issue;
pub mod issuer;
mod list_pages;
pub mod reinvite;
pub mod revoke;

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PresentedReinvitation, PrincipalId, Recorded, RegistrationBinding, ReinvitationRedemption,
    Rejection, StoreError, WebauthnStateId,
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
const CASE_REINV_FLOW: u8 = 0xB3;
const CASE_REINV_REJECT: u8 = 0xB4;
const CASE_REINV_CONCURRENT: u8 = 0xB5;
const CASE_RETRY: u8 = 0xB6;
const CASE_CONCURRENT_CONTACT: u8 = 0xB7;
const CASE_NO_CONTACT: u8 = 0xB8;
const CASE_DUPLICATE: u8 = 0xB9;
const CASE_CONTACT_VARIANT: u8 = 0xBF;
/// 再招待の流れ・拒否のケースの繰り返しの回数（同時のケースは `ATTEMPTS`）。
const FLOW_ATTEMPTS: usize = 10;

/// 失敗を注入する位置（仮称・人の確認待ち）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemInjection {
    /// 招待の消費の後。
    AfterConsume,
    /// 本人の作成の後。
    AfterPrincipal,
    /// 最初の credential の登録の後。
    AfterCredential,
    /// 連絡先の後（招待に連絡先が無くても通る）。
    AfterContact,
    /// role の後。
    AfterRole,
    /// 冪等の記録の後。
    AfterAttempt,
    /// 全部（変更記録を含む）を書いた後、commit の直前。
    BeforeCommit,
}

const POINTS: [(RedeemInjection, u8); 3] = [
    (RedeemInjection::AfterConsume, 0),
    (RedeemInjection::AfterPrincipal, 1),
    (RedeemInjection::BeforeCommit, 2),
];

/// 全文の後と commit の直前の注入点（`AUDB-53/injection-retry`）。
const POINTS_ALL: [(RedeemInjection, u8); 7] = [
    (RedeemInjection::AfterConsume, 0),
    (RedeemInjection::AfterPrincipal, 1),
    (RedeemInjection::AfterCredential, 2),
    (RedeemInjection::AfterContact, 3),
    (RedeemInjection::AfterRole, 4),
    (RedeemInjection::AfterAttempt, 5),
    (RedeemInjection::BeforeCommit, 6),
];

/// 試験の準備専用の招待の保存（仮称）。招待の発行の契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 義務: 発行した本人は、実装が有効な管理者を用意して招待に結び付ける（無いと消費できない）。
pub trait InvitationSeed: Send + Sync {
    /// 未消費の招待を 1 件保存する。
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験の準備専用の連絡先つきの招待の保存（仮称）。招待の発行の契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 義務: 発行した本人は、実装が有効な管理者を用意して招待に結び付ける（無いと消費できない）。
pub trait InvitationContactSeed: Send + Sync {
    /// 連絡先が結び付いた未消費の招待を 1 件保存する。
    /// 同じ連絡先か、大文字小文字だけ違う連絡先の未消費の招待を複数置ける必要がある（消費の競合を見るため。発行の操作の扱いとは別）。
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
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
    /// 本人の連絡先の行。
    pub contacts: usize,
    /// 本人の role の行。
    pub roles: usize,
    /// 本人の登録の冪等の記録の行。
    pub attempts: usize,
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait InvitationReadBack: Send + Sync {
    /// 指定した本人の行・credential・記録の数。
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send;

    /// 受諾で本人に固定された連絡先の保存された値を、そのまま返す（無ければ `None`）。小文字化などの変換をしない。
    fn read_redeemed_contact(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send;
}

const NONE: RedemptionEffects = RedemptionEffects {
    principals: 0,
    credentials: 0,
    records: 0,
    contacts: 0,
    roles: 0,
    attempts: 0,
};
/// 連絡先つきの招待の完了（連絡先・role・冪等の記録は 1 件ずつ。IDLK-26）。
const ONE: RedemptionEffects = RedemptionEffects {
    principals: 1,
    credentials: 1,
    records: 1,
    contacts: 1,
    roles: 1,
    attempts: 1,
};

/// 招待の契約のケース表。[0] 失敗の注入、[1] 同時消費（どちらも ADB-6・AUDB-14）、
/// [2] 全文の後と commit の直前の失敗の注入と再試行、[3] 連絡先つきの同時消費（どちらも AUDB-53）、
/// [4] 連絡先の無い招待の拒否（IDLK-26）、[5] 本人 ID・credential ID・連絡先・`state` の重複の巻き戻し（AUDB-15）、
/// [6] 大文字小文字だけ違う連絡先の拒否と、固定した値の読み返し（AUDB-15・LIFE-18）。
pub fn cases<
    S: InvitationStore
        + InvitationSeed
        + InvitationContactSeed
        + InvitationInterruptedRedeem
        + InvitationReadBack,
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
        Case {
            id: "AUDB-53/injection-retry",
            run: failure_injection_retry::<S>,
        },
        Case {
            id: "AUDB-53/concurrent",
            run: concurrent_redeem_contact::<S>,
        },
        Case {
            id: "IDLK-26/registration-without-contact",
            run: registration_without_contact::<S>,
        },
        Case {
            id: "AUDB-15/redeem-duplicate-rolls-back",
            run: duplicate_rolls_back::<S>,
        },
        Case {
            id: "AUDB-15/redeem-contact-case-variant",
            run: contact_case_variant::<S>,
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
    // 招待の値の形（43 文字）。末尾の `A` は余りのビットが 0 の正準な形。
    let mut value = format!("{:016x}{:016x}{:016x}", part(1), part(2), part(3));
    value.truncate(42);
    value.push('A');
    SecretString::new(value)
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
    state: WebauthnStateId,
}

fn ids(case: u8, sub: u8, attempt: usize, worker: usize) -> Option<Ids> {
    Some(Ids {
        principal: PrincipalId::new(id16(case, sub, attempt, worker, 1))?,
        credential: CredentialId::new(id16(case, sub, attempt, worker, 2))?,
        state: WebauthnStateId::new(id16(case, sub, attempt, worker, 3))?,
    })
}

fn redemption(secret: &SecretString, ids: &Ids) -> Option<Recorded<InvitationRedemption>> {
    Some(Recorded::new(
        InvitationRedemption::new(
            invitation(secret)?,
            ids.principal.clone(),
            ids.credential.clone(),
            ids.state.clone(),
            RegistrationBinding::new(SecretString::new(format!("b{}", secret.expose())))?,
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
    S: InvitationStore + InvitationContactSeed + InvitationInterruptedRedeem + InvitationReadBack,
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
                let contact = runtime_contact(CASE_INJECT ^ sub, attempt).ok_or("contact")?;
                if store
                    .seed_invitation_with_contact(&inv, &contact, EXPIRES)
                    .await
                    .is_err()
                {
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

/// 実行時に作る連絡先。予約済みの無効なドメインで、実在の値を使わない（SECR-23）。
fn runtime_contact(tag: u8, attempt: usize) -> Option<Contact> {
    let v = runtime_secret(tag, attempt);
    Contact::new(format!("u{}@example.invalid", &v.expose()[..16]))
}

/// AUDB-53: 全文の後（credential・連絡先・role・冪等の記録）と commit の直前の 7 注入点ごとに 100 回、
/// 注入つきの消費が成功も拒否も返さず、本人・credential・連絡先・role・冪等の記録・変更記録が 0 件であること。
/// 続けて同じ招待・同じ ID・同じ `state` で契約の操作が成功し、全部が 1 件ずつ残り、再提示が「消費済み」で何も残さないこと。
fn failure_injection_retry<
    S: InvitationStore + InvitationContactSeed + InvitationInterruptedRedeem + InvitationReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, sub) in POINTS_ALL {
            for attempt in 0..ATTEMPTS {
                let label = format!("{at:?} attempt {attempt}");
                let secret = runtime_secret(CASE_RETRY ^ sub, attempt);
                let inv = invitation(&secret).ok_or("invitation")?;
                let contact = runtime_contact(CASE_RETRY ^ sub, attempt).ok_or("contact")?;
                let ids = ids(CASE_RETRY, sub, attempt, 0).ok_or("ids")?;
                if store
                    .seed_invitation_with_contact(&inv, &contact, EXPIRES)
                    .await
                    .is_err()
                {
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
                        "{label}: partial rows principals={} credentials={} records={} contacts={} roles={} attempts={}",
                        left.principals,
                        left.credentials,
                        left.records,
                        left.contacts,
                        left.roles,
                        left.attempts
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
                let other = ids_other(CASE_RETRY, sub, attempt).ok_or("ids")?;
                let replay = store
                    .redeem_invitation(redemption(&secret, &other).ok_or("redemption")?, NOW)
                    .await;
                if !already_consumed(&replay) {
                    return Err(format!("{label}: replay not already_consumed"));
                }
                let extra = store
                    .count_redemption_effects(std::slice::from_ref(&other.principal))
                    .await
                    .map_err(|_| format!("{label}: read back failed"))?;
                if extra != NONE {
                    return Err(format!("{label}: replay left rows"));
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
fn concurrent_redeem<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move { concurrent_run(store, CASE_CONCURRENT).await })
}

/// AUDB-53: 連絡先つきの招待を同じ条件で 64 本 × 100 回同時に消費し、本人・credential・変更記録・
/// 連絡先・role・冪等の記録がちょうど 1 件ずつであること。敗者は全て「消費済み」で、再提示は何も残さない。
fn concurrent_redeem_contact<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move { concurrent_run(store, CASE_CONCURRENT_CONTACT).await })
}

/// 同時消費の共通本体。連絡先つきの招待で `ONE` を期待する（IDLK-26）。
async fn concurrent_run<S>(store: &S, case: u8) -> Result<(), String>
where
    S: InvitationStore + InvitationContactSeed + InvitationReadBack,
{
    let expected = ONE;
    for attempt in 0..ATTEMPTS {
        let secret = runtime_secret(case, attempt);
        let inv = invitation(&secret).ok_or("invitation")?;
        let contact = runtime_contact(case, attempt).ok_or("contact")?;
        let seeded = store
            .seed_invitation_with_contact(&inv, &contact, EXPIRES)
            .await;
        if seeded.is_err() {
            return Err(format!("attempt {attempt}: seed failed"));
        }

        let all: Vec<Ids> = (0..PARALLEL)
            .map(|w| ids(case, 0, attempt, w).ok_or("ids"))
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
        if made != expected {
            return Err(format!(
                "attempt {attempt}: principals={} credentials={} records={} contacts={} roles={} attempts={}",
                made.principals,
                made.credentials,
                made.records,
                made.contacts,
                made.roles,
                made.attempts
            ));
        }

        let other = ids_other(case, 0, attempt).ok_or("ids")?;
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
}

/// IDLK-26: 連絡先の無い招待の消費を 100 回試み、いつも拒否され、何も残らず、招待は未消費のままであること。
/// 拒否は無い・消費済みと同じ `AlreadyConsumed`（THRT-25）。続けて `now == expires` で出して `Expired` が返ること
/// （存在し未消費のときだけ返る分類なので、準備の空振りと、拒否での消費の両方を見分ける）。
/// 陽性対照として、連絡先つきの招待は成功して全部が 1 件ずつ残ること。
/// 発行の操作は連絡先を型で必須にするので、連絡先の無い発行のケースは無い（[`issue`]）。
fn registration_without_contact<
    S: InvitationStore + InvitationSeed + InvitationContactSeed + InvitationReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let case = CASE_NO_CONTACT;
            let secret = runtime_secret(case, attempt);
            let inv = invitation(&secret).ok_or("invitation")?;
            if store.seed_invitation(&inv, EXPIRES).await.is_err() {
                return Err(format!("attempt {attempt}: seed failed"));
            }
            let miss = ids(case, 0, attempt, 0).ok_or("ids")?;
            let r = store
                .redeem_invitation(redemption(&secret, &miss).ok_or("redemption")?, NOW)
                .await;
            if !already_consumed(&r) {
                return Err(format!(
                    "attempt {attempt}: contactless not already_consumed"
                ));
            }
            if effects_of(store, &miss.principal).await? != NONE {
                return Err(format!("attempt {attempt}: contactless left rows"));
            }
            let later = store
                .redeem_invitation(redemption(&secret, &miss).ok_or("redemption")?, EXPIRES)
                .await;
            if !matches!(later, Err(StoreError::Rejected(Rejection::Expired))) {
                return Err(format!("attempt {attempt}: contactless was consumed"));
            }

            let ok_secret = runtime_secret(case ^ 1, attempt);
            let ok_inv = invitation(&ok_secret).ok_or("invitation")?;
            let contact = runtime_contact(case, attempt).ok_or("contact")?;
            if store
                .seed_invitation_with_contact(&ok_inv, &contact, EXPIRES)
                .await
                .is_err()
            {
                return Err(format!("attempt {attempt}: seed failed"));
            }
            let ok_ids = ids(case, 1, attempt, 0).ok_or("ids")?;
            let ok = store
                .redeem_invitation(redemption(&ok_secret, &ok_ids).ok_or("redemption")?, NOW)
                .await;
            if ok.is_err() || effects_of(store, &ok_ids.principal).await? != ONE {
                return Err(format!("attempt {attempt}: control did not complete"));
            }
        }
        Ok(())
    })
}

/// 受諾で既存の行と重ねる値。
#[derive(Debug, Clone, Copy)]
enum Duplicated {
    Principal,
    Credential,
    Contact,
    State,
}

/// AUDB-15・AUDB-53: 別の招待の受諾で本人 ID・credential ID・連絡先・`state` のどれか 1 つが既存と重なると、
/// `AlreadyRegistered` で全体が巻き戻る。先の本人の行は 1 件ずつのまま、新しい本人の行は 0 件で、招待は消費されない。
/// 連絡先は招待に固定されるので、重ならない値での再試行の成功は連絡先以外の 3 種だけで見る。
fn duplicate_rolls_back<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let kinds = [
            Duplicated::Principal,
            Duplicated::Credential,
            Duplicated::Contact,
            Duplicated::State,
        ];
        for attempt in 0..FLOW_ATTEMPTS {
            for (sub, dup) in (0u8..).zip(kinds) {
                let case = CASE_DUPLICATE;
                let label = format!("{dup:?} attempt {attempt}");
                let first_secret = runtime_secret(case ^ sub, attempt);
                let first_inv = invitation(&first_secret).ok_or("invitation")?;
                let first_contact = runtime_contact(case ^ sub, attempt).ok_or("contact")?;
                store
                    .seed_invitation_with_contact(&first_inv, &first_contact, EXPIRES)
                    .await
                    .map_err(|_| format!("{label}: seed failed"))?;
                let first = ids(case, sub, attempt, 0).ok_or("ids")?;
                let ok = store
                    .redeem_invitation(redemption(&first_secret, &first).ok_or("redemption")?, NOW)
                    .await;
                if ok.is_err() || effects_of(store, &first.principal).await? != ONE {
                    return Err(format!("{label}: setup did not complete"));
                }

                let secret = runtime_secret(case ^ 0x40 ^ sub, attempt);
                let inv = invitation(&secret).ok_or("invitation")?;
                let contact = match dup {
                    Duplicated::Contact => first_contact,
                    _ => runtime_contact(case ^ 0x40 ^ sub, attempt).ok_or("contact")?,
                };
                store
                    .seed_invitation_with_contact(&inv, &contact, EXPIRES)
                    .await
                    .map_err(|_| format!("{label}: seed failed"))?;
                let mut second = ids(case, sub, attempt, 1).ok_or("ids")?;
                match dup {
                    Duplicated::Principal => second.principal = first.principal.clone(),
                    Duplicated::Credential => second.credential = first.credential.clone(),
                    Duplicated::State => second.state = first.state.clone(),
                    Duplicated::Contact => {}
                }
                let r = store
                    .redeem_invitation(redemption(&secret, &second).ok_or("redemption")?, NOW)
                    .await;
                if !rejected_with(&r, Rejection::AlreadyRegistered) {
                    return Err(format!("{label}: duplicate not already_registered"));
                }
                if effects_of(store, &first.principal).await? != ONE {
                    return Err(format!("{label}: existing rows changed"));
                }
                if second.principal != first.principal
                    && effects_of(store, &second.principal).await? != NONE
                {
                    return Err(format!("{label}: partial rows left"));
                }
                // 期限ちょうどの受諾は何も変えない。消費済みなら `Expired` にならない。
                let later = store
                    .redeem_invitation(redemption(&secret, &second).ok_or("redemption")?, EXPIRES)
                    .await;
                if !rejected_with(&later, Rejection::Expired) {
                    return Err(format!("{label}: invitation was consumed"));
                }
                if matches!(dup, Duplicated::Contact) {
                    continue;
                }
                let fresh = ids(case, sub, attempt, 2).ok_or("ids")?;
                let retry = store
                    .redeem_invitation(redemption(&secret, &fresh).ok_or("redemption")?, NOW)
                    .await;
                if retry.is_err() || effects_of(store, &fresh.principal).await? != ONE {
                    return Err(format!("{label}: retry did not complete"));
                }
            }
        }
        Ok(())
    })
}

/// 連絡先つきの招待を置き、`ids` で受諾した結果を返す。
async fn seed_and_redeem<S: InvitationStore + InvitationContactSeed>(
    store: &S,
    secret: &SecretString,
    contact: &str,
    ids: &Ids,
) -> Result<Result<(), StoreError>, String> {
    let inv = invitation(secret).ok_or("invitation")?;
    let contact = Contact::new(contact.to_owned()).ok_or("contact")?;
    store
        .seed_invitation_with_contact(&inv, &contact, EXPIRES)
        .await
        .map_err(|_| "seed failed".to_owned())?;
    let redemption = redemption(secret, ids).ok_or("redemption")?;
    Ok(store.redeem_invitation(redemption, NOW).await)
}

/// AUDB-15・LIFE-18: 受諾で作った本人の連絡先は招待の値のまま読め、大文字小文字だけが違う連絡先の招待の受諾は
/// `AlreadyRegistered` で全体を巻き戻すこと（招待は未消費のまま）。電話番号の連絡先の受諾も同じ値で読める。
/// 大文字小文字だけ違う連絡先を持つ別々の招待を 64 本同時に受諾しても、成功はちょうど 1 件で持ち主は 1 人であること。
/// 失敗の理由に連絡先を出さない（SECR-23）。
fn contact_case_variant<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let case = CASE_CONTACT_VARIANT;
        let read = |p: &PrincipalId| {
            let p = p.clone();
            async move {
                store
                    .read_redeemed_contact(&p)
                    .await
                    .map_err(|_| "read back failed".to_owned())
            }
        };
        for attempt in 0..FLOW_ATTEMPTS {
            let label = format!("attempt {attempt}");
            // 乱数の部分は実行時に作る連絡先から取る（`u` + 16 桁の 16 進数）。
            let random = runtime_contact(case, attempt).ok_or("contact")?;
            let hex = random.as_str().get(1..17).ok_or("contact")?;
            let original = format!("Case.U{hex}@Example.Invalid");
            let first = ids(case, 0, attempt, 0).ok_or("ids")?;
            let secret = runtime_secret(case ^ 1, attempt);
            if seed_and_redeem(store, &secret, &original, &first)
                .await?
                .is_err()
                || effects_of(store, &first.principal).await? != ONE
            {
                return Err(format!("{label}: setup did not complete"));
            }
            if read(&first.principal).await?.as_deref() != Some(original.as_str()) {
                return Err(format!("{label}: stored value differs"));
            }

            let variants = [original.to_ascii_lowercase(), original.to_ascii_uppercase()];
            for (sub, variant) in (1u8..).zip(variants) {
                let second = ids(case, sub, attempt, 0).ok_or("ids")?;
                let secret = runtime_secret(case ^ 0x40 ^ sub, attempt);
                let r = seed_and_redeem(store, &secret, &variant, &second).await?;
                if !rejected_with(&r, Rejection::AlreadyRegistered) {
                    return Err(format!("{label}: case variant not already_registered"));
                }
                if effects_of(store, &second.principal).await? != NONE {
                    return Err(format!("{label}: partial rows left"));
                }
                // 期限ちょうどの受諾は何も変えない。消費済みなら `Expired` にならない。
                let later = store
                    .redeem_invitation(redemption(&secret, &second).ok_or("redemption")?, EXPIRES)
                    .await;
                if !rejected_with(&later, Rejection::Expired) {
                    return Err(format!("{label}: invitation was consumed"));
                }
            }
            if effects_of(store, &first.principal).await? != ONE {
                return Err(format!("{label}: existing rows changed"));
            }

            // 電話番号の形。試験用に予約された範囲（555-0100〜0199）の番号を試行ごとに使う。
            let phone = format!("+120255501{attempt:02}");
            let third = ids(case, 3, attempt, 0).ok_or("ids")?;
            let secret = runtime_secret(case ^ 2, attempt);
            if seed_and_redeem(store, &secret, &phone, &third)
                .await?
                .is_err()
                || read(&third.principal).await?.as_deref() != Some(phone.as_str())
            {
                return Err(format!("{label}: phone contact did not complete"));
            }
            if read(&first.principal).await?.as_deref() != Some(original.as_str()) {
                return Err(format!("{label}: existing contact changed"));
            }
            concurrent_variants(store, attempt)
                .await
                .map_err(|reason| format!("{label}: {reason}"))?;
        }
        Ok(())
    })
}

/// 大文字小文字だけ違う連絡先を持つ別々の招待 64 件を同時に受諾する。成功はちょうど 1 件で残りは `AlreadyRegistered`、
/// 本人・credential などは勝った 1 件分だけで、負けた招待は未消費のままであること。`Retryable` は実装の中で再試行してから
/// 流す前提で、呼び出し側へ返ったものは不合格にする（ほかの同時のケースと同じ）。
async fn concurrent_variants<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
    attempt: usize,
) -> Result<(), String> {
    let case = CASE_CONTACT_VARIANT;
    let base = runtime_contact(case ^ 0x10, attempt).ok_or("contact")?;
    let lower = base.as_str().to_owned();
    let forms = [
        lower.clone(),
        lower.to_ascii_uppercase(),
        format!("U{}", lower.get(1..).ok_or("contact")?),
    ];
    let values: Vec<&String> = forms.iter().cycle().take(PARALLEL).collect();
    let mut seeded = Vec::with_capacity(PARALLEL);
    for (worker, value) in values.iter().enumerate() {
        let secret = runtime_secret(case ^ 0x20, attempt * PARALLEL + worker);
        let inv = invitation(&secret).ok_or("invitation")?;
        let contact = Contact::new((*value).clone()).ok_or("contact")?;
        store
            .seed_invitation_with_contact(&inv, &contact, EXPIRES)
            .await
            .map_err(|_| "seed failed".to_owned())?;
        seeded.push((secret, ids(case, 4, attempt, worker).ok_or("ids")?));
    }
    let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
    for (secret, i) in &seeded {
        let r = redemption(secret, i).ok_or("redemption")?;
        futs.push(Box::pin(store.redeem_invitation(r, NOW)));
    }
    let results = join_all(futs).await;
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let dup = results
        .iter()
        .filter(|r| rejected_with(r, Rejection::AlreadyRegistered))
        .count();
    if ok != 1 || dup != PARALLEL - 1 {
        return Err(format!(
            "concurrent success={ok} already_registered={dup} of {PARALLEL}"
        ));
    }
    let principals: Vec<PrincipalId> = seeded.iter().map(|(_, i)| i.principal.clone()).collect();
    let made = store
        .count_redemption_effects(&principals)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    if made != ONE {
        return Err("concurrent rows are not one each".to_owned());
    }
    let winner = results.iter().position(|r| r.is_ok()).ok_or("winner")?;
    for (worker, (secret, i)) in seeded.iter().enumerate() {
        let stored = store
            .read_redeemed_contact(&i.principal)
            .await
            .map_err(|_| "read back failed".to_owned())?;
        let expected = (worker == winner)
            .then(|| values.get(worker).map(|v| v.as_str()))
            .flatten();
        if stored.as_deref() != expected {
            return Err("concurrent holder is not the winner alone".to_owned());
        }
        if worker == winner {
            continue;
        }
        // 期限ちょうどの受諾は何も変えない。消費済みなら `Expired` にならない。
        let later = store
            .redeem_invitation(redemption(secret, i).ok_or("redemption")?, EXPIRES)
            .await;
        if !rejected_with(&later, Rejection::Expired) {
            return Err("concurrent loser invitation was consumed".to_owned());
        }
    }
    Ok(())
}

/// 試験の準備専用の再招待の保存（仮称）。再招待の発行の契約の操作ではない（発行は TASK-263）。
/// 結び付ける本人は呼び出し側が先に用意する。既定の実装は置かない（HOST-23）。
/// 義務: 発行した本人は、実装が有効な管理者を用意して再招待に結び付ける（無いと消費できない）。
pub trait ReinvitationSeed: Send + Sync {
    /// 未消費の再招待を、`principal` に結び付けて 1 件保存する。
    fn seed_reinvitation(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 再招待の消費の後に残る行（本人 1・credential 2・記録 2。role と冪等の記録は最初の登録の分だけで、再招待は足さない。AUDB-49・LIFE-5）。
const REINVITED: RedemptionEffects = RedemptionEffects {
    principals: 1,
    credentials: 2,
    records: 2,
    contacts: 1,
    roles: 1,
    attempts: 1,
};

/// 再招待の契約のケース表（AUDB-49）。[0] 本人 ID の不変、[1] 拒否は何も書かない、[2] 同時消費。
///
/// `sub` の不変は本人 ID の不変から読む（LIFE-57。`sub` の直接の比較は `CLM-30` が検討中）。
/// 拒否の種別・記録の種別・戻り値で本人 ID を返す形は未決（決める人は利用者）。決まったら合わせて直す。
pub fn reinvitation_cases<
    S: InvitationStore + InvitationContactSeed + ReinvitationSeed + InvitationReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-49/reinvitation-keeps-principal",
            run: reinvitation_keeps_principal::<S>,
        },
        Case {
            id: "AUDB-49/reinvitation-rejection-writes-nothing",
            run: reinvitation_rejection::<S>,
        },
        Case {
            id: "AUDB-49/reinvitation-concurrent",
            run: reinvitation_concurrent::<S>,
        },
    ]
}

fn pid(case: u8, sub: u8, attempt: usize) -> Option<PrincipalId> {
    PrincipalId::new(id16(case, sub, attempt, 0, 1))
}

fn cid(case: u8, sub: u8, attempt: usize, worker: usize) -> Option<CredentialId> {
    CredentialId::new(id16(case, sub, attempt, worker, 2))
}

/// 招待の消費で本人（`sub` 番）と最初の credential を作る。
async fn create_principal<S: InvitationStore + InvitationContactSeed>(
    store: &S,
    case: u8,
    sub: u8,
    attempt: usize,
) -> Result<PrincipalId, String> {
    let secret = runtime_secret(case ^ 0x80 ^ sub, attempt);
    let inv = invitation(&secret).ok_or("invitation")?;
    let contact = runtime_contact(case ^ 0x80 ^ sub, attempt).ok_or("contact")?;
    if store
        .seed_invitation_with_contact(&inv, &contact, EXPIRES)
        .await
        .is_err()
    {
        return Err("setup: seed invitation failed".to_owned());
    }
    let ids = Ids {
        principal: pid(case, sub, attempt).ok_or("ids")?,
        credential: cid(case, sub, attempt, 0).ok_or("ids")?,
        state: WebauthnStateId::new(id16(case, sub, attempt, 0, 3)).ok_or("ids")?,
    };
    let principal = ids.principal.clone();
    if store
        .redeem_invitation(redemption(&secret, &ids).ok_or("redemption")?, NOW)
        .await
        .is_err()
    {
        return Err("setup: create principal failed".to_owned());
    }
    Ok(principal)
}

fn reinv_redemption(
    secret: &SecretString,
    credential: CredentialId,
) -> Option<Recorded<ReinvitationRedemption>> {
    let presented = PresentedReinvitation::new(SecretString::new(secret.expose().to_owned()))?;
    Some(Recorded::new(
        ReinvitationRedemption::new(presented, credential),
        ChangeKind::Link,
    ))
}

async fn seed_reinv<S: ReinvitationSeed>(
    store: &S,
    secret: &SecretString,
    principal: &PrincipalId,
    expires_at_ms: i64,
) -> Result<(), String> {
    let presented = PresentedReinvitation::new(SecretString::new(secret.expose().to_owned()))
        .ok_or("reinvitation")?;
    store
        .seed_reinvitation(&presented, principal, expires_at_ms)
        .await
        .map_err(|_| "setup: seed reinvitation failed".to_owned())
}

fn rejected_with<T>(r: &Result<T, StoreError>, want: Rejection) -> bool {
    matches!(r, Err(StoreError::Rejected(x)) if *x == want)
}

async fn effects_of<S: InvitationReadBack>(
    store: &S,
    principal: &PrincipalId,
) -> Result<RedemptionEffects, String> {
    store
        .count_redemption_effects(std::slice::from_ref(principal))
        .await
        .map_err(|_| "read back failed".to_owned())
}

/// AUDB-49・LIFE-5・LIFE-57: 再招待の消費は結び付いた本人 ID を返し、本人の行を増やさず credential を 1 件足す。
/// 同じ再招待を別の credential で再提示すると「消費済み」で、行数は変わらない。
fn reinvitation_keeps_principal<
    S: InvitationStore + InvitationContactSeed + ReinvitationSeed + InvitationReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let p = create_principal(store, CASE_REINV_FLOW, 0, attempt).await?;
            let secret = runtime_secret(CASE_REINV_FLOW, attempt);
            seed_reinv(store, &secret, &p, EXPIRES).await?;
            let c2 = cid(CASE_REINV_FLOW, 1, attempt, 1).ok_or("ids")?;
            let got = store
                .redeem_reinvitation(reinv_redemption(&secret, c2).ok_or("redemption")?, NOW)
                .await;
            match got {
                Ok(owner) if owner == p => {}
                Ok(_) => return Err(format!("attempt {attempt}: principal changed")),
                Err(_) => return Err(format!("attempt {attempt}: redeem not ok")),
            }
            if effects_of(store, &p).await? != REINVITED {
                return Err(format!("attempt {attempt}: rows after reinvitation"));
            }
            let c3 = cid(CASE_REINV_FLOW, 2, attempt, 2).ok_or("ids")?;
            let replay = store
                .redeem_reinvitation(reinv_redemption(&secret, c3).ok_or("redemption")?, NOW)
                .await;
            if !rejected_with(&replay, Rejection::AlreadyConsumed) {
                return Err(format!("attempt {attempt}: replay not already_consumed"));
            }
            if effects_of(store, &p).await? != REINVITED {
                return Err(format!("attempt {attempt}: replay changed rows"));
            }
        }
        Ok(())
    })
}

/// AUDB-49・LIFE-5・THRT-25・AUDB-16・AUDB-8: 未知・消費済み・本人が無い再招待は区別のない同じ拒否で、本人を作らない。
/// `now == expires` は期限切れ、既にある credential ID は登録済みで、どれも行を変えない。
fn reinvitation_rejection<
    S: InvitationStore + InvitationContactSeed + ReinvitationSeed + InvitationReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let case = CASE_REINV_REJECT;
            let p = create_principal(store, case, 0, attempt).await?;
            let p2 = create_principal(store, case, 1, attempt).await?;
            let q = pid(case, 2, attempt).ok_or("ids")?;
            let fresh = |w: usize| cid(case, 3, attempt, w).ok_or("ids");

            // 未知の再提示。
            let unknown = runtime_secret(case, attempt);
            let r = store
                .redeem_reinvitation(
                    reinv_redemption(&unknown, fresh(1)?).ok_or("redemption")?,
                    NOW,
                )
                .await;
            if !rejected_with(&r, Rejection::AlreadyConsumed) {
                return Err(format!("attempt {attempt}: unknown not already_consumed"));
            }

            // 消費済み。
            let used = runtime_secret(case ^ 1, attempt);
            seed_reinv(store, &used, &p2, EXPIRES).await?;
            let first = store
                .redeem_reinvitation(reinv_redemption(&used, fresh(2)?).ok_or("redemption")?, NOW)
                .await;
            if first.is_err() {
                return Err(format!("attempt {attempt}: setup redeem failed"));
            }
            let r = store
                .redeem_reinvitation(reinv_redemption(&used, fresh(3)?).ok_or("redemption")?, NOW)
                .await;
            if !rejected_with(&r, Rejection::AlreadyConsumed) {
                return Err(format!("attempt {attempt}: used not already_consumed"));
            }

            // 結び付いた本人が無い。本人を作らない（LIFE-5）。
            let orphan = runtime_secret(case ^ 2, attempt);
            seed_reinv(store, &orphan, &q, EXPIRES).await?;
            let r = store
                .redeem_reinvitation(
                    reinv_redemption(&orphan, fresh(4)?).ok_or("redemption")?,
                    NOW,
                )
                .await;
            if !rejected_with(&r, Rejection::AlreadyConsumed) {
                return Err(format!("attempt {attempt}: orphan not already_consumed"));
            }
            if effects_of(store, &q).await? != NONE {
                return Err(format!("attempt {attempt}: orphan created rows"));
            }

            // 期限の境界。
            let edge = runtime_secret(case ^ 3, attempt);
            seed_reinv(store, &edge, &p, NOW).await?;
            let r = store
                .redeem_reinvitation(reinv_redemption(&edge, fresh(5)?).ok_or("redemption")?, NOW)
                .await;
            if !rejected_with(&r, Rejection::Expired) {
                return Err(format!("attempt {attempt}: boundary not expired"));
            }
            if effects_of(store, &p).await? != ONE {
                return Err(format!("attempt {attempt}: expired changed rows"));
            }

            // 別の本人が持つ credential ID は付け替えず、拒否では消費されない。
            let clash = runtime_secret(case ^ 4, attempt);
            seed_reinv(store, &clash, &p, EXPIRES).await?;
            let taken = cid(case, 1, attempt, 0).ok_or("ids")?;
            let r = store
                .redeem_reinvitation(reinv_redemption(&clash, taken).ok_or("redemption")?, NOW)
                .await;
            if !rejected_with(&r, Rejection::AlreadyRegistered) {
                return Err(format!("attempt {attempt}: clash not already_registered"));
            }
            if effects_of(store, &p).await? != ONE {
                return Err(format!("attempt {attempt}: clash changed owner rows"));
            }
            if effects_of(store, &p2).await? != REINVITED {
                return Err(format!("attempt {attempt}: clash changed other rows"));
            }
            let retry = store
                .redeem_reinvitation(
                    reinv_redemption(&clash, fresh(6)?).ok_or("redemption")?,
                    NOW,
                )
                .await;
            if retry.is_err() {
                return Err(format!(
                    "attempt {attempt}: rejection consumed reinvitation"
                ));
            }
            if effects_of(store, &p).await? != REINVITED {
                return Err(format!("attempt {attempt}: retry rows"));
            }
        }
        Ok(())
    })
}

/// AUDB-49・AUDB-15・AUDB-28: 同じ再招待を別々の credential で 64 本同時に消費しても、成功はちょうど 1 件で
/// 本人 ID は変わらない。残りは全て「消費済み」で、`Retryable`・`Unknown` は不合格にする。
fn reinvitation_concurrent<
    S: InvitationStore + InvitationContactSeed + ReinvitationSeed + InvitationReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let case = CASE_REINV_CONCURRENT;
            let p = create_principal(store, case, 0, attempt).await?;
            let secret = runtime_secret(case, attempt);
            seed_reinv(store, &secret, &p, EXPIRES).await?;
            let mut futs: Vec<ReinvFuture<'_>> = Vec::with_capacity(PARALLEL);
            for w in 1..=PARALLEL {
                let r = reinv_redemption(&secret, cid(case, 1, attempt, w).ok_or("ids")?)
                    .ok_or("redemption")?;
                futs.push(Box::pin(store.redeem_reinvitation(r, NOW)));
            }
            let results = join_all(futs).await;
            let ok: Vec<&PrincipalId> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
            let used = results
                .iter()
                .filter(|r| rejected_with(r, Rejection::AlreadyConsumed))
                .count();
            if ok.len() != 1 || used != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={} already_consumed={used} of {PARALLEL}",
                    ok.len()
                ));
            }
            if *ok[0] != p {
                return Err(format!("attempt {attempt}: principal changed"));
            }
            if effects_of(store, &p).await? != REINVITED {
                return Err(format!("attempt {attempt}: rows after concurrent redeem"));
            }
        }
        Ok(())
    })
}

type ReinvFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<PrincipalId, StoreError>> + Send + 'a>>;
