//! 招待の登録の再送の照合の契約ケース（TASK-718。LIFE-11・THRT-25）。
//!
//! 失敗の理由は試行の番号・段の名前・組み合わせの番号だけで、ID・招待の値を出さない（SECR-23〜27）。
//! 照会の失敗の扱い・同時の記録・記録の原子性・応答時間の差は見ない。

use super::{
    EXPIRES, FLOW_ATTEMPTS, Ids, InvitationContactSeed, InvitationReadBack, NONE, NOW, ONE,
    RedemptionEffects, effects_of, ids, invitation, redemption, rejected_with, runtime_contact,
    runtime_secret,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, InvitationRedemption, InvitationStore, PrincipalId, Recorded,
    RegistrationAttempt, RegistrationBinding, RegistrationReplay, Rejection, WebauthnStateId,
};
use fandhe_auth_secret::SecretString;

/// ケースごとの ID の先頭の印。
const CASE_MATCH: u8 = 0xBD;
const CASE_PARTIAL: u8 = 0xBA;
const CASE_EXPIRY: u8 = 0xBB;
const CASE_ONCE: u8 = 0xBC;

/// 招待の登録の再送の照合の契約のケース表（仮称）。[0] 全て一致で記録済みの本人、
/// [1] 一部の一致と記録なしは同じ `None`、[2] 招待の期限との関係、[3] 記録は 1 度だけ。
///
/// 照合は時刻を受け取らず、契約に期限の条件が無いので、招待の期限を過ぎた再送でも本人を返すことを見る
/// （Claude の読みで、記録の保存期間は未決。人の確認待ち）。
pub fn replay_cases<S: InvitationStore + InvitationContactSeed + InvitationReadBack>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-11/replay-returns-recorded-principal",
            run: replay_returns_principal::<S>,
        },
        Case {
            id: "THRT-25/replay-partial-match-is-none",
            run: partial_match_is_none::<S>,
        },
        Case {
            id: "LIFE-11/replay-and-expiry",
            run: replay_and_expiry::<S>,
        },
        Case {
            id: "LIFE-11/attempt-is-recorded-once",
            run: attempt_is_recorded_once::<S>,
        },
    ]
}

/// 1 件の登録の 4 値と本人。招待の値と結び付けの値は別々に実行時に作る。
struct ReplayRegistration {
    secret: SecretString,
    binding: SecretString,
    ids: Ids,
}

impl ReplayRegistration {
    fn new(case: u8, sub: u8, attempt: usize) -> Option<Self> {
        Some(Self {
            secret: runtime_secret(case ^ sub, attempt),
            binding: runtime_secret(case ^ sub, attempt),
            ids: ids(case, sub, attempt, 0)?,
        })
    }

    fn binding(&self) -> Option<RegistrationBinding> {
        RegistrationBinding::new(self.binding.clone())
    }

    /// この登録の招待と結び付けを使う消費の入力（本人・credential・`state` は `ids` のもの）。
    fn redemption(&self, ids: &Ids) -> Option<Recorded<InvitationRedemption>> {
        Some(Recorded::new(
            InvitationRedemption::new(
                invitation(&self.secret)?,
                ids.principal.clone(),
                ids.credential.clone(),
                ids.state.clone(),
                self.binding()?,
            ),
            ChangeKind::PrincipalCreation,
        ))
    }
}

/// 4 値を別々の登録から選んで照合の入力を作る。
fn replay(
    state: &ReplayRegistration,
    invited: &ReplayRegistration,
    credential: &ReplayRegistration,
    bound: &ReplayRegistration,
) -> Option<RegistrationReplay> {
    Some(RegistrationReplay::new(
        state.ids.state.clone(),
        invitation(&invited.secret)?,
        credential.ids.credential.clone(),
        bound.binding()?,
    ))
}

fn own_replay(r: &ReplayRegistration) -> Option<RegistrationReplay> {
    replay(r, r, r, r)
}

fn attempt_of(
    r: &ReplayRegistration,
    state: WebauthnStateId,
    principal: PrincipalId,
    credential: CredentialId,
) -> Option<Recorded<RegistrationAttempt>> {
    Some(Recorded::new(
        RegistrationAttempt::new(
            state,
            invitation(&r.secret)?,
            principal,
            credential,
            r.binding()?,
            NOW,
        ),
        // 記録の種別は契約で未決。
        ChangeKind::Issuance,
    ))
}

async fn seed<S: InvitationContactSeed>(
    store: &S,
    r: &ReplayRegistration,
    case: u8,
    attempt: usize,
    expires_at_ms: i64,
) -> Result<(), String> {
    let inv = invitation(&r.secret).ok_or("invitation")?;
    let contact = runtime_contact(case, attempt).ok_or("contact")?;
    store
        .seed_invitation_with_contact(&inv, &contact, expires_at_ms)
        .await
        .map_err(|_| format!("attempt {attempt}: setup: seed invitation failed"))
}

/// 招待を出して消費し、本人と冪等の記録を作る。
async fn register<S: InvitationStore + InvitationContactSeed>(
    store: &S,
    r: &ReplayRegistration,
    case: u8,
    attempt: usize,
    expires_at_ms: i64,
) -> Result<(), String> {
    seed(store, r, case, attempt, expires_at_ms).await?;
    store
        .redeem_invitation(r.redemption(&r.ids).ok_or("redemption")?, NOW)
        .await
        .map_err(|_| format!("attempt {attempt}: setup: registration failed"))
}

/// 照合が `want`（`None` は不一致）を返すこと。失敗と拒否は `None` に数えない。
async fn expect_match<S: InvitationStore>(
    store: &S,
    input: Option<RegistrationReplay>,
    want: Option<&PrincipalId>,
    attempt: usize,
    step: &str,
) -> Result<(), String> {
    let input = input.ok_or("replay")?;
    match store.match_registration_attempt(&input).await {
        Ok(got) if got.as_ref() == want => Ok(()),
        Ok(Some(_)) => Err(format!("attempt {attempt}: {step}: unexpected principal")),
        Ok(None) => Err(format!("attempt {attempt}: {step}: not matched")),
        Err(_) => Err(format!("attempt {attempt}: {step}: match failed")),
    }
}

/// LIFE-11: 完了した登録の 4 値の照合は、何度でも記録済みの本人を返し、行を増やさない。
fn replay_returns_principal<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let a = ReplayRegistration::new(CASE_MATCH, 0, attempt).ok_or("ids")?;
            register(store, &a, CASE_MATCH, attempt, EXPIRES).await?;
            if effects_of(store, &a.ids.principal).await? != ONE {
                return Err(format!("attempt {attempt}: rows after registration"));
            }
            for _ in 0..3 {
                let p = Some(&a.ids.principal);
                expect_match(store, own_replay(&a), p, attempt, "replay").await?;
            }
            if effects_of(store, &a.ids.principal).await? != ONE {
                return Err(format!("attempt {attempt}: match changed rows"));
            }
        }
        Ok(())
    })
}

/// THRT-25・LIFE-11: 4 値を 2 件の登録から混ぜた組と、未知の値を含む組は、どれも同じ `None`。
fn partial_match_is_none<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let a = ReplayRegistration::new(CASE_PARTIAL, 0, attempt).ok_or("ids")?;
            let b = ReplayRegistration::new(CASE_PARTIAL, 1, attempt).ok_or("ids")?;
            let unknown = ReplayRegistration::new(CASE_PARTIAL, 2, attempt).ok_or("ids")?;
            register(store, &a, CASE_PARTIAL, attempt, EXPIRES).await?;
            register(store, &b, CASE_PARTIAL ^ 1, attempt, EXPIRES).await?;

            // ビット 0〜3 が立った値（state・招待・credential・結び付け）を B から取る。
            for mask in 0..16u8 {
                let pick = |bit: u8| if mask & (1 << bit) == 0 { &a } else { &b };
                let want = match mask {
                    0 => Some(&a.ids.principal),
                    15 => Some(&b.ids.principal),
                    _ => None,
                };
                let input = replay(pick(0), pick(1), pick(2), pick(3));
                expect_match(store, input, want, attempt, &format!("mix {mask}")).await?;
            }
            // A の 1 値だけを未知にした組と、4 値とも未知の組。
            let u = &unknown;
            for (step, input) in [
                ("unknown state", replay(u, &a, &a, &a)),
                ("unknown invitation", replay(&a, u, &a, &a)),
                ("unknown credential", replay(&a, &a, u, &a)),
                ("unknown binding", replay(&a, &a, &a, u)),
                ("no record", own_replay(u)),
            ] {
                expect_match(store, input, None, attempt, step).await?;
            }
            let p = Some(&a.ids.principal);
            expect_match(store, own_replay(&a), p, attempt, "control after").await?;
        }
        Ok(())
    })
}

/// LIFE-11: 期限内に完了した登録は期限の後の照合でも本人を返し、期限切れで拒まれた登録は記録を残さない。
fn replay_and_expiry<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let a = ReplayRegistration::new(CASE_EXPIRY, 0, attempt).ok_or("ids")?;
            register(store, &a, CASE_EXPIRY, attempt, NOW + 1).await?;
            let other = ids(CASE_EXPIRY, 1, attempt, 0).ok_or("ids")?;
            let again = store
                .redeem_invitation(redemption(&a.secret, &other).ok_or("redemption")?, NOW + 1)
                .await;
            if !rejected_with(&again, Rejection::AlreadyConsumed) {
                return Err(format!("attempt {attempt}: reuse not already_consumed"));
            }
            let p = Some(&a.ids.principal);
            expect_match(store, own_replay(&a), p, attempt, "after expiry").await?;
            let b = ReplayRegistration::new(CASE_EXPIRY, 2, attempt).ok_or("ids")?;
            let mismatch = replay(&a, &a, &a, &b);
            expect_match(
                store,
                mismatch,
                None,
                attempt,
                "after expiry, other binding",
            )
            .await?;

            seed(store, &b, CASE_EXPIRY ^ 2, attempt, NOW).await?;
            let expired = store
                .redeem_invitation(b.redemption(&b.ids).ok_or("redemption")?, NOW)
                .await;
            if !rejected_with(&expired, Rejection::Expired) {
                return Err(format!("attempt {attempt}: boundary not expired"));
            }
            expect_match(store, own_replay(&b), None, attempt, "expired").await?;
            if effects_of(store, &b.ids.principal).await? != NONE {
                return Err(format!("attempt {attempt}: expired left rows"));
            }
        }
        Ok(())
    })
}

/// LIFE-11・LIFE-5: 単独の記録は `state` ごとに 1 度だけ書け、上書きせず、本人を作らない。
///
/// 成功させる記録は、完了済みの登録の招待・結び付け・credential と新しい `state` で作る（招待と credential の
/// 存在を確かめる実装も通る）。
fn attempt_is_recorded_once<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let a = ReplayRegistration::new(CASE_ONCE, 0, attempt).ok_or("ids")?;
            let b = ReplayRegistration::new(CASE_ONCE, 1, attempt).ok_or("ids")?;
            register(store, &a, CASE_ONCE, attempt, EXPIRES).await?;
            register(store, &b, CASE_ONCE ^ 1, attempt, EXPIRES).await?;

            // 既存の本人 A の招待・credential への、新しい `state` の記録。
            let fresh = ids(CASE_ONCE, 2, attempt, 0).ok_or("ids")?.state;
            let owner = &a.ids.principal;
            let written = attempt_of(&a, fresh.clone(), owner.clone(), a.ids.credential.clone())
                .ok_or("attempt")?;
            if store.record_registration_attempt(written).await.is_err() {
                return Err(format!("attempt {attempt}: record not ok"));
            }
            // 新しい `state` と、`r` の招待・credential・結び付けを組にした照合の入力。
            let with_fresh = |r: &ReplayRegistration| {
                Some(RegistrationReplay::new(
                    fresh.clone(),
                    invitation(&r.secret)?,
                    r.ids.credential.clone(),
                    r.binding()?,
                ))
            };
            expect_match(store, with_fresh(&a), Some(owner), attempt, "recorded").await?;
            let recorded = RedemptionEffects {
                records: 2,
                attempts: 2,
                ..ONE
            };
            if effects_of(store, owner).await? != recorded {
                return Err(format!("attempt {attempt}: rows after record"));
            }

            // 同じ `state` を別の本人 B の招待・credential・結び付けで出す。
            let clash = attempt_of(
                &b,
                fresh.clone(),
                b.ids.principal.clone(),
                b.ids.credential.clone(),
            )
            .ok_or("attempt")?;
            let got = store.record_registration_attempt(clash).await;
            if !rejected_with(&got, Rejection::AlreadyRegistered) {
                return Err(format!(
                    "attempt {attempt}: same state not already_registered"
                ));
            }
            expect_match(store, with_fresh(&a), Some(owner), attempt, "kept").await?;
            expect_match(store, with_fresh(&b), None, attempt, "overwrite").await?;
            if effects_of(store, owner).await? != recorded
                || effects_of(store, &b.ids.principal).await? != ONE
            {
                return Err(format!("attempt {attempt}: rejected record changed rows"));
            }

            // 本人が居ない。
            let orphan = ReplayRegistration::new(CASE_ONCE, 4, attempt).ok_or("ids")?;
            let input = attempt_of(
                &orphan,
                orphan.ids.state.clone(),
                orphan.ids.principal.clone(),
                orphan.ids.credential.clone(),
            )
            .ok_or("attempt")?;
            let got = store.record_registration_attempt(input).await;
            if !rejected_with(&got, Rejection::AlreadyConsumed) {
                return Err(format!("attempt {attempt}: orphan not already_consumed"));
            }
            expect_match(store, own_replay(&orphan), None, attempt, "orphan").await?;
            if effects_of(store, &orphan.ids.principal).await? != NONE {
                return Err(format!("attempt {attempt}: orphan created rows"));
            }
        }
        Ok(())
    })
}
