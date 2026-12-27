//! 提示の不一致と省略の拒否（`OPRV-32`・`OPRV-34`）と、同じ値のコードの再保存の拒否（`AUDB-30`）のケース。名前は仮称。
//!
//! 合格に数える拒否は契約の doc の種類だけで、後続の操作でも状態を確かめる。
//! 失敗の理由は段の名前・試行の番号・件数だけで、値を出さない（SECR-23〜27）。

use super::{
    ATTEMPTS, AuthCodeIssuedReadBack, CODE_EXPIRES_MS, IssuedCounts, LATER_MS, NOW_MS, Seeded,
    TOKEN_EXPIRES_MS, control_exchange_ok, counts, grant_for, is_already_consumed, issued_set,
    nothing_issued, recorded_issued, revoked_counts, seed, seed_grant,
};
use crate::contract::session::SessionExpirySeed;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeRedirectUri, AuthCodeStore, AuthCodeValue, NewAuthCode,
    PkceS256Challenge, Rejection, StoreError,
};

// 同じ保存先に流す他の表と、付与 ID・jti が重ならない印にする。
const TAG_REDIRECT: u8 = 0x91;
const TAG_REDIRECT_CONTROL: u8 = 0x92;
const TAG_PKCE: u8 = 0x93;
const TAG_PKCE_CONTROL: u8 = 0x94;
const TAG_DUP: u8 = 0x95;
const TAG_DUP_OTHER: u8 = 0x96;
const TAG_USED: u8 = 0x97;
const TAG_USED_OTHER: u8 = 0x98;
const TAG_USED_MISMATCH: u8 = 0x99;

/// 後の時刻（`LATER_MS`）の交換より前に切れるセッションの期限。再保存でセッションの参照が差し替わると、その交換が通らない。
const SHORT_SESSION_EXPIRES_MS: i64 = NOW_MS + 500;
const _: () = assert!(NOW_MS < SHORT_SESSION_EXPIRES_MS && SHORT_SESSION_EXPIRES_MS < LATER_MS);

/// `redirect_uri` の変え方の数。
const REDIRECT_VARIANTS: usize = 7;
/// PKCE の変え方の数。
const PKCE_VARIANTS: usize = 6;
// 全部の変え方が 1 回以上流れること。
const _: () = assert!(ATTEMPTS >= REDIRECT_VARIANTS && ATTEMPTS >= PKCE_VARIANTS);

/// 拒否のケース表。[0] `redirect_uri` の不一致、[1] PKCE の不一致、[2] 未消費の再保存、[3] 消費済みの再保存。
pub fn rejection_cases<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "OPRV-34/redirect-uri-mismatch",
            run: redirect_mismatch::<S>,
        },
        Case {
            id: "OPRV-32/pkce-mismatch",
            run: pkce_mismatch::<S>,
        },
        Case {
            id: "AUDB-30/duplicate-code-unconsumed",
            run: duplicate_unconsumed::<S>,
        },
        Case {
            id: "AUDB-30/duplicate-code-consumed",
            run: duplicate_consumed::<S>,
        },
    ]
}

/// クライアントと PKCE は正しいまま、`redirect_uri` だけを変えた提示。`other` は別のコードの付与。
fn redirect_variant(
    grant: &AuthCodeGrant,
    other: &AuthCodeGrant,
    n: usize,
) -> Option<AuthCodeBinding> {
    let uri = grant.redirect_uri().as_str();
    let changed = match n {
        0 => None,
        1 => Some("https://other.example/cb".to_owned()),
        2 => Some(format!("{uri}/")),
        3 => Some(format!("{uri}?x=1")),
        4 => Some(uri.replacen("/cb/", "/CB/", 1)),
        5 => Some(uri.get(..uri.len().checked_sub(1)?)?.to_owned()),
        _ => Some(other.redirect_uri().as_str().to_owned()),
    };
    let changed = match changed {
        // 元と同じになる変え方は不一致の確かめにならない。
        Some(s) if s == uri => return None,
        Some(s) => Some(AuthCodeRedirectUri::new(s)?),
        None => None,
    };
    Some(AuthCodeBinding::new(
        grant.client().clone(),
        changed,
        Some(grant.pkce().clone()),
    ))
}

/// PKCE を変えた提示（最後の変え方は `redirect_uri` も省略する）。
fn pkce_variant(grant: &AuthCodeGrant, other: &AuthCodeGrant, n: usize) -> Option<AuthCodeBinding> {
    let original = *grant.pkce().as_bytes();
    let changed = match n {
        0 | 5 => None,
        1 => Some(original.map(|b| !b)),
        2 => {
            let mut v = original;
            v[0] ^= 1;
            Some(v)
        }
        3 => {
            let mut v = original;
            v[31] ^= 1;
            Some(v)
        }
        _ => Some(*other.pkce().as_bytes()),
    };
    let changed = match changed {
        Some(v) if v == original => return None,
        Some(v) => Some(PkceS256Challenge::new(&v)?),
        None => None,
    };
    Some(AuthCodeBinding::new(
        grant.client().clone(),
        (n != 5).then(|| grant.redirect_uri().clone()),
        changed,
    ))
}

async fn exchange<S: AuthCodeStore>(
    store: &S,
    seeded: &Seeded,
    presented: &AuthCodeBinding,
    now_ms: i64,
    tag: u8,
    attempt: usize,
    n: usize,
) -> Result<Result<AuthCodeGrant, StoreError>, String> {
    let set = issued_set(tag, attempt, n).ok_or("issued")?;
    Ok(store
        .exchange_auth_code(&seeded.value, presented, now_ms, recorded_issued(&set))
        .await)
}

/// 不一致の提示がコードを消費して拒否し、続く正しい提示も拒否で、発行物が 0 件であること。
async fn mismatch_consumes<S: AuthCodeStore + AuthCodeIssuedReadBack>(
    store: &S,
    target: &Seeded,
    wrong: &AuthCodeBinding,
    tag: u8,
    attempt: usize,
    stage: &str,
) -> Result<(), String> {
    let r = exchange(store, target, wrong, NOW_MS, tag, attempt, 0).await?;
    if !is_already_consumed(&r) {
        return Err(format!(
            "attempt {attempt} {stage}: not already_consumed (ok={})",
            r.is_ok()
        ));
    }
    nothing_issued(store, &target.value, stage, attempt).await?;
    let r = exchange(store, target, &target.binding, NOW_MS, tag, attempt, 1).await?;
    if !is_already_consumed(&r) {
        return Err(format!(
            "attempt {attempt} {stage} then correct: not already_consumed (ok={})",
            r.is_ok()
        ));
    }
    nothing_issued(store, &target.value, stage, attempt).await
}

/// OPRV-34: `redirect_uri` の省略と不一致を拒否する。別のコードの正しい交換は成功する（陽性対照。AUDB-6）。
fn redirect_mismatch<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = attempt % REDIRECT_VARIANTS;
            let target = seed(store, TAG_REDIRECT, attempt).await?;
            let control = seed(store, TAG_REDIRECT_CONTROL, attempt).await?;
            let r = exchange(
                store,
                &control,
                &control.binding,
                NOW_MS,
                TAG_REDIRECT_CONTROL,
                attempt,
                0,
            )
            .await?;
            control_exchange_ok(store, &control, r, attempt).await?;
            let wrong = redirect_variant(&target.grant, &control.grant, n).ok_or("variant")?;
            let stage = format!("redirect variant {n}");
            mismatch_consumes(store, &target, &wrong, TAG_REDIRECT, attempt, &stage).await?;
        }
        Ok(())
    })
}

/// OPRV-32: PKCE の省略と不一致を拒否する。別のコードの正しい交換は成功する（陽性対照。AUDB-6）。
fn pkce_mismatch<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = attempt % PKCE_VARIANTS;
            let target = seed(store, TAG_PKCE, attempt).await?;
            let control = seed(store, TAG_PKCE_CONTROL, attempt).await?;
            let r = exchange(
                store,
                &control,
                &control.binding,
                NOW_MS,
                TAG_PKCE_CONTROL,
                attempt,
                0,
            )
            .await?;
            control_exchange_ok(store, &control, r, attempt).await?;
            let wrong = pkce_variant(&target.grant, &control.grant, n).ok_or("variant")?;
            let stage = format!("pkce variant {n}");
            mismatch_consumes(store, &target, &wrong, TAG_PKCE, attempt, &stage).await?;
        }
        Ok(())
    })
}

/// `target` のコードの値の同一内容の保存、続けて `grant_of` の付与・セッションと長い期限での保存の試み。
/// どちらも「登録済み」の拒否であること（`Ok`・`Unknown` などは不合格）。
async fn expect_reissue_refused<S: AuthCodeStore>(
    store: &S,
    target: &Seeded,
    grant_of: &Seeded,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    let other = (grant_of, TOKEN_EXPIRES_MS, "other");
    let same = (target, CODE_EXPIRES_MS, "same");
    // 長い期限を後にして、後から書いた値が残る実装を見逃さない。
    for (from, expires, label) in [same, other] {
        // 値は取り出さず、秘密値の型ごと複製する（SECR-16）。
        let value = AuthCodeValue::new(target.value.secret().clone()).ok_or("code")?;
        let new = NewAuthCode::new(value, from.grant.clone(), from.session.clone(), expires);
        if store.issue_auth_code(&new).await
            != Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        {
            return Err(format!(
                "attempt {attempt} {stage} {label}: not already_registered"
            ));
        }
    }
    Ok(())
}

/// AUDB-30: 未消費のコードと同じ値の保存を拒み、期限・付与・セッションの結び付けが元のままであること（AUDB-11）。
/// 元の提示は元の付与を返して成功し（陽性対照。AUDB-6）、保存し直そうとした付与の提示は通らない。
fn duplicate_unconsumed<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let target = seed(store, TAG_DUP, attempt).await?;
            // 最後に試す保存の側のセッションだけを短くする（差し替わると後の時刻の交換が通らない）。
            let grant = grant_for(TAG_DUP_OTHER, attempt).ok_or("grant")?;
            let other = seed_grant(
                store,
                TAG_DUP_OTHER,
                attempt,
                0,
                grant,
                SHORT_SESSION_EXPIRES_MS,
            )
            .await?;
            expect_reissue_refused(store, &target, &other, "unconsumed", attempt).await?;

            let r = exchange(
                store,
                &target,
                &target.binding,
                CODE_EXPIRES_MS,
                TAG_DUP,
                attempt,
                0,
            )
            .await?;
            if !matches!(r, Err(StoreError::Rejected(Rejection::Expired))) {
                return Err(format!("attempt {attempt} at expiry: not expired"));
            }
            let r = exchange(
                store,
                &target,
                &target.binding,
                LATER_MS,
                TAG_DUP,
                attempt,
                1,
            )
            .await?;
            control_exchange_ok(store, &target, r, attempt).await?;

            // 別のコードで、保存し直そうとした付与の提示が通らないこと。
            expect_reissue_refused(store, &other, &target, "swapped", attempt).await?;
            let r = exchange(
                store,
                &other,
                &target.binding,
                NOW_MS,
                TAG_DUP_OTHER,
                attempt,
                0,
            )
            .await?;
            if !is_already_consumed(&r) {
                return Err(format!(
                    "attempt {attempt} swapped grant: not already_consumed (ok={})",
                    r.is_ok()
                ));
            }
            nothing_issued(store, &other.value, "swapped grant", attempt).await?;
        }
        Ok(())
    })
}

/// AUDB-30: 消費済み（交換の成功・提示の不一致）のコードと同じ値の保存を拒み、未消費に戻らないこと。
fn duplicate_consumed<S: AuthCodeStore + SessionExpirySeed + AuthCodeIssuedReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let target = seed(store, TAG_USED, attempt).await?;
            let other = seed(store, TAG_USED_OTHER, attempt).await?;
            let r = exchange(
                store,
                &target,
                &target.binding,
                NOW_MS,
                TAG_USED,
                attempt,
                0,
            )
            .await?;
            control_exchange_ok(store, &target, r, attempt).await?;
            expect_reissue_refused(store, &target, &other, "exchanged", attempt).await?;
            let c = counts(store, &target.value, "exchanged", attempt).await?;
            let live = IssuedCounts {
                stored: 1,
                live_refresh: 1,
                live_access_jti: 1,
            };
            if c != live {
                return Err(format!(
                    "attempt {attempt} exchanged: stored={} live_refresh={} live_jti={}",
                    c.stored, c.live_refresh, c.live_access_jti
                ));
            }
            let r = exchange(
                store,
                &target,
                &target.binding,
                NOW_MS,
                TAG_USED,
                attempt,
                1,
            )
            .await?;
            if !is_already_consumed(&r) {
                return Err(format!("attempt {attempt} replay: not already_consumed"));
            }
            let c = counts(store, &target.value, "replay", attempt).await?;
            if !revoked_counts(c) {
                return Err(format!(
                    "attempt {attempt} replay: stored={} live_refresh={} live_jti={}",
                    c.stored, c.live_refresh, c.live_access_jti
                ));
            }

            let target = seed(store, TAG_USED_MISMATCH, attempt).await?;
            let wrong = redirect_variant(&target.grant, &other.grant, 0).ok_or("variant")?;
            let r = exchange(
                store,
                &target,
                &wrong,
                NOW_MS,
                TAG_USED_MISMATCH,
                attempt,
                0,
            )
            .await?;
            if !is_already_consumed(&r) {
                return Err(format!("attempt {attempt} mismatch: not already_consumed"));
            }
            expect_reissue_refused(store, &target, &other, "mismatched", attempt).await?;
            let r = exchange(
                store,
                &target,
                &target.binding,
                NOW_MS,
                TAG_USED_MISMATCH,
                attempt,
                1,
            )
            .await?;
            if !is_already_consumed(&r) {
                return Err(format!(
                    "attempt {attempt} mismatched then correct: not already_consumed (ok={})",
                    r.is_ok()
                ));
            }
            nothing_issued(store, &target.value, "mismatched", attempt).await?;
        }
        Ok(())
    })
}
