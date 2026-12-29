//! refresh の回転と系列の失効が、発行先のクライアントだけに通ることの契約テスト（TASK-286。OPRV-53・RFC 6749 の 6 章・10.4）。
//!
//! 交換で始まる系列の表は [`super::exchange_lineage`] に置く。
//! 発行先でないクライアントの提示は未知の値と同じ拒否で、消費済みの値でも何も変えないことを合格にする（D-2026-12-29-2 の (3)(d)）。
//! 別のクライアントの値は、全く違う値・末尾に 1 バイト足した値・先頭だけ一致する値・大小だけ違う値・末尾に空白を足した値の 5 つを使う。
//! 理由は段の名前・試行・件数だけで、値・jti・クライアントの ID を出さない（SECR-23〜27）。参照実装の合格は組込み先の合格に数えない（ACPT-7）。

use super::agent_reuse::{self, AgentLineageSeed, AgentReuseReadBack};
use super::{
    CLIENT, Refresh, RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed, T, client, client_of,
    expect_effects, revoke_as, rotate_as,
};
use crate::contract::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AuthCodeClientId, ChangeKind, PrincipalId, RefreshRotationOutcome,
    StoreError, TokenStore,
};
use std::future::Future;
use std::pin::Pin;

/// ケースごとの jti の印。
const TAG_UNCONSUMED: u8 = 0x23;
const TAG_CONSUMED: u8 = 0x24;
const TAG_REVOKE: u8 = 0x25;
const TAG_AGENT: u8 = 0x27;
const TAG_RACE: u8 = 0x28;
/// 別のクライアントの値ごとの試行回数。
const ATTEMPTS: u32 = 10;
/// 同時の提示の試行回数。
const RACE_ATTEMPTS: u32 = 100;
/// 正しい側の `Retryable` のやり直しの上限。
const RETRIES: u32 = 16;
const EXP: i64 = T + 10_000;

/// 発行先でないクライアントの 5 通り（違う値・末尾に 1 バイト足した値・先頭だけ一致する値・大小だけ違う値・末尾に空白を足した値）。
/// `own` に英字が無く大小の違う値を作れないときは `Err`（黙って通り数を減らさない。AUDB-6）。
pub(crate) fn others(own: &[u8]) -> Result<[AuthCodeClientId; 5], String> {
    let mut longer = own.to_vec();
    longer.push(0);
    let shorter = own.get(..own.len().saturating_sub(1)).ok_or("client id")?;
    let mut unrelated = vec![0xEE];
    unrelated.extend_from_slice(own);
    let swapped: Vec<u8> = own
        .iter()
        .map(|b| {
            if b.is_ascii_lowercase() {
                b.to_ascii_uppercase()
            } else {
                b.to_ascii_lowercase()
            }
        })
        .collect();
    if swapped == own {
        return Err("client id has no letter to change".to_owned());
    }
    let mut spaced = own.to_vec();
    spaced.push(b' ');
    Ok([
        client_of(&unrelated)?,
        client_of(&longer)?,
        client_of(shorter)?,
        client_of(&swapped)?,
        client_of(&spaced)?,
    ])
}

/// 未知の値の回転で得た一様の拒否。
pub(super) async fn baseline<S: TokenStore>(store: &S, tag: u8) -> Result<StoreError, String> {
    let (u, un) = (
        Refresh::numbered(tag, 0xF0, 0),
        Refresh::numbered(tag, 0xF1, 0),
    );
    match rotate_as(store, &client()?, &u, &un, EXP, T)?.await {
        Err(e @ StoreError::Rejected(_)) => Ok(e),
        _ => Err("baseline: unknown value was not rejected".to_owned()),
    }
}

pub(super) fn eff(stored: usize, active: usize, revoked_records: usize) -> RefreshReuseEffects {
    RefreshReuseEffects {
        stored,
        active,
        revoked_records,
    }
}

/// 回転と系列の失効の表。[0] 未消費の提示、[1] 消費済みの提示、[2] 系列の失効、[3] 同時の提示。0 件を合格と読まない（AUDB-6）。
pub fn client_binding_cases<S: TokenStore + RefreshSeed + RefreshReuseReadBack>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "OPRV-53/client-binding/unconsumed",
            run: unconsumed::<S>,
        },
        Case {
            id: "OPRV-53/client-binding/consumed",
            run: consumed::<S>,
        },
        Case {
            id: "OPRV-53/client-binding/revoke",
            run: revoke::<S>,
        },
        Case {
            id: "OPRV-53/client-binding/race",
            run: race::<S>,
        },
    ]
}

/// 登録が持ち主の系列の表。別のクライアントの提示で登録の失効（AUDB-55）が起きないこと。
pub fn client_binding_agent_cases<S>() -> Vec<Case<S>>
where
    S: TokenStore + AgentLineageSeed + AgentReuseReadBack,
{
    vec![Case {
        id: "OPRV-53/client-binding/agent",
        run: agent::<S>,
    }]
}

/// 未消費の値を別のクライアントが回転しても、拒否になり、消費も発行も起きない。
fn unconsumed<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = baseline(store, TAG_UNCONSUMED).await?;
        let own = client()?;
        let mut n = 0;
        for other in others(CLIENT)? {
            for _ in 0..ATTEMPTS {
                n += 1;
                let ctx = |what: &str| format!("attempt {n}: {what}");
                let rf = |role| Refresh::numbered(TAG_UNCONSUMED, role, n);
                let (r0, r1, r2, x, y) = (rf(0), rf(1), rf(2), rf(3), rf(4));
                if store.seed_refresh(&r0.issue(EXP)?, &own).await.is_err() {
                    return Err(ctx("seed failed"));
                }
                if rotate_as(store, &other, &r0, &x, EXP, T)?.await != Err(base) {
                    return Err(ctx("other client was not the uniform rejection"));
                }
                expect_effects(store, &ctx("other issued"), &[&x], T + 1, eff(0, 0, 0)).await?;
                expect_effects(store, &ctx("after other"), &[&r0], T + 1, eff(1, 1, 0)).await?;
                if rotate_as(store, &own, &r0, &r1, EXP, T + 1)?.await
                    != Ok(RefreshRotationOutcome::Rotated)
                {
                    return Err(ctx("owner rotation was not Rotated"));
                }
                // 回転で引き継いだ系列も、発行先は変わらない。
                if rotate_as(store, &other, &r1, &y, EXP, T + 2)?.await != Err(base) {
                    return Err(ctx("other client rotated the next value"));
                }
                expect_effects(store, &ctx("next issued"), &[&y], T + 3, eff(0, 0, 0)).await?;
                expect_effects(store, &ctx("after next"), &[&r0, &r1], T + 3, eff(2, 1, 0)).await?;
                if rotate_as(store, &own, &r1, &r2, EXP, T + 3)?.await
                    != Ok(RefreshRotationOutcome::Rotated)
                {
                    return Err(ctx("owner second rotation was not Rotated"));
                }
            }
        }
        Ok(())
    })
}

/// 消費済みの値を別のクライアントが出しても再利用にしない。発行先の再提示は再利用のまま（対照。AUDB-18）。
fn consumed<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = baseline(store, TAG_CONSUMED).await?;
        let own = client()?;
        let mut n = 0;
        for other in others(CLIENT)? {
            for _ in 0..ATTEMPTS {
                n += 1;
                let ctx = |what: &str| format!("attempt {n}: {what}");
                let rf = |role| Refresh::numbered(TAG_CONSUMED, role, n);
                let (r0, r1, r2, x, y) = (rf(0), rf(1), rf(2), rf(3), rf(4));
                if store.seed_refresh(&r0.issue(EXP)?, &own).await.is_err() {
                    return Err(ctx("seed failed"));
                }
                if rotate_as(store, &own, &r0, &r1, EXP, T)?.await
                    != Ok(RefreshRotationOutcome::Rotated)
                {
                    return Err(ctx("owner rotation was not Rotated"));
                }
                if rotate_as(store, &other, &r0, &x, EXP, T + 1)?.await != Err(base) {
                    return Err(ctx("other replay was not the uniform rejection"));
                }
                expect_effects(store, &ctx("other issued"), &[&x], T + 2, eff(0, 0, 0)).await?;
                expect_effects(store, &ctx("after other"), &[&r0, &r1], T + 2, eff(2, 1, 0))
                    .await?;
                if rotate_as(store, &own, &r1, &r2, EXP, T + 2)?.await
                    != Ok(RefreshRotationOutcome::Rotated)
                {
                    return Err(ctx("latest value was not usable after the other replay"));
                }
                if rotate_as(store, &own, &r0, &y, EXP, T + 3)?.await
                    != Ok(RefreshRotationOutcome::ReuseDetected)
                {
                    return Err(ctx("owner replay was not ReuseDetected"));
                }
                let all = [&r0, &r1, &r2];
                expect_effects(store, &ctx("after owner replay"), &all, T + 4, eff(3, 0, 3))
                    .await?;
            }
        }
        Ok(())
    })
}

/// 別のクライアントの系列の失効は、未消費・消費済みのどちらの提示でも拒否で何も変えない（OPRV-53）。
fn revoke<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = baseline(store, TAG_REVOKE).await?;
        let own = client()?;
        let mut n = 0;
        for other in others(CLIENT)? {
            for _ in 0..ATTEMPTS {
                n += 1;
                let ctx = |what: &str| format!("attempt {n}: {what}");
                let rf = |role| Refresh::numbered(TAG_REVOKE, role, n);
                let (r0, r1) = (rf(0), rf(1));
                if store.seed_refresh(&r0.issue(EXP)?, &own).await.is_err() {
                    return Err(ctx("seed failed"));
                }
                if rotate_as(store, &own, &r0, &r1, EXP, T)?.await
                    != Ok(RefreshRotationOutcome::Rotated)
                {
                    return Err(ctx("owner rotation was not Rotated"));
                }
                let all = [&r0, &r1];
                for (stage, presented) in [("unconsumed", &r1), ("consumed", &r0)] {
                    let got = revoke_as(store, &other, presented, ChangeKind::Revocation, T + 1)?;
                    if got.await != Err(base) {
                        return Err(ctx(&format!("other revoke of {stage} was not rejected")));
                    }
                    expect_effects(store, &ctx(stage), &all, T + 2, eff(2, 1, 0)).await?;
                }
                if revoke_as(store, &own, &r0, ChangeKind::Revocation, T + 3)?.await != Ok(()) {
                    return Err(ctx("owner revocation was not Ok"));
                }
                expect_effects(store, &ctx("after owner"), &all, T + 4, eff(2, 0, 2)).await?;
            }
        }
        Ok(())
    })
}

type Raced<'a> = Pin<
    Box<
        dyn Future<Output = Result<Result<RefreshRotationOutcome, StoreError>, String>> + Send + 'a,
    >,
>;

/// 発行先の回転。`Retryable` だけを上限つきでやり直す（AUDB-30）。
async fn owner_rotate<S: TokenStore>(
    store: &S,
    from: &Refresh,
    to: &Refresh,
) -> Result<Result<RefreshRotationOutcome, StoreError>, String> {
    let own = client()?;
    let mut out = rotate_as(store, &own, from, to, EXP, T)?.await;
    for _ in 0..RETRIES {
        if out != Err(StoreError::Retryable) {
            break;
        }
        out = rotate_as(store, &own, from, to, EXP, T)?.await;
    }
    Ok(out)
}

/// 発行先と別のクライアントの同時の提示: 別のクライアントは成功せず、系列は有効のまま。
fn race<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = baseline(store, TAG_RACE).await?;
        let own = client()?;
        let other = others(CLIENT)?.into_iter().next().ok_or("client id")?;
        for n in 0..RACE_ATTEMPTS {
            let ctx = |what: &str| format!("attempt {n}: {what}");
            let rf = |role| Refresh::numbered(TAG_RACE, role, n);
            let (r0, r1, r2, x) = (rf(0), rf(1), rf(2), rf(3));
            if store.seed_refresh(&r0.issue(EXP)?, &own).await.is_err() {
                return Err(ctx("seed failed"));
            }
            let (from, mine, theirs, other) = (&r0, &r1, &x, &other);
            let owner: Raced<'_> = Box::pin(owner_rotate(store, from, mine));
            let stranger: Raced<'_> =
                Box::pin(async move { Ok(rotate_as(store, other, from, theirs, EXP, T)?.await) });
            let order = if n % 2 == 0 {
                vec![owner, stranger]
            } else {
                vec![stranger, owner]
            };
            let mut results = join_all(order).await.into_iter();
            let (first, second) = (
                results.next().ok_or("no result")??,
                results.next().ok_or("no result")??,
            );
            let (owner_out, other_out) = if n % 2 == 0 {
                (first, second)
            } else {
                (second, first)
            };
            if other_out != Err(base) && other_out != Err(StoreError::Retryable) {
                return Err(ctx("other client was not rejected"));
            }
            if owner_out != Ok(RefreshRotationOutcome::Rotated) {
                return Err(ctx("owner rotation was not Rotated"));
            }
            expect_effects(store, &ctx("other issued"), &[&x], T + 1, eff(0, 0, 0)).await?;
            expect_effects(store, &ctx("after race"), &[&r0, &r1], T + 1, eff(2, 1, 0)).await?;
            if rotate_as(store, &own, &r1, &r2, EXP, T + 1)?.await
                != Ok(RefreshRotationOutcome::Rotated)
            {
                return Err(ctx("lineage was not live after the race"));
            }
        }
        Ok(())
    })
}

/// 登録が持ち主の系列: 別のクライアントの回転・再提示・失効で、登録も同じ登録の別の系列も変わらず、発行も通知も 0 件。
fn agent<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + AgentLineageSeed + AgentReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_AGENT).await?;
        let own = client()?;
        for (case, other) in (0u8..).zip(others(CLIENT)?) {
            let ctx = |what: &str| format!("other {case}: {what}");
            let rf = |role| Refresh::numbered(TAG_AGENT, role, u32::from(case));
            let (r0, r1, s0, r2, s1, y) = (rf(0), rf(1), rf(2), rf(3), rf(4), rf(5));
            // 別のクライアントの回転が発行しようとする値。提示ごとに別にする。
            let (x0, x1, x2) = (rf(6), rf(7), rf(8));
            let reg = AgentRegistrationId::new(vec![TAG_AGENT, case, 1, 2, 3, 4, 5, 6])
                .ok_or("registration id")?;
            let principal = PrincipalId::new(vec![TAG_AGENT, case, 9, 9]).ok_or("principal")?;
            if store.seed_agent(&reg, &principal, CLIENT).await.is_err()
                || store
                    .seed_agent_lineage(&reg, &r0.issue(EXP)?, &own)
                    .await
                    .is_err()
                || store
                    .seed_agent_lineage(&reg, &s0.issue(EXP)?, &own)
                    .await
                    .is_err()
            {
                return Err(ctx("seed failed"));
            }
            if rotate_as(store, &own, &r0, &r1, EXP, T)?.await
                != Ok(RefreshRotationOutcome::Rotated)
            {
                return Err(ctx("owner rotation was not Rotated"));
            }
            let all = [&r0, &r1, &s0];
            let untouched = agent_reuse::eff(false, 2, 0, 0);
            // 未消費の値（回転で得た値と、同じ登録の別の系列の値）の回転。
            for (from, to) in [(&r1, &x0), (&s0, &x1)] {
                if rotate_as(store, &other, from, to, EXP, T + 1)?.await != Err(base) {
                    return Err(ctx("other client rotated an unconsumed value"));
                }
            }
            if rotate_as(store, &other, &r0, &x2, EXP, T + 1)?.await != Err(base) {
                return Err(ctx("other replay was not the uniform rejection"));
            }
            for presented in [&r0, &r1, &s0] {
                let got = revoke_as(store, &other, presented, ChangeKind::Revocation, T + 2)?;
                if got.await != Err(base) {
                    return Err(ctx("other revocation was not the uniform rejection"));
                }
            }
            agent_reuse::expect(store, &ctx("after other"), &reg, &all, T + 3, untouched).await?;
            let none = agent_reuse::eff(false, 0, 0, 0);
            let asked = [&x0, &x1, &x2];
            agent_reuse::expect(store, &ctx("other issued"), &reg, &asked, T + 3, none).await?;
            // 対照: 発行先は、後でどちらの系列も回転できる。
            for (from, to) in [(&r1, &r2), (&s0, &s1)] {
                if rotate_as(store, &own, from, to, EXP, T + 3)?.await
                    != Ok(RefreshRotationOutcome::Rotated)
                {
                    return Err(ctx("owner could not rotate after the other client"));
                }
            }
            let all = [&r0, &r1, &s0, &r2, &s1];
            agent_reuse::expect(
                store,
                &ctx("after owner rotation"),
                &reg,
                &all,
                T + 3,
                untouched,
            )
            .await?;
            // 対照: 発行先の再提示は、登録ごと失効させる（AUDB-55）。
            if rotate_as(store, &own, &r0, &y, EXP, T + 4)?.await
                != Ok(RefreshRotationOutcome::ReuseDetected)
            {
                return Err(ctx("owner replay was not ReuseDetected"));
            }
            let ended = agent_reuse::eff(true, 0, 1, 2);
            agent_reuse::expect(store, &ctx("after owner"), &reg, &all, T + 5, ended).await?;
        }
        Ok(())
    })
}
