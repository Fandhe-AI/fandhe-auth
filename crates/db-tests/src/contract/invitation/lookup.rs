//! 招待の照会 `find_invitation` の契約ケース（#7982。`D-2026-12-27-1` の (3)(f)。`LIFE-4`・`IDLK-26`・`AUDB-16`）。
//!
//! 失敗の理由は試行の番号と段の名前だけで、ID・招待の値を出さない（SECR-23）。
//! 固定している軸: 期限（ケース・試行で変える。期限切れは `NOW` 以下）、置く順（対象の前後に別の未使用の招待）、
//! 照会は 2 回、隣の招待は常にある、照会は時刻を受けない、再消費は別の本人。
//! 順序の軸: 照会 → 消費 → 照会 → 別の本人での再消費（消費の前の照会は試行の半分で省く）。
//! 値の照合の軸: 先頭の一致・末尾だけの違い・先頭側だけの違い・長さの違い・大小の違い（小文字で置いて大文字で引く形と逆）・
//! `_` を任意の文字と読む一致（提示値の側・置いた値の側）・`-` と `_` の除去・`-` と `_` の位置の違い・中ほどだけの違い・100 文字を超える値の切り捨て。照会と消費の両方で見る。
//! `%` は招待の値に使える文字（英数字・`-`・`_`。`verify_invitation` の形の検査）でないので足さない。
//! 照会の副作用の軸: 使用済みの印（消費できる・消費できない）・検証済みの印（照会の後の期限の拒否。ちょうどを含む）・
//! 期限の書き換え（照会し直し、期限の直前の消費）。
//! 見ていない軸: 失効の印と行（置く操作が契約に無い）・連絡先と role の書き換え（行の数だけ見る）・空白や区切りや
//! Unicode の正規化・照会の失敗の扱い・同時の呼び出し・応答時間の差・発行の操作で置いた招待・再招待の値・
//! 隣の招待が無い場合。

use super::{
    EXPIRES, FLOW_ATTEMPTS, InvitationContactSeed, InvitationReadBack, InvitationSeed, NONE, NOW,
    ONE, effects_of, ids, invitation, redemption, rejected_with, runtime_contact, runtime_secret,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{InvitationStore, Rejection};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};
use fandhe_auth_secret::SecretString;

/// ケースごとの ID の先頭の印。
const CASE_FOUND: u8 = 0x40;
const CASE_EXPIRY: u8 = 0x41;
const CASE_CONSUMED: u8 = 0x42;
const CASE_NO_CONTACT: u8 = 0x43;
const CASE_EXACT: u8 = 0x44;

/// 招待の照会の契約のケース表（仮称）。[0] 未使用はそのまま返り、無い値は `NotFound` で、照会は消費しない、
/// [1] 期限を判定せずに返し、照会の後も期限切れは消費できない、[2] 消費の後は使えない形で返し、再び消費できない、
/// [3] 連絡先の無い招待は `NotFound` で、照会の後も消費できない、[4] 値の全体で引き、消費する。
pub fn lookup_cases<
    S: InvitationStore + InvitationSeed + InvitationContactSeed + InvitationReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-4/find-unused-and-unknown",
            run: find_unused_and_unknown::<S>,
        },
        Case {
            id: "AUDB-16/find-does-not-judge-expiry",
            run: find_does_not_judge_expiry::<S>,
        },
        Case {
            id: "LIFE-4/find-after-redeem",
            run: find_after_redeem::<S>,
        },
        Case {
            id: "IDLK-26/find-without-contact",
            run: find_without_contact::<S>,
        },
        Case {
            id: "LIFE-4/find-by-whole-value",
            run: find_by_whole_value::<S>,
        },
    ]
}

/// ケースと試行ごとに違う、未来の期限。
fn expiry(case: u8, attempt: usize) -> i64 {
    EXPIRES + i64::from(case) * 100 + attempt as i64 * 7
}

async fn seed<S: InvitationContactSeed>(
    store: &S,
    secret: &SecretString,
    case: u8,
    attempt: usize,
    expires_at_ms: i64,
) -> Result<(), String> {
    let inv = invitation(secret).ok_or("invitation")?;
    let contact = runtime_contact(case, attempt).ok_or("contact")?;
    store
        .seed_invitation_with_contact(&inv, &contact, expires_at_ms)
        .await
        .map_err(|_| format!("attempt {attempt}: setup: seed invitation failed"))
}

/// 対象の前後に置く、期限の違う未使用の招待。
struct Neighbors {
    before: (SecretString, i64),
    after: (SecretString, i64),
}

impl Neighbors {
    async fn before<S: InvitationContactSeed>(
        store: &S,
        case: u8,
        attempt: usize,
    ) -> Result<Self, String> {
        let before = (runtime_secret(case, attempt), expiry(case, attempt) + 1_000);
        let after = (runtime_secret(case, attempt), expiry(case, attempt) + 2_000);
        seed(store, &before.0, case, attempt, before.1).await?;
        Ok(Self { before, after })
    }

    /// 対象を置いた後に呼ぶ。
    async fn seed_after<S: InvitationContactSeed>(
        &self,
        store: &S,
        case: u8,
        attempt: usize,
    ) -> Result<(), String> {
        seed(store, &self.after.0, case, attempt, self.after.1).await
    }

    /// 隣の招待は、自分の期限と未使用のまま返る。
    async fn expect_unchanged<S: InvitationStore>(
        &self,
        store: &S,
        attempt: usize,
    ) -> Result<(), String> {
        let (secret, at) = &self.before;
        expect_found(store, secret, unused(*at), attempt, "neighbor before").await?;
        let (secret, at) = &self.after;
        expect_found(store, secret, unused(*at), attempt, "neighbor after").await
    }
}

async fn find<S: InvitationStore>(
    store: &S,
    secret: &SecretString,
    attempt: usize,
    step: &str,
) -> Result<InviteRecord, String> {
    let inv = invitation(secret).ok_or("invitation")?;
    store
        .find_invitation(&inv)
        .await
        .map_err(|_| format!("attempt {attempt}: {step}: find failed"))
}

fn unused(expires_at_ms: i64) -> InviteRecord {
    InviteRecord::Found(InviteRecordView::new(expires_at_ms, InviteUseState::Unused))
}

async fn expect_found<S: InvitationStore>(
    store: &S,
    secret: &SecretString,
    want: InviteRecord,
    attempt: usize,
    step: &str,
) -> Result<(), String> {
    if find(store, secret, attempt, step).await? == want {
        Ok(())
    } else {
        Err(format!("attempt {attempt}: {step}: unexpected record"))
    }
}

/// LIFE-4: 未使用の招待は期限と状態をそのまま返し、無い値は `NotFound`。照会の後も消費できる。
fn find_unused_and_unknown<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let secret = runtime_secret(CASE_FOUND, attempt);
            let unknown = runtime_secret(CASE_FOUND, attempt);
            let ids = ids(CASE_FOUND, 0, attempt, 0).ok_or("ids")?;
            let at = expiry(CASE_FOUND, attempt);
            let near = Neighbors::before(store, CASE_FOUND, attempt).await?;
            seed(store, &secret, CASE_FOUND, attempt, at).await?;
            near.seed_after(store, CASE_FOUND, attempt).await?;
            for step in ["seeded", "seeded again"] {
                expect_found(store, &secret, unused(at), attempt, step).await?;
                expect_found(store, &unknown, InviteRecord::NotFound, attempt, "unknown").await?;
            }
            near.expect_unchanged(store, attempt).await?;
            if effects_of(store, &ids.principal).await? != NONE {
                return Err(format!("attempt {attempt}: find wrote rows"));
            }
            store
                .redeem_invitation(redemption(&secret, &ids).ok_or("redemption")?, at - 1)
                .await
                .map_err(|_| format!("attempt {attempt}: redeem after find failed"))?;
            if effects_of(store, &ids.principal).await? != ONE {
                return Err(format!("attempt {attempt}: rows after redeem"));
            }
        }
        Ok(())
    })
}

/// AUDB-16: 保存先は期限を判定せず、過ぎた期限（`NOW` ちょうどを含む）もそのまま返す。
/// 照会の後も、期限ちょうど以後の消費は `Expired` で拒み、何も書かない。
fn find_does_not_judge_expiry<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let secret = runtime_secret(CASE_EXPIRY, attempt);
            let at = NOW - attempt as i64 * 7;
            let near = Neighbors::before(store, CASE_EXPIRY, attempt).await?;
            seed(store, &secret, CASE_EXPIRY, attempt, at).await?;
            near.seed_after(store, CASE_EXPIRY, attempt).await?;
            for step in ["expired", "expired again"] {
                expect_found(store, &secret, unused(at), attempt, step).await?;
            }
            for (sub, now_ms) in [(0, at), (1, at + 1)] {
                let ids = ids(CASE_EXPIRY, sub, attempt, 0).ok_or("ids")?;
                let request = redemption(&secret, &ids).ok_or("redemption")?;
                let r = store.redeem_invitation(request, now_ms).await;
                if !rejected_with(&r, Rejection::Expired) {
                    return Err(format!("attempt {attempt}: expired redeem: not expired"));
                }
                if effects_of(store, &ids.principal).await? != NONE {
                    return Err(format!("attempt {attempt}: rows after expired redeem"));
                }
            }
            expect_found(store, &secret, unused(at), attempt, "after expired redeem").await?;
            near.expect_unchanged(store, attempt).await?;
        }
        Ok(())
    })
}

/// LIFE-4: 消費の後は `NotFound` か、期限が元のままの `Consumed`・`Revoked`。別の本人で再び消費できない。
fn find_after_redeem<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let secret = runtime_secret(CASE_CONSUMED, attempt);
            let first = ids(CASE_CONSUMED, 0, attempt, 0).ok_or("ids")?;
            let other = ids(CASE_CONSUMED, 1, attempt, 0).ok_or("ids")?;
            let at = expiry(CASE_CONSUMED, attempt);
            let near = Neighbors::before(store, CASE_CONSUMED, attempt).await?;
            seed(store, &secret, CASE_CONSUMED, attempt, at).await?;
            near.seed_after(store, CASE_CONSUMED, attempt).await?;
            // 半分の試行は事前に照会しない（事前の照会が無いときだけの誤りを通さない）。
            if attempt % 2 == 0 {
                expect_found(store, &secret, unused(at), attempt, "before redeem").await?;
            }
            store
                .redeem_invitation(redemption(&secret, &first).ok_or("redemption")?, NOW)
                .await
                .map_err(|_| format!("attempt {attempt}: setup: redeem failed"))?;
            let consumed = InviteRecordView::new(at, InviteUseState::Consumed);
            let revoked = InviteRecordView::new(at, InviteUseState::Revoked);
            for step in ["consumed", "consumed again"] {
                match find(store, &secret, attempt, step).await? {
                    InviteRecord::NotFound => {}
                    InviteRecord::Found(v) if v == consumed || v == revoked => {}
                    _ => return Err(format!("attempt {attempt}: {step}: unexpected record")),
                }
            }
            near.expect_unchanged(store, attempt).await?;
            let again = redemption(&secret, &other).ok_or("redemption")?;
            let again = store.redeem_invitation(again, NOW).await;
            if !rejected_with(&again, Rejection::AlreadyConsumed) {
                return Err(format!("attempt {attempt}: reconsume: not rejected"));
            }
            let after = (
                effects_of(store, &first.principal).await?,
                effects_of(store, &other.principal).await?,
            );
            if after != (ONE, NONE) {
                return Err(format!("attempt {attempt}: rows after reconsume"));
            }
        }
        Ok(())
    })
}

/// IDLK-26: 連絡先の無い招待は消費できないので、隣に招待があっても `NotFound` を返し、照会の後も消費を拒む。
fn find_without_contact<
    S: InvitationStore + InvitationSeed + InvitationContactSeed + InvitationReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            let secret = runtime_secret(CASE_NO_CONTACT, attempt);
            let inv = invitation(&secret).ok_or("invitation")?;
            let near = Neighbors::before(store, CASE_NO_CONTACT, attempt).await?;
            store
                .seed_invitation(&inv, expiry(CASE_NO_CONTACT, attempt))
                .await
                .map_err(|_| format!("attempt {attempt}: setup: seed invitation failed"))?;
            near.seed_after(store, CASE_NO_CONTACT, attempt).await?;
            for step in ["no contact", "no contact again"] {
                expect_found(store, &secret, InviteRecord::NotFound, attempt, step).await?;
            }
            let ids = ids(CASE_NO_CONTACT, 0, attempt, 0).ok_or("ids")?;
            let request = redemption(&secret, &ids).ok_or("redemption")?;
            let r = store.redeem_invitation(request, NOW).await;
            if !rejected_with(&r, Rejection::AlreadyConsumed) {
                return Err(format!(
                    "attempt {attempt}: no contact redeem: not rejected"
                ));
            }
            if effects_of(store, &ids.principal).await? != NONE {
                return Err(format!("attempt {attempt}: rows after no contact redeem"));
            }
            near.expect_unchanged(store, attempt).await?;
        }
        Ok(())
    })
}

/// LIFE-4: 値の全体で引き、消費する。モジュールの doc の「値の照合の軸」の違いを取り違えない。
fn find_by_whole_value<S: InvitationStore + InvitationContactSeed + InvitationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..FLOW_ATTEMPTS {
            // 値は実行時に作る。
            let stem = runtime_text(attempt);
            // 大文字で置く値は、別の先頭にする（大小を区別しない保存先でも置ける）。
            let upper = format!("{}A", runtime_text(attempt)).to_uppercase();
            let value = |tail: &str| SecretString::new(format!("{stem}{tail}"));
            let at = expiry(CASE_EXACT, attempt);
            // 区切りを含む値と、100 文字を超える値（128 文字）。
            let other = runtime_text(attempt);
            // 末尾の区切りの後は 8 文字より短くする（末尾の一致の確かめと混ぜない）。
            let (x, y, z) = (&other[..8], &other[8..16], &other[16..20]);
            let dashed = format!("{x}-{y}_{z}");
            let long: String = (0..4).map(|_| runtime_text(attempt)).collect();
            // 先頭の一部（`stem`）・対象（`a`）・末尾違い（`b`）・先を足した値（`aa`）。
            let placed = [
                (value(""), at + 1),
                (value("a"), at),
                (value("b"), at + 2),
                (value("aa"), at + 3),
                (SecretString::new(upper.clone()), at + 4),
                (SecretString::new(dashed.clone()), at + 5),
                (SecretString::new(long.clone()), at + 6),
            ];
            for (secret, expires) in &placed {
                seed(store, secret, CASE_EXACT, attempt, *expires).await?;
            }
            for (secret, expires) in &placed {
                expect_found(store, secret, unused(*expires), attempt, "exact").await?;
            }
            let others = [
                ("near", value("c")),
                ("near", value("a0")),
                ("near", value("bb")),
                ("case", SecretString::new(format!("{stem}a").to_uppercase())),
                ("case", SecretString::new(upper.to_lowercase())),
                // `stem` + 1 文字と同じ長さの `_` だけの値。
                ("wildcard", SecretString::new("_".repeat(stem.len() + 1))),
                ("separator", SecretString::new(format!("{x}{y}{z}"))),
                ("position", SecretString::new(format!("{x}_{y}-{z}"))),
                // `q`・`z` は 16 進の文字でないので、置いた値と必ず違う。
                ("underscore", SecretString::new(format!("{x}-{y}q{z}"))),
                ("head", SecretString::new(format!("z{}", &long[1..]))),
                ("tail", SecretString::new(format!("{}z", &long[..127]))),
                (
                    "middle",
                    SecretString::new(format!("{}z{}", &long[..40], &long[41..])),
                ),
            ];
            for (sub, (step, secret)) in (0u8..).zip(&others) {
                expect_found(store, secret, InviteRecord::NotFound, attempt, step).await?;
                let ids = ids(CASE_EXACT, sub, attempt, 0).ok_or("ids")?;
                let request = redemption(secret, &ids).ok_or("redemption")?;
                let r = store.redeem_invitation(request, NOW).await;
                if !rejected_with(&r, Rejection::AlreadyConsumed) {
                    return Err(format!("attempt {attempt}: {step} redeem: not rejected"));
                }
                if effects_of(store, &ids.principal).await? != NONE {
                    return Err(format!("attempt {attempt}: rows after {step} redeem"));
                }
            }
            for (secret, expires) in &placed {
                expect_found(store, secret, unused(*expires), attempt, "still unused").await?;
            }
        }
        Ok(())
    })
}

/// 実行時に作る、招待の値の共通の先頭（SECR-23）。
fn runtime_text(attempt: usize) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = || {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(attempt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(), part())
}
