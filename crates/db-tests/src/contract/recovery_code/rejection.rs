//! 別の本人の提示と秘密部の不一致を一様に拒み、行を変えないことのケース（`LIFE-24`・`THRT-25`。名前は仮称）。
//!
//! 合格に数える拒否は `Rejected(AlreadyConsumed)` だけで、行が変わらないことは後続の照会と消費で確かめる。
//! 失敗の理由は段の名前と試行の番号だけで、本人・識別部・秘密部を出さない（SECR-23〜27）。

use super::{ATTEMPTS, RecoveryCodeSeed, is_live, owner_id, presented, set_code_id, set_secret};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, RecoveryCodeId, RecoveryCodeStore, Rejection, StoreError,
};

const TAG_OTHER: u8 = 0xB4;
const TAG_SECRET: u8 = 0xB5;
/// 本人 A と B の役割。
const A: u8 = 1;
const B: u8 = 2;
/// 置くコード（本人の役割と番号）。組は 0 だけ。
const SEEDED: [(u8, u8); 3] = [(A, 0), (A, 1), (B, 0)];
const REFUSED: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);

/// 不一致の提示を拒むケース表。[0] 別の本人（`LIFE-24`）、[1] 秘密部の不一致（`THRT-25`）。
pub fn rejection_cases<S: RecoveryCodeStore + RecoveryCodeSeed>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-24/other-principal",
            run: other_principal::<S>,
        },
        Case {
            id: "THRT-25/wrong-secret",
            run: wrong_secret::<S>,
        },
    ]
}

async fn seed_all<S: RecoveryCodeSeed>(store: &S, tag: u8, attempt: usize) -> Result<(), String> {
    for (who, idx) in SEEDED {
        let c = presented(tag, who, attempt, 0, idx).ok_or("code")?;
        if store.seed_recovery_code(&c).await.is_err() {
            return Err(format!("attempt {attempt}: seed failed"));
        }
    }
    Ok(())
}

/// 提示の消費が一様の拒否であること。`Ok`・ほかの拒否・`Unknown` は不合格（AUDB-28・AUDB-30）。
async fn expect_refused<S: RecoveryCodeStore>(
    store: &S,
    code: &PresentedRecoveryCode,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    if store.consume_recovery_code(code).await != Err(REFUSED) {
        return Err(format!("attempt {attempt} {stage}: not refused uniformly"));
    }
    Ok(())
}

async fn expect_all_live<S: RecoveryCodeStore>(
    store: &S,
    tag: u8,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    for (n, (who, idx)) in SEEDED.into_iter().enumerate() {
        if !is_live(store, tag, who, attempt, 0, idx).await? {
            return Err(format!("attempt {attempt} {stage}: code {n} not usable"));
        }
    }
    Ok(())
}

/// 持ち主の正しい提示が 1 回成功すること（陽性対照。常に拒否する実装を空の合格にしない。AUDB-6）。
async fn expect_consumed<S: RecoveryCodeStore>(
    store: &S,
    tag: u8,
    who: u8,
    idx: u8,
    attempt: usize,
) -> Result<(), String> {
    let c = presented(tag, who, attempt, 0, idx).ok_or("code")?;
    if store.consume_recovery_code(&c).await.is_err() {
        return Err(format!("attempt {attempt}: owner consume not ok"));
    }
    Ok(())
}

/// LIFE-24: 本人 A のコードを本人 B の名義で提示すると一様に拒否され、A・B のどのコードも変わらないこと。
/// 消費の後の B の名義の提示も同じ拒否で、A の再提示は拒否のままであること。
fn other_principal<S: RecoveryCodeStore + RecoveryCodeSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            seed_all(store, TAG_OTHER, attempt).await?;
            let as_b = || {
                PresentedRecoveryCode::new(
                    owner_id(TAG_OTHER, B, attempt)?,
                    set_code_id(TAG_OTHER, A, attempt, 0, 0)?,
                    set_secret(TAG_OTHER, A, attempt, 0, 0),
                )
            };
            let as_b = as_b().ok_or("code")?;
            expect_refused(store, &as_b, "other principal", attempt).await?;
            expect_all_live(store, TAG_OTHER, "other principal", attempt).await?;

            expect_consumed(store, TAG_OTHER, A, 0, attempt).await?;
            expect_refused(store, &as_b, "other principal after use", attempt).await?;
            let owner = presented(TAG_OTHER, A, attempt, 0, 0).ok_or("code")?;
            expect_refused(store, &owner, "owner replay", attempt).await?;
            expect_consumed(store, TAG_OTHER, A, 1, attempt).await?;
            expect_consumed(store, TAG_OTHER, B, 0, attempt).await?;
        }
        Ok(())
    })
}

/// 一致しない提示の識別部と、秘密部を作り直す (役割, 組, 番号)。
type Mismatch = (RecoveryCodeId, (u8, u8, u8));

/// 本人 A の名義で出す、秘密部か識別部が一致しない提示。
fn mismatches(tag: u8, attempt: usize) -> Option<Vec<Mismatch>> {
    let saved = set_code_id(tag, A, attempt, 0, 0)?;
    // 組 7 は置かない。
    let unsaved = set_code_id(tag, A, attempt, 7, 0)?;
    Some(vec![
        (saved.clone(), (A, 7, 7)),
        (saved.clone(), (A, 0, 1)),
        (saved, (B, 0, 0)),
        (unsaved, (A, 0, 0)),
    ])
}

async fn expect_mismatches_refused<S: RecoveryCodeStore>(
    store: &S,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    let list = mismatches(TAG_SECRET, attempt).ok_or("code")?;
    for (n, (id, (who, set, idx))) in list.into_iter().enumerate() {
        let principal = owner_id(TAG_SECRET, A, attempt).ok_or("principal")?;
        let secret = set_secret(TAG_SECRET, who, attempt, set, idx);
        match store.find_recovery_code_owner(&id, &secret).await {
            Ok(None) => {}
            _ => return Err(format!("attempt {attempt} {stage} {n}: owner disclosed")),
        }
        let c = PresentedRecoveryCode::new(principal, id, secret).ok_or("code")?;
        expect_refused(store, &c, stage, attempt).await?;
    }
    Ok(())
}

/// THRT-25: 無関係の秘密部・別のコードの秘密部・別の本人の秘密部・保存していない識別部を区別せず拒み、
/// 所有者の照会も返さず、置いたコードを変えないこと。消費済みへの誤った提示も同じ拒否であること。
fn wrong_secret<S: RecoveryCodeStore + RecoveryCodeSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            seed_all(store, TAG_SECRET, attempt).await?;
            expect_mismatches_refused(store, "mismatch", attempt).await?;
            expect_all_live(store, TAG_SECRET, "mismatch", attempt).await?;

            expect_consumed(store, TAG_SECRET, A, 0, attempt).await?;
            expect_mismatches_refused(store, "mismatch after use", attempt).await?;
            let owner = presented(TAG_SECRET, A, attempt, 0, 0).ok_or("code")?;
            expect_refused(store, &owner, "owner replay", attempt).await?;
            expect_consumed(store, TAG_SECRET, A, 1, attempt).await?;
            expect_consumed(store, TAG_SECRET, B, 0, attempt).await?;
        }
        Ok(())
    })
}
