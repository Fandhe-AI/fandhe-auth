//! 台帳の記録を添えた通常の操作（passkey の削除・復旧の完了）と、台帳の 2 つの番号（`AUDB-68`・`AUDB-70`。仮称）。
//!
//! - 成功した操作は、適用済みの番号を続けて済んでいる所まで進め、確かめた番号は変えない。
//! - 拒否された操作は、どちらの番号も変えない。
//! - 台帳の適用の表（`ledger_application::cases`）と境界を分け、資格情報の操作を持つ型だけが流す。
//! - 期待する適用済みの番号は、直前の番号から続く記録の所まで。欠番のある台帳では進まないことを期待する。
//!   そのため、番号を 2 つ以上飛ばして採る台帳では、番号を進めない実装を見つけられない。
//! - ケースの間にほかの書き手が追記・適用をしないことが前提。不合格の理由は固定の文言だけ（SECR-23）。
//!
//! 合格は AUDB-68・AUDB-70 の確定にならない（ACPT-7）。

use super::ledger_application::applied;
use super::ledger_application::confirm::{confirm_tail, confirmed};
use super::ledger_application::mark::{appended, drain};
use super::recovery_flow::{RecoveryFlowFixture, RecoveryFlowSeed};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, CredentialRevocation, LedgerApplicationStore, LedgerChange,
    LedgerRecord, LedgerSeq, Recorded, RecoveryFlowStore, RevocationStore, SessionId, StoreError,
    TombstoneLedger,
};

/// `Retryable` をやり直す回数の上限（試験の値）。
const RETRIES: usize = 20;
/// 削除の時刻（固定。AUDB-16）。
const REMOVE_AT: i64 = 1_010;
/// ケースごとの ID の先頭の印。
const CASE_REMOVAL_CONFIRMED: u8 = 0x3A;
const CASE_REMOVAL_APPLIED: u8 = 0x3B;
const CASE_REMOVAL_REFUSED: u8 = 0x3C;
const CASE_RECOVERY_CONFIRMED: u8 = 0x3D;
const CASE_RECOVERY_APPLIED: u8 = 0x3E;
const CASE_RECOVERY_REFUSED: u8 = 0x3F;

/// 記録を添えた通常の操作のケース表が要る境界をまとめた名前。
trait Backed:
    TombstoneLedger + LedgerApplicationStore + RevocationStore + RecoveryFlowStore + RecoveryFlowSeed
{
}
impl<S> Backed for S where
    S: TombstoneLedger
        + LedgerApplicationStore
        + RevocationStore
        + RecoveryFlowStore
        + RecoveryFlowSeed
{
}

/// 記録を添えた通常の操作と台帳の 2 つの番号のケース表。
pub fn cases<
    S: TombstoneLedger
        + LedgerApplicationStore
        + RevocationStore
        + RecoveryFlowStore
        + RecoveryFlowSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-70/removal-keeps-confirmed",
            run: removal_keeps_confirmed::<S>,
        },
        Case {
            id: "AUDB-68/removal-advances-applied",
            run: removal_advances_applied::<S>,
        },
        Case {
            id: "AUDB-68/refused-removal-keeps-numbers",
            run: refused_removal::<S>,
        },
        Case {
            id: "AUDB-70/recovery-keeps-confirmed",
            run: recovery_keeps_confirmed::<S>,
        },
        Case {
            id: "AUDB-68/recovery-advances-applied",
            run: recovery_advances_applied::<S>,
        },
        Case {
            id: "AUDB-68/refused-recovery-keeps-numbers",
            run: refused_recovery::<S>,
        },
    ]
}

/// 2 つの番号（適用済み, 確かめた）。
async fn numbers<S: Backed>(store: &S) -> Result<(Option<LedgerSeq>, Option<LedgerSeq>), String> {
    Ok((applied(store).await?, confirmed(store).await?))
}

/// 印を 1 件足して末尾まで適用する。以後の記録は直後の番号から始まる（欠番のない台帳の場合）。
async fn at_tail<S: Backed>(store: &S) -> Result<Option<LedgerSeq>, String> {
    let after = drain(store).await?;
    appended(store, after, [LedgerChange::automatic_mark()]).await?;
    drain(store).await
}

/// 1 回分の本人の入れ物。`passkeys` は台帳の記録の対象になる 2 件。
struct Seeded {
    flow: RecoveryFlowFixture,
    passkeys: [CredentialId; 2],
}

/// 本人・passkey 2 件・コードを入れた入れ物を作る。`sub` と直前の番号で ID を分ける。
/// 台帳に載る passkey の ID は NUL を含めない（通常でない ID を追記の前に拒む台帳を落とさない）。
async fn seeded<S: Backed>(
    store: &S,
    case: u8,
    sub: u8,
    base: Option<LedgerSeq>,
) -> Result<Seeded, String> {
    let attempt = usize::try_from(base.map_or(0, LedgerSeq::get)).map_err(|_| "attempt")?;
    let flow = RecoveryFlowFixture::new(case, sub, attempt);
    let id = |n: u8| {
        let text = format!("audb68-backed-{case}-{sub}-{attempt}-{n}");
        CredentialId::new(text.into_bytes()).ok_or("credential id")
    };
    let passkeys = [id(0)?, id(1)?];
    let mut plan = flow.plan().ok_or("plan")?;
    plan.credentials = passkeys.to_vec();
    store
        .seed_recovery_flow(plan)
        .await
        .map_err(|_| "seed failed".to_owned())?;
    Ok(Seeded { flow, passkeys })
}

/// 直前の番号 `base` から続く記録の所まで進んだ番号。
fn reached(base: Option<LedgerSeq>, records: &[LedgerRecord]) -> Option<LedgerSeq> {
    let mut number = base.map_or(0, LedgerSeq::get);
    for record in records {
        if record.seq().get() == number + 1 {
            number += 1;
        }
    }
    LedgerSeq::new(number)
}

/// `owner` が、`target` の 1 件目の passkey を、その記録を添えて削除する。
async fn remove<S: Backed>(
    store: &S,
    owner: &Seeded,
    target: &Seeded,
    after: Option<LedgerSeq>,
) -> Result<(Result<(), StoreError>, Vec<LedgerRecord>), String> {
    let [id, _] = target.passkeys.clone();
    let [record] = appended(store, after, [LedgerChange::credential_removal(id.clone())]).await?;
    let principal = owner.flow.principal().ok_or("principal")?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let change = CredentialRevocation::new(principal.clone(), id.clone(), None, REMOVE_AT)
            .with_ledger_entry(record.clone())
            .ok_or("the record was not accepted")?;
        result = store
            .revoke_credential_with_notice(Recorded::new(change, ChangeKind::Revocation))
            .await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    Ok((result, vec![record]))
}

/// 復旧を開始して復旧セッションを返す。
async fn started<S: Backed>(store: &S, fx: &Seeded) -> Result<SessionId, String> {
    let fx = &fx.flow;
    let session = fx.recovery_session().ok_or("session")?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        result = store
            .start_recovery(fx.start(&session).ok_or("start")?)
            .await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    result.map_err(|_| "recovery start failed".to_owned())?;
    Ok(session)
}

/// 旧い passkey の先頭 `take` 件の記録を添えて復旧を完了する。
async fn complete<S: Backed>(
    store: &S,
    fx: &Seeded,
    session: &SessionId,
    after: Option<LedgerSeq>,
    take: usize,
) -> Result<(Result<(), StoreError>, Vec<LedgerRecord>), String> {
    let changes = fx
        .passkeys
        .clone()
        .map(LedgerChange::recovery_credential_removal);
    let mut records = appended(store, after, changes).await?.to_vec();
    records.truncate(take);
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let input = fx
            .flow
            .input_with_records(session, records.clone())
            .ok_or("finish input")?;
        result = store.complete_recovery(input).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    Ok((result, records))
}

/// 削除を 1 回成功させ、(直前の番号, 添えた記録) を返す。
async fn removed<S: Backed>(
    store: &S,
    case: u8,
    sub: u8,
) -> Result<(Option<LedgerSeq>, Vec<LedgerRecord>), String> {
    let base = applied(store).await?;
    let fx = seeded(store, case, sub, base).await?;
    let (result, records) = remove(store, &fx, &fx, base).await?;
    result.map_err(|_| "removal failed".to_owned())?;
    Ok((base, records))
}

/// 復旧の完了を 1 回成功させ、(直前の番号, 添えた記録) を返す。
async fn recovered<S: Backed>(
    store: &S,
    case: u8,
    sub: u8,
) -> Result<(Option<LedgerSeq>, Vec<LedgerRecord>), String> {
    let base = applied(store).await?;
    let fx = seeded(store, case, sub, base).await?;
    let session = started(store, &fx).await?;
    let (result, records) = complete(store, &fx, &session, base, 2).await?;
    result.map_err(|_| "recovery finish failed".to_owned())?;
    Ok((base, records))
}

async fn expect_confirmed<S: Backed>(
    store: &S,
    want: Option<LedgerSeq>,
    ctx: &str,
) -> Result<(), String> {
    if confirmed(store).await? == want {
        Ok(())
    } else {
        Err(format!("{ctx}: the operation moved the confirmed seq"))
    }
}

async fn expect_reached<S: Backed>(
    store: &S,
    base: Option<LedgerSeq>,
    records: &[LedgerRecord],
) -> Result<(), String> {
    if applied(store).await? == reached(base, records) {
        Ok(())
    } else {
        Err("the applied seq is not at the last contiguous record".to_owned())
    }
}

/// AUDB-70: 削除の成功は確かめた番号を変えない。出発点は、表を流す前の値と、確かめた直後の値。
fn removal_keeps_confirmed<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let before = confirmed(store).await?;
        removed(store, CASE_REMOVAL_CONFIRMED, 0).await?;
        expect_confirmed(store, before, "first start").await?;
        let previous = confirm_tail(store).await?;
        removed(store, CASE_REMOVAL_CONFIRMED, 1).await?;
        expect_confirmed(store, Some(previous), "after a confirm").await
    })
}

/// AUDB-68: 削除の成功で、適用済みの番号が記録の番号まで進む。
fn removal_advances_applied<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let (base, records) = removed(store, CASE_REMOVAL_APPLIED, 0).await?;
        expect_reached(store, base, &records).await
    })
}

/// AUDB-68: 他人の passkey の削除は拒否され、どちらの番号も変わらない。
fn refused_removal<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        confirm_tail(store).await?;
        let base = applied(store).await?;
        let owner = seeded(store, CASE_REMOVAL_REFUSED, 0, base).await?;
        let other = seeded(store, CASE_REMOVAL_REFUSED, 1, base).await?;
        let before = numbers(store).await?;
        let (result, _) = remove(store, &owner, &other, base).await?;
        if !matches!(result, Err(StoreError::Rejected(_))) {
            return Err("removing another principal's passkey was not rejected".to_owned());
        }
        if numbers(store).await? != before {
            return Err("a rejected removal moved a ledger number".to_owned());
        }
        Ok(())
    })
}

/// AUDB-70: 復旧の完了の成功は確かめた番号を変えない。出発点は削除のケースと同じ 2 つ。
fn recovery_keeps_confirmed<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let before = confirmed(store).await?;
        recovered(store, CASE_RECOVERY_CONFIRMED, 0).await?;
        expect_confirmed(store, before, "first start").await?;
        let previous = confirm_tail(store).await?;
        recovered(store, CASE_RECOVERY_CONFIRMED, 1).await?;
        expect_confirmed(store, Some(previous), "after a confirm").await
    })
}

/// AUDB-68: 復旧の完了の成功で、適用済みの番号が記録の番号まで進む。
fn recovery_advances_applied<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let (base, records) = recovered(store, CASE_RECOVERY_APPLIED, 0).await?;
        expect_reached(store, base, &records).await
    })
}

/// ORST-16: 記録の無い passkey が残る復旧の完了は拒否され、どちらの番号も変わらない。
fn refused_recovery<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        confirm_tail(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_RECOVERY_REFUSED, 0, base).await?;
        let session = started(store, &fx).await?;
        let before = numbers(store).await?;
        let (result, _) = complete(store, &fx, &session, base, 1).await?;
        if result.is_ok() {
            return Err("recovery without a record for every passkey succeeded".to_owned());
        }
        if numbers(store).await? != before {
            return Err("a refused recovery moved a ledger number".to_owned());
        }
        Ok(())
    })
}
