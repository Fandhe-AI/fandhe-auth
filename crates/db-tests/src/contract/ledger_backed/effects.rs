//! 記録を添えた passkey の削除・復旧の完了の、失効の効果と途中の失敗（`AUDB-68`・`ORST-16`。仮称）。
//!
//! - 成功した削除・復旧の後は、対象の passkey と本人のセッション（通常と復旧のスコープ）の失効を読み返しで見る。
//! - 削除と復旧は通知と変更の記録が増え、復旧コードは新しい組だけになり、別の本人は変わらないことを見る。
//! - 途中の失敗では、本人の状態と 2 つの番号が変わらず、記録は未適用に残り、同じ記録でやり直せる。
//! - 失効済みの passkey の削除は、残るセッションの失効・そのときの通知と変更の記録の増加・番号の済み・通知の非二重を見る
//!   （[`RevocationStore::revoke_credential_with_notice`] の契約の doc の義務）。
//! - 再適用で済んだ番号でのやり直し、再適用によるセッションの失効、通知の厳密な件数は見ない。
//!   `keep_session` を付けた削除もここでは見ない（[`super::lineages::lineage_cases`] が見る）。
//! - 系列の失効はここで見ない（[`super::lineages::lineage_cases`] が見る。境界が違うので分ける）。
//! - ケースの間にほかの書き手がいないことが前提。不合格の理由は固定の文言と注入点の名前だけ（SECR-23）。
//!
//! 合格は AUDB-68・ORST-16 の確定にならない（ACPT-7）。

use super::super::ledger_application::applied;
use super::super::ledger_application::confirm::expect_confirm;
use super::super::ledger_application::mark::{appended, drain};
use super::super::recovery_flow::{
    CompleteInjection, NEW_CODES, POINTS, RecoveryFlowInterruptedComplete, RecoveryFlowReadBack,
    RecoveryFlowSeed, RecoveryObservation,
};
use super::super::revocation::principal_injection::{
    CREDENTIAL_POINTS, PrincipalInterruptedRevoke,
};
use super::super::tombstone_ledger::read_rest;
use super::{
    Backed, REMOVE_AT, Seeded, at_tail, complete, complete_recorded, expect_reached, lag_confirmed,
    ledger_last, numbers, reapply, remove, remove_recorded, seeded, started,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialRevocation, LedgerApplicationStore, LedgerChange, LedgerRecord,
    LedgerSeq, LedgerSeqMatch, PrincipalId, Recorded, RecoveryFlowStore, RevocationStore,
    StoreError, TombstoneLedger,
};

/// ケースごとの ID の先頭の印。
const CASE_REMOVAL_SESSIONS: u8 = 0x76;
const CASE_RECOVERY_SESSIONS: u8 = 0x77;
const CASE_REMOVAL_INTERRUPTED: u8 = 0x78;
const CASE_RECOVERY_INTERRUPTED: u8 = 0x79;
const CASE_REVOKED_REMOVAL: u8 = 0x7C;
/// 変わらないことを見る別の本人の印。
const CASE_REMOVAL_BYSTANDER: u8 = 0x7D;
const CASE_RECOVERY_BYSTANDER: u8 = 0x7E;
const CASE_REVOKED_BYSTANDER: u8 = 0x7F;

/// 効果と途中の失敗のケース表が要る境界をまとめた名前。
trait Effects:
    Backed + RecoveryFlowReadBack + RecoveryFlowInterruptedComplete + PrincipalInterruptedRevoke
{
}
impl<S> Effects for S where
    S: Backed + RecoveryFlowReadBack + RecoveryFlowInterruptedComplete + PrincipalInterruptedRevoke
{
}

/// 記録を添えた削除・復旧の完了の、失効の効果と途中の失敗のケース表。
///
/// 表の境界は [`super::cases`] より広い。読み戻しと、失効・完了の注入の口が要る。
pub fn effect_cases<
    S: TombstoneLedger
        + LedgerApplicationStore
        + RevocationStore
        + RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryFlowInterruptedComplete
        + PrincipalInterruptedRevoke,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-68/removal-revokes-sessions",
            run: removal_revokes_sessions::<S>,
        },
        Case {
            id: "AUDB-68/recovery-revokes-sessions",
            run: recovery_revokes_sessions::<S>,
        },
        Case {
            id: "AUDB-68/interrupted-removal-changes-nothing",
            run: interrupted_removal::<S>,
        },
        Case {
            id: "AUDB-68/interrupted-recovery-changes-nothing",
            run: interrupted_recovery::<S>,
        },
        Case {
            id: "AUDB-68/revoked-passkey-removal-revokes-sessions",
            run: revoked_passkey_removal::<S>,
        },
    ]
}

async fn observe<S: Effects>(store: &S, owner: &Seeded) -> Result<RecoveryObservation, String> {
    observe_principal(store, &principal_of(owner)?).await
}

fn principal_of(owner: &Seeded) -> Result<PrincipalId, String> {
    owner.flow.principal().ok_or_else(|| "principal".to_owned())
}

async fn observe_principal<S: RecoveryFlowReadBack>(
    store: &S,
    principal: &PrincipalId,
) -> Result<RecoveryObservation, String> {
    store
        .observe_recovery(principal)
        .await
        .map_err(|_| "read back failed".to_owned())
}

/// 操作の前の状態。有効なセッションが 0 件のままの合格を作らない（AUDB-6）。
async fn expect_seeded<S: Effects>(
    store: &S,
    owner: &Seeded,
) -> Result<RecoveryObservation, String> {
    let seen = observe(store, owner).await?;
    if seen.valid_credentials != owner.passkeys.len() {
        return Err("precondition: the seeded passkeys are not valid".to_owned());
    }
    if seen.active_other_sessions == 0 {
        return Err("precondition: no live session before the operation".to_owned());
    }
    Ok(seen)
}

/// 削除の前に復旧セッションも開く。通常と復旧の両方が有効でないと、片方を残す実装が合格する（AUDB-6）。
async fn expect_seeded_with_recovery<S: Effects>(
    store: &S,
    owner: &Seeded,
) -> Result<RecoveryObservation, String> {
    started(store, owner).await?;
    let seen = expect_seeded(store, owner).await?;
    if seen.active_recovery_sessions == 0 {
        return Err("precondition: no live recovery session".to_owned());
    }
    Ok(seen)
}

/// 削除・復旧の対象でない本人を置き、有効な通常と復旧のセッションがある状態を返す。
async fn bystander<S: Effects>(
    store: &S,
    case: u8,
    base: Option<LedgerSeq>,
) -> Result<(PrincipalId, RecoveryObservation), String> {
    let other = seeded(store, case, 0, base).await?;
    let before = expect_seeded_with_recovery(store, &other).await?;
    Ok((principal_of(&other)?, before))
}

/// 別の本人の状態が変わらない。通知と記録の件数は表全体の数なので比べない。
pub(super) async fn expect_untouched<S: RecoveryFlowReadBack>(
    store: &S,
    (other, before): &(PrincipalId, RecoveryObservation),
) -> Result<(), String> {
    let seen = observe_principal(store, other).await?;
    let same_own = RecoveryObservation {
        notices: before.notices,
        records: before.records,
        ..seen
    };
    if same_own != *before {
        return Err("another principal was changed".to_owned());
    }
    Ok(())
}

/// 削除の後は、残る passkey が 1 件で、本人のセッションが無い。
/// `before` があれば、通知と変更の記録が増えたことも見る（件数は契約の doc で仮置き）。
async fn expect_removed<S: Effects>(
    store: &S,
    owner: &Seeded,
    before: Option<&RecoveryObservation>,
) -> Result<(), String> {
    let seen = observe(store, owner).await?;
    if seen.valid_credentials != 1 {
        return Err("the removed passkey is still valid".to_owned());
    }
    if seen.active_other_sessions != 0 || seen.active_recovery_sessions != 0 {
        return Err("sessions are still live after the removal".to_owned());
    }
    let Some(before) = before else {
        return Ok(());
    };
    if seen.notices <= before.notices {
        return Err("the removal recorded no notice".to_owned());
    }
    if seen.records <= before.records {
        return Err("the removal recorded no change record".to_owned());
    }
    Ok(())
}

/// 復旧の後は、有効な passkey が新しい 1 件と未使用のコードが新しい組だけで、
/// 通常・復旧のセッションが無く、通知が増えている。
async fn expect_recovered<S: Effects>(
    store: &S,
    owner: &Seeded,
    before: &RecoveryObservation,
) -> Result<(), String> {
    expect_recovered_counts(&observe(store, owner).await?, before)
}

/// 復旧の完了の後の件数の確かめ（[`super::lineages`] も使う）。
pub(super) fn expect_recovered_counts(
    seen: &RecoveryObservation,
    before: &RecoveryObservation,
) -> Result<(), String> {
    if seen.valid_credentials != 1 || seen.credential_rows != before.credential_rows + 1 {
        return Err("the old passkeys are not replaced by the new one".to_owned());
    }
    if seen.unused_codes != NEW_CODES {
        return Err("the recovery codes are not replaced by the new set".to_owned());
    }
    if seen.active_other_sessions != 0 || seen.active_recovery_sessions != 0 {
        return Err("sessions are still live after the recovery".to_owned());
    }
    if seen.notices <= before.notices {
        return Err("the recovery recorded no notice".to_owned());
    }
    if seen.records <= before.records {
        return Err("the recovery recorded no change record".to_owned());
    }
    Ok(())
}

fn removal_revokes_sessions<S: Effects>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_REMOVAL_SESSIONS, 0, base).await?;
        let other = bystander(store, CASE_REMOVAL_BYSTANDER, base).await?;
        let before = expect_seeded_with_recovery(store, &fx).await?;
        let (result, records) = remove(store, &fx, &fx, base, false).await?;
        result.map_err(|_| "removal failed".to_owned())?;
        expect_removed(store, &fx, Some(&before)).await?;
        expect_untouched(store, &other).await?;
        expect_reached(store, base, &records).await
    })
}

fn recovery_revokes_sessions<S: Effects>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_RECOVERY_SESSIONS, 0, base).await?;
        let other = bystander(store, CASE_RECOVERY_BYSTANDER, base).await?;
        let session = started(store, &fx).await?;
        let before = expect_seeded(store, &fx).await?;
        if before.active_recovery_sessions == 0 {
            return Err("precondition: no live recovery session".to_owned());
        }
        let (result, records) = complete(store, &fx, &session, base, 2).await?;
        result.map_err(|_| "recovery finish failed".to_owned())?;
        expect_recovered(store, &fx, &before).await?;
        expect_untouched(store, &other).await?;
        expect_reached(store, base, &records).await
    })
}

/// 途中の失敗の結果。成功と契約の拒否は、注入が効いていない。
pub(super) fn expect_interrupted(result: Result<(), StoreError>, at: &str) -> Result<(), String> {
    if result.is_ok() || matches!(result, Err(StoreError::Rejected(_))) {
        Err(format!("{at}: injection not effective"))
    } else {
        Ok(())
    }
}

/// 途中の失敗の後は、状態と 2 つの番号が操作の前のままで、記録は未適用に残る。
/// `read_rest` は適用済みの番号より後の記録が台帳から読めることを見るだけで、番号の行の有無は見ない。
/// 番号の行だけが残る形は、台帳の末尾の番号での確かめ（[`expect_confirm`]）と、その後の番号の読み直しで落とす。
/// 記録が 2 件の復旧で 2 件目の行だけが残る形はここでは落ちないので、[`expect_no_later_row`] で見る。
pub(super) async fn expect_unchanged<S: Backed + RecoveryFlowReadBack>(
    store: &S,
    principal: &PrincipalId,
    before: &RecoveryObservation,
    numbers_before: (Option<LedgerSeq>, Option<LedgerSeq>),
    records: &[LedgerRecord],
    at: &str,
) -> Result<(), String> {
    if observe_principal(store, principal).await? != *before {
        return Err(format!("{at}: the interrupted operation changed the state"));
    }
    if numbers(store).await? != numbers_before {
        return Err(format!(
            "{at}: the interrupted operation moved a ledger number"
        ));
    }
    let left = read_rest(store, numbers_before.0).await?;
    if !records
        .iter()
        .all(|r| left.iter().any(|l| l.seq() == r.seq()))
    {
        return Err(format!("{at}: the record is no longer left to apply"));
    }
    let last = ledger_last(store).await?;
    let unmatched = LedgerSeqMatch::Unmatched {
        confirmed: numbers_before.1,
    };
    expect_confirm(store, last, unmatched, at).await?;
    if numbers(store).await? != numbers_before {
        return Err(format!(
            "{at}: the interrupted operation left a number to be applied"
        ));
    }
    Ok(())
}

/// AUDB-68: 認証手段の失効の各注入点で止めても何も変わらず、同じ記録でやり直せる。
fn interrupted_removal<S: Effects>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (sub, at) in (0_u8..).zip(CREDENTIAL_POINTS) {
            let label = format!("{at:?}");
            lag_confirmed(store).await?;
            let base = applied(store).await?;
            let fx = seeded(store, CASE_REMOVAL_INTERRUPTED, sub, base).await?;
            let [id, _] = fx.passkeys.clone();
            let change = LedgerChange::credential_removal(id.clone());
            let records = appended(store, base, [change]).await?;
            let [record] = &records;
            let before = expect_seeded_with_recovery(store, &fx).await?;
            let numbers_before = numbers(store).await?;
            let principal = fx.flow.principal().ok_or("principal")?;
            let change = CredentialRevocation::new(principal, id.clone(), None, REMOVE_AT)
                .with_ledger_entry(record.clone())
                .ok_or("the record was not accepted")?;
            let change = Recorded::new(change, ChangeKind::Revocation);
            let result = store.revoke_credential_interrupted(change, at).await;
            expect_interrupted(result, &label)?;
            expect_unchanged(
                store,
                &principal_of(&fx)?,
                &before,
                numbers_before,
                &records,
                &label,
            )
            .await?;
            remove_recorded(store, &fx, id, record, false)
                .await?
                .map_err(|_| format!("{label}: the retried operation failed"))?;
            expect_removed(store, &fx, Some(&before)).await?;
            expect_reached(store, base, &records).await?;
        }
        Ok(())
    })
}

/// AUDB-68・ORST-16: 復旧の完了の各注入点で止めても何も変わらず、同じ記録でやり直せる。
fn interrupted_recovery<S: Effects>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, sub) in POINTS {
            let label = format!("{at:?}");
            lag_confirmed(store).await?;
            let base = applied(store).await?;
            let fx = seeded(store, CASE_RECOVERY_INTERRUPTED, sub, base).await?;
            let session = started(store, &fx).await?;
            let changes = fx
                .passkeys
                .clone()
                .map(LedgerChange::recovery_credential_removal);
            let records = appended(store, base, changes).await?;
            let before = expect_seeded(store, &fx).await?;
            let numbers_before = numbers(store).await?;
            let input = fx
                .flow
                .input_with_records(&session, records.to_vec())
                .ok_or("finish input")?;
            let result = store.complete_recovery_interrupted(input, at).await;
            expect_interrupted(result, &label)?;
            expect_unchanged(
                store,
                &principal_of(&fx)?,
                &before,
                numbers_before,
                &records,
                &label,
            )
            .await?;
            complete_recorded(store, &fx, &session, &records)
                .await?
                .map_err(|_| format!("{label}: the retried operation failed"))?;
            expect_recovered(store, &fx, &before).await?;
            expect_reached(store, base, &records).await?;
            expect_no_later_row(store, at, sub).await?;
        }
        Ok(())
    })
}

/// 別の入れ物で途中の失敗を起こし、1 件目の記録だけを再適用して、適用済みの番号が 1 件目で止まることを見る。
/// 2 件目の番号の行だけが残ると、番号が 2 件目まで進む。最後に残りを適用して末尾へ戻す。
async fn expect_no_later_row<S: Effects>(
    store: &S,
    at: CompleteInjection,
    sub: u8,
) -> Result<(), String> {
    let label = format!("{at:?}");
    lag_confirmed(store).await?;
    let base = applied(store).await?;
    let fx = seeded(store, CASE_RECOVERY_INTERRUPTED, sub, base).await?;
    let session = started(store, &fx).await?;
    let changes = fx
        .passkeys
        .clone()
        .map(LedgerChange::recovery_credential_removal);
    let records = appended(store, base, changes).await?;
    let input = fx
        .flow
        .input_with_records(&session, records.to_vec())
        .ok_or("finish input")?;
    let result = store.complete_recovery_interrupted(input, at).await;
    expect_interrupted(result, &label)?;
    let [first, _] = &records;
    let report = reapply(store, base, std::slice::from_ref(first), &label).await?;
    if report.applied_seq() != Some(first.seq()) || applied(store).await? != Some(first.seq()) {
        return Err(format!(
            "{label}: the interrupted operation left a later record's number"
        ));
    }
    drain(store).await?;
    Ok(())
}

/// 台帳の末尾の後ろに削除の記録を追記し、同じ passkey をその記録つきで削除して番号の到達を見る。
async fn remove_again<S: Effects>(store: &S, fx: &Seeded) -> Result<(), String> {
    let base = applied(store).await?;
    let [id, _] = fx.passkeys.clone();
    let change = LedgerChange::credential_removal(id.clone());
    let records = appended(store, Some(ledger_last(store).await?), [change]).await?;
    let [record] = &records;
    remove_recorded(store, fx, id, record, false)
        .await?
        .map_err(|_| "removing a revoked passkey failed".to_owned())?;
    expect_reached(store, base, &records).await
}

/// AUDB-68: 失効済みの passkey の記録つきの削除は成功し、残るセッションを失効させて番号を済みにする。
/// 失効させるものが無ければ通知を足さない。
fn revoked_passkey_removal<S: Effects>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_REVOKED_REMOVAL, 0, base).await?;
        let other = bystander(store, CASE_REVOKED_BYSTANDER, base).await?;
        let (result, _) = remove(store, &fx, &fx, base, false).await?;
        result.map_err(|_| "removal failed".to_owned())?;
        // 資格情報とコードを空にして通常のセッションを足し、残るコードで復旧セッションも開く。
        let mut plan = fx.flow.plan().ok_or("plan")?;
        plan.credentials = Vec::new();
        plan.codes = Vec::new();
        store
            .seed_recovery_flow(plan)
            .await
            .map_err(|_| "seed failed".to_owned())?;
        started(store, &fx).await?;
        let before = observe(store, &fx).await?;
        if before.active_other_sessions == 0 || before.active_recovery_sessions == 0 {
            return Err("precondition: no live session before the operation".to_owned());
        }
        remove_again(store, &fx).await?;
        // 新しく失効させたセッションがあるので、通知と変更の記録が増える。
        expect_removed(store, &fx, Some(&before)).await?;
        let notices = observe(store, &fx).await?.notices;
        remove_again(store, &fx).await?;
        expect_removed(store, &fx, None).await?;
        expect_untouched(store, &other).await?;
        if observe(store, &fx).await?.notices != notices {
            return Err("a removal with nothing to revoke added a notice".to_owned());
        }
        Ok(())
    })
}
