//! 記録を添えた passkey の削除・復旧の完了の、失効の効果と途中の失敗（`AUDB-68`・`ORST-16`。仮称）。
//!
//! - 成功した削除・復旧の後は、対象の passkey と本人のセッション（通常と復旧のスコープ）の失効を読み返しで見る。
//! - 削除と復旧は通知と変更の記録が増え、復旧コードは新しい組だけになり、別の本人は変わらないことを見る。
//! - 手前に未適用の記録がある削除・復旧でも、同じ失効と通知と変更の記録を見る。
//! - 拒否（他人・保存先に無い passkey、記録の足りない復旧、欠番の番号）の前後で、本人と対象の持ち主の
//!   読み返しの全体（セッション・通知・変更の記録を含む）が変わらないことを見る。
//! - 途中の失敗では、本人の状態と 2 つの番号が変わらず、記録は未適用に残り、同じ記録でやり直せる。
//! - 失効済みの passkey の削除は、残るセッションの失効・そのときの通知と変更の記録の増加・番号の済み・通知の非二重を見る
//!   （[`RevocationStore::revoke_credential_with_notice`] の契約の doc の義務）。
//! - 記録つきの削除・復旧の完了で失効した passkey の時刻は、同じ記録の渡し直しと、同じ passkey の後の記録
//!   （時刻が後のものと前のもの）の再適用で変わらないことを見る（`D-2026-12-31-3` の (3)(r)）。最初の値は固定しない。
//!   署名鍵の通常の切替の後は、この境界に切替の操作が無いので見ない。
//! - 再適用で済んだ番号でのやり直し、再適用によるセッションの失効、通知の厳密な件数は見ない
//!   （系列の通知の数は [`super::lineages::lineage_cases`] が見る）。
//!   `keep_session` を付けた削除もここでは見ない（[`super::lineages::lineage_cases`] が見る）。
//! - 系列の失効はここで見ない（[`super::lineages::lineage_cases`] が見る。境界が違うので分ける）。
//! - ケースの間にほかの書き手がいないことが前提。不合格の理由は固定の文言と注入点の名前だけ（SECR-23）。
//!
//! 合格は AUDB-68・ORST-16 の確定にならない（ACPT-7）。

use super::super::ledger_application::applied;
use super::super::ledger_application::confirm::expect_confirm;
use super::super::ledger_application::mark::{appended, drain};
use super::super::ledger_effects::LedgerEffectReadBack;
use super::super::recovery_flow::{
    CompleteInjection, NEW_CODES, POINTS, RecoveryFlowInterruptedComplete, RecoveryFlowReadBack,
    RecoveryFlowSeed, RecoveryObservation,
};
use super::super::revocation::principal_injection::{
    CREDENTIAL_POINTS, PrincipalInterruptedRevoke,
};
use super::super::tombstone_ledger::{append, entry, principal_actor, read_rest};
use super::{
    Backed, REMOVE_AT, Seeded, another_session, at_tail, complete, complete_recorded,
    expect_not_a_gap, expect_reached, expect_refused_as_gap, lag_confirmed, ledger_last,
    left_unapplied, numbers, reapply, refused_for_target, remove, remove_recorded, revoke_recorded,
    seeded, settle_hidden, started,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, LedgerApplicationStore, LedgerChange, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, PrincipalId, Recorded, RecoveryFlowStore, RevocationStore, SessionId,
    StoreError, TombstoneLedger,
};

/// ケースごとの ID の先頭の印。
const CASE_REMOVAL_SESSIONS: u8 = 0x76;
const CASE_RECOVERY_SESSIONS: u8 = 0x77;
const CASE_REMOVAL_INTERRUPTED: u8 = 0x78;
const CASE_RECOVERY_INTERRUPTED: u8 = 0x79;
const CASE_REVOKED_REMOVAL: u8 = 0x7C;
const CASE_KEPT_TIME: u8 = 0x1F;
/// 後の記録の時刻。操作の時刻とも 1 件目の記録の時刻とも違う。
const LATER_AT_MS: i64 = REMOVE_AT + 1_000;
/// 番号は後で、時刻は操作にも最初の記録にも先立つ記録の時刻。
const EARLIER_AT_MS: i64 = 0;
const CASE_REFUSED_REMOVAL: u8 = 0x70;
const CASE_REFUSED_RECOVERY: u8 = 0x71;
const CASE_REFUSED_SETTLED: u8 = 0x72;
/// 変わらないことを見る別の本人の印。
const CASE_REMOVAL_BYSTANDER: u8 = 0x7D;
const CASE_RECOVERY_BYSTANDER: u8 = 0x7E;
const CASE_REVOKED_BYSTANDER: u8 = 0x7F;

/// 効果と途中の失敗のケース表が要る境界をまとめた名前。
trait Effects:
    Backed
    + RecoveryFlowReadBack
    + RecoveryFlowInterruptedComplete
    + PrincipalInterruptedRevoke
    + LedgerEffectReadBack
{
}
impl<S> Effects for S where
    S: Backed
        + RecoveryFlowReadBack
        + RecoveryFlowInterruptedComplete
        + PrincipalInterruptedRevoke
        + LedgerEffectReadBack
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
        + PrincipalInterruptedRevoke
        + LedgerEffectReadBack,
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
        Case {
            id: "AUDB-68/refused-operation-changes-nothing",
            run: refused_operations::<S>,
        },
        Case {
            id: "AUDB-68/reapply-keeps-earlier-removal-time",
            run: reapply_keeps_removal_time::<S>,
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
/// `before` があれば、通知と変更の記録が増えたことも見る（系列の通知の数は `lineages` の表が見る）。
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
        for behind in [false, true] {
            at_tail(store).await?;
            let base = applied(store).await?;
            let fx = seeded(store, CASE_REMOVAL_SESSIONS, 0, base).await?;
            let other = bystander(store, CASE_REMOVAL_BYSTANDER, base).await?;
            let before = expect_seeded_with_recovery(store, &fx).await?;
            let after = if behind {
                left_unapplied(store, CASE_REMOVAL_SESSIONS, base).await?
            } else {
                base
            };
            let (result, records) =
                remove(store, &fx, &fx, after, ActingSessionAfter::Revoke).await?;
            result.map_err(|_| "removal failed".to_owned())?;
            expect_removed(store, &fx, Some(&before)).await?;
            expect_untouched(store, &other).await?;
            expect_reached(store, base, &records).await?;
        }
        Ok(())
    })
}

fn recovery_revokes_sessions<S: Effects>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for behind in [false, true] {
            at_tail(store).await?;
            let base = applied(store).await?;
            let fx = seeded(store, CASE_RECOVERY_SESSIONS, 0, base).await?;
            let other = bystander(store, CASE_RECOVERY_BYSTANDER, base).await?;
            let session = started(store, &fx).await?;
            let before = expect_seeded(store, &fx).await?;
            if before.active_recovery_sessions == 0 {
                return Err("precondition: no live recovery session".to_owned());
            }
            let after = if behind {
                left_unapplied(store, CASE_RECOVERY_SESSIONS, base).await?
            } else {
                base
            };
            let (result, records) = complete(store, &fx, &session, after, 2).await?;
            result.map_err(|_| "recovery finish failed".to_owned())?;
            expect_recovered(store, &fx, &before).await?;
            expect_untouched(store, &other).await?;
            expect_reached(store, base, &records).await?;
        }
        Ok(())
    })
}

/// 拒否の前後で、本人（と対象の持ち主）の読み返しの全体が同じことを見る。
async fn expect_same<S: Effects>(
    store: &S,
    owners: &[(&Seeded, &RecoveryObservation)],
) -> Result<(), String> {
    for &(owner, before) in owners {
        if observe(store, owner).await? != *before {
            return Err("a refused operation changed the state".to_owned());
        }
    }
    Ok(())
}

/// AUDB-68・AUDB-70: 拒否された削除・復旧の完了は、セッション・passkey・コード・通知・変更の記録を変えない。
fn refused_operations<S: Effects>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        refused_removals(store).await?;
        refused_recovery_finish(store).await?;
        refused_at_gap(store).await
    })
}

async fn refused_removals<S: Effects>(store: &S) -> Result<(), String> {
    for (sub, (missing, keep)) in (0_u8..).zip(
        [false, true]
            .into_iter()
            .flat_map(|m| super::AFTERS.map(|k| (m, k))),
    ) {
        lag_confirmed(store).await?;
        let base = applied(store).await?;
        let owner = seeded(store, CASE_REFUSED_REMOVAL, sub * 2, base).await?;
        let mut target = seeded(store, CASE_REFUSED_REMOVAL, sub * 2 + 1, base).await?;
        let target_before = expect_seeded_with_recovery(store, &target).await?;
        expect_seeded_with_recovery(store, &owner).await?;
        // 通知と変更の記録は表全体の数なので、両方を置いた後に読み直す。
        let owner_before = observe(store, &owner).await?;
        let target_before = RecoveryObservation {
            notices: owner_before.notices,
            records: owner_before.records,
            ..target_before
        };
        let holder = principal_of(&target)?;
        if missing {
            let text = format!(
                "audb68-refused-missing-{sub}-{}",
                ledger_last(store).await?.get()
            );
            target.passkeys[0] = CredentialId::new(text.into_bytes()).ok_or("credential id")?;
        }
        let (result, _) = remove(store, &owner, &target, base, keep).await?;
        if !refused_for_target(&result) {
            return Err("the removal was not rejected".to_owned());
        }
        if observe_principal(store, &holder).await? != target_before {
            return Err("a refused operation changed the state".to_owned());
        }
        expect_same(store, &[(&owner, &owner_before)]).await?;
    }
    Ok(())
}

async fn refused_recovery_finish<S: Effects>(store: &S) -> Result<(), String> {
    lag_confirmed(store).await?;
    let base = applied(store).await?;
    let fx = seeded(store, CASE_REFUSED_RECOVERY, 0, base).await?;
    let session = started(store, &fx).await?;
    let before = expect_seeded(store, &fx).await?;
    let (result, _) = complete(store, &fx, &session, base, 1).await?;
    if result.is_ok() {
        return Err("recovery without a record for every passkey succeeded".to_owned());
    }
    expect_same(store, &[(&fx, &before)]).await
}

/// 欠番の番号の記録を添えた削除と復旧の完了。後ろの記録を置いてから番号を欠番にする。
async fn refused_at_gap<S: Effects>(store: &S) -> Result<(), String> {
    for (sub, keep) in (0..).step_by(2).zip(super::AFTERS) {
        lag_confirmed(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_REFUSED_SETTLED, sub, base).await?;
        let [id, _] = fx.passkeys.clone();
        let change = LedgerChange::credential_removal(id.clone());
        let [record] = appended(store, base, [change]).await?;
        let mark = [LedgerChange::automatic_mark()];
        let [_] = appended(store, Some(record.seq()), mark).await?;
        settle_hidden(store, record.seq(), base).await?;
        let before = expect_seeded_with_recovery(store, &fx).await?;
        let numbers_before = numbers(store).await?;
        let result = remove_recorded(store, &fx, id, &record, keep).await?;
        expect_refused_as_gap(store, result, numbers_before).await?;
        expect_same(store, &[(&fx, &before)]).await?;
    }

    lag_confirmed(store).await?;
    let base = applied(store).await?;
    let fx = seeded(store, CASE_REFUSED_SETTLED, 1, base).await?;
    let session = started(store, &fx).await?;
    let changes = fx
        .passkeys
        .clone()
        .map(LedgerChange::recovery_credential_removal);
    let records = appended(store, base, changes).await?;
    let [_, second] = &records;
    let mark = [LedgerChange::automatic_mark()];
    let [_] = appended(store, Some(second.seq()), mark).await?;
    settle_hidden(store, second.seq(), base).await?;
    let before = expect_seeded(store, &fx).await?;
    let numbers_before = numbers(store).await?;
    let result = complete_recorded(store, &fx, &session, &records).await?;
    expect_refused_as_gap(store, result, numbers_before).await?;
    expect_same(store, &[(&fx, &before)]).await?;
    // 欠番にした番号を後の読み直しに含めないよう、手前の記録を適用して番号を越えさせる。
    let [first, _] = &records;
    expect_not_a_gap(store, base, std::slice::from_ref(first)).await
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
            let session = AuthenticatedSession::new(fx.session.clone(), principal);
            let condition = ActingSessionCondition::new(session, REMOVE_AT);
            let revoke = ActingSessionAfter::Revoke;
            let change = CredentialRevocation::new(condition, id.clone(), revoke)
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
            remove_recorded(store, &fx, id, record, ActingSessionAfter::Revoke)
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
async fn remove_again<S: Effects>(
    store: &S,
    fx: &Seeded,
    acting: &SessionId,
    after: ActingSessionAfter,
) -> Result<(), String> {
    let base = applied(store).await?;
    let [id, _] = fx.passkeys.clone();
    let change = LedgerChange::credential_removal(id.clone());
    let records = appended(store, Some(ledger_last(store).await?), [change]).await?;
    let [record] = &records;
    revoke_recorded(store, fx, id, record, acting, after)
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
        let (result, _) = remove(store, &fx, &fx, base, ActingSessionAfter::Revoke).await?;
        result.map_err(|_| "removal failed".to_owned())?;
        // 資格情報とコードを空にして通常のセッションを足し、残るコードで復旧セッションも開く。
        let mut plan = fx.flow.plan().ok_or("plan")?;
        plan.credentials = Vec::new();
        plan.codes = Vec::new();
        let acting = plan.other_session.clone();
        store
            .seed_recovery_flow(plan)
            .await
            .map_err(|_| "seed failed".to_owned())?;
        started(store, &fx).await?;
        let before = observe(store, &fx).await?;
        if before.active_other_sessions == 0 || before.active_recovery_sessions == 0 {
            return Err("precondition: no live session before the operation".to_owned());
        }
        remove_again(store, &fx, &acting, ActingSessionAfter::Revoke).await?;
        // 新しく失効させたセッションがあるので、通知と変更の記録が増える。
        expect_removed(store, &fx, Some(&before)).await?;
        let notices = observe(store, &fx).await?.notices;
        // 残す操作中のセッションのほかに失効させるものが無い形でやり直す。
        let acting = another_session(store, &fx).await?;
        remove_again(store, &fx, &acting, ActingSessionAfter::Keep).await?;
        let seen = observe(store, &fx).await?;
        let live = (seen.active_other_sessions, seen.active_recovery_sessions);
        if seen.valid_credentials != 1 || live != (1, 0) {
            return Err("only the acting session should be left".to_owned());
        }
        expect_untouched(store, &other).await?;
        if seen.notices != notices {
            return Err("a removal with nothing to revoke added a notice".to_owned());
        }
        Ok(())
    })
}

async fn removal_time<S: LedgerEffectReadBack>(
    store: &S,
    id: &CredentialId,
) -> Result<Option<i64>, String> {
    store
        .read_ledger_credential_revoked_at(id)
        .await
        .map_err(|_| "read back failed".to_owned())
}

/// 通常の操作が置いた `id` の失効の時刻が、その記録の渡し直しと、同じ passkey の後の記録の再適用で動かないことを見る。
/// `base` は操作の前の適用済みの番号、`records` は操作に添えた記録。最初の値は固定しない。
async fn expect_time_kept<S: Effects>(
    store: &S,
    id: &CredentialId,
    base: Option<LedgerSeq>,
    records: &[LedgerRecord],
    op: &str,
) -> Result<(), String> {
    let first = removal_time(store, id).await?;
    if first.is_none() {
        return Err(format!("{op}: the operation left no time"));
    }
    let ctx = format!("{op}, same record");
    let report = reapply(store, base, records, &ctx).await?;
    if report.halted_at_skipped().is_some() {
        return Err(format!("{ctx}: a record was skipped"));
    }
    if removal_time(store, id).await? != first {
        return Err(format!("{ctx}: the removal time moved"));
    }

    let mut after = records.last().map(LedgerRecord::seq);
    for (at_ms, when) in [
        (LATER_AT_MS, "later record"),
        (EARLIER_AT_MS, "earlier time"),
    ] {
        let ctx = format!("{op}, {when}");
        // 記録の時刻が最初の値と同じだと、上書きする形を見分けられない（AUDB-6）。
        if first == Some(at_ms) {
            return Err(format!(
                "{ctx}: precondition: the time equals the removal time"
            ));
        }
        let change = LedgerChange::credential_removal(id.clone());
        append(store, &entry(change, principal_actor()?, at_ms)?).await?;
        let next = read_rest(store, after).await?;
        let report = reapply(store, after, &next, &ctx).await?;
        if report.halted_at_skipped().is_some() {
            return Err(format!("{ctx}: a record was skipped"));
        }
        let last = next.last().map(LedgerRecord::seq);
        // 記録が適用されないままの合格を作らない（AUDB-6）。
        if last.is_none() || report.applied_seq() < last {
            return Err(format!("{ctx}: not applied"));
        }
        if removal_time(store, id).await? != first {
            return Err(format!("{ctx}: the removal time moved"));
        }
        after = last;
    }
    Ok(())
}

/// AUDB-68: 通常の削除・復旧の完了で失効済みの passkey の時刻は、その後の再適用で動かない。
fn reapply_keeps_removal_time<S: Effects>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_KEPT_TIME, 0, base).await?;
        let [id, _] = fx.passkeys.clone();
        let (result, records) = remove(store, &fx, &fx, base, ActingSessionAfter::Revoke).await?;
        result.map_err(|_| "removal failed".to_owned())?;
        expect_time_kept(store, &id, base, &records, "removal").await?;

        at_tail(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_KEPT_TIME, 1, base).await?;
        let session = started(store, &fx).await?;
        let [id, _] = fx.passkeys.clone();
        let (result, records) = complete(store, &fx, &session, base, 2).await?;
        result.map_err(|_| "recovery finish failed".to_owned())?;
        expect_time_kept(store, &id, base, &records, "recovery").await
    })
}
