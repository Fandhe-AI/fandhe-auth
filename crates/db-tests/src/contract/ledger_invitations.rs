//! 領域「台帳の再適用の停止・削除と未消費の招待」の契約テストの本体（TASK-617。LIFE-10・ORST-5）。
//!
//! - 台帳・再適用・招待の 3 つを同じ業務の DB に持つ 1 つの型で受ける。
//! - ID と招待の値は実行ごとに乱数で作る（SECR-23・SECR-26）。
//! - 前提はケースの間にほかの書き手が追記・再適用をしないこと。追記の操作を通さない記録の表より先に流す。
//! - 期限と現在の時刻は試験の値。不合格の理由は段と固定の文言だけで、ID と招待の値を出さない（SECR-23）。
//! - 操作を順に呼ぶので、招待を使えなくすることが再適用と同じトランザクションか、招待の消費と再適用の同時、
//!   途中で失敗した再適用は見ない。この 3 点は実装の側で試験する。
//!
//! 合格は LIFE-10・ORST-5 の確定にならない（ACPT-7）。ID・名前は仮称で人の確認待ち。

use crate::contract::invitation::issue::{contact, presented, random_hex, secret};
use crate::contract::ledger_application::mark::drain;
use crate::contract::ledger_application::reapply;
use crate::contract::ledger_effects::retrying;
use crate::contract::tombstone_ledger::{append, entry, principal_actor, read_rest};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, CredentialId, InvitationRedemption, InvitationStore,
    LedgerApplicationStore, LedgerChange, LedgerRecord, LedgerSeq, PresentedInvitation,
    PrincipalId, Recorded, RegistrationBinding, Rejection, StoreError, TombstoneLedger,
    WebauthnStateId,
};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};
use fandhe_auth_secret::SecretString;
use std::future::Future;

/// 消費の時刻と招待の期限（試験の値）。
const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;
/// `Retryable` をやり直す回数の上限（試験の値）。
const RETRIES: usize = 20;

/// 発行者のある未消費の招待を置く、試験専用の口（仮称）。既定の実装は置かない（HOST-23）。本番の型に実装しない。
///
/// 実装の義務:
/// - 発行者を有効な管理者にして、`issuer` が発行した未消費の招待を 1 件置く。呼び直してよい。
/// - 台帳の記録を適用した停止・削除の状態は書き換えない。
pub trait LedgerInvitationSeed: Send + Sync {
    /// 招待を 1 件置く。
    fn seed_ledger_invitation(
        &self,
        issuer: &PrincipalId,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 台帳の再適用と招待の契約のケース表。
pub fn cases<
    S: TombstoneLedger + LedgerApplicationStore + InvitationStore + LedgerInvitationSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-10/reapply-stop-then-resume-later",
            run: stop_then_resume_later::<S>,
        },
        Case {
            id: "LIFE-10/reapply-stop-and-resume-in-one-batch",
            run: stop_and_resume_in_one_batch::<S>,
        },
        Case {
            id: "LIFE-10/reapply-older-stop-after-resume",
            run: older_stop_after_resume::<S>,
        },
        Case {
            id: "LIFE-10/reapply-deletion",
            run: deletion::<S>,
        },
        Case {
            id: "LIFE-10/reapply-again-keeps-new-invitation",
            run: again_keeps_new_invitation::<S>,
        },
    ]
}

fn principal() -> Result<PrincipalId, String> {
    PrincipalId::new(random_hex().into_bytes()).ok_or_else(|| "principal id".to_owned())
}

async fn invite<S: LedgerInvitationSeed>(
    store: &S,
    issuer: &PrincipalId,
) -> Result<SecretString, String> {
    let value = secret();
    let contact = contact()?;
    let shown = presented(&value)?;
    retrying("setup: seed invitation", || {
        store.seed_ledger_invitation(issuer, &shown, &contact, EXPIRES)
    })
    .await?;
    Ok(value)
}

/// 毎回新しい本人・credential・登録の状態で消費を呼ぶ。
async fn redeem<S: InvitationStore>(
    store: &S,
    value: &SecretString,
) -> Result<Result<(), StoreError>, String> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let redemption = InvitationRedemption::new(
            presented(value)?,
            principal()?,
            CredentialId::new(random_hex().into_bytes()).ok_or("credential id")?,
            WebauthnStateId::new(random_hex().into_bytes()).ok_or("state id")?,
            RegistrationBinding::new(secret()).ok_or("binding")?,
        );
        result = store
            .redeem_invitation(
                Recorded::new(redemption, ChangeKind::PrincipalCreation),
                NOW,
            )
            .await;
        if result != Err(StoreError::Retryable) {
            break;
        }
        crate::contract::yield_once().await;
    }
    Ok(result)
}

/// ほかの表が未消費の招待を置くための口。
pub(super) async fn unused_value<S: LedgerInvitationSeed>(
    store: &S,
    issuer: &PrincipalId,
) -> Result<SecretString, String> {
    invite(store, issuer).await
}

pub(super) async fn expect_unusable<S: InvitationStore>(
    store: &S,
    value: &SecretString,
    ctx: &str,
) -> Result<(), String> {
    let refused = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
    if redeem(store, value).await? != refused {
        return Err(format!("{ctx}: the invitation was not refused"));
    }
    // 照会も未使用と返さない。拒否で本人が残らないことは、読み返しの口が無いので見ない。
    let shown = presented(value)?;
    let found = retrying("find", || store.find_invitation(&shown))
        .await
        .map_err(|e| format!("{ctx}: {e}"))?;
    let unused = InviteRecord::Found(InviteRecordView::new(EXPIRES, InviteUseState::Unused));
    if found == unused {
        return Err(format!("{ctx}: the invitation is still unused"));
    }
    Ok(())
}

pub(super) async fn expect_usable<S: InvitationStore>(
    store: &S,
    value: &SecretString,
    ctx: &str,
) -> Result<(), String> {
    if redeem(store, value).await? == Ok(()) {
        Ok(())
    } else {
        Err(format!("{ctx}: a usable invitation was refused"))
    }
}

/// 対象の発行者と、記録を作らない別の発行者（陽性対照）の招待を 1 件ずつ置く。
struct Seeded {
    base: Option<LedgerSeq>,
    issuer: PrincipalId,
    old: SecretString,
    other: SecretString,
}

async fn seeded<S: TombstoneLedger + LedgerApplicationStore + LedgerInvitationSeed>(
    store: &S,
) -> Result<Seeded, String> {
    let base = drain(store).await?;
    let issuer = principal()?;
    let old = invite(store, &issuer).await?;
    let other = invite(store, &principal()?).await?;
    Ok(Seeded {
        base,
        issuer,
        old,
        other,
    })
}

async fn appended<S: TombstoneLedger>(
    store: &S,
    after: Option<LedgerSeq>,
    changes: Vec<LedgerChange>,
) -> Result<Vec<LedgerRecord>, String> {
    let person = principal_actor()?;
    let count = changes.len();
    for (change, at_ms) in changes.into_iter().zip(1_i64..) {
        append(store, &entry(change, person.clone(), at_ms)?).await?;
    }
    let records = read_rest(store, after).await?;
    if records.len() != count {
        return Err("the appended records were not read back".to_owned());
    }
    Ok(records)
}

async fn apply<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    after: Option<LedgerSeq>,
    records: &[LedgerRecord],
    ctx: &str,
) -> Result<(), String> {
    let report = reapply(store, after, records, ctx).await?;
    if report.halted_at_skipped().is_some() || !report.skipped_without_actor().is_empty() {
        return Err(format!("{ctx}: a record was skipped"));
    }
    Ok(())
}

fn stop_and_resume(issuer: &PrincipalId) -> Vec<LedgerChange> {
    vec![
        LedgerChange::principal_suspension(issuer.clone()),
        LedgerChange::principal_reactivation(issuer.clone()),
    ]
}

/// LIFE-10: 停止だけの適用で停止の前の招待は使えず、後の並びで再開を受けても使えないまま。
fn stop_then_resume_later<
    S: TombstoneLedger + LedgerApplicationStore + InvitationStore + LedgerInvitationSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let s = seeded(store).await?;
        let stop = vec![LedgerChange::principal_suspension(s.issuer.clone())];
        let records = appended(store, s.base, stop).await?;
        apply(store, s.base, &records, "stop").await?;
        expect_unusable(store, &s.old, "stop").await?;
        let stopped = records.last().map(LedgerRecord::seq);
        let resume = vec![LedgerChange::principal_reactivation(s.issuer.clone())];
        let records = appended(store, stopped, resume).await?;
        apply(store, stopped, &records, "resume").await?;
        expect_unusable(store, &s.old, "resume").await?;
        expect_usable(store, &s.other, "another issuer").await
    })
}

/// LIFE-10: 停止と再開を 1 回の並びで受けても、停止の前の招待は使えない。
fn stop_and_resume_in_one_batch<
    S: TombstoneLedger + LedgerApplicationStore + InvitationStore + LedgerInvitationSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let s = seeded(store).await?;
        let records = appended(store, s.base, stop_and_resume(&s.issuer)).await?;
        apply(store, s.base, &records, "one batch").await?;
        expect_unusable(store, &s.old, "one batch").await?;
        expect_usable(store, &s.other, "another issuer").await
    })
}

/// LIFE-10・ORST-5: 再開の後に届いた古い停止を初めて適用しても、停止の前の招待は使えない。
///
/// 再開の後に出した招待がどうなるかは見ない（契約の doc はどちらも許す）。
fn older_stop_after_resume<
    S: TombstoneLedger + LedgerApplicationStore + InvitationStore + LedgerInvitationSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let s = seeded(store).await?;
        let records = appended(store, s.base, stop_and_resume(&s.issuer)).await?;
        let [stop, resume] = &records[..] else {
            return Err("the appended records were not read back".to_owned());
        };
        apply(store, s.base, std::slice::from_ref(resume), "resume").await?;
        apply(store, s.base, std::slice::from_ref(stop), "older stop").await?;
        expect_unusable(store, &s.old, "older stop").await?;
        expect_usable(store, &s.other, "another issuer").await
    })
}

/// LIFE-10: 削除の適用で、削除した本人が発行した招待は使えない。
fn deletion<
    S: TombstoneLedger + LedgerApplicationStore + InvitationStore + LedgerInvitationSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let s = seeded(store).await?;
        let changes = vec![LedgerChange::principal_deletion(s.issuer.clone())];
        let records = appended(store, s.base, changes).await?;
        apply(store, s.base, &records, "deletion").await?;
        expect_unusable(store, &s.old, "deletion").await?;
        expect_usable(store, &s.other, "another issuer").await
    })
}

/// LIFE-10: 適用済みの記録の渡し直しは、復帰の後に出した招待を変えない。
fn again_keeps_new_invitation<
    S: TombstoneLedger + LedgerApplicationStore + InvitationStore + LedgerInvitationSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let s = seeded(store).await?;
        let records = appended(store, s.base, stop_and_resume(&s.issuer)).await?;
        apply(store, s.base, &records, "first").await?;
        let new = invite(store, &s.issuer).await?;
        apply(store, s.base, &records, "again").await?;
        expect_usable(store, &new, "after again").await?;
        expect_unusable(store, &s.old, "after again").await?;
        expect_usable(store, &s.other, "another issuer").await
    })
}
