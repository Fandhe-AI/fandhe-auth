//! 台帳の ID の照合のケース（表は親の module）。

use super::super::ledger_application::confirm::confirmed;
use super::super::ledger_application::mark::{appended, drain};
use super::super::ledger_application::settle::Hidden;
use super::super::ledger_application::{applied, reapply};
use super::super::ledger_effects::{LedgerEffectReadBack, LedgerEffectSeed, LedgerPrincipalState};
use crate::contract::{join_all, yield_once};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    LedgerApplicationStore, LedgerApplyError, LedgerChange, LedgerGaps, LedgerHead, LedgerId,
    LedgerIdRegistration, LedgerPage, LedgerReapplyBatch, LedgerRecord, LedgerSeq, LedgerSeqMatch,
    LedgerTip, NewLedgerEntry, PrincipalId, StoreError, TombstoneLedger,
};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;

const RETRIES: usize = 20;
const PAGE: u32 = 100;

/// 別の ID を返す形で台帳を見せる（別の台帳を読んで作った値の代わり）。
struct Retagged<'a, S> {
    inner: &'a S,
    id: LedgerId,
}

impl<S: TombstoneLedger> TombstoneLedger for Retagged<'_, S> {
    async fn append_ledger_entry(&self, entry: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
        self.inner.append_ledger_entry(entry).await
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        let last = self.inner.ledger_head().await?.last();
        Ok(LedgerHead::new(self.id, last))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let read = self.inner.read_ledger_records_after(after, limit).await?;
        Ok(LedgerPage::new(self.id, read.into_records()))
    }
}

/// 台帳から作った、適用の操作に渡す値。並びと欠番は、中身のある形と無い形の 2 つずつ。
struct LedgerIdentityValues {
    batches: [LedgerReapplyBatch; 2],
    gaps: [LedgerGaps; 2],
    tip: LedgerTip,
}

async fn head<L: TombstoneLedger>(ledger: &L) -> Result<LedgerHead, String> {
    ledger
        .ledger_head()
        .await
        .map_err(|_| "ledger head: read failed".to_owned())
}

async fn values<L: TombstoneLedger>(
    ledger: &L,
    records: &[LedgerRecord],
) -> Result<LedgerIdentityValues, String> {
    let limit = NonZeroU32::new(PAGE).ok_or("page size")?;
    let tip = head(ledger).await?.tip().ok_or("the ledger is empty")?;
    let failed = |_| "batch: the ledger read was not confirmed".to_owned();
    let full = LedgerReapplyBatch::from_ledger(ledger, None, limit)
        .await
        .map_err(failed)?;
    let empty = LedgerReapplyBatch::from_ledger(ledger, Some(tip.last()), limit)
        .await
        .map_err(failed)?;
    // 1 件目を隠して、欠番のある値を作る。
    let hidden = Hidden {
        inner: ledger,
        hidden: records.first().map(LedgerRecord::seq).into_iter().collect(),
    };
    let failed = |_| "gaps: the ledger read was not confirmed".to_owned();
    let some = LedgerGaps::from_ledger(&hidden, None, limit)
        .await
        .map_err(failed)?;
    let none = LedgerGaps::from_ledger(ledger, Some(tip.last()), limit)
        .await
        .map_err(failed)?;
    if full.records().is_empty()
        || !empty.records().is_empty()
        || some.numbers().is_empty()
        || !none.numbers().is_empty()
    {
        return Err("the values do not have the expected shape".to_owned());
    }
    Ok(LedgerIdentityValues {
        batches: [full, empty],
        gaps: [some, none],
        tip,
    })
}

/// `Retryable` を除いて、並びと欠番の 4 つが `want` の誤りになる。
async fn expect_values_refused<S: LedgerApplicationStore>(
    store: &S,
    values: &LedgerIdentityValues,
    want: LedgerApplyError,
) -> Result<(), String> {
    let retryable = LedgerApplyError::Store(StoreError::Retryable);
    for (n, batch) in values.batches.iter().enumerate() {
        let mut got = Err(retryable);
        for _ in 0..RETRIES {
            got = store.reapply_ledger_records(batch).await.map(|_| ());
            if got != Err(retryable) {
                break;
            }
            yield_once().await;
        }
        if got != Err(want) {
            return Err(format!("reapply {n}: not refused for the ledger id"));
        }
    }
    for (n, gaps) in values.gaps.iter().enumerate() {
        let mut got = Err(retryable);
        for _ in 0..RETRIES {
            got = store.settle_ledger_gaps(gaps).await;
            if got != Err(retryable) {
                break;
            }
            yield_once().await;
        }
        if got != Err(want) {
            return Err(format!("settle {n}: not refused for the ledger id"));
        }
    }
    Ok(())
}

async fn advance<S: LedgerApplicationStore>(
    store: &S,
    tip: LedgerTip,
) -> Result<LedgerSeqMatch, String> {
    for _ in 0..RETRIES {
        match store.advance_confirmed_ledger_seq(tip).await {
            Ok(got) => return Ok(got),
            Err(StoreError::Retryable) => yield_once().await,
            Err(_) => return Err("confirm failed".to_owned()),
        }
    }
    Err("confirm: retries exhausted".to_owned())
}

async fn register<S: LedgerApplicationStore>(
    store: &S,
    id: LedgerId,
) -> Result<LedgerIdRegistration, String> {
    for _ in 0..RETRIES {
        match store.register_ledger_id(id).await {
            Ok(got) => return Ok(got),
            Err(StoreError::Retryable) => yield_once().await,
            Err(_) => return Err("register failed".to_owned()),
        }
    }
    Err("register: retries exhausted".to_owned())
}

async fn expect_registered<S: LedgerApplicationStore>(
    store: &S,
    want: Option<LedgerId>,
    ctx: &str,
) -> Result<(), String> {
    let got = store
        .registered_ledger_id()
        .await
        .map_err(|_| format!("{ctx}: registered id: read failed"))?;
    if got != want {
        return Err(format!("{ctx}: unexpected registered id"));
    }
    Ok(())
}

/// 本人を 1 件置き、その本人の停止と印を追記する。戻り値は記録と本人。
async fn prepared<S: TombstoneLedger + LedgerEffectSeed>(
    store: &S,
) -> Result<([LedgerRecord; 2], PrincipalId), String> {
    let principal = PrincipalId::new(vec![0x5a; 16]).ok_or("principal")?;
    store
        .seed_active_principal(&principal)
        .await
        .map_err(|_| "seeding the principal failed".to_owned())?;
    let changes = [
        LedgerChange::principal_suspension(principal.clone()),
        LedgerChange::automatic_mark(),
    ];
    Ok((appended(store, None, changes).await?, principal))
}

/// 本人の状態と 2 つの番号が、何も適用していないときのまま。
async fn expect_nothing_written<S: LedgerApplicationStore + LedgerEffectReadBack>(
    store: &S,
    principal: &PrincipalId,
    ctx: &str,
) -> Result<(), String> {
    let effects = store
        .read_ledger_principal_effects(principal)
        .await
        .map_err(|_| format!("{ctx}: effects: read failed"))?;
    if effects.state != LedgerPrincipalState::Active || effects.api_keys_revoked_through.is_some() {
        return Err(format!("{ctx}: a refused value changed the principal"));
    }
    if applied(store).await?.is_some() || confirmed(store).await?.is_some() {
        return Err(format!("{ctx}: a refused value moved a number"));
    }
    Ok(())
}

/// 登録の後は、同じ台帳の値が通る（拒否が ID だけによることの対照）。
async fn expect_applies<S: TombstoneLedger + LedgerApplicationStore + LedgerEffectReadBack>(
    store: &S,
    records: &[LedgerRecord],
    principal: &PrincipalId,
) -> Result<(), String> {
    let _report = reapply(store, None, records, "control").await?;
    let effects = store
        .read_ledger_principal_effects(principal)
        .await
        .map_err(|_| "control: effects: read failed".to_owned())?;
    let last = records.last().map(LedgerRecord::seq);
    if effects.state != LedgerPrincipalState::Suspended || applied(store).await? != last {
        return Err("control: the accepted values did not apply".to_owned());
    }
    Ok(())
}

/// 未登録の間は、再適用・欠番の記録・番号の比較を拒み、何も変えない。
pub(super) fn missing_id_is_refused<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        expect_registered(store, None, "fresh").await?;
        let (records, principal) = prepared(store).await?;
        let values = values(store, &records).await?;
        expect_values_refused(store, &values, LedgerApplyError::UnregisteredLedger).await?;
        if advance(store, values.tip).await? != LedgerSeqMatch::UnregisteredLedger {
            return Err("confirm: not refused for the ledger id".to_owned());
        }
        expect_nothing_written(store, &principal, "unregistered").await?;
        expect_registered(store, None, "unregistered").await?;
        if register(store, values.tip.ledger()).await? != LedgerIdRegistration::Registered {
            return Err("register: refused".to_owned());
        }
        expect_applies(store, &records, &principal).await?;
        if advance(store, values.tip).await? != LedgerSeqMatch::Matched {
            return Err("control: the number was not confirmed".to_owned());
        }
        Ok(())
    })
}

/// 別の台帳の値は拒み、状態・番号・登録した ID を変えない。適用済みの番号が追い付いた後も確かめない。
pub(super) fn other_ledger_is_refused<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        expect_registered(store, None, "fresh").await?;
        let (records, principal) = prepared(store).await?;
        let ours = head(store).await?.ledger();
        if register(store, ours).await? != LedgerIdRegistration::Registered {
            return Err("register: refused".to_owned());
        }
        let mut bytes = ours.to_bytes();
        bytes[0] ^= 0xff;
        let other = Retagged {
            inner: store,
            id: LedgerId::new(bytes),
        };
        let theirs = values(&other, &records).await?;
        expect_values_refused(store, &theirs, LedgerApplyError::DifferentLedger).await?;
        if advance(store, theirs.tip).await? != LedgerSeqMatch::DifferentLedger {
            return Err("confirm: not refused for the ledger id".to_owned());
        }
        expect_nothing_written(store, &principal, "other ledger").await?;
        expect_registered(store, Some(ours), "other ledger").await?;
        expect_applies(store, &records, &principal).await?;
        // 適用済みの番号が台帳の番号と等しくても、別の台帳の値では確かめない。
        if advance(store, theirs.tip).await? != LedgerSeqMatch::DifferentLedger
            || confirmed(store).await?.is_some()
        {
            return Err("confirm: another ledger confirmed the number".to_owned());
        }
        let ours_tip = head(store).await?.tip().ok_or("the ledger is empty")?;
        if advance(store, ours_tip).await? != LedgerSeqMatch::Matched {
            return Err("control: the number was not confirmed".to_owned());
        }
        Ok(())
    })
}

/// 登録は 1 回だけ。同じ値は何度でも成功し、違う値は書き換えない。
pub(super) fn id_is_written_once<S: LedgerApplicationStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (first, second) = (LedgerId::new([0x11; 16]), LedgerId::new([0x22; 16]));
        expect_registered(store, None, "fresh").await?;
        for ctx in ["first", "again"] {
            if register(store, first).await? != LedgerIdRegistration::Registered {
                return Err(format!("{ctx}: the same id was refused"));
            }
            expect_registered(store, Some(first), ctx).await?;
        }
        if register(store, second).await? != LedgerIdRegistration::DifferentLedger {
            return Err("another id was not refused".to_owned());
        }
        expect_registered(store, Some(first), "after another id").await
    })
}

type Registration<'a> =
    Pin<Box<dyn Future<Output = Result<LedgerIdRegistration, String>> + Send + 'a>>;

/// 違う値を同時に登録すると、成功は 1 つだけで、残るのはその値。実際の DB では重なりが確率的で、
/// 合格は重なりの証明にならない。
pub(super) fn concurrent_registration<S: LedgerApplicationStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        expect_registered(store, None, "fresh").await?;
        let ids = [LedgerId::new([0x33; 16]), LedgerId::new([0x44; 16])];
        let attempts = ids.map(|id| -> Registration<'_> { Box::pin(register(store, id)) });
        let results = join_all(attempts.into()).await;
        let mut winners = Vec::new();
        for (id, result) in ids.into_iter().zip(results) {
            if result? == LedgerIdRegistration::Registered {
                winners.push(id);
            }
        }
        let [winner] = winners[..] else {
            return Err("not exactly one registration succeeded".to_owned());
        };
        expect_registered(store, Some(winner), "after the race").await
    })
}

/// 台帳の番号が適用済みの番号より小さければ、一致と扱わず、確かめた番号を変えない。
pub(super) fn behind_is_not_confirmed<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        expect_registered(store, None, "fresh").await?;
        let (records, _) = prepared(store).await?;
        let id = head(store).await?.ledger();
        if register(store, id).await? != LedgerIdRegistration::Registered {
            return Err("register: refused".to_owned());
        }
        let done = drain(store).await?;
        if done != records.last().map(LedgerRecord::seq) {
            return Err("the records were not applied".to_owned());
        }
        let [first, _] = &records;
        let behind = LedgerHead::new(id, Some(first.seq())).tip().ok_or("tip")?;
        let unmatched = LedgerSeqMatch::Unmatched { confirmed: None };
        if advance(store, behind).await? != unmatched || confirmed(store).await?.is_some() {
            return Err("a ledger behind the database was confirmed".to_owned());
        }
        Ok(())
    })
}
