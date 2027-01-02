//! 台帳の印の適用のケース（`AUDB-70`。ケース表は親の module）。
//!
//! - どのケースも、残りを再適用して番号を台帳の末尾にそろえてから始める。
//! - 印の操作は欠番を越えないので、印の番号が直後の番号でなければ番号は変わらないことを期待する。
//! - 番号と接続の一覧だけで確かめる（本人・資格情報の状態は [`crate::contract::ledger_effects`] が見る）。

use super::settle::as_store;
use super::{
    RETRIES, applied, connection, expect_applied, expect_lists, reapply, reapply_batch, rest_batch,
};
use crate::contract::tombstone_ledger::{append, entry, principal_actor, read_rest, tag};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerApplicationStore, LedgerChange, LedgerRecord, LedgerSeq,
    LedgerWriterId, StoreError, TombstoneLedger,
};

pub(crate) async fn drain<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> Result<Option<LedgerSeq>, String> {
    let batch = rest_batch(store, applied(store).await?, "drain").await?;
    let report = reapply_batch(store, &batch, "drain").await?;
    expect_applied(store, &report, batch.records(), "drain").await?;
    applied(store).await
}

/// 追記して、台帳から読み戻した記録を返す。自動の印でない変更は本人の actor で追記する。
pub(crate) async fn appended<S: TombstoneLedger, const N: usize>(
    store: &S,
    after: Option<LedgerSeq>,
    changes: [LedgerChange; N],
) -> Result<[LedgerRecord; N], String> {
    let person = principal_actor()?;
    for (change, at_ms) in changes.into_iter().zip(1_i64..) {
        let actor = if change == LedgerChange::automatic_mark() {
            LedgerActor::AutomaticMark
        } else {
            person.clone()
        };
        append(store, &entry(change, actor, at_ms)?).await?;
    }
    <[LedgerRecord; N]>::try_from(read_rest(store, after).await?)
        .map_err(|_| "the appended records were not read back".to_owned())
}

/// 同じ番号と変更で、actor と書き手の ID を差し替えた記録。
pub(super) fn altered(
    record: &LedgerRecord,
    change: LedgerChange,
    actor: Option<LedgerActor>,
    writer: Option<LedgerWriterId>,
) -> LedgerRecord {
    LedgerRecord::new(
        record.ledger(),
        record.seq(),
        change,
        actor,
        record.at_ms(),
        writer,
    )
}

pub(in crate::contract) async fn try_mark<S: LedgerApplicationStore>(
    store: &S,
    record: &LedgerRecord,
) -> Result<(), StoreError> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        result = as_store(store.apply_ledger_mark(record).await);
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    result
}

pub(in crate::contract) async fn expect_number<S: LedgerApplicationStore>(
    store: &S,
    want: Option<LedgerSeq>,
    ctx: &str,
) -> Result<(), String> {
    if applied(store).await? == want {
        Ok(())
    } else {
        Err(format!("{ctx}: unexpected applied seq"))
    }
}

/// 印を適用し、直後の番号なら進み、そうでなければ変わらないことを確かめる。戻り値は今の番号。
async fn apply_next<S: LedgerApplicationStore>(
    store: &S,
    current: Option<LedgerSeq>,
    record: &LedgerRecord,
    ctx: &str,
) -> Result<Option<LedgerSeq>, String> {
    try_mark(store, record)
        .await
        .map_err(|_| format!("{ctx}: the mark was refused"))?;
    let next = current.map_or(0, LedgerSeq::get).checked_add(1);
    let want = if next == Some(record.seq().get()) {
        Some(record.seq())
    } else {
        current
    };
    expect_number(store, want, ctx).await?;
    Ok(want)
}

/// AUDB-70: 続いた印で番号が進む。
pub(super) fn advances<S: TombstoneLedger + LedgerApplicationStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let changes = [
            LedgerChange::automatic_mark(),
            LedgerChange::automatic_mark(),
        ];
        let [first, second] = appended(store, base, changes).await?;
        let reached = apply_next(store, base, &first, "first mark").await?;
        apply_next(store, reached, &second, "second mark").await?;
        if drain(store).await? != Some(second.seq()) {
            return Err("the marks were not reached by reapplying".to_owned());
        }
        Ok(())
    })
}

/// AUDB-70: 印は未適用の記録を越えない。手前だけを適用すると次の未適用の手前で止まり、
/// 残りを適用すると末尾まで進む。
pub(super) fn waits_for_unapplied<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let name = tag("mark-waits", base);
        let credential = CredentialId::new(name.clone().into_bytes()).ok_or("credential id")?;
        let changes = [
            LedgerChange::credential_removal(credential),
            LedgerChange::automatic_mark(),
            LedgerChange::connection_disable(connection(name)?),
            LedgerChange::automatic_mark(),
        ];
        let [revocation, first, disable, last] = appended(store, base, changes).await?;
        for mark in [&first, &last] {
            try_mark(store, mark)
                .await
                .map_err(|_| "the mark was refused".to_owned())?;
            expect_number(store, base, "mark after an unapplied record").await?;
        }
        let report = reapply(store, base, std::slice::from_ref(&revocation), "waits").await?;
        let follows = revocation.seq().get().checked_add(1) == Some(first.seq().get());
        let want = Some(if follows {
            first.seq()
        } else {
            revocation.seq()
        });
        if report.applied_seq() != want {
            return Err("reapplying did not stop before the next unapplied record".to_owned());
        }
        expect_number(store, want, "after the first record").await?;

        let rest = read_rest(store, want).await?;
        let report = reapply(store, want, &rest, "waits rest").await?;
        expect_applied(store, &report, &rest, "waits rest").await?;
        if report.applied_seq() != Some(last.seq()) || !rest.contains(&disable) {
            return Err("reapplying the rest did not reach the last mark".to_owned());
        }
        expect_lists(&report, &rest, &rest, "waits rest")
    })
}

/// AUDB-70: 印でない記録と、actor が人・なしの印は拒み、番号を記録しない。
pub(super) fn refuses_others<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let id = connection(tag("mark-refuses", base))?;
        let changes = [
            LedgerChange::automatic_mark(),
            LedgerChange::connection_disable(id),
        ];
        let records = appended(store, base, changes).await?;
        let [mark, other] = &records;
        let as_mark = |actor| altered(mark, LedgerChange::automatic_mark(), actor, mark.writer());
        let id = connection(tag("mark-refuses", base))?;
        let automatic = altered(
            other,
            LedgerChange::connection_disable(id),
            Some(LedgerActor::AutomaticMark),
            other.writer(),
        );
        for (record, ctx) in [
            (as_mark(Some(principal_actor()?)), "mark by a person"),
            (as_mark(None), "mark without an actor"),
            (
                as_mark(Some(LedgerActor::AutomaticRecord)),
                "mark by the automatic record",
            ),
            (other.clone(), "a state change by a person"),
            (automatic, "a state change by the automatic mark"),
        ] {
            if try_mark(store, &record).await.is_ok() {
                return Err(format!("{ctx}: accepted"));
            }
            expect_number(store, base, ctx).await?;
        }
        // 拒んだ番号が記録されていれば、正しい印の適用で番号が先まで進む。
        apply_next(store, base, mark, "the real mark").await?;
        let after = applied(store).await?;
        let rest = read_rest(store, after).await?;
        let report = reapply(store, after, &rest, "refused").await?;
        expect_applied(store, &report, &rest, "refused").await?;
        expect_lists(&report, &rest, &rest, "refused")
    })
}

/// AUDB-70: 同じ印の 2 回目と古い印で番号は変わらず、書き手の違う記録は拒む。
pub(super) fn repeat_keeps_number<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let changes = [
            LedgerChange::automatic_mark(),
            LedgerChange::automatic_mark(),
        ];
        let [first, second] = appended(store, base, changes).await?;
        let reached = apply_next(store, base, &first, "first mark").await?;
        let reached = apply_next(store, reached, &second, "second mark").await?;
        for (record, ctx) in [(&second, "same mark again"), (&first, "older mark again")] {
            try_mark(store, record)
                .await
                .map_err(|_| format!("{ctx}: refused"))?;
            expect_number(store, reached, ctx).await?;
        }
        // 追記の書き手（0x61）と違う ID。
        let other_writer = altered(
            &first,
            LedgerChange::automatic_mark(),
            first.actor().cloned(),
            Some(LedgerWriterId::new([0x62; 16])),
        );
        if try_mark(store, &other_writer).await.is_ok() {
            return Err("a different writer for a recorded seq was accepted".to_owned());
        }
        expect_number(store, reached, "different writer").await
    })
}

/// AUDB-70: 印と失効が混ざる並びを再適用できる。actor の違う印は済みにせず、番号が手前で止まる。
pub(super) fn reapply_takes_marks<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let name = tag("mark-reapply", base);
        let credential = CredentialId::new(name.clone().into_bytes()).ok_or("credential id")?;
        let changes = [
            LedgerChange::credential_removal(credential),
            LedgerChange::automatic_mark(),
            LedgerChange::connection_disable(connection(name)?),
            LedgerChange::automatic_mark(),
        ];
        let records = appended(store, base, changes).await?;
        let [revocation, mark, _, last] = &records;

        for actor in [principal_actor()?, LedgerActor::AutomaticRecord] {
            let mut broken = records.to_vec();
            for record in broken.iter_mut().filter(|r| r.seq() == mark.seq()) {
                *record = altered(
                    mark,
                    LedgerChange::automatic_mark(),
                    Some(actor.clone()),
                    mark.writer(),
                );
            }
            let report = reapply(store, base, &broken, "invalid mark").await?;
            if report.halted_at_skipped() != Some(mark.seq())
                || report.applied_seq() != Some(revocation.seq())
            {
                return Err("an invalid mark was counted as applied".to_owned());
            }
        }

        let report = reapply(store, base, &records, "marks").await?;
        expect_applied(store, &report, &records, "marks").await?;
        if !report.skipped_without_actor().is_empty() || report.applied_seq() != Some(last.seq()) {
            return Err("the marks were not counted as applied".to_owned());
        }
        expect_lists(&report, &records, &records, "marks")
    })
}

/// AUDB-70: 印の適用と再適用は接続の状態を変えず、繰り返しでも古い並びでも適用済みの番号を戻さない。
///
/// 接続の状態は、無効化と再有効化の並びを渡し直して、返る一覧で読む。
pub(super) fn reapply_changes_nothing<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let name = tag("mark-still", base);
        let changes = [
            LedgerChange::connection_disable(connection(format!("{name}-off"))?),
            LedgerChange::connection_reenable(connection(format!("{name}-on"))?),
        ];
        let seed = appended(store, base, changes).await?;
        let report = reapply(store, base, &seed, "seed").await?;
        expect_applied(store, &report, &seed, "seed").await?;
        expect_lists(&report, &seed, &seed, "seed")?;

        let after = applied(store).await?;
        let changes = [
            LedgerChange::automatic_mark(),
            LedgerChange::automatic_mark(),
            LedgerChange::automatic_mark(),
        ];
        let marks = appended(store, after, changes).await?;
        let [first, _, _] = &marks;
        let older = std::slice::from_ref(first);
        let history: Vec<LedgerRecord> = seed.iter().chain(&marks).cloned().collect();

        let calls = [
            (after, older, "one mark"),
            (after, &marks[..], "marks"),
            (after, &marks[..], "marks again"),
            (after, older, "older mark"),
            (base, &history[..], "from the base"),
        ];
        // 未適用の印の初回の適用（再適用より前に行う）。
        try_mark(store, first)
            .await
            .map_err(|_| "unapplied mark: refused".to_owned())?;
        let mut reached = applied(store).await?;
        let mut went_back = usize::from(reached < after);
        let state = reapply(store, base, &seed, "after the first apply").await?;
        expect_applied(store, &state, &seed, "after the first apply").await?;
        expect_lists(&state, &seed, &seed, "after the first apply")?;
        went_back += usize::from(state.applied_seq() < reached);
        reached = state.applied_seq();

        for (from, records, ctx) in calls {
            let report = reapply(store, from, records, ctx).await?;
            expect_applied(store, &report, records, ctx).await?;
            if !report.skipped_without_actor().is_empty() {
                return Err(format!("{ctx}: a mark was skipped"));
            }
            went_back += usize::from(report.applied_seq() < reached);
            reached = report.applied_seq();
            expect_lists(&report, records, records, ctx)?;

            let state = reapply(store, base, &seed, ctx).await?;
            expect_applied(store, &state, &seed, ctx).await?;
            went_back += usize::from(state.applied_seq() < reached);
            reached = state.applied_seq();
            expect_lists(&state, &seed, &seed, ctx)?;
        }
        try_mark(store, first)
            .await
            .map_err(|_| "applied mark again: refused".to_owned())?;
        expect_number(store, reached, "applied mark again").await?;
        let state = reapply(store, base, &seed, "after the mark again").await?;
        expect_applied(store, &state, &seed, "after the mark again").await?;
        expect_lists(&state, &seed, &seed, "after the mark again")?;
        went_back += usize::from(state.applied_seq() < reached);
        if went_back != 0 {
            return Err(format!("applied seq went back {went_back} times"));
        }
        Ok(())
    })
}
