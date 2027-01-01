//! 状態を見るケースの本体（表は親の module）。どのケースも残りを再適用してから始める。

use super::combos::{principal_sequences, same_target_pairs};
use super::model::{Times, expect, expect_same, expect_shown, seed};
use super::{LedgerEffectReadBack, LedgerEffectSeed};
use crate::contract::join_all;
use crate::contract::ledger_application::mark::drain;
use crate::contract::ledger_application::{applied, expect_lists, reapply};
use crate::contract::tombstone_ledger::{
    all_changes, append, entry, principal_actor, read_rest, tag,
};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerApplicationStore, LedgerChange, LedgerEntryKind,
    LedgerReapplyReport, LedgerRecord, LedgerSeq, LedgerTarget, PrincipalId, SigningKeyId,
    TombstoneLedger,
};

/// 記録の時刻の起点。番号と一致せず、秒の区切りにもならない値（番号を書く形・丸める形を分ける）。
const BASE_AT_MS: i64 = 1_700_000_000_123;

/// 変更を本人の actor で追記し、`after` より後の記録を読み戻す。時刻は 1 件ごとに変える。
async fn appended<S: TombstoneLedger>(
    store: &S,
    after: Option<LedgerSeq>,
    changes: &[LedgerChange],
) -> Result<Vec<LedgerRecord>, String> {
    appended_by(store, after, changes, 1).await
}

/// `step` は番号が 1 進むごとの時刻の差。負なら、後の記録ほど時刻が小さい（書き手の時計のずれ）。
/// 先頭の記録も起点からずらす（先頭だけ時刻が小さくならない抜けを作らない）。
async fn appended_by<S: TombstoneLedger>(
    store: &S,
    after: Option<LedgerSeq>,
    changes: &[LedgerChange],
    step: i64,
) -> Result<Vec<LedgerRecord>, String> {
    let person = principal_actor()?;
    for (change, n) in changes.iter().zip(1_i64..) {
        let at_ms = BASE_AT_MS + n * step;
        let actor = if *change == LedgerChange::automatic_mark() {
            LedgerActor::AutomaticMark
        } else {
            person.clone()
        };
        append(store, &entry(change.clone(), actor, at_ms)?).await?;
    }
    let records = read_rest(store, after).await?;
    if records.len() != changes.len() {
        return Err("the appended records were not read back".to_owned());
    }
    Ok(records)
}

fn principal(tag: &str, name: &str) -> Result<PrincipalId, String> {
    PrincipalId::new(format!("{tag}-{name}").into_bytes()).ok_or_else(|| "principal id".to_owned())
}

fn expect_no_skip(report: &LedgerReapplyReport, ctx: &str) -> Result<(), String> {
    if report.halted_at_skipped().is_some() || !report.skipped_without_actor().is_empty() {
        return Err(format!("{ctx}: a record was skipped"));
    }
    Ok(())
}

/// AUDB-68: 対象の ID の型がある種類と印を 1 件ずつ適用し、種類ごとに状態を見る。
pub(super) fn applies_each_kind<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let tag = tag("fx-kinds", base);
        let mut changes = all_changes(&tag)?;
        changes.push(LedgerChange::automatic_mark());
        let targets = seed(store, &tag, &changes).await?;
        let mut history: Vec<LedgerRecord> = Vec::new();
        for change in changes {
            let after = applied(store).await?;
            let records = appended(store, after, std::slice::from_ref(&change)).await?;
            let ctx = format!("{:?}", change.kind());
            let report = reapply(store, after, &records, &ctx).await?;
            expect_no_skip(&report, &ctx)?;
            history.extend(records.iter().cloned());
            if matches!(change.target(), LedgerTarget::Connection(_)) {
                expect_lists(&report, &records, &history, &ctx)?;
            }
            expect(store, &targets, &history, &ctx).await?;
        }
        Ok(())
    })
}

/// ORST-5: 本人に効く種類の組み合わせを、1 回の並びでも分けた並びでも、参照の計算の状態にする。
pub(super) fn follows_latest_state<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let changes = principal_sequences(&tag("fx-latest", base))?.concat();
        let targets = seed(store, &tag("fx-latest", base), &changes).await?;
        let records = appended(store, base, &changes).await?;
        let report = reapply(store, base, &records, "one batch").await?;
        expect_no_skip(&report, "one batch")?;
        expect(store, &targets, &records, "one batch").await?;

        // 本人ごとの n 件目をまとめて 1 回の並びにし、前の並びで書いた状態に重ねる。
        let base = drain(store).await?;
        let tag = tag("fx-steps", base);
        let sequences = principal_sequences(&tag)?;
        let targets = seed(store, &tag, &sequences.concat()).await?;
        let longest = sequences.iter().map(Vec::len).max().unwrap_or(0);
        let mut history = Vec::new();
        for step in 0..longest {
            let changes: Vec<LedgerChange> = sequences
                .iter()
                .filter_map(|s| s.get(step).cloned())
                .collect();
            let after = applied(store).await?;
            let records = appended(store, after, &changes).await?;
            let ctx = format!("batch {} of {longest}", step + 1);
            let report = reapply(store, after, &records, &ctx).await?;
            expect_no_skip(&report, &ctx)?;
            history.extend(records);
            expect(store, &targets, &history, &ctx).await?;
        }
        Ok(())
    })
}

/// 渡し直しのケースの変更と、古い前半の件数。
///
/// - 同じ credential（削除と復旧での削除の種類ごと）と鍵を前半と後半に置き、時刻の書き直しを前半の渡し直しで見る。
/// - 各種類に対象を 3 つ置き、種類ごとに 1 件や 2 件だけを書く形を落とす。
/// - 同じ本人に効果を重ね、番号の戻り・印の消去・削除の取り消しを落とす（ORST-4・ORST-5）。
fn repeated_changes(tag: &str) -> Result<(Vec<LedgerChange>, usize), String> {
    let p = |name: &str| principal(tag, name);
    let credential =
        |name: &str| CredentialId::new(format!("{tag}-{name}").into_bytes()).ok_or("credential id");
    let key = |name: &str| SigningKeyId::new(format!("{tag}-{name}")).ok_or("key id");
    let mut changes = vec![
        LedgerChange::principal_suspension(p("resumed")?),
        LedgerChange::principal_reactivation(p("stopped")?),
        LedgerChange::principal_deletion(p("deleted")?),
        LedgerChange::credential_removal(credential("c")?),
        LedgerChange::recovery_credential_removal(credential("r")?),
        LedgerChange::signing_key_retirement(key("k")?),
        LedgerChange::principal_api_keys_revocation(p("keys")?),
        LedgerChange::contact_change(p("contact")?),
        LedgerChange::principal_suspension(p("stopped-twice")?),
        LedgerChange::principal_reactivation(p("stopped-twice")?),
        LedgerChange::contact_change(p("contact-then-stop")?),
        LedgerChange::principal_deletion(p("deleted-then-stop")?),
    ];
    let head = changes.len();
    changes.extend([
        LedgerChange::principal_reactivation(p("resumed")?),
        LedgerChange::principal_suspension(p("stopped")?),
        LedgerChange::principal_reactivation(p("deleted")?),
        LedgerChange::credential_removal(credential("c")?),
        LedgerChange::recovery_credential_removal(credential("r")?),
        LedgerChange::signing_key_retirement(key("k")?),
        LedgerChange::principal_suspension(p("stopped-twice")?),
        LedgerChange::principal_suspension(p("contact-then-stop")?),
        LedgerChange::principal_reactivation(p("contact-then-stop")?),
        LedgerChange::principal_suspension(p("deleted-then-stop")?),
        LedgerChange::principal_reactivation(p("deleted-then-stop")?),
        LedgerChange::credential_removal(credential("c2")?),
        LedgerChange::recovery_credential_removal(credential("r2")?),
        LedgerChange::signing_key_retirement(key("k2")?),
        LedgerChange::credential_removal(credential("c3")?),
        LedgerChange::recovery_credential_removal(credential("r3")?),
        LedgerChange::signing_key_retirement(key("k3")?),
    ]);
    Ok((changes, head))
}

/// AUDB-68 (d): 2 回続けても、古い前半だけを渡し直しても、状態と時刻は変わらない。
pub(super) fn again_keeps_state<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let tag = tag("fx-again", base);
        let (changes, head) = repeated_changes(&tag)?;
        let targets = seed(store, &tag, &changes).await?;
        // 同じ対象の後の記録ほど時刻が小さい並び。
        let all = appended_by(store, base, &changes, -1).await?;
        let older = all.get(..head).ok_or("older half")?;
        let report = reapply(store, base, &all, "first").await?;
        expect_no_skip(&report, "first")?;
        let first = expect(store, &targets, &all, "first").await?;
        for (records, ctx) in [
            (&all[..], "second"),
            (older, "older half"),
            (&all[..], "all again"),
        ] {
            let report = reapply(store, base, records, ctx).await?;
            expect_no_skip(&report, ctx)?;
            expect_same(store, &targets, &first, ctx).await?;
        }
        // 同じ対象の別の記録が後の呼び出しで届いても、最初の時刻は動かない（1 回の並びを畳む実装を見分ける）。
        let again: Vec<LedgerChange> = changes
            .iter()
            .take(head)
            .filter(|c| {
                matches!(
                    c.target(),
                    LedgerTarget::Credential(_) | LedgerTarget::SigningKey(_)
                )
            })
            .cloned()
            .collect();
        let mut after = all.last().map(LedgerRecord::seq);
        for (step, ctx) in [(1, "later call"), (-1_000, "later call, earlier time")] {
            let records = appended_by(store, after, &again, step).await?;
            let report = reapply(store, after, &records, ctx).await?;
            expect_no_skip(&report, ctx)?;
            let last = records.last().map(LedgerRecord::seq);
            // 記録が適用されないままの合格を作らない（AUDB-6）。
            if last.is_none() || report.applied_seq() < last {
                return Err(format!("{ctx}: not applied"));
            }
            expect_same(store, &targets, &first, ctx).await?;
            after = last;
        }
        Ok(())
    })
}

/// AUDB-68 (d): 長さの違う並びを同時に出しても最新の状態になり、後の渡し直しで変わらない。
///
/// 途中の状態は見ない。実際の DB では重なりが確率的で、合格は重なりの確かめにならない。
pub(super) fn concurrent_keeps_state<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let tag = tag("fx-race", base);
        let (changes, head) = repeated_changes(&tag)?;
        let targets = seed(store, &tag, &changes).await?;
        let all = appended(store, base, &changes).await?;
        let older = all.get(..head).ok_or("older half")?;
        // 前半を後ろに置き、古い読みの書き戻しを後に起こす。
        let runs = [&all[..], older, &all[..], older]
            .into_iter()
            .map(|records| {
                Box::pin(reapply(store, base, records, "race"))
                    as std::pin::Pin<Box<dyn Future<Output = _> + Send + '_>>
            })
            .collect();
        for report in join_all(runs).await {
            expect_no_skip(&report?, "race")?;
        }
        let raced = expect(store, &targets, &all, "after the race").await?;
        for (records, ctx) in [(older, "older half after"), (&all[..], "all after")] {
            let report = reapply(store, base, records, ctx).await?;
            expect_no_skip(&report, ctx)?;
            expect_same(store, &targets, &raced, ctx).await?;
        }
        Ok(())
    })
}

/// ORST-5: より新しい再開・停止を適用した後に、古い停止・削除を初めて適用しても、状態も失効の番号も戻らず
/// 削除は勝つ。
///
/// 古い記録を抜いた並びは、呼び出し元の通常の使い方ではない（後から届いた記録を作るための形）。
pub(super) fn older_record_late<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let tag = tag("fx-late", base);
        let (stopped, deleted) = (principal(&tag, "stopped")?, principal(&tag, "deleted")?);
        let restopped = principal(&tag, "restopped")?;
        let changes = [
            LedgerChange::principal_suspension(stopped.clone()),
            LedgerChange::principal_reactivation(stopped),
            LedgerChange::principal_deletion(deleted.clone()),
            LedgerChange::principal_reactivation(deleted),
            LedgerChange::principal_suspension(restopped.clone()),
            LedgerChange::principal_suspension(restopped),
        ];
        let targets = seed(store, &tag, &changes).await?;
        let all = appended(store, base, &changes).await?;
        let [
            stop,
            resume,
            delete,
            resume_deleted,
            first_stop,
            second_stop,
        ] = &all[..]
        else {
            return Err("the appended records were not read back".to_owned());
        };
        let newer = [resume.clone(), resume_deleted.clone(), second_stop.clone()];
        let report = reapply(store, base, &newer, "newer records").await?;
        expect_no_skip(&report, "newer records")?;
        expect(store, &targets, &newer, "newer records").await?;
        let older = [stop.clone(), delete.clone(), first_stop.clone()];
        let report = reapply(store, base, &older, "older records").await?;
        expect_no_skip(&report, "older records")?;
        expect(store, &targets, &all, "older records").await?;
        Ok(())
    })
}

/// ORST-13・AUDB-68 (e): 飛ばしたと報告した記録は、本人・資格情報・鍵の状態を変えない。
///
/// 続けて台帳の人の記録を適用し、同じ対象の変化が見えることを陽性対照にする。
/// 接続の 2 種類は [`LedgerEffectReadBack`] で対象を読まないので、飛ばした報告と対照の不変だけを見る。
pub(super) fn skipped_keeps_state<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let actors = [
            (None, "no actor"),
            (Some(LedgerActor::AutomaticMark), "automatic mark"),
            (Some(LedgerActor::AutomaticRecord), "automatic record"),
        ];
        let kinds = all_changes("kinds")?.len();
        let mut n = 0;
        for (actor, actor_name) in actors {
            for kind_at in 0..kinds {
                n += 1;
                let base = drain(store).await?;
                let tag = format!("{}-{n}", tag("fx-skip", base));
                let change = all_changes(&tag)?
                    .into_iter()
                    .nth(kind_at)
                    .ok_or("change")?;
                let ctx = format!("{actor_name}, {:?}", change.kind());
                let targets = seed(store, &tag, std::slice::from_ref(&change)).await?;
                let mut history = Vec::new();
                // 再開は、適用されれば見えるように停止した状態から始める。
                if let (LedgerEntryKind::PrincipalReactivation, LedgerTarget::Principal(id)) =
                    (change.kind(), change.target())
                {
                    let stop = [LedgerChange::principal_suspension(id.clone())];
                    let records = appended(store, base, &stop).await?;
                    let report = reapply(store, base, &records, &ctx).await?;
                    expect_no_skip(&report, &ctx)?;
                    history.extend(records);
                }
                let before = expect(store, &targets, &history, &ctx).await?;

                let after = applied(store).await?;
                let records = appended(store, after, std::slice::from_ref(&change)).await?;
                let record = records.first().ok_or("record")?;
                let substituted = LedgerRecord::new(
                    record.ledger(),
                    record.seq(),
                    change.clone(),
                    actor.clone(),
                    record.at_ms(),
                    record.writer(),
                );
                let report = reapply(store, after, &[substituted], &ctx).await?;
                if !report.skipped_without_actor().contains(&record.seq())
                    || report.halted_at_skipped() != Some(record.seq())
                {
                    return Err(format!("{ctx}: the record was not skipped"));
                }
                expect_same(store, &targets, &before, &ctx).await?;
                let report = reapply(store, after, &records, &ctx).await?;
                expect_no_skip(&report, &ctx)?;
                history.extend(records);
                expect(store, &targets, &history, &format!("{ctx}, applied")).await?;
            }
        }
        for (actor, actor_name) in [
            (None, "no actor"),
            (Some(LedgerActor::AutomaticMark), "automatic mark"),
            (Some(LedgerActor::AutomaticRecord), "automatic record"),
        ] {
            for skipped_first in [false, true] {
                n += 1;
                beside_skipped(store, n, actor.clone(), actor_name, skipped_first).await?;
            }
        }
        Ok(())
    })
}

/// 同じ対象の人の記録と飛ばす記録の全部の組を 1 回の並びにし、人の記録の効果が残ることを見る。
///
/// - 飛ばす記録が後ろ: 人の記録はその場で適用される。
/// - 飛ばす記録が手前: 後ろをその場で適用するかは問わない。人の記録だけを渡し直した後に効果があること。
async fn beside_skipped<
    S: TombstoneLedger + LedgerApplicationStore + LedgerEffectSeed + LedgerEffectReadBack,
>(
    store: &S,
    n: usize,
    actor: Option<LedgerActor>,
    actor_name: &str,
    skipped_first: bool,
) -> Result<(), String> {
    let base = drain(store).await?;
    let tag = format!("{}-{n}", tag("fx-skip", base));
    let (people, others): (Vec<LedgerChange>, Vec<LedgerChange>) =
        same_target_pairs(&tag)?.into_iter().unzip();
    let pairs = people.len();
    let order = if skipped_first { "before" } else { "after" };
    let ctx = format!("{actor_name} records {order} person records");
    let changes = if skipped_first {
        [others, people].concat()
    } else {
        [people, others].concat()
    };
    let targets = seed(store, &tag, &changes).await?;
    let records = appended(store, base, &changes).await?;
    let skipped = if skipped_first {
        0..pairs
    } else {
        pairs..pairs * 2
    };
    let batch: Vec<LedgerRecord> = records
        .iter()
        .zip(&changes)
        .enumerate()
        .map(|(at, (r, change))| {
            if skipped.contains(&at) {
                let actor = actor.clone();
                LedgerRecord::new(
                    r.ledger(),
                    r.seq(),
                    change.clone(),
                    actor,
                    r.at_ms(),
                    r.writer(),
                )
            } else {
                r.clone()
            }
        })
        .collect();
    let person: Vec<LedgerRecord> = batch
        .iter()
        .enumerate()
        .filter(|(at, _)| !skipped.contains(at))
        .map(|(_, r)| r.clone())
        .collect();
    let mut report = reapply(store, base, &batch, &ctx).await?;
    let first_skipped = records.get(skipped.start).map(LedgerRecord::seq);
    let all_reported = records.get(skipped).is_some_and(|s| {
        s.iter()
            .all(|r| report.skipped_without_actor().contains(&r.seq()))
    });
    if !all_reported || report.halted_at_skipped() != first_skipped {
        return Err(format!("{ctx}: the record was not skipped"));
    }
    if skipped_first {
        report = reapply(store, base, &person, &ctx).await?;
        if !report.skipped_without_actor().is_empty() {
            return Err(format!("{ctx}: a person record was skipped"));
        }
    }
    expect_shown(store, &targets, &person, &batch, Times::First, &ctx).await?;
    expect_connections(&report, &batch, &ctx)?;
    let report = reapply(store, base, &records, &ctx).await?;
    expect_no_skip(&report, &ctx)?;
    // 飛ばした記録が手前のときは、後の番号の記録が先に適用されている。
    let times = if skipped_first {
        Times::AnyRecord
    } else {
        Times::First
    };
    let applied = format!("{ctx}, applied");
    expect_shown(store, &targets, &records, &records, times, &applied).await?;
    Ok(())
}

/// 接続は読み返しの口が無いので、人の記録の状態が 2 つの一覧に出ることで見る。
fn expect_connections(
    report: &LedgerReapplyReport,
    batch: &[LedgerRecord],
    ctx: &str,
) -> Result<(), String> {
    for person in batch.iter().filter(|r| r.kind().accepts_actor(r.actor())) {
        let LedgerTarget::Connection(id) = person.target() else {
            continue;
        };
        let disabled = person.kind() == LedgerEntryKind::ConnectionDisable;
        if report.connections_to_disable().contains(id) != disabled
            || report.connections_to_reenable().contains(id) == disabled
        {
            let other = batch
                .iter()
                .find(|r| r.seq() != person.seq() && r.target() == person.target());
            let other = other.map_or_else(String::new, |r| format!("{:?}", r.kind()));
            return Err(format!(
                "{ctx}: the connection list does not follow {:?} beside skipped {other}",
                person.kind()
            ));
        }
    }
    Ok(())
}
