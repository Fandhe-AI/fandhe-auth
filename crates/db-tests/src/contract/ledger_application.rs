//! 領域「台帳の再適用」の契約テストの本体（TASK-616 7/8。AUDB-68・ORST-4・ORST-13）。
//!
//! - 台帳と業務の DB の組を 1 つの型で受ける。番号はすべて台帳への追記で取る。
//! - 再適用・欠番の記録・番号の確かめの前に、台帳の ID を `register_ledger_id` で登録する（運用担当の役。#8234）。
//!   ID の照合そのものは [`crate::contract::ledger_identity`] の表が見る。
//! - 適用済みより後の残り全部を 1 つの並びで渡すので、前のケースの未適用の記録が混ざっても成り立つ。
//! - 前提はケースの間にほかの書き手が追記・再適用をしないこと。欠番は許す。
//! - 不合格の理由は件数・番号・固定の文言だけで、ID を出さない（SECR-23）。
//!
//! 合格は AUDB-68 の確定にならない（ACPT-7）。ID・名前は仮称で人の確認待ち。

mod ahead;
pub(super) mod confirm;
pub(super) mod mark;
mod repeat;
pub(super) mod rows;
pub(super) mod settle;

use super::tombstone_ledger::{
    LARGE_PAGE, all_changes, append, entry, principal_actor, read_rest, same, tag,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerApplicationStore, LedgerApplyError, LedgerChange,
    LedgerEntryKind, LedgerReapplyBatch, LedgerReapplyReport, LedgerRecord, LedgerSeq,
    LedgerTarget, NewLedgerEntry, PrincipalId, SigningKeyId, StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use std::collections::BTreeMap;

/// `Retryable` をやり直す回数の上限（試験の値）。
const RETRIES: usize = 20;
/// 長い ID の長さ（試験の値）。
const LONG: usize = 8_000;

/// 台帳の再適用の契約のケース表。
pub fn cases<S: TombstoneLedger + LedgerApplicationStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-68/accepted-ids-reapply",
            run: accepted_ids_reapply::<S>,
        },
        Case {
            id: "ORST-4/connection-in-one-list",
            run: connection_in_one_list::<S>,
        },
        Case {
            id: "AUDB-70/mark-advances",
            run: mark::advances::<S>,
        },
        Case {
            id: "AUDB-70/mark-waits-for-unapplied",
            run: mark::waits_for_unapplied::<S>,
        },
        Case {
            id: "AUDB-70/mark-refuses-others",
            run: mark::refuses_others::<S>,
        },
        Case {
            id: "AUDB-70/mark-repeat-keeps-number",
            run: mark::repeat_keeps_number::<S>,
        },
        Case {
            id: "AUDB-70/reapply-takes-marks",
            run: mark::reapply_takes_marks::<S>,
        },
        Case {
            id: "AUDB-70/reapply-marks-changes-nothing",
            run: mark::reapply_changes_nothing::<S>,
        },
        Case {
            id: "AUDB-70/confirm-when-equal",
            run: confirm::when_equal::<S>,
        },
        Case {
            id: "AUDB-70/confirm-refuses-difference",
            run: confirm::refuses_difference::<S>,
        },
        Case {
            id: "AUDB-70/apply-keeps-confirmed",
            run: confirm::apply_keeps_confirmed::<S>,
        },
        Case {
            id: "AUDB-68/ledger-ahead-resolves",
            run: ahead::ledger_ahead_resolves::<S>,
        },
        Case {
            id: "AUDB-68/reapply-twice-changes-nothing",
            run: repeat::twice::<S>,
        },
        Case {
            id: "AUDB-68/concurrent-reapply-once",
            run: repeat::concurrent_once::<S>,
        },
        Case {
            id: "AUDB-70/gaps-settled-after-confirmation",
            run: settle::gaps_after_confirmation::<S>,
        },
        Case {
            id: "AUDB-70/gaps-never-cross-unapplied",
            run: settle::gaps_never_cross::<S>,
        },
        Case {
            id: "AUDB-70/gap-refuses-late-record",
            run: settle::gap_refuses_late_record::<S>,
        },
        Case {
            id: "AUDB-70/settle-races-reapply",
            run: settle::races_reapply::<S>,
        },
        Case {
            id: "AUDB-70/settle-races-mark",
            run: settle::races_mark::<S>,
        },
        Case {
            id: "AUDB-70/settling-keeps-confirmed",
            run: settle::keeps_confirmed::<S>,
        },
        // 番号が止まった状態で終わるので、表の最後に置く。
        Case {
            id: "ORST-13/automatic-actor-not-applied",
            run: automatic_actor_not_applied::<S>,
        },
    ]
}

pub(super) async fn applied<S: LedgerApplicationStore>(
    store: &S,
) -> Result<Option<LedgerSeq>, String> {
    for _ in 0..RETRIES {
        match store.applied_ledger_seq().await {
            Ok(seq) => return Ok(seq),
            Err(StoreError::Retryable) => crate::contract::yield_once().await,
            Err(_) => return Err("applied seq: read failed".to_owned()),
        }
    }
    Err("applied seq: read retries exhausted".to_owned())
}

/// 台帳の `after` より後の残り全部を読んだ並び。
async fn rest_batch<S: TombstoneLedger>(
    store: &S,
    after: Option<LedgerSeq>,
    ctx: &str,
) -> Result<LedgerReapplyBatch, String> {
    LedgerReapplyBatch::rest_from_ledger(store, after, LARGE_PAGE)
        .await
        .map_err(|_| format!("{ctx}: the ledger read was not confirmed"))
}

/// `after` と記録の並びで再適用する。`Retryable` だけ上限つきでやり直し、間で順番を譲る。
pub(super) async fn reapply<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    after: Option<LedgerSeq>,
    records: &[LedgerRecord],
    ctx: &str,
) -> Result<LedgerReapplyReport, String> {
    let id = rows::prepare_ledger_id(store, store).await?;
    let batch = rows::batch_of(id, after, records)
        .await
        .ok_or_else(|| format!("{ctx}: records are not after the read position"))?;
    reapply_batch(store, &batch, ctx).await
}

/// 作った並びで再適用する（やり直しは [`reapply`] と同じ）。台帳の ID は先に登録する。
pub(super) async fn reapply_batch<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    batch: &LedgerReapplyBatch,
    ctx: &str,
) -> Result<LedgerReapplyReport, String> {
    rows::prepare_ledger_id(store, store).await?;
    for _ in 0..RETRIES {
        match store.reapply_ledger_records(batch).await {
            Ok(report) => return Ok(report),
            Err(LedgerApplyError::Store(StoreError::Retryable)) => {
                crate::contract::yield_once().await
            }
            Err(_) => return Err(format!("{ctx}: reapply failed")),
        }
    }
    Err(format!("{ctx}: reapply retries exhausted"))
}

/// 止まらずに並びの最後まで進み、報告と読み取りの適用済みの番号が一致することを確かめる。
async fn expect_applied<S: LedgerApplicationStore>(
    store: &S,
    report: &LedgerReapplyReport,
    records: &[LedgerRecord],
    ctx: &str,
) -> Result<(), String> {
    if let Some(seq) = report.halted_at_skipped() {
        return Err(format!("{ctx}: halted at seq {}", seq.get()));
    }
    if report.applied_seq() < records.last().map(LedgerRecord::seq) {
        return Err(format!("{ctx}: applied seq is behind the records"));
    }
    if report.applied_seq() != applied(store).await? {
        return Err(format!("{ctx}: applied seq differs from the store"));
    }
    Ok(())
}

/// 並びの中の、人の actor を持つ接続の記録から、接続ごとの最後の状態（`true` は無効）を作る。
fn connection_states(records: &[LedgerRecord]) -> BTreeMap<&str, bool> {
    records
        .iter()
        .filter(|r| r.kind().accepts_actor(r.actor()))
        .filter_map(|r| match r.target() {
            LedgerTarget::Connection(id) => {
                Some((id.as_str(), r.kind() == LedgerEntryKind::ConnectionDisable))
            }
            _ => None,
        })
        .collect()
}

/// ORST-4: `records` の接続が 2 つの一覧を合わせてちょうど 1 回現れ、側は `history` の後の状態に合う。
pub(super) fn expect_lists(
    report: &LedgerReapplyReport,
    records: &[LedgerRecord],
    history: &[LedgerRecord],
    ctx: &str,
) -> Result<(), String> {
    let states = connection_states(history);
    let members = connection_states(records);
    let count = |list: &[ConnectionId], id: &str| list.iter().filter(|c| c.as_str() == id).count();
    let (mut missing, mut wrong) = (0, 0);
    for id in members.keys() {
        let off = count(report.connections_to_disable(), id);
        let on = count(report.connections_to_reenable(), id);
        if off + on != 1 {
            missing += 1;
        } else if states.get(id) != Some(&(off == 1)) {
            wrong += 1;
        }
    }
    let listed = report.connections_to_disable().len() + report.connections_to_reenable().len();
    if missing != 0 || wrong != 0 || listed != members.len() {
        return Err(format!(
            "{ctx}: batch {}, listed {listed}, not exactly once {missing}, wrong list {wrong}",
            members.len()
        ));
    }
    Ok(())
}

/// DB の圧縮で縮みにくい、決まった長い文字列。
fn long_text(seed: u64) -> String {
    let mut state = seed;
    (0..LONG)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let letter = u8::try_from((state >> 33) % 26).unwrap_or(0);
            char::from(b'a' + letter)
        })
        .collect()
}

fn connection(id: String) -> Result<ConnectionId, String> {
    ConnectionId::new(id).map_err(|_| "connection id".to_owned())
}

/// 短い普通の ID の対照（必ず追記できる）。
fn plain_changes(tag: &str) -> Result<Vec<LedgerChange>, String> {
    let bytes = format!("{tag}-plain").into_bytes();
    Ok(vec![
        LedgerChange::principal_suspension(PrincipalId::new(bytes.clone()).ok_or("principal id")?),
        LedgerChange::credential_removal(CredentialId::new(bytes).ok_or("credential id")?),
        LedgerChange::signing_key_retirement(
            SigningKeyId::new(format!("{tag}-plain")).ok_or("key id")?,
        ),
        LedgerChange::connection_disable(connection(format!("{tag}-plain"))?),
    ])
}

/// NUL を含む ID・長い ID・UTF-8 でない ID。接続には末尾だけが違う長い 2 件を含める。
fn unusual_changes(tag: &str) -> Result<Vec<LedgerChange>, String> {
    let nul = format!("{tag}\0nul");
    let long = format!("{tag}-{}", long_text(1));
    let mut not_utf8 = tag.as_bytes().to_vec();
    not_utf8.extend([0xff, 0xfe, 0x00]);
    let mut changes = Vec::new();
    for bytes in [
        nul.clone().into_bytes(),
        long.clone().into_bytes(),
        not_utf8,
    ] {
        changes.push(LedgerChange::principal_suspension(
            PrincipalId::new(bytes.clone()).ok_or("principal id")?,
        ));
        changes.push(LedgerChange::credential_removal(
            CredentialId::new(bytes).ok_or("credential id")?,
        ));
    }
    for kid in [nul.clone(), long.clone()] {
        changes.push(LedgerChange::signing_key_retirement(
            SigningKeyId::new(kid).ok_or("key id")?,
        ));
    }
    changes.push(LedgerChange::connection_disable(connection(nul)?));
    changes.push(LedgerChange::connection_disable(connection(format!(
        "{long}a"
    ))?));
    changes.push(LedgerChange::connection_reenable(connection(format!(
        "{long}b"
    ))?));
    Ok(changes)
}

/// AUDB-68: 台帳が受けた ID は、長さや NUL を理由に再適用で失敗しない。
///
/// 通常でない ID を追記の前に拒む実装は許し（人の確認待ち）、台帳から読めた全部を再適用する。
fn accepted_ids_reapply<S: TombstoneLedger + LedgerApplicationStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let after = applied(store).await?;
        let tag = tag("ids", after);
        let actor = principal_actor()?;
        let mut at_ms = 0;
        let mut accepted: Vec<(LedgerSeq, NewLedgerEntry)> = Vec::new();
        for change in plain_changes(&tag)? {
            at_ms += 1;
            let new = entry(change, actor.clone(), at_ms)?;
            accepted.push((append(store, &new).await?, new));
        }
        for change in unusual_changes(&tag)? {
            at_ms += 1;
            let new = entry(change, actor.clone(), at_ms)?;
            if let Ok(seq) = append(store, &new).await {
                accepted.push((seq, new));
            }
        }
        let records = read_rest(store, after).await?;
        let lost = accepted
            .iter()
            .filter(|(seq, new)| !records.iter().any(|r| same(r, *seq, new)))
            .count();
        if lost != 0 {
            return Err(format!("accepted entries not read back = {lost}"));
        }
        let report = reapply(store, after, &records, "ids").await?;
        expect_applied(store, &report, &records, "ids").await?;
        expect_lists(&report, &records, &records, "ids")
    })
}

/// 接続の記録と、接続でない記録 1 件を追記する。
async fn append_all<S: TombstoneLedger>(
    store: &S,
    changes: Vec<LedgerChange>,
) -> Result<(), String> {
    let actor = principal_actor()?;
    for (change, at_ms) in changes.into_iter().zip(1_i64..) {
        append(store, &entry(change, actor.clone(), at_ms)?).await?;
    }
    Ok(())
}

/// ORST-4: 並びにある接続は、適用済みの記録のものも含め、2 つの一覧のどちらか一方に必ず入る。
fn connection_in_one_list<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let after = applied(store).await?;
        let tag = tag("lists", after);
        let c = |n: u8| connection(format!("{tag}-c{n}"));
        let other = |n: u8| {
            PrincipalId::new(format!("{tag}-p{n}").into_bytes())
                .map(LedgerChange::contact_change)
                .ok_or_else(|| "principal id".to_owned())
        };
        let first_half = vec![
            LedgerChange::connection_disable(c(1)?),
            other(1)?,
            LedgerChange::connection_disable(c(2)?),
            LedgerChange::connection_reenable(c(3)?),
            LedgerChange::connection_reenable(c(4)?),
        ];
        append_all(store, first_half).await?;
        let first = read_rest(store, after).await?;
        let second_half = vec![
            LedgerChange::connection_reenable(c(2)?),
            other(2)?,
            LedgerChange::connection_disable(c(4)?),
        ];
        append_all(store, second_half).await?;
        let all = read_rest(store, after).await?;

        // (渡す並び, 呼んだ後の状態を決める記録, 文脈)。最後は古い並びでも今の状態を返すこと。
        let calls = [
            (&first, &first, "first half"),
            (&all, &all, "all"),
            (&all, &all, "all again"),
            (&first, &all, "first half again"),
        ];
        let mut reached = after;
        for (records, history, ctx) in calls {
            let report = reapply(store, after, records, ctx).await?;
            expect_applied(store, &report, records, ctx).await?;
            if report.applied_seq() < reached {
                return Err(format!("{ctx}: applied seq went back"));
            }
            reached = report.applied_seq();
            expect_lists(&report, records, history, ctx)?;
        }
        Ok(())
    })
}

/// ORST-13 の再適用の側: 人の actor でない記録は適用せず、後ろに記録があっても番号がその手前で止まる。
///
/// ID 型がある全種類の変更で確かめる。
/// 契約を通らずに足された行の代わりに、読んだ記録の actor だけを差し替える（台帳の行は変えない）。
fn automatic_actor_not_applied<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let actors = [
            (None, "no actor"),
            (Some(LedgerActor::AutomaticMark), "automatic mark"),
            (Some(LedgerActor::AutomaticRecord), "automatic record"),
        ];
        let human = principal_actor()?;
        let kinds = all_changes("kinds")?.len();
        let mut n = 0;
        for (actor, actor_name) in actors {
            for kind_at in 0..kinds {
                n += 1;
                let after = applied(store).await?;
                let tag = format!("{}-{n}", tag("automatic", after));
                let id = connection(format!("{tag}-off"))?;
                let mut change = all_changes(&tag)?
                    .into_iter()
                    .nth(kind_at)
                    .ok_or("change")?;
                let reenables = change.kind() == LedgerEntryKind::ConnectionReenable;
                if reenables {
                    change = LedgerChange::connection_reenable(id.clone());
                }
                // 飛ばす無効化の接続は、この記録だけに現れる ID にする。
                let disables = change.kind() == LedgerEntryKind::ConnectionDisable;
                let skipped_id = connection(format!("{tag}-skipped"))?;
                if disables {
                    change = LedgerChange::connection_disable(skipped_id.clone());
                }
                let ctx = format!("{actor_name}, {:?}", change.kind());

                let disable = LedgerChange::connection_disable(id.clone());
                let disabled_at = append(store, &entry(disable, human.clone(), 1)?).await?;
                let target = entry(change.clone(), human.clone(), 2)?;
                let target_at = append(store, &target).await?;
                let follower = PrincipalId::new(format!("{tag}-next").into_bytes())
                    .map(LedgerChange::contact_change)
                    .ok_or("principal id")?;
                append(store, &entry(follower, human.clone(), 3)?).await?;

                let mut records = read_rest(store, after).await?;
                let record = records
                    .iter_mut()
                    .find(|r| r.seq() == target_at)
                    .ok_or_else(|| format!("{ctx}: the appended record was not read"))?;
                *record = LedgerRecord::new(
                    record.ledger(),
                    target_at,
                    change,
                    actor.clone(),
                    record.at_ms(),
                    record.writer(),
                );
                let report = reapply(store, after, &records, &ctx).await?;
                let skipped = report
                    .skipped_without_actor()
                    .iter()
                    .filter(|s| **s == target_at)
                    .count();
                if skipped != 1 || report.halted_at_skipped() != Some(target_at) {
                    return Err(format!(
                        "{ctx}: the record was not skipped and halted at its seq"
                    ));
                }
                let reached = report.applied_seq();
                if reached < Some(disabled_at)
                    || reached >= Some(target_at)
                    || reached != applied(store).await?
                {
                    return Err(format!("{ctx}: applied seq is not just before the record"));
                }
                let off = report.connections_to_disable();
                let on = report.connections_to_reenable();
                if reenables && (off.iter().filter(|c| **c == id).count() != 1 || on.contains(&id))
                {
                    return Err(format!("{ctx}: the connection is not only disabled"));
                }
                if disables && (off.contains(&skipped_id) || on.contains(&skipped_id)) {
                    return Err(format!("{ctx}: the skipped connection is listed"));
                }
            }
        }
        Ok(())
    })
}
