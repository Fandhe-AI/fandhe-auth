//! 領域「墓標の台帳の追記・採番・拒否」の契約テストの本体（TASK-616 7/8。AUDB-68・AUDB-70・ORST-3・ORST-13）。
//!
//! - 台帳は消せないので空を仮定せず、最初に読んだ番号を基準にする。前提はケースの間にほかの書き手が追記しないこと。
//! - 欠番を許す（`D-2026-10-30-3`）ので、番号の絶対値を期待に置かない。
//! - `Retryable` は上限つきでやり直す（暫定）。`Unknown` は成功にしない（AUDB-28）。
//! - 不合格の理由は件数・番号・固定の文言だけで、ID を出さない（SECR-23）。
//! - 見ないもの: 追記の失敗の後だけ、または追記と重なる間だけ、誤った最後の番号を返す台帳。コードで確かめる。
//!
//! 合格は AUDB-68 の確定にならない（ACPT-7）。ID・名前は仮称で人の確認待ち。

pub mod distinct;
pub mod race;

use super::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerChange, LedgerEntryError, LedgerHead, LedgerOperatorId,
    LedgerReceipt, LedgerRecord, LedgerSeq, LedgerWriterId, NewLedgerEntry, PrincipalId,
    SigningKeyId, StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use std::collections::BTreeSet;
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;

/// `Retryable` をやり直す回数の上限（試験の値）。
const RETRIES: usize = 20;
/// 同時に出す追記の本数（試験の値）。
const PARALLEL: usize = 64;
/// 読み取りと重ねる追記の本数と、読み取りの回数（試験の値）。
const OVERLAP: usize = 32;
/// 小さいページと大きいページの幅。
const SMALL_PAGE: NonZeroU32 = NonZeroU32::MIN.saturating_add(2);
pub(super) const LARGE_PAGE: NonZeroU32 = NonZeroU32::MIN.saturating_add(999);

/// 墓標の台帳の追記・採番・拒否の契約のケース表。
pub fn cases<S: TombstoneLedger>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-68/append-read-back",
            run: append_read_back::<S>,
        },
        Case {
            id: "AUDB-68/concurrent-append",
            run: concurrent_append::<S>,
        },
        Case {
            id: "AUDB-68/no-late-record",
            run: no_late_record::<S>,
        },
        Case {
            id: "AUDB-68/automatic-actor-refused",
            run: automatic_actor_refused::<S>,
        },
        Case {
            id: "AUDB-70/mark-seq-increases",
            run: mark_seq_increases::<S>,
        },
    ]
}

/// 対象の ID 型がある 10 種類の変更。`tag` で ID を分ける。
pub(super) fn all_changes(tag: &str) -> Result<Vec<LedgerChange>, String> {
    let bytes = |name: &str| format!("{tag}-{name}").into_bytes();
    let principal = |name: &str| PrincipalId::new(bytes(name)).ok_or("principal id");
    let credential = |name: &str| CredentialId::new(bytes(name)).ok_or("credential id");
    let key = SigningKeyId::new(format!("{tag}-key")).ok_or("key id")?;
    let connection = |name: &str| ConnectionId::new(format!("{tag}-{name}"));
    Ok(vec![
        LedgerChange::credential_removal(credential("c1")?),
        LedgerChange::recovery_credential_removal(credential("c2")?),
        LedgerChange::principal_suspension(principal("p1")?),
        LedgerChange::principal_reactivation(principal("p2")?),
        LedgerChange::principal_deletion(principal("p3")?),
        LedgerChange::principal_api_keys_revocation(principal("p4")?),
        LedgerChange::contact_change(principal("p5")?),
        LedgerChange::signing_key_retirement(key),
        LedgerChange::connection_disable(connection("n1").map_err(|_| "connection id")?),
        LedgerChange::connection_reenable(connection("n2").map_err(|_| "connection id")?),
    ])
}

/// 本人の actor。
pub(super) fn principal_actor() -> Result<LedgerActor, String> {
    PrincipalId::new(b"audb68-actor".to_vec())
        .map(LedgerActor::Principal)
        .ok_or_else(|| "actor id".to_owned())
}

/// 追記する 1 件。`at_ms` は読み返しの照合の鍵にする。
pub(super) fn entry(
    change: LedgerChange,
    actor: LedgerActor,
    at_ms: i64,
) -> Result<NewLedgerEntry, String> {
    NewLedgerEntry::new(change, actor, at_ms, LedgerWriterId::new([0x61; 16]))
        .map_err(|_| "new entry refused a human actor".to_owned())
}

/// 追記する。`Retryable` だけ上限つきでやり直す。
pub(super) async fn append<S: TombstoneLedger>(
    store: &S,
    entry: &NewLedgerEntry,
) -> Result<LedgerSeq, String> {
    Ok(append_receipt(store, entry).await?.seq())
}

/// [`append`] の、台帳の ID を含む戻りを返す形。
async fn append_receipt<S: TombstoneLedger>(
    store: &S,
    entry: &NewLedgerEntry,
) -> Result<LedgerReceipt, String> {
    for _ in 0..RETRIES {
        match store.append_ledger_entry(entry).await {
            Ok(receipt) => return Ok(receipt),
            Err(StoreError::Retryable) => {}
            Err(_) => return Err("append failed".to_owned()),
        }
    }
    Err("append: retries exhausted".to_owned())
}

/// 台帳の先頭（ID と最後の番号）を読む。
async fn head<S: TombstoneLedger>(store: &S) -> Result<LedgerHead, String> {
    let head = store.ledger_head().await;
    head.map_err(|_| "last seq: read failed".to_owned())
}

/// 最後の番号を読む。
pub(super) async fn last<S: TombstoneLedger>(store: &S) -> Result<Option<LedgerSeq>, String> {
    Ok(head(store).await?.last())
}

/// `after` より後を空になるまで読む。
///
/// 番号が狭義の昇順でないか、1 回の件数が `page` を超えれば誤り（読み続けないためでもある）。
/// どのページの台帳の ID も、先に読んだ先頭の ID と同じであること（違えば誤り。理由に ID は出さない）。
pub(super) async fn read_all_after<S: TombstoneLedger>(
    store: &S,
    after: Option<LedgerSeq>,
    page: NonZeroU32,
) -> Result<Vec<LedgerRecord>, String> {
    let id = head(store).await?.ledger();
    let mut all = Vec::new();
    let mut cursor = after;
    loop {
        let read = store
            .read_ledger_records_after(cursor, page)
            .await
            .map_err(|_| "read failed".to_owned())?;
        if read.ledger() != id {
            return Err("read: the ledger id differs from the head".to_owned());
        }
        let records = read.into_records();
        if records.is_empty() {
            return Ok(all);
        }
        if u32::try_from(records.len()).map_or(true, |n| n > page.get()) {
            return Err(format!("read returned more than {page} records"));
        }
        for record in records {
            if Some(record.seq()) <= cursor {
                return Err(format!("read: seq {} is out of order", record.seq().get()));
            }
            cursor = Some(record.seq());
            all.push(record);
        }
    }
}

/// 全部の記録を大きいページで読む。
pub(super) async fn read_rest<S: TombstoneLedger>(
    store: &S,
    after: Option<LedgerSeq>,
) -> Result<Vec<LedgerRecord>, String> {
    read_all_after(store, after, LARGE_PAGE).await
}

/// 記録が、番号 `seq` で追記した内容と一致するか。
pub(super) fn same(record: &LedgerRecord, seq: LedgerSeq, entry: &NewLedgerEntry) -> bool {
    record.seq() == seq
        && record.kind() == entry.kind()
        && record.target() == entry.target()
        && record.actor() == Some(entry.actor())
        && record.at_ms() == entry.at_ms()
        && record.writer() == Some(entry.writer())
}

/// 前のケースの状態と混ざらない ID の接頭辞。
pub(super) fn tag(case: &str, base: Option<LedgerSeq>) -> String {
    format!("audb68-{case}-{}", base.map_or(0, LedgerSeq::get))
}

/// 追記した順の番号が基準より後で狭義に増え、読み返しが番号順に一致することを確かめる。
fn expect_exactly(
    records: &[LedgerRecord],
    appended: &[(LedgerSeq, NewLedgerEntry)],
    ctx: &str,
) -> Result<(), String> {
    if records.len() != appended.len() {
        return Err(format!(
            "{ctx}: records = {} (want {})",
            records.len(),
            appended.len()
        ));
    }
    for (record, (seq, entry)) in records.iter().zip(appended) {
        if !same(record, *seq, entry) {
            return Err(format!("{ctx}: record at seq {} differs", seq.get()));
        }
    }
    Ok(())
}

/// AUDB-68: 追記した全件が内容のまま番号順に読め、先に読んだ記録は後の追記で変わらない。
/// 台帳の ID は追記の前後で変わらず、追記の戻りと読んだ記録の ID も同じ。
fn append_read_back<S: TombstoneLedger>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let before = head(store).await?;
        let base = before.last();
        let changes = all_changes(&tag("read-back", base))?;
        let operator = LedgerOperatorId::new(b"audb68-operator".to_vec()).ok_or("operator id")?;
        let actors = [principal_actor()?, LedgerActor::Operator(operator)];
        let mut entries = Vec::new();
        let mut at_ms = 0;
        for actor in &actors {
            for change in &changes {
                at_ms += 1;
                entries.push(entry(change.clone(), actor.clone(), at_ms)?);
            }
        }
        let half = entries.len() / 2;
        let mut appended = Vec::new();
        let mut previous = base;
        let mut early = Vec::new();
        for (i, new) in entries.into_iter().enumerate() {
            if i == half {
                early = read_all_after(store, base, SMALL_PAGE).await?;
                expect_exactly(&early, &appended, "half")?;
            }
            let receipt = append_receipt(store, &new).await?;
            if receipt.ledger() != before.ledger() {
                return Err("append returned another ledger id".to_owned());
            }
            let seq = receipt.seq();
            if Some(seq) <= previous {
                return Err(format!("seq {} does not increase", seq.get()));
            }
            previous = Some(seq);
            appended.push((seq, new));
        }
        let small = read_all_after(store, base, SMALL_PAGE).await?;
        expect_exactly(&small, &appended, "small page")?;
        let large = read_rest(store, base).await?;
        expect_exactly(&large, &appended, "large page")?;
        if large.iter().any(|r| r.ledger() != before.ledger()) {
            return Err("a record carries another ledger id".to_owned());
        }
        if !large.starts_with(&early) {
            return Err("an earlier record changed after later appends".to_owned());
        }
        let after = head(store).await?;
        if after.last() != previous {
            return Err("last seq differs from the latest append".to_owned());
        }
        if after.ledger() != before.ledger() {
            return Err("the ledger id changed".to_owned());
        }
        Ok(())
    })
}

type Append<'a> = Pin<Box<dyn Future<Output = Result<LedgerSeq, String>> + Send + 'a>>;

/// 本人の停止を `count` 件組み立てる。
fn suspensions(tag: &str, count: usize) -> Result<Vec<NewLedgerEntry>, String> {
    let actor = principal_actor()?;
    (0..count)
        .zip(1_i64..)
        .map(|(i, at_ms)| {
            let id = PrincipalId::new(format!("{tag}-{i}").into_bytes()).ok_or("principal id")?;
            entry(LedgerChange::principal_suspension(id), actor.clone(), at_ms)
        })
        .collect()
}

/// AUDB-68 (a)・ORST-3: 同時の追記で番号が重複せず、各番号にその呼び出しの内容がある。
fn concurrent_append<S: TombstoneLedger>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = last(store).await?;
        let entries = suspensions(&tag("concurrent", base), PARALLEL)?;
        let futs: Vec<Append<'_>> = entries
            .iter()
            .map(|e| -> Append<'_> { Box::pin(append(store, e)) })
            .collect();
        let mut seqs = Vec::with_capacity(PARALLEL);
        for result in join_all(futs).await {
            seqs.push(result?);
        }
        let distinct = seqs.iter().collect::<BTreeSet<_>>().len();
        if distinct != PARALLEL || seqs.iter().any(|s| Some(*s) <= base) {
            return Err(format!("distinct new seqs = {distinct} of {PARALLEL}"));
        }
        let records = read_rest(store, base).await?;
        if records.len() != PARALLEL {
            return Err(format!("records = {} (want {PARALLEL})", records.len()));
        }
        for (seq, new) in seqs.iter().zip(&entries) {
            if !records.iter().any(|r| same(r, *seq, new)) {
                return Err(format!("record at seq {} differs", seq.get()));
            }
        }
        let after = suspensions(&tag("after-concurrent", base), 1)?;
        for new in &after {
            let seq = append(store, new).await?;
            if seqs.iter().any(|s| *s >= seq) {
                return Err(format!("a later append got a smaller seq {}", seq.get()));
            }
        }
        Ok(())
    })
}

enum Step {
    Appended(Result<LedgerSeq, String>),
    Reads(Result<Vec<Vec<LedgerRecord>>, String>),
}

type Overlap<'a> = Pin<Box<dyn Future<Output = Step> + Send + 'a>>;

/// AUDB-68: 返した最大の番号以下に、後から記録が増えず、変わらない。
///
/// 実際の DB では追記と読み取りの重なりが確率的で、合格は証明にならない。
fn no_late_record<S: TombstoneLedger>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = last(store).await?;
        let entries = suspensions(&tag("late", base), OVERLAP)?;
        // 追記を先に poll し、読み取りは回数を固定する。
        let mut futs: Vec<Overlap<'_>> = entries
            .iter()
            .map(|e| -> Overlap<'_> {
                Box::pin(async move { Step::Appended(append(store, e).await) })
            })
            .collect();
        futs.push(Box::pin(async move {
            let mut reads = Vec::with_capacity(OVERLAP);
            for _ in 0..OVERLAP {
                match read_rest(store, base).await {
                    Ok(records) => reads.push(records),
                    Err(e) => return Step::Reads(Err(e)),
                }
            }
            Step::Reads(Ok(reads))
        }));
        let mut reads = Vec::new();
        for step in join_all(futs).await {
            match step {
                Step::Appended(result) => {
                    result?;
                }
                Step::Reads(result) => reads = result?,
            }
        }
        let fin = read_rest(store, base).await?;
        if fin.len() != OVERLAP {
            return Err(format!("records = {} (want {OVERLAP})", fin.len()));
        }
        for (i, seen) in reads.iter().enumerate() {
            let Some(max) = seen.last().map(LedgerRecord::seq) else {
                continue;
            };
            let upto = fin.iter().take_while(|r| r.seq() <= max).count();
            if fin.get(..upto) != Some(seen.as_slice()) {
                return Err(format!(
                    "read {i}: records up to seq {} changed later",
                    max.get()
                ));
            }
        }
        Ok(())
    })
}

/// AUDB-68 (e)・ORST-4・ORST-13 の追記の側: 自動の actor の記録は組み立てられず、台帳に増えない。
///
/// 拒否は型（`NewLedgerEntry::new`）が行い、保存先には届かない。人の actor の追記を陽性対照にする。
fn automatic_actor_refused<S: TombstoneLedger>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = last(store).await?;
        let changes = all_changes(&tag("automatic", base))?;
        for change in &changes {
            for actor in [LedgerActor::AutomaticMark, LedgerActor::AutomaticRecord] {
                let built =
                    NewLedgerEntry::new(change.clone(), actor, 1, LedgerWriterId::new([0x61; 16]));
                if built.err() != Some(LedgerEntryError::HumanActorRequired) {
                    return Err("an automatic actor was not refused".to_owned());
                }
            }
        }
        if last(store).await? != base || !read_rest(store, base).await?.is_empty() {
            return Err("the ledger grew without a human actor".to_owned());
        }
        let actor = principal_actor()?;
        for (n, (change, at_ms)) in changes.into_iter().zip(1_i64..).enumerate() {
            append(store, &entry(change, actor.clone(), at_ms)?).await?;
            let count = read_rest(store, base).await?.len();
            if count != n + 1 {
                return Err(format!("control: records = {count} (want {})", n + 1));
            }
        }
        Ok(())
    })
}

/// AUDB-70: 印の追記のたびに番号が増え、状態の変更と混ざっても actor ごと読み返せる。
///
/// 欠番を許すので、番号は直前より大きいことだけを見る。
fn mark_seq_increases<S: TombstoneLedger>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = last(store).await?;
        let id = PrincipalId::new(format!("{}-p", tag("mark-seq", base)).into_bytes())
            .ok_or("principal id")?;
        let mark = (LedgerChange::automatic_mark(), LedgerActor::AutomaticMark);
        let suspend = (LedgerChange::principal_suspension(id), principal_actor()?);
        let steps = [mark.clone(), mark.clone(), suspend, mark.clone(), mark];
        let mut appended = Vec::new();
        let mut previous = base;
        for ((change, actor), at_ms) in steps.into_iter().zip(1_i64..) {
            let new = entry(change, actor, at_ms)?;
            let seq = append(store, &new).await?;
            if Some(seq) <= previous {
                return Err(format!("seq {} does not increase", seq.get()));
            }
            previous = Some(seq);
            appended.push((seq, new));
        }
        let records = read_rest(store, base).await?;
        expect_exactly(&records, &appended, "marks")?;
        if last(store).await? != previous {
            return Err("last seq differs from the latest append".to_owned());
        }
        Ok(())
    })
}
