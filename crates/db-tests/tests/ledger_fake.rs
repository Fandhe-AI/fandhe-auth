//! 墓標の台帳の契約ケース（TASK-616 7/8。AUDB-68）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもなく、`tests/` の中だけに置く。
//! 保存先の候補の差し替え（TASK-617 1/8）も確かめる。壊した形の一式と変異の枠への登録は TASK-617 の後の段。

use fandhe_auth_core::db_contract::{
    LedgerActor, LedgerApplicationStore, LedgerChange, LedgerEntryKind, LedgerReapplyBatch,
    LedgerReapplyReport, LedgerRecord, LedgerSeq, LedgerTarget, LedgerWriterId, NewLedgerEntry,
    StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_db_tests::contract::ledger_pair::LedgerPair;
use fandhe_auth_db_tests::suite::{self, LedgerCandidateReport, Report};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 一度だけ `Pending` を返してから進む future（並行の割り込みを起こす）。
struct YieldOnce(bool);
impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Correct,
    /// 欠番を作る正しい形。
    Gaps,
    /// 長い ID・NUL を含む ID の追記だけを拒む（合格にする形）。
    RefusesUnusualAppend,
    /// 最後の番号の読みと追記を 2 往復に分ける。
    SplitSeq,
    /// 番号を先に採り、後で記録を足す。
    LateInsert,
    /// 追記のときに直前の記録を書き換える。
    RewritesPrevious,
    /// actor を落として保存する。
    DropsActor,
    /// 2 件以上のページで 2 件目を抜かす。
    PageSkips,
    /// 一部の追記を保存せずに `Ok` で返す。
    LostAppend,
    /// 長い ID・NUL を含む ID の再適用を失敗にする。
    ReapplyFailsOnUnusual,
    /// 接続の ID を切り詰めて適用する。
    TruncatesId,
    /// 適用済みの記録の接続を一覧に入れない。
    OmitsApplied,
    /// 接続を両方の一覧に入れる。
    BothLists,
    /// 並びの記録の種類だけで一覧を作る。
    ListsByRecordKind,
    /// 自動の actor・actor なしの記録を適用する。
    AppliesAutomatic,
    /// 飛ばした番号を返さない。
    HidesSkipped,
    /// 飛ばした番号を越えて進める。
    AdvancesPastSkipped,
    /// 飛ばした後も止まらず、後続の記録で番号を進める。
    ContinuesAfterSkipped,
    /// actor の判定を接続の記録にだけ掛ける。
    ChecksConnectionActorOnly,
    /// 飛ばした接続の無効化を適用して一覧に入れる（番号は止める）。
    AppliesSkippedDisable,
    /// 印の番号まで一気に進める。
    MarkAdvancesToMax,
    /// 印の操作が種類と actor を見ない。
    MarkIgnoresKind,
    /// 印の操作が何もせず `Ok` を返す。
    MarkNoop,
    /// 印の操作が記録済みの番号の書き手の違いを見ない。
    MarkIgnoresWriter,
    /// 再適用が印を拒んで並び全体を失敗にする。
    ReapplyRefusesMark,
    /// 再適用が並びの先の記録済みの番号へ進まない。
    ReapplyStopsAtBatch,
    /// 再適用が記録済みの最大の番号へ飛ぶ。
    ReapplyJumpsToMax,
    /// 再適用が未適用の記録を済みと記録するだけで、効果を落とす。
    ReapplyDropsEffect,
    /// 印の actor が自動の記録でも受ける（人でない actor を受ける）。
    MarkAcceptsAnyAutomatic,
    /// 印の追記が番号を使わず、今の最後の番号を返す。
    MarkReusesSeq,
    /// 印だけ actor を落として保存する。
    MarkStoredWithoutActor,
    /// 印の再適用が全接続を無効にする。
    ReapplyMarkDisablesConnections,
    /// 印の操作が全接続を無効にする。
    MarkOpDisablesConnections,
    /// 印の操作が、未適用の番号の初回の適用でだけ全接続を無効にする。
    MarkOpDisablesOnFirstApply,
    /// 印だけの並びで、適用済みの番号を並びの最後の番号に置き換える。
    ReapplyOldMarksGoBack,
    /// 適用済みの番号として台帳の最後の番号を返す（台帳の先行が見えない）。
    AppliedIsLast,
    /// 再適用が連絡先の変更を済みにせず、飛ばしたとも返さない（先行が解消しない）。
    ReapplySilentlyOmitsKind,
    /// 呼んだ時に読んだ番号を基に、他の呼び出しが進めた番号を並びの最後の番号へ書き戻す。
    ReapplyWritesStaleNumber,
    /// 呼んだ時に読んだ「適用した番号」で未適用かを決め、番号を比べずに接続の状態を書く。
    ReapplyChecksBeforeWrite,
    /// 適用済みの記録も、番号を比べずに接続の状態へ書き直す。
    ReappliesAppliedRecords,
    /// 並びの全部が適用済みなら、適用済みの番号を並びの最後の番号に置き換える。
    RepeatMovesNumberBack,
}

#[derive(Default)]
struct State {
    records: Vec<LedgerRecord>,
    counter: i64,
    applied: i64,
    /// 適用した番号と書き手の ID。
    done: BTreeMap<i64, Option<LedgerWriterId>>,
    connections: BTreeMap<String, (bool, i64)>,
}

impl State {
    /// 記録済みの番号が続く所まで進める（欠番は越えない）。
    fn follow(&mut self) {
        while self.done.contains_key(&(self.applied + 1)) {
            self.applied += 1;
        }
    }

    fn disable_all(&mut self) {
        for connection in self.connections.values_mut() {
            connection.0 = true;
        }
    }
}

/// [`Mode::MarkAcceptsAnyAutomatic`] が受けてしまう印。
fn automatic_mark_record(record: &LedgerRecord) -> bool {
    record.kind() == LedgerEntryKind::Mark
        && matches!(
            record.actor(),
            Some(LedgerActor::AutomaticMark | LedgerActor::AutomaticRecord)
        )
}

struct Fake(Mode, Arc<Mutex<State>>);

impl Fake {
    fn new(mode: Mode) -> Self {
        Self(mode, Arc::default())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.1.lock().expect("lock")
    }
}

fn unusual(target: &LedgerTarget) -> bool {
    let bytes = match target {
        LedgerTarget::Principal(id) => id.as_bytes(),
        LedgerTarget::Credential(id) => id.as_bytes(),
        LedgerTarget::SigningKey(id) => id.as_str().as_bytes(),
        LedgerTarget::Connection(id) => id.as_str().as_bytes(),
        LedgerTarget::NoTarget => return false,
        _ => return true,
    };
    bytes.len() > 200 || bytes.contains(&0)
}

fn change_of(entry: &NewLedgerEntry) -> Result<LedgerChange, StoreError> {
    use LedgerEntryKind as K;
    use LedgerTarget as T;
    Ok(match (entry.kind(), entry.target().clone()) {
        (K::CredentialRemoval, T::Credential(id)) => LedgerChange::credential_removal(id),
        (K::RecoveryCredentialRemoval, T::Credential(id)) => {
            LedgerChange::recovery_credential_removal(id)
        }
        (K::PrincipalSuspension, T::Principal(id)) => LedgerChange::principal_suspension(id),
        (K::PrincipalReactivation, T::Principal(id)) => LedgerChange::principal_reactivation(id),
        (K::PrincipalDeletion, T::Principal(id)) => LedgerChange::principal_deletion(id),
        (K::PrincipalApiKeysRevocation, T::Principal(id)) => {
            LedgerChange::principal_api_keys_revocation(id)
        }
        (K::ContactChange, T::Principal(id)) => LedgerChange::contact_change(id),
        (K::SigningKeyRetirement, T::SigningKey(id)) => LedgerChange::signing_key_retirement(id),
        (K::ConnectionDisable, T::Connection(id)) => LedgerChange::connection_disable(id),
        (K::ConnectionReenable, T::Connection(id)) => LedgerChange::connection_reenable(id),
        (K::Mark, T::NoTarget) => LedgerChange::automatic_mark(),
        _ => return Err(StoreError::Unknown),
    })
}

impl TombstoneLedger for Fake {
    async fn append_ledger_entry(&self, entry: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
        YieldOnce(false).await;
        if self.0 == Mode::RefusesUnusualAppend && unusual(entry.target()) {
            return Err(StoreError::Unknown);
        }
        let change = change_of(entry)?;
        if self.0 == Mode::MarkReusesSeq
            && entry.kind() == LedgerEntryKind::Mark
            && let Some(last) = self.state().records.last().map(LedgerRecord::seq)
        {
            return Ok(last);
        }
        let seq = if self.0 == Mode::SplitSeq {
            let seq = self.state().records.last().map_or(0, |r| r.seq().get()) + 1;
            YieldOnce(false).await;
            seq
        } else {
            let mut state = self.state();
            state.counter += if self.0 == Mode::Gaps { 3 } else { 1 };
            state.counter
        };
        if self.0 == Mode::LateInsert {
            // 奇数の番号を遅らせ、大きい番号を先に入れる。
            for _ in 0..1 + 2 * (seq % 2) {
                YieldOnce(false).await;
            }
        }
        let number = LedgerSeq::new(seq).ok_or(StoreError::Unknown)?;
        let dropped = self.0 == Mode::DropsActor
            || (self.0 == Mode::MarkStoredWithoutActor && entry.kind() == LedgerEntryKind::Mark);
        let actor = (!dropped).then(|| entry.actor().clone());
        let record = LedgerRecord::new(number, change, actor, entry.at_ms(), Some(entry.writer()));
        let mut state = self.state();
        if self.0 == Mode::LostAppend && seq % 5 == 0 {
            return Ok(number);
        }
        if self.0 == Mode::RewritesPrevious
            && let Some(previous) = state.records.last_mut()
        {
            *previous = LedgerRecord::new(
                previous.seq(),
                change_of(entry)?,
                previous.actor().cloned(),
                previous.at_ms(),
                previous.writer(),
            );
        }
        let at = state.records.partition_point(|r| r.seq() <= number);
        state.records.insert(at, record);
        Ok(number)
    }

    async fn last_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        YieldOnce(false).await;
        Ok(self.state().records.last().map(LedgerRecord::seq))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<Vec<LedgerRecord>, StoreError> {
        YieldOnce(false).await;
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let mut page: Vec<LedgerRecord> = self
            .state()
            .records
            .iter()
            .filter(|r| Some(r.seq()) > after)
            .take(limit)
            .cloned()
            .collect();
        if self.0 == Mode::PageSkips && page.len() > 1 {
            page.remove(1);
        }
        Ok(page)
    }
}

impl LedgerApplicationStore for Fake {
    async fn applied_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        YieldOnce(false).await;
        let state = self.state();
        if self.0 == Mode::AppliedIsLast {
            return Ok(state.records.last().map(LedgerRecord::seq));
        }
        Ok(LedgerSeq::new(state.applied))
    }

    async fn apply_ledger_mark(&self, mark: &LedgerRecord) -> Result<(), StoreError> {
        YieldOnce(false).await;
        if self.0 == Mode::MarkNoop {
            return Ok(());
        }
        let refused =
            mark.kind() != LedgerEntryKind::Mark || !mark.kind().accepts_actor(mark.actor());
        let any_automatic = self.0 == Mode::MarkAcceptsAnyAutomatic && automatic_mark_record(mark);
        if refused && !any_automatic && self.0 != Mode::MarkIgnoresKind {
            return Err(StoreError::Unknown);
        }
        let seq = mark.seq().get();
        let mut state = self.state();
        let fresh = !state.done.contains_key(&seq);
        let stored = *state.done.entry(seq).or_insert(mark.writer());
        if stored != mark.writer() && self.0 != Mode::MarkIgnoresWriter {
            return Err(StoreError::Unknown);
        }
        if self.0 == Mode::MarkAdvancesToMax {
            state.applied = state.applied.max(seq);
        }
        if self.0 == Mode::MarkOpDisablesConnections
            || (self.0 == Mode::MarkOpDisablesOnFirstApply && fresh)
        {
            state.disable_all();
        }
        state.follow();
        Ok(())
    }

    async fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> Result<LedgerReapplyReport, StoreError> {
        // 壊した形が使う、割り込みの前の読み。ロックはここで放す。
        let (read_applied, read_done) = {
            let state = self.state();
            let done: BTreeSet<i64> = state.done.keys().copied().collect();
            (state.applied, done)
        };
        YieldOnce(false).await;
        if self.0 == Mode::ReapplyFailsOnUnusual
            && batch.records().iter().any(|r| unusual(r.target()))
        {
            return Err(StoreError::Unknown);
        }
        if self.0 == Mode::ReapplyRefusesMark
            && batch
                .records()
                .iter()
                .any(|r| r.kind() == LedgerEntryKind::Mark)
        {
            return Err(StoreError::Unknown);
        }
        let mut state = self.state();
        if batch.after().map_or(0, LedgerSeq::get) > state.applied {
            return Err(StoreError::Unknown);
        }
        let applied_at_start = state.applied;
        let repeated = batch
            .records()
            .iter()
            .all(|r| state.done.contains_key(&r.seq().get()));
        let mut skipped = Vec::new();
        let mut listed = BTreeMap::new();
        let mut halted = false;
        for record in batch.records() {
            let seq = record.seq().get();
            if self.0 == Mode::ReapplySilentlyOmitsKind
                && record.kind() == LedgerEntryKind::ContactChange
            {
                continue;
            }
            let unchecked_kind = self.0 == Mode::ChecksConnectionActorOnly
                && !matches!(record.target(), LedgerTarget::Connection(_));
            let accepted = self.0 == Mode::AppliesAutomatic
                || unchecked_kind
                || (self.0 == Mode::MarkAcceptsAnyAutomatic && automatic_mark_record(record))
                || record.kind().accepts_actor(record.actor());
            if !accepted {
                skipped.push(record.seq());
                if self.0 == Mode::AppliesSkippedDisable
                    && record.kind() == LedgerEntryKind::ConnectionDisable
                    && let LedgerTarget::Connection(id) = record.target()
                {
                    let key = id.as_str().to_owned();
                    state.connections.insert(key.clone(), (true, seq));
                    listed.insert((key, 0), false);
                }
                if self.0 == Mode::AdvancesPastSkipped {
                    state.applied = state.applied.max(seq);
                } else if self.0 != Mode::ContinuesAfterSkipped {
                    halted |= seq > state.applied;
                }
                continue;
            }
            let fresh = !state.done.contains_key(&seq);
            state.done.entry(seq).or_insert(record.writer());
            if !halted {
                state.applied = state.applied.max(seq);
            }
            if self.0 == Mode::ReapplyDropsEffect {
                continue;
            }
            if self.0 == Mode::ReapplyMarkDisablesConnections
                && record.kind() == LedgerEntryKind::Mark
            {
                state.disable_all();
            }
            let LedgerTarget::Connection(id) = record.target() else {
                continue;
            };
            let mut key = id.as_str().to_owned();
            if self.0 == Mode::TruncatesId {
                key.truncate(64);
            }
            let disabled = record.kind() == LedgerEntryKind::ConnectionDisable;
            let current = state
                .connections
                .entry(key.clone())
                .or_insert((disabled, seq));
            let write = match self.0 {
                Mode::ReapplyChecksBeforeWrite => !read_done.contains(&seq),
                Mode::ReappliesAppliedRecords => !fresh || seq > current.1,
                _ => seq > current.1,
            };
            if write {
                *current = (disabled, seq);
            }
            if self.0 == Mode::ListsByRecordKind {
                listed.insert((key, seq), disabled);
            } else if fresh || self.0 != Mode::OmitsApplied {
                listed.insert((key, 0), false);
            }
        }
        if !halted && self.0 != Mode::ReapplyStopsAtBatch {
            state.follow();
        }
        if !halted && self.0 == Mode::ReapplyJumpsToMax {
            let max = state.done.keys().next_back().copied().unwrap_or(0);
            state.applied = state.applied.max(max);
        }
        if self.0 == Mode::ReapplyOldMarksGoBack
            && batch
                .records()
                .iter()
                .all(|r| r.kind() == LedgerEntryKind::Mark)
            && let Some(last) = batch.records().last()
        {
            state.applied = last.seq().get();
        }
        if let Some(last) = batch.records().last().map(|r| r.seq().get())
            && ((self.0 == Mode::ReapplyWritesStaleNumber
                && applied_at_start != read_applied
                && read_applied < last)
                || (self.0 == Mode::RepeatMovesNumberBack && repeated))
        {
            state.applied = last;
        }
        let mut off = Vec::new();
        let mut on = Vec::new();
        for ((key, seq), by_kind) in listed {
            let disabled = if seq > 0 {
                by_kind
            } else {
                state.connections.get(&key).ok_or(StoreError::Unknown)?.0
            };
            let id = ConnectionId::new(key).map_err(|_| StoreError::Unknown)?;
            if self.0 == Mode::BothLists {
                off.push(id.clone());
                on.push(id);
            } else if disabled {
                off.push(id);
            } else {
                on.push(id);
            }
        }
        if self.0 == Mode::HidesSkipped {
            skipped.clear();
        }
        let applied = LedgerSeq::new(state.applied);
        Ok(LedgerReapplyReport::new(applied, skipped).with_connection_changes(off, on))
    }
}

fn ledger_report(mode: Mode) -> Report {
    block_on(suite::tombstone_ledger_report("fake", || Fake::new(mode)))
}

fn application_report(mode: Mode) -> Report {
    block_on(suite::ledger_application_report("fake", || Fake::new(mode)))
}

fn failed_ids(report: &Report) -> Vec<&'static str> {
    report
        .tables()
        .iter()
        .flat_map(|(_, run)| run.outcomes())
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

#[test]
fn correct_forms_pass_both_entries() {
    for mode in [Mode::Correct, Mode::Gaps, Mode::RefusesUnusualAppend] {
        ledger_report(mode).assert_clean();
        application_report(mode).assert_clean();
    }
}

#[test]
fn one_store_shared_by_all_cases_passes_repeatedly() {
    for mode in [Mode::Correct, Mode::Gaps] {
        let shared = Arc::new(Mutex::new(State::default()));
        for _ in 0..2 {
            block_on(suite::tombstone_ledger("fake", || {
                Fake(mode, Arc::clone(&shared))
            }));
            block_on(suite::ledger_application("fake", || {
                Fake(mode, Arc::clone(&shared))
            }));
        }
    }
}

#[test]
fn audb70_mark_is_stored_and_read_back() {
    let fake = Fake::new(Mode::Correct);
    let entry = NewLedgerEntry::new(
        LedgerChange::automatic_mark(),
        LedgerActor::AutomaticMark,
        1,
        LedgerWriterId::new([1; 16]),
    )
    .expect("entry");
    let seq = block_on(fake.append_ledger_entry(&entry)).expect("append");
    let limit = NonZeroU32::new(2).expect("limit");
    let read = block_on(fake.read_ledger_records_after(None, limit)).expect("read");
    let want = LedgerRecord::new(
        seq,
        LedgerChange::automatic_mark(),
        Some(LedgerActor::AutomaticMark),
        1,
        Some(LedgerWriterId::new([1; 16])),
    );
    assert_eq!(read, vec![want]);
}

// 組が印の適用を適用側へ渡し、適用済みの番号が適用側で進むことを確かめる。
#[test]
fn audb70_pair_passes_the_mark_to_the_application_store() {
    let pair = LedgerPair::new(Fake::new(Mode::Correct), Fake::new(Mode::Correct));
    let mark = LedgerRecord::new(
        LedgerSeq::new(1).expect("seq"),
        LedgerChange::automatic_mark(),
        Some(LedgerActor::AutomaticMark),
        1,
        Some(LedgerWriterId::new([1; 16])),
    );
    assert_eq!(block_on(pair.apply_ledger_mark(&mark)), Ok(()));
    assert_eq!(block_on(pair.applied_ledger_seq()), Ok(LedgerSeq::new(1)));
}

#[test]
fn broken_appends_fail_the_aimed_case() {
    for (mode, id) in [
        (Mode::SplitSeq, "AUDB-68/concurrent-append"),
        (Mode::LateInsert, "AUDB-68/no-late-record"),
        (Mode::RewritesPrevious, "AUDB-68/append-read-back"),
        (Mode::DropsActor, "AUDB-68/append-read-back"),
        (Mode::PageSkips, "AUDB-68/append-read-back"),
        (Mode::LostAppend, "AUDB-68/append-read-back"),
        // 拒否そのものは core の型が行うので、陽性対照の追記を捨てる形だけを確かめる。
        (Mode::LostAppend, "AUDB-68/automatic-actor-refused"),
        (Mode::MarkReusesSeq, "AUDB-70/mark-seq-increases"),
        (Mode::MarkStoredWithoutActor, "AUDB-70/mark-seq-increases"),
    ] {
        let report = ledger_report(mode);
        assert!(failed_ids(&report).contains(&id), "{mode:?} {id}");
    }
}

#[test]
fn broken_reapplications_fail_the_aimed_case() {
    for (mode, id) in [
        (Mode::ReapplyFailsOnUnusual, "AUDB-68/accepted-ids-reapply"),
        (Mode::TruncatesId, "AUDB-68/accepted-ids-reapply"),
        (Mode::OmitsApplied, "ORST-4/connection-in-one-list"),
        (Mode::BothLists, "ORST-4/connection-in-one-list"),
        (Mode::ListsByRecordKind, "ORST-4/connection-in-one-list"),
        (
            Mode::AppliesAutomatic,
            "ORST-13/automatic-actor-not-applied",
        ),
        (Mode::HidesSkipped, "ORST-13/automatic-actor-not-applied"),
        (
            Mode::AdvancesPastSkipped,
            "ORST-13/automatic-actor-not-applied",
        ),
        (
            Mode::ContinuesAfterSkipped,
            "ORST-13/automatic-actor-not-applied",
        ),
        (
            Mode::ChecksConnectionActorOnly,
            "ORST-13/automatic-actor-not-applied",
        ),
        (
            Mode::AppliesSkippedDisable,
            "ORST-13/automatic-actor-not-applied",
        ),
        (Mode::MarkAdvancesToMax, "AUDB-70/mark-waits-for-unapplied"),
        (Mode::MarkIgnoresKind, "AUDB-70/mark-refuses-others"),
        (Mode::MarkNoop, "AUDB-70/mark-advances"),
        (Mode::MarkIgnoresWriter, "AUDB-70/mark-repeat-keeps-number"),
        (Mode::ReapplyRefusesMark, "AUDB-70/reapply-takes-marks"),
        (Mode::ReapplyJumpsToMax, "AUDB-70/mark-waits-for-unapplied"),
        (Mode::ReapplyDropsEffect, "AUDB-70/mark-waits-for-unapplied"),
        (Mode::MarkAcceptsAnyAutomatic, "AUDB-70/mark-refuses-others"),
        (Mode::MarkAcceptsAnyAutomatic, "AUDB-70/reapply-takes-marks"),
        (
            Mode::ReapplyStopsAtBatch,
            "AUDB-70/mark-waits-for-unapplied",
        ),
        (
            Mode::ReapplyMarkDisablesConnections,
            "AUDB-70/reapply-marks-changes-nothing",
        ),
        (
            Mode::MarkOpDisablesConnections,
            "AUDB-70/reapply-marks-changes-nothing",
        ),
        (
            Mode::MarkOpDisablesOnFirstApply,
            "AUDB-70/reapply-marks-changes-nothing",
        ),
        (
            Mode::ReapplyOldMarksGoBack,
            "AUDB-70/reapply-marks-changes-nothing",
        ),
        (Mode::AppliedIsLast, "AUDB-68/ledger-ahead-resolves"),
        (
            Mode::ReapplySilentlyOmitsKind,
            "AUDB-68/ledger-ahead-resolves",
        ),
        (
            Mode::ReapplyWritesStaleNumber,
            "AUDB-68/concurrent-reapply-once",
        ),
        (
            Mode::ReapplyChecksBeforeWrite,
            "AUDB-68/concurrent-reapply-once",
        ),
        (
            Mode::ReappliesAppliedRecords,
            "AUDB-68/reapply-twice-changes-nothing",
        ),
        (
            Mode::RepeatMovesNumberBack,
            "AUDB-68/reapply-twice-changes-nothing",
        ),
    ] {
        let report = application_report(mode);
        assert!(failed_ids(&report).contains(&id), "{mode:?} {id}");
    }
}

// 逐次の呼び出しでは正しく振る舞う形は、同時のケースだけが落とす。
#[test]
fn audb68_read_then_write_races_fail_only_the_concurrent_case() {
    for mode in [
        Mode::ReapplyWritesStaleNumber,
        Mode::ReapplyChecksBeforeWrite,
    ] {
        assert_eq!(
            failed_ids(&application_report(mode)),
            ["AUDB-68/concurrent-reapply-once"],
            "{mode:?}"
        );
    }
}

/// [`Fake`] と別の型の台帳の候補。番号を鍵にして持ち、101 から 2 つ飛びで採る（欠番は許す）。
#[derive(Default)]
struct KeyedLedger(Mutex<BTreeMap<i64, LedgerRecord>>);

impl TombstoneLedger for KeyedLedger {
    async fn append_ledger_entry(&self, entry: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
        YieldOnce(false).await;
        let change = change_of(entry)?;
        // 採番と追記は 1 回のロックで行う。
        let mut records = self.0.lock().expect("lock");
        let seq = records.keys().next_back().map_or(101, |last| last + 2);
        let number = LedgerSeq::new(seq).ok_or(StoreError::Unknown)?;
        let actor = Some(entry.actor().clone());
        let record = LedgerRecord::new(number, change, actor, entry.at_ms(), Some(entry.writer()));
        records.insert(seq, record);
        Ok(number)
    }

    async fn last_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        YieldOnce(false).await;
        let records = self.0.lock().expect("lock");
        Ok(records.values().next_back().map(LedgerRecord::seq))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<Vec<LedgerRecord>, StoreError> {
        YieldOnce(false).await;
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let records = self.0.lock().expect("lock");
        Ok(records
            .values()
            .filter(|r| Some(r.seq()) > after)
            .take(limit)
            .cloned()
            .collect())
    }
}

fn fake_pair(ledger: Mode, application: Mode) -> LedgerPair<Fake, Fake> {
    LedgerPair::new(Fake::new(ledger), Fake::new(application))
}

fn keyed_pair() -> LedgerPair<KeyedLedger, Fake> {
    LedgerPair::new(KeyedLedger::default(), Fake::new(Mode::Correct))
}

fn case_ids(report: &Report) -> Vec<&'static str> {
    report
        .tables()
        .iter()
        .flat_map(|(_, run)| run.outcomes())
        .map(|o| o.id())
        .collect()
}

/// 正しい候補の形（不合格 0・台帳 5 件・再適用 12 件）。戻り値はケースの id の並び。
fn assert_correct(report: &LedgerCandidateReport) -> (Vec<&'static str>, Vec<&'static str>) {
    report.assert_clean();
    assert_eq!(report.ledger().executed(), 5);
    assert_eq!(report.application().executed(), 12);
    assert_eq!((report.executed(), report.failed()), (17, 0));
    (case_ids(report.ledger()), case_ids(report.application()))
}

#[test]
fn different_candidates_run_the_same_cases() {
    let fake = block_on(suite::ledger_candidate_report("fake", || {
        fake_pair(Mode::Correct, Mode::Correct)
    }));
    let keyed = block_on(suite::ledger_candidate_report("keyed", keyed_pair));
    assert_eq!(fake.candidate(), "fake");
    assert_eq!(keyed.candidate(), "keyed");
    assert_eq!(assert_correct(&fake), assert_correct(&keyed));
}

#[test]
fn a_broken_candidate_fails_only_the_broken_side() {
    let broken_ledger = block_on(suite::ledger_candidate_report("broken-ledger", || {
        fake_pair(Mode::SplitSeq, Mode::Correct)
    }));
    assert_eq!(broken_ledger.candidate(), "broken-ledger");
    assert!(failed_ids(broken_ledger.ledger()).contains(&"AUDB-68/concurrent-append"));
    assert_eq!(broken_ledger.application().failed(), 0);

    let broken_application = block_on(suite::ledger_candidate_report("broken-application", || {
        fake_pair(Mode::Correct, Mode::AppliesAutomatic)
    }));
    assert_eq!(broken_application.ledger().failed(), 0);
    assert_eq!(
        failed_ids(broken_application.application()),
        [
            "AUDB-70/reapply-takes-marks",
            "ORST-13/automatic-actor-not-applied"
        ]
    );
}

#[test]
#[should_panic(expected = "contract tombstone_ledger failed for broken-ledger")]
fn the_candidate_entry_panics_on_a_broken_ledger() {
    block_on(suite::ledger_candidate("broken-ledger", || {
        fake_pair(Mode::SplitSeq, Mode::Correct)
    }));
}

#[test]
#[should_panic(expected = "contract ledger_application failed for broken-application")]
fn the_candidate_entry_panics_on_a_broken_application() {
    block_on(suite::ledger_candidate("broken-application", || {
        fake_pair(Mode::Correct, Mode::AppliesAutomatic)
    }));
}
