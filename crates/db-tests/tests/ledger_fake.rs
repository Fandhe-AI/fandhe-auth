//! 墓標の台帳の契約ケース（TASK-616 7/8。AUDB-68）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもなく、`tests/` の中だけに置く。
//! 壊した形の一式と変異の枠への登録は TASK-617。

use fandhe_auth_core::db_contract::{
    LedgerActor, LedgerApplicationStore, LedgerChange, LedgerEntryKind, LedgerReapplyBatch,
    LedgerReapplyReport, LedgerRecord, LedgerSeq, LedgerTarget, LedgerWriterId, NewLedgerEntry,
    StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_db_tests::suite::{self, Report};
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
}

#[derive(Default)]
struct State {
    records: Vec<LedgerRecord>,
    counter: i64,
    applied: i64,
    done: BTreeSet<i64>,
    connections: BTreeMap<String, (bool, i64)>,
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
        let actor = (self.0 != Mode::DropsActor).then(|| entry.actor().clone());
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
        Ok(LedgerSeq::new(self.state().applied))
    }

    async fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> Result<LedgerReapplyReport, StoreError> {
        YieldOnce(false).await;
        if self.0 == Mode::ReapplyFailsOnUnusual
            && batch.records().iter().any(|r| unusual(r.target()))
        {
            return Err(StoreError::Unknown);
        }
        let mut state = self.state();
        if batch.after().map_or(0, LedgerSeq::get) > state.applied {
            return Err(StoreError::Unknown);
        }
        let mut skipped = Vec::new();
        let mut listed = BTreeMap::new();
        let mut halted = false;
        for record in batch.records() {
            let seq = record.seq().get();
            let unchecked_kind = self.0 == Mode::ChecksConnectionActorOnly
                && !matches!(record.target(), LedgerTarget::Connection(_));
            let accepted = self.0 == Mode::AppliesAutomatic
                || unchecked_kind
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
            let fresh = state.done.insert(seq);
            if !halted {
                state.applied = state.applied.max(seq);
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
            if seq > current.1 {
                *current = (disabled, seq);
            }
            if self.0 == Mode::ListsByRecordKind {
                listed.insert((key, seq), disabled);
            } else if fresh || self.0 != Mode::OmitsApplied {
                listed.insert((key, 0), false);
            }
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

// 印はまだ保存しない。TODO(#1557): 印の保存を足す。
#[test]
fn mark_is_refused_and_not_stored() {
    let fake = Fake::new(Mode::Correct);
    let entry = NewLedgerEntry::new(
        LedgerChange::automatic_mark(),
        LedgerActor::AutomaticMark,
        1,
        LedgerWriterId::new([1; 16]),
    )
    .expect("entry");
    assert_eq!(
        block_on(fake.append_ledger_entry(&entry)),
        Err(StoreError::Unknown)
    );
    assert!(fake.state().records.is_empty());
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
    ] {
        let report = application_report(mode);
        assert!(failed_ids(&report).contains(&id), "{mode:?} {id}");
    }
}
