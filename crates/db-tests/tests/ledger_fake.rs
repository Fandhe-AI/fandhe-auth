//! 墓標の台帳の契約ケース（TASK-616 7/8。AUDB-68）を、試験専用の偽の実装で確かめる。
//! 偽の実装と壊した形の一式は `ledger_store` にあり、変異の枠は `mutation/ledger_audb68.rs` が使う。
//! 保存先の候補の差し替え（TASK-617 1/8）も確かめる。

mod ledger_store;
#[path = "ledger_fake/principal_state.rs"]
mod principal_state;

use fandhe_auth_core::db_contract::{
    LedgerActor, LedgerApplicationStore, LedgerChange, LedgerHead, LedgerId, LedgerIdRegistration,
    LedgerPage, LedgerReceipt, LedgerRecord, LedgerSeq, LedgerSeqMatch, LedgerWriterId,
    NewLedgerEntry, StoreError, TombstoneLedger,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::ledger_pair::LedgerPair;
use fandhe_auth_db_tests::contract::ledger_raw_records::LedgerRawAppend;
use fandhe_auth_db_tests::contract::tombstone_ledger::distinct::DistinctLedgers;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_db_tests::suite::{self, LedgerCandidateReport, Report};
use ledger_store::invitations::{Broken, WithInvitations};
use ledger_store::{Fake, Identity, Mode, State, YieldOnce, change_of, retag};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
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

fn backed_report(mode: Mode) -> Report {
    block_on(suite::ledger_backed_report("fake", || Fake::new(mode)))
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

/// ID の出し方だけを差し替えるハンドル。
struct Handle {
    ledger: Fake,
    /// `None` は保存先の ID をそのまま返す。
    id: Option<LedgerId>,
}

#[derive(Clone, Copy, Debug)]
enum IdSource {
    /// 保存先に置いた ID。
    Store,
    /// ハンドルを開くたびに決める。
    Handle,
    /// 接続の設定から返す（全部のハンドルが同じ設定）。
    Config,
}

impl Handle {
    fn open(ledger: Fake, source: IdSource) -> Self {
        let id = match source {
            IdSource::Store => None,
            IdSource::Handle => Some(Identity::default().0),
            IdSource::Config => Some(LedgerId::new([5; 16])),
        };
        Self { ledger, id }
    }
}

impl TombstoneLedger for Handle {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        let receipt = self.ledger.append_ledger_entry(entry).await?;
        let id = self.id.unwrap_or(receipt.ledger());
        Ok(LedgerReceipt::new(id, receipt.seq()))
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        let head = self.ledger.ledger_head().await?;
        let id = self.id.unwrap_or(head.ledger());
        Ok(LedgerHead::new(id, head.last()))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let page = self.ledger.read_ledger_records_after(after, limit).await?;
        let id = self.id.unwrap_or(page.ledger());
        let records = page.into_records().iter().map(|r| retag(id, r)).collect();
        Ok(LedgerPage::new(id, records))
    }
}

/// 別々の台帳 2 つと、1 つ目の開き直し。
fn distinct_report(mode: Mode, source: IdSource) -> Report {
    block_on(suite::distinct_ledgers_report("fake", || {
        let first = Fake::new(mode);
        let reopened = Fake(mode, Arc::clone(&first.1));
        DistinctLedgers {
            first: Handle::open(first, source),
            second: Handle::open(Fake::new(mode), source),
            reopened: Handle::open(reopened, source),
        }
    }))
}

#[test]
fn distinct_ledger_ids_fail_ids_not_kept_in_the_store() {
    const DISTINCT: &str = "AUDB-68/distinct-ledger-ids";
    const REOPENED: &str = "AUDB-68/reopened-ledger-keeps-id";
    for mode in [Mode::Correct, Mode::Gaps] {
        distinct_report(mode, IdSource::Store).assert_clean();
    }
    for (mode, source, id) in [
        (Mode::SharedId, IdSource::Store, DISTINCT),
        (Mode::Correct, IdSource::Config, DISTINCT),
        (Mode::Correct, IdSource::Handle, REOPENED),
    ] {
        let report = distinct_report(mode, source);
        assert_eq!(failed_ids(&report), [id], "{mode:?} {source:?}");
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

/// 台帳の ID を登録していない保存先を要るケース。
const UNREGISTERED_BACKED: [&str; 5] = [
    "AUDB-68/removal-refused-while-unregistered",
    "AUDB-68/recovery-refused-while-unregistered",
    "AUDB-68/removal-without-record-while-unregistered",
    "AUDB-68/recovery-without-record-while-unregistered",
    "AUDB-18/recovery-without-record-revokes-lineages",
];

/// 未登録を要る 5 件だけが、始めの確かめの理由で落ちる。
fn expect_only_unregistered_refused(report: &Report) {
    let failures: Vec<_> = report
        .tables()
        .iter()
        .flat_map(|(_, run)| run.outcomes())
        .filter_map(|o| o.failure().map(|why| (o.id(), why)))
        .collect();
    let why = "precondition: the store already has a ledger id";
    assert_eq!(failures, UNREGISTERED_BACKED.map(|id| (id, why)));
}

/// 偽の実装の注入は位置で結果を変えないので、表が全ての位置を呼ぶことをここで見る。
#[test]
fn effect_cases_call_every_injection_point() {
    let shared = Arc::new(Mutex::new(State::default()));
    let report = block_on(suite::ledger_backed_report("fake", || {
        Fake(Mode::Correct, Arc::clone(&shared))
    }));
    expect_only_unregistered_refused(&report);
    let state = shared.lock().expect("lock");
    let removal = [
        "AfterCredentialMark",
        "AfterSessions",
        "AfterLineages",
        "AfterLineageRecords",
        "AfterRecord",
        "AfterNotice",
        "BeforeCommit",
    ];
    let recovery = [
        "AfterMarkUsed",
        "AfterRevokeCredentials",
        "AfterRegisterCredential",
        "AfterRevokeCodes",
        "AfterReissueCodes",
        "AfterRevocation",
        "BeforeCommit",
    ];
    let expected = |names: [&str; 7]| BTreeSet::from(names.map(str::to_owned));
    assert_eq!(state.removal_points, expected(removal));
    assert_eq!(state.recovery_points, expected(recovery));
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
    let receipt = block_on(fake.append_ledger_entry(&entry)).expect("append");
    let limit = NonZeroU32::new(2).expect("limit");
    let read = block_on(fake.read_ledger_records_after(None, limit)).expect("read");
    let want = LedgerRecord::new(
        receipt.ledger(),
        receipt.seq(),
        LedgerChange::automatic_mark(),
        Some(LedgerActor::AutomaticMark),
        1,
        Some(LedgerWriterId::new([1; 16])),
    );
    assert_eq!(read.records(), [want]);
}

// 組が印の適用を適用側へ渡し、適用済みの番号が適用側で進むことを確かめる。
#[test]
fn audb70_pair_passes_the_mark_to_the_application_store() {
    let pair = LedgerPair::new(Fake::new(Mode::Correct), Fake::new(Mode::Correct));
    // 印の適用と番号の比較の前に、台帳の ID を登録する（組が適用側へ渡すことも見る）。
    let id = block_on(pair.ledger_head()).expect("head").ledger();
    assert_eq!(block_on(pair.registered_ledger_id()), Ok(None));
    assert_eq!(
        block_on(pair.register_ledger_id(id)),
        Ok(LedgerIdRegistration::Registered)
    );
    assert_eq!(block_on(pair.registered_ledger_id()), Ok(Some(id)));
    let mark = LedgerRecord::new(
        id,
        LedgerSeq::new(1).expect("seq"),
        LedgerChange::automatic_mark(),
        Some(LedgerActor::AutomaticMark),
        1,
        Some(LedgerWriterId::new([1; 16])),
    );
    assert_eq!(block_on(pair.apply_ledger_mark(&mark)), Ok(()));
    assert_eq!(block_on(pair.applied_ledger_seq()), Ok(LedgerSeq::new(1)));
    assert_eq!(block_on(pair.confirmed_ledger_seq()), Ok(None));
    let one = LedgerSeq::new(1);
    let tip = LedgerHead::new(id, one).tip().expect("tip");
    let confirmed = block_on(pair.advance_confirmed_ledger_seq(tip));
    assert_eq!(confirmed, Ok(LedgerSeqMatch::Matched));
    assert_eq!(block_on(pair.confirmed_ledger_seq()), Ok(one));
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
        (Mode::StaleLastSeq, "AUDB-68/append-read-back"),
        (Mode::CounterLastSeq, "AUDB-68/append-read-back"),
        (Mode::IdPerRead, "AUDB-68/append-read-back"),
        (Mode::PageOtherId, "AUDB-68/append-read-back"),
        (Mode::IdChangesAfterAppend, "AUDB-68/append-read-back"),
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
fn reading_the_disposition_before_writing_fails_only_the_race_cases() {
    const REAPPLY: &str = "AUDB-70/settle-races-reapply";
    const MARK: &str = "AUDB-70/settle-races-mark";
    const REMOVAL: &str = "AUDB-70/removal-races-settle";
    const RECOVERY: &str = "AUDB-70/recovery-races-settle";
    for (mode, application, backed) in [
        (Mode::ReapplyReadsBeforeWriting, vec![REAPPLY], vec![]),
        (Mode::MarkReadsBeforeWriting, vec![MARK], vec![]),
        (Mode::RemovalReadsBeforeWriting, vec![], vec![REMOVAL]),
        (Mode::RecoveryReadsBeforeWriting, vec![], vec![RECOVERY]),
        (
            Mode::SettleReadsBeforeWriting,
            vec![REAPPLY, MARK],
            vec![REMOVAL, RECOVERY],
        ),
    ] {
        let failed = failed_ids(&application_report(mode));
        assert_eq!(failed, application, "{mode:?}");
        assert_eq!(failed_ids(&backed_report(mode)), backed, "{mode:?}");
    }
}

#[test]
fn refusals_that_leave_a_part_behind_fail_the_aimed_cases() {
    const CONFLICT: &str = "AUDB-70/gaps-settled-after-confirmation";
    const LATE: &str = "AUDB-70/gap-refuses-late-record";
    const REAPPLY: &str = "AUDB-70/settle-races-reapply";
    const MARK: &str = "AUDB-70/settle-races-mark";
    const REMOVAL: &str = "AUDB-70/removal-refused-at-settled-gap";
    const RECOVERY: &str = "AUDB-70/recovery-refused-at-settled-gap";
    const REMOVAL_RACE: &str = "AUDB-70/removal-races-settle";
    const RECOVERY_RACE: &str = "AUDB-70/recovery-races-settle";
    for (mode, application, backed) in [
        (Mode::ReapplyKeepsFrontAfterReading, vec![REAPPLY], vec![]),
        (Mode::ReapplyKeepsFront, vec![LATE, REAPPLY], vec![REMOVAL]),
        (Mode::ReapplyKeepsBack, vec![LATE, REAPPLY], vec![]),
        (
            Mode::RecoveryKeepsFront,
            vec![],
            vec![
                RECOVERY,
                RECOVERY_RACE,
                "AUDB-68/refused-operation-changes-nothing",
            ],
        ),
        (
            Mode::RecoveryKeepsBack,
            vec![],
            vec![RECOVERY, RECOVERY_RACE],
        ),
        (
            Mode::RecoveryKeepsFrontAfterReading,
            vec![],
            vec![RECOVERY_RACE],
        ),
        (Mode::SettleKeepsFront, vec![CONFLICT, MARK], vec![]),
        (
            Mode::LateOperationConfirms,
            vec![],
            vec![
                REMOVAL,
                RECOVERY,
                REMOVAL_RACE,
                RECOVERY_RACE,
                "AUDB-68/refused-operation-changes-nothing",
                "AUDB-18/recorded-removal-keeps-kept-lineages",
            ],
        ),
    ] {
        let failed = failed_ids(&application_report(mode));
        assert_eq!(failed, application, "{mode:?}");
        assert_eq!(failed_ids(&backed_report(mode)), backed, "{mode:?}");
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
        (
            Mode::SettlesPastProof,
            "AUDB-70/gaps-settled-after-confirmation",
        ),
        (Mode::SettleNoop, "AUDB-70/gaps-settled-after-confirmation"),
        (
            Mode::SettleJumpsToLast,
            "AUDB-70/gaps-never-cross-unapplied",
        ),
        (Mode::LateRecordPasses, "AUDB-70/gap-refuses-late-record"),
        (
            Mode::SettleOverwritesApplied,
            "AUDB-70/gaps-settled-after-confirmation",
        ),
        (
            Mode::SettleWritesBeforeRefusing,
            "AUDB-70/gaps-settled-after-confirmation",
        ),
        (Mode::SettleConfirms, "AUDB-70/settling-keeps-confirmed"),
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
        (Mode::ConfirmNoop, "AUDB-70/confirm-when-equal"),
        (
            Mode::ConfirmTakesAnyNumber,
            "AUDB-70/confirm-refuses-difference",
        ),
        (
            Mode::ConfirmAtOrBelowApplied,
            "AUDB-70/confirm-refuses-difference",
        ),
        (Mode::ConfirmGoesBack, "AUDB-70/confirm-when-equal"),
        (
            Mode::MatchedByConfirmed,
            "AUDB-70/confirm-refuses-difference",
        ),
        (Mode::ConfirmedIsApplied, "AUDB-70/apply-keeps-confirmed"),
        (Mode::MarkConfirms, "AUDB-70/apply-keeps-confirmed"),
        (Mode::ReapplyConfirms, "AUDB-70/apply-keeps-confirmed"),
        (
            Mode::ConfirmJumpsToMax,
            "AUDB-70/confirm-refuses-difference",
        ),
        (Mode::AppliedIsLast, "AUDB-68/ledger-ahead-resolves"),
        (Mode::StaleLastSeq, "AUDB-68/ledger-ahead-resolves"),
        (Mode::CounterLastSeq, "AUDB-68/ledger-ahead-resolves"),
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
struct KeyedLedger(Mutex<BTreeMap<i64, LedgerRecord>>, Identity);

impl TombstoneLedger for KeyedLedger {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        YieldOnce(false).await;
        let change = change_of(entry)?;
        // 採番と追記は 1 回のロックで行う。
        let mut records = self.0.lock().expect("lock");
        let seq = records.keys().next_back().map_or(101, |last| last + 2);
        let number = LedgerSeq::new(seq).ok_or(StoreError::Unknown)?;
        let actor = Some(entry.actor().clone());
        let record = LedgerRecord::new(
            self.1.0,
            number,
            change,
            actor,
            entry.at_ms(),
            Some(entry.writer()),
        );
        records.insert(seq, record);
        Ok(LedgerReceipt::new(self.1.0, number))
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        YieldOnce(false).await;
        let records = self.0.lock().expect("lock");
        let last = records.values().next_back().map(LedgerRecord::seq);
        Ok(LedgerHead::new(self.1.0, last))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        YieldOnce(false).await;
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let records = self.0.lock().expect("lock");
        let page = records
            .values()
            .filter(|r| Some(r.seq()) > after)
            .take(limit)
            .cloned()
            .collect();
        Ok(LedgerPage::new(self.1.0, page))
    }
}

impl LedgerRawAppend for KeyedLedger {
    async fn append_raw_ledger_record(
        &self,
        change: &LedgerChange,
        actor: Option<&LedgerActor>,
        at_ms: i64,
        writer: Option<LedgerWriterId>,
    ) -> Result<LedgerSeq, StoreError> {
        YieldOnce(false).await;
        let mut records = self.0.lock().expect("lock");
        let seq = records.keys().next_back().map_or(101, |last| last + 2);
        let number = LedgerSeq::new(seq).ok_or(StoreError::Unknown)?;
        let record = LedgerRecord::new(
            self.1.0,
            number,
            change.clone(),
            actor.cloned(),
            at_ms,
            writer,
        );
        records.insert(seq, record);
        Ok(number)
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

/// 正しい候補の形（不合格 0・台帳 5 件・再適用 21 件）。戻り値はケースの id の並び。
fn assert_correct(report: &LedgerCandidateReport) -> (Vec<&'static str>, Vec<&'static str>) {
    report.assert_clean();
    assert_eq!(report.ledger().executed(), 5);
    assert_eq!(report.application().executed(), 21);
    assert_eq!((report.executed(), report.failed()), (26, 0));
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

/// 落ちたケースの ID と理由。
fn failures(report: &Report) -> Vec<(&'static str, String)> {
    report
        .tables()
        .iter()
        .flat_map(|(_, run)| run.outcomes())
        .filter_map(|o| o.failure().map(|why| (o.id(), why.to_owned())))
        .collect()
}

#[test]
fn breaking_below_the_number_or_when_refusing_fails_the_aimed_checks() {
    const CONFLICT: &str = "AUDB-70/gaps-settled-after-confirmation";
    const LATE: &str = "AUDB-70/gap-refuses-late-record";
    const REAPPLY: &str = "AUDB-70/settle-races-reapply";
    const MARK: &str = "AUDB-70/settle-races-mark";
    const REPEAT: &str = "AUDB-70/mark-repeat-keeps-number";
    const REMOVAL: &str = "AUDB-70/removal-refused-at-settled-gap";
    const REMOVAL_RACE: &str = "AUDB-70/removal-races-settle";
    const RECOVERY_RACE: &str = "AUDB-70/recovery-races-settle";
    const CONFIRMED: &str = "a refused record moved the confirmed seq";
    const RACE_CONFIRMED: &str = "race: the confirmed seq moved";
    const BOTH: &str = "race: both succeeded";
    const NUMBERS: &str = "race: the ledger numbers are not the expected ones";
    type Aimed<'a> = &'a [(&'a str, &'a str)];
    let table: [(Mode, Aimed, Aimed); 9] = [
        (
            Mode::LateRecordPassesBelowApplied,
            &[(LATE, "late record below the number: accepted")],
            &[],
        ),
        (
            Mode::MarkPassesBelowApplied,
            &[
                (REPEAT, "a different writer for a recorded seq was accepted"),
                (LATE, "a late mark below the number was accepted"),
                (MARK, BOTH),
            ],
            &[],
        ),
        (
            Mode::SettlePassesBelowApplied,
            &[
                (
                    CONFLICT,
                    "a gap over applied numbers below the number: accepted",
                ),
                (REAPPLY, BOTH),
            ],
            &[(REMOVAL_RACE, BOTH), (RECOVERY_RACE, BOTH)],
        ),
        (
            Mode::ReapplyChangesConnectionsThenRefuses,
            &[
                (LATE, "a refused batch changed the state"),
                (REAPPLY, "race: a refused batch changed the state"),
            ],
            &[],
        ),
        (
            Mode::ReapplyRefusalConfirms,
            &[(LATE, CONFIRMED), (REAPPLY, RACE_CONFIRMED)],
            &[(REMOVAL, "a refused operation moved a ledger number")],
        ),
        (
            Mode::MarkRefusalConfirms,
            &[(LATE, CONFIRMED), (MARK, RACE_CONFIRMED)],
            &[],
        ),
        (
            Mode::SettleRefusalConfirms,
            &[
                (CONFLICT, "refused gaps moved the confirmed seq"),
                (REAPPLY, RACE_CONFIRMED),
                (MARK, RACE_CONFIRMED),
            ],
            &[(REMOVAL_RACE, NUMBERS), (RECOVERY_RACE, NUMBERS)],
        ),
        (
            Mode::RemovalPassesGapAboveApplied,
            &[],
            &[(REMOVAL, "an operation at a settled number succeeded")],
        ),
        (
            Mode::ReapplyRevokesThenRefuses,
            &[],
            &[(REMOVAL, "a refused operation revoked the passkey")],
        ),
    ];
    for (mode, application, backed) in table {
        for (report, aimed) in [
            (application_report(mode), application),
            (backed_report(mode), backed),
        ] {
            let got = failures(&report);
            let got: Vec<(&str, &str)> = got.iter().map(|(id, why)| (*id, why.as_str())).collect();
            assert_eq!(got, aimed, "{mode:?}");
        }
    }
}

// 欠番のある台帳（`Gaps`）は、番号を続く所で止める正しい形。
#[test]
fn backed_operations_pass_correct_forms() {
    for mode in [
        Mode::Correct,
        Mode::Gaps,
        Mode::RefusesUnusualAppend,
        Mode::LineagesReversed,
        Mode::LineagesRetryEveryOther,
        Mode::LineagesDeleteUnconsumedRows,
        Mode::ReapplyRevokesAppliedAgain,
    ] {
        let report = backed_report(mode);
        report.assert_clean();
        assert_eq!(report.executed(), 45);
    }
    let shared = Arc::new(Mutex::new(State::default()));
    // 使い回した保存先では、未登録を要る 5 件だけが始めの確かめで落ちる（空振りで合格しない）。
    for _ in 0..2 {
        let report = block_on(suite::ledger_backed_report("fake", || {
            Fake(Mode::Correct, Arc::clone(&shared))
        }));
        expect_only_unregistered_refused(&report);
        assert_eq!(report.executed(), 45);
    }
}

#[test]
fn broken_backed_operations_at_a_settled_gap_fail_the_aimed_cases() {
    const REMOVAL: &str = "AUDB-70/removal-refused-at-settled-gap";
    const RECOVERY: &str = "AUDB-70/recovery-refused-at-settled-gap";
    const REMOVAL_RACE: &str = "AUDB-70/removal-races-settle";
    const RECOVERY_RACE: &str = "AUDB-70/recovery-races-settle";
    const REFUSED: &str = "AUDB-68/refused-operation-changes-nothing";
    const KEPT: &str = "AUDB-18/recorded-removal-keeps-kept-lineages";
    let all = vec![
        REMOVAL,
        RECOVERY,
        REMOVAL_RACE,
        RECOVERY_RACE,
        REFUSED,
        KEPT,
    ];
    for (mode, ids) in [
        (Mode::LateOperationPasses, all.clone()),
        (
            Mode::LateOperationWritesThenRefuses,
            all.into_iter().filter(|id| *id != KEPT).collect(),
        ),
        (
            Mode::LateOperationLeavesRow,
            vec![RECOVERY, RECOVERY_RACE, REFUSED],
        ),
    ] {
        assert_eq!(failed_ids(&backed_report(mode)), ids, "{mode:?}");
    }
}

#[test]
fn broken_backed_operations_fail_only_the_aimed_cases() {
    const REFUSED_CHANGES: &str = "AUDB-68/refused-operation-changes-nothing";
    const REMOVAL_KEEPS: &str = "AUDB-70/removal-keeps-confirmed";
    const RECOVERY_KEEPS: &str = "AUDB-70/recovery-keeps-confirmed";
    const REMOVAL_APPLIED: &str = "AUDB-68/removal-advances-applied";
    const RECOVERY_APPLIED: &str = "AUDB-68/recovery-advances-applied";
    const REMOVAL_REFUSED: &str = "AUDB-68/refused-removal-keeps-numbers";
    const RECOVERY_REFUSED: &str = "AUDB-68/refused-recovery-keeps-numbers";
    const REMOVAL_AHEAD: &str = "AUDB-68/removal-stops-before-unapplied";
    const REMOVAL_SETTLED: &str = "AUDB-70/removal-refused-at-settled-gap";
    const REMOVAL_RACE: &str = "AUDB-70/removal-races-settle";
    const RECOVERY_RACE: &str = "AUDB-70/recovery-races-settle";
    const REMOVAL_SESSIONS: &str = "AUDB-68/removal-revokes-sessions";
    const RECOVERY_SESSIONS: &str = "AUDB-68/recovery-revokes-sessions";
    const REMOVAL_INTERRUPTED: &str = "AUDB-68/interrupted-removal-changes-nothing";
    const RECOVERY_INTERRUPTED: &str = "AUDB-68/interrupted-recovery-changes-nothing";
    const REVOKED_REMOVAL: &str = "AUDB-68/revoked-passkey-removal-revokes-sessions";
    const KEPT_TIME: &str = "AUDB-68/reapply-keeps-earlier-removal-time";
    const L_REMOVAL: &str = "AUDB-18/recorded-removal-revokes-lineages";
    const L_KEPT: &str = "AUDB-18/recorded-removal-keeps-kept-lineages";
    const L_RECOVERY: &str = "AUDB-18/recorded-recovery-revokes-lineages";
    const L_AGAIN: &str = "AUDB-18/revoked-passkey-removal-revokes-lineages";
    const L_CUT_REMOVAL: &str = "AUDB-18/interrupted-recorded-removal-keeps-lineages";
    const L_CUT_RECOVERY: &str = "AUDB-18/interrupted-recorded-recovery-keeps-lineages";
    const L_ACTING: &str = "AUDB-18/recorded-removal-refused-for-acting-session-keeps-lineages";
    const L_REVOKED_SESSION: &str = "AUDB-18/recorded-recovery-revokes-revoked-session-lineages";
    const L_CUT_KEPT: &str = "AUDB-18/interrupted-recorded-kept-removal-keeps-lineages";
    const L_REVOKED_AGENT: &str = "AUDB-18/recorded-recovery-revokes-revoked-registration-lineages";
    const L_CUT_AGAIN: &str = "AUDB-18/interrupted-recorded-revoked-passkey-removal-keeps-lineages";
    const L_ENDED: &str = "AUDB-18/recorded-removal-revokes-revoked-session-lineages";
    const L_TIMES: &str = "SESS-34/recorded-removal-keeps-acting-session-times";
    const L_UNRECORDED: &str = "AUDB-18/recovery-without-record-revokes-lineages";
    // 同時に出すケースは、成功した側の効果と番号も見るので、一緒に落ちる形がある。
    for (mode, ids) in [
        (
            Mode::RemovalConfirms,
            vec![
                REMOVAL_KEEPS,
                REMOVAL_RACE,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
            ],
        ),
        (
            Mode::RecoveryConfirms,
            vec![
                RECOVERY_KEEPS,
                RECOVERY_RACE,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
            ],
        ),
        (
            Mode::RemovalConfirmsFromNone,
            vec![REMOVAL_KEEPS, L_REMOVAL, L_KEPT, L_ENDED],
        ),
        (
            Mode::RemovalConfirmsFromSome,
            vec![REMOVAL_KEEPS, REMOVAL_RACE],
        ),
        (
            Mode::RecoveryConfirmsFromNone,
            vec![
                RECOVERY_KEEPS,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
            ],
        ),
        (
            Mode::RecoveryConfirmsFromSome,
            vec![
                RECOVERY_KEEPS,
                RECOVERY_RACE,
                "AUDB-68/recovery-without-record-needs-zero-stated",
            ],
        ),
        (
            Mode::RemovalSkipsApplied,
            vec![
                REMOVAL_APPLIED,
                REMOVAL_RACE,
                REMOVAL_SESSIONS,
                REMOVAL_INTERRUPTED,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
                "AUDB-68/removal-refused-for-other-ledger",
                "AUDB-68/removal-refused-while-unregistered",
                "AUDB-68/removal-refused-without-record",
            ],
        ),
        (
            Mode::RecoverySkipsApplied,
            vec![
                RECOVERY_APPLIED,
                RECOVERY_RACE,
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                L_RECOVERY,
                L_REVOKED_SESSION,
                "AUDB-68/recovery-refused-for-other-ledger",
                "AUDB-68/recovery-refused-while-unregistered",
                L_REVOKED_AGENT,
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-stating-zero-refused-with-old-passkeys",
                "AUDB-68/refused-without-record-when-ledger-id-unreadable",
            ],
        ),
        (Mode::RefusedRemovalMoves, vec![REMOVAL_REFUSED]),
        (Mode::RefusedRecoveryMoves, vec![RECOVERY_REFUSED]),
        (Mode::RefusedRemovalLeavesRow, vec![REMOVAL_REFUSED]),
        (Mode::RefusedRecoveryLeavesRow, vec![RECOVERY_REFUSED]),
        (
            Mode::RemovalJumps,
            vec![REMOVAL_AHEAD, REMOVAL_SESSIONS, L_KEPT],
        ),
        (
            Mode::RecoveryJumps,
            vec![
                "AUDB-68/recovery-stops-before-unapplied",
                RECOVERY_RACE,
                RECOVERY_SESSIONS,
                L_RECOVERY,
            ],
        ),
        (
            Mode::RemovalKeepsPasskey,
            vec![
                REMOVAL_APPLIED,
                REMOVAL_AHEAD,
                "AUDB-68/removal-refused-for-acting-session",
                REMOVAL_RACE,
                REMOVAL_SESSIONS,
                REMOVAL_INTERRUPTED,
                REVOKED_REMOVAL,
                KEPT_TIME,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
                "AUDB-68/removal-without-record-while-unregistered",
            ],
        ),
        (
            Mode::RecoveryKeepsPasskey,
            vec![
                RECOVERY_APPLIED,
                "AUDB-68/recovery-stops-before-unapplied",
                RECOVERY_RACE,
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                KEPT_TIME,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-while-unregistered",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RemovalKeepsSessions,
            vec![
                REMOVAL_SESSIONS,
                REMOVAL_INTERRUPTED,
                REVOKED_REMOVAL,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ACTING,
                L_CUT_AGAIN,
                L_ENDED,
                L_TIMES,
            ],
        ),
        (
            Mode::RecoveryKeepsSessions,
            vec![
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/recovery-without-record-while-unregistered",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RemovalKeepsRecoverySessions,
            vec![
                REMOVAL_SESSIONS,
                REMOVAL_INTERRUPTED,
                REVOKED_REMOVAL,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
                L_TIMES,
            ],
        ),
        (
            Mode::InterruptedRemovalLeavesRow,
            vec![REMOVAL_INTERRUPTED, L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRemovalMovesApplied,
            vec![REMOVAL_INTERRUPTED, L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRemovalKeepsState,
            vec![REMOVAL_INTERRUPTED, L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRecoveryLeavesRow,
            vec![RECOVERY_INTERRUPTED, L_CUT_RECOVERY],
        ),
        (
            Mode::InterruptedRecoveryMovesApplied,
            vec![RECOVERY_INTERRUPTED, L_CUT_RECOVERY],
        ),
        (
            Mode::InterruptedRecoveryKeepsState,
            vec![RECOVERY_INTERRUPTED, L_CUT_RECOVERY],
        ),
        (
            Mode::InterruptedRecoveryLeavesLaterRow,
            vec![RECOVERY_INTERRUPTED],
        ),
        (
            Mode::RevokedRemovalKeepsSessions,
            vec![REVOKED_REMOVAL, L_AGAIN, L_TIMES],
        ),
        (
            Mode::RevokedRemovalRefused,
            vec![REVOKED_REMOVAL, L_AGAIN, L_TIMES],
        ),
        (
            Mode::RevokedRemovalRepeatsNotice,
            vec![REVOKED_REMOVAL, L_AGAIN],
        ),
        (
            Mode::RemovalSilent,
            vec![
                REMOVAL_SESSIONS,
                REMOVAL_INTERRUPTED,
                REVOKED_REMOVAL,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
            ],
        ),
        (
            Mode::RemovalSkipsNotice,
            vec![
                REMOVAL_SESSIONS,
                REMOVAL_INTERRUPTED,
                REVOKED_REMOVAL,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
            ],
        ),
        (
            Mode::RemovalSkipsRecord,
            vec![
                REMOVAL_SESSIONS,
                REMOVAL_INTERRUPTED,
                REVOKED_REMOVAL,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
            ],
        ),
        (
            Mode::RecoverySilent,
            vec![
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryKeepsOldCodes,
            vec![
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryDropsNewCodes,
            vec![
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RemovalRevokesOtherPasskeys,
            vec![
                REMOVAL_SETTLED,
                REMOVAL_SESSIONS,
                REVOKED_REMOVAL,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ACTING,
                L_CUT_AGAIN,
                L_ENDED,
            ],
        ),
        (
            Mode::RemovalEndsOtherSessions,
            vec![
                REMOVAL_SESSIONS,
                REVOKED_REMOVAL,
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ACTING,
                L_CUT_AGAIN,
                L_ENDED,
                L_TIMES,
            ],
        ),
        (
            Mode::RecoveryRevokesOtherPasskeys,
            vec![
                RECOVERY_SESSIONS,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryEndsOtherSessions,
            vec![
                RECOVERY_SESSIONS,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryKeepsRecoverySessions,
            vec![
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/recovery-without-record-while-unregistered",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryKeepsNormalSessions,
            vec![
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::InterruptedRemovalLeavesNotice,
            vec![REMOVAL_INTERRUPTED, L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRemovalLeavesRecord,
            vec![REMOVAL_INTERRUPTED, L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRecoveryLeavesNotice,
            vec![RECOVERY_INTERRUPTED, L_CUT_RECOVERY],
        ),
        (
            Mode::InterruptedRecoveryLeavesRecord,
            vec![RECOVERY_INTERRUPTED, L_CUT_RECOVERY],
        ),
        (
            Mode::RemovalKeepsLineages,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecoveryKeepsLineages,
            vec![
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RemovalRevokesFirstLineageOnly,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RemovalRevokesLastLineageOnly,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecoveryRevokesFirstLineageOnly,
            vec![
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryRevokesLastLineageOnly,
            vec![
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RemovalKeepsOtherClientLineages,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RemovalSkipsJtiRecords,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecoverySkipsJtiRecords,
            vec![
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RemovalRecordsLatestJtiOnly,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RemovalRecordsWithoutRevoking,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecoveryKeepsAgentLineages,
            vec![
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RemovalRevokesAgentLineages,
            vec![
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ACTING,
                L_CUT_AGAIN,
                L_ENDED,
                L_TIMES,
            ],
        ),
        (
            Mode::RemovalRevokesKeptLineages,
            vec![L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RemovalRevokesOtherPrincipalLineages,
            vec![
                L_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ACTING,
                L_CUT_AGAIN,
                L_ENDED,
                L_TIMES,
            ],
        ),
        (
            Mode::RecoveryRevokesOtherPrincipalLineages,
            vec![L_RECOVERY, L_REVOKED_SESSION, L_REVOKED_AGENT, L_UNRECORDED],
        ),
        (Mode::RevokedRemovalKeepsLineages, vec![L_AGAIN]),
        (
            Mode::InterruptedRemovalRevokesLineages,
            vec![L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRemovalRecordsJtis,
            vec![L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRecoveryRevokesLineages,
            vec![L_CUT_RECOVERY],
        ),
        (Mode::InterruptedRecoveryRecordsJtis, vec![L_CUT_RECOVERY]),
        (
            Mode::RemovalDeletesRowsWithoutRecords,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RemovalDeletesConsumedRows,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecoveryRevokesFirstRegistrationOnly,
            vec![
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryRevokesLastRegistrationOnly,
            vec![
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (Mode::RemovalSparesRevokedKeepLineages, vec![L_ACTING]),
        (Mode::RemovalSkipsRevokedSessionLineages, vec![L_ENDED]),
        (
            Mode::LineageNoticeOncePerOperation,
            vec![
                L_REMOVAL,
                L_KEPT,
                L_RECOVERY,
                L_AGAIN,
                L_REVOKED_SESSION,
                L_ENDED,
                L_REVOKED_AGENT,
                L_UNRECORDED,
            ],
        ),
        (
            Mode::LineageNoticeTwicePerLineage,
            vec![
                L_REMOVAL,
                L_KEPT,
                L_RECOVERY,
                L_AGAIN,
                L_REVOKED_SESSION,
                L_ENDED,
                L_REVOKED_AGENT,
                L_UNRECORDED,
            ],
        ),
        (
            Mode::LineageNoticePerJti,
            vec![
                L_REMOVAL,
                L_KEPT,
                L_RECOVERY,
                L_AGAIN,
                L_REVOKED_SESSION,
                L_ENDED,
                L_REVOKED_AGENT,
                L_UNRECORDED,
            ],
        ),
        (
            Mode::LineageNoticeForRevokedToo,
            vec![
                L_REMOVAL,
                L_KEPT,
                L_RECOVERY,
                L_AGAIN,
                L_REVOKED_SESSION,
                L_ENDED,
                L_REVOKED_AGENT,
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryDropsRegistrationLineageNotices,
            vec![L_RECOVERY, L_REVOKED_SESSION, L_REVOKED_AGENT, L_UNRECORDED],
        ),
        (
            Mode::LineageNoticeSkipsRevokedSession,
            vec![L_REVOKED_SESSION, L_ENDED],
        ),
        (
            Mode::RecoverySkipsRevokedSessionLineages,
            vec![L_REVOKED_SESSION],
        ),
        (
            Mode::RemovalRevokesOneClientPerSession,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RemovalRevokesKeptOtherClient,
            vec![L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecoveryNotEnforcedOnRotation,
            vec![L_RECOVERY, L_REVOKED_SESSION, L_REVOKED_AGENT, L_UNRECORDED],
        ),
        (
            Mode::RemovalBlocksAgentRotation,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (Mode::RemovalForeignKeepSkipsLineages, vec![L_ACTING]),
        (
            Mode::InterruptedRemovalRevokesAtCommit,
            vec![L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRecoveryRevokesAtCommit,
            vec![L_CUT_RECOVERY],
        ),
        (
            Mode::InterruptedKeptRemovalRevokes,
            vec![L_CUT_REMOVAL, L_CUT_KEPT],
        ),
        (Mode::InterruptedAgainRemovalRevokes, vec![L_CUT_AGAIN]),
        (
            Mode::RevokedKeptRemovalKeepsLineages,
            vec![L_AGAIN, L_ACTING],
        ),
        (Mode::RemovalUnknownKeepSkipsLineages, vec![L_ACTING]),
        (
            Mode::RecoverySkipsRevokedRegistrationLineages,
            vec![L_REVOKED_AGENT],
        ),
        (
            Mode::RemovalDeletesRecordedConsumedRows,
            vec![L_REMOVAL, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecoveryForgetsConsumed,
            vec![L_RECOVERY, L_REVOKED_SESSION, L_REVOKED_AGENT, L_UNRECORDED],
        ),
        (Mode::InterruptedAgainKeptRemovalRevokes, vec![L_CUT_AGAIN]),
        (Mode::RevokedRemovalWithoutKeptDoesNothing, vec![L_ACTING]),
        (
            Mode::RecordedKeptRemovalKeepsSessions,
            vec![L_KEPT, L_AGAIN, L_ENDED, L_TIMES],
        ),
        (
            Mode::RecordedRemovalEndsKeptSession,
            vec![REVOKED_REMOVAL, L_KEPT, L_AGAIN, L_ENDED, L_TIMES],
        ),
        (
            Mode::RecordedRemovalKeepsWrongSession,
            vec![L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::InterruptedKeptRemovalEndsSessions,
            vec![L_CUT_REMOVAL, L_CUT_KEPT, L_CUT_AGAIN],
        ),
        (
            Mode::LineageRevocationForgetsConsumed,
            vec![
                L_REMOVAL,
                L_KEPT,
                L_RECOVERY,
                L_AGAIN,
                L_REVOKED_SESSION,
                L_ENDED,
                L_REVOKED_AGENT,
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecordedKeptRemovalKeepsPasskey,
            vec![
                REMOVAL_APPLIED,
                REMOVAL_AHEAD,
                REMOVAL_RACE,
                L_KEPT,
                L_ENDED,
            ],
        ),
        (
            Mode::RecordedKeptRemovalSkipsApplied,
            vec![
                REMOVAL_APPLIED,
                REMOVAL_RACE,
                REVOKED_REMOVAL,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
                "AUDB-68/removal-refused-for-other-ledger",
                "AUDB-68/removal-refused-while-unregistered",
                "AUDB-68/removal-refused-without-record",
            ],
        ),
        (
            Mode::RecordedKeptRemovalConfirms,
            vec![REMOVAL_KEEPS, REMOVAL_RACE, L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecordedKeptRemovalSkipsNotice,
            vec![L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::RecordedKeptRemovalSkipsRecord,
            vec![L_KEPT, L_AGAIN, L_ENDED],
        ),
        (
            Mode::InterruptedKeptRemovalRevokesPasskey,
            vec![L_CUT_REMOVAL, L_CUT_KEPT],
        ),
        (
            Mode::RecoveryWithRevokedHolderKeepsPasskeys,
            vec![L_REVOKED_SESSION, L_REVOKED_AGENT],
        ),
        (
            Mode::RecordedKeptRemovalRepeatsNotice,
            vec![REVOKED_REMOVAL, L_AGAIN],
        ),
        (
            Mode::RecordedKeptRemovalRevokesWrongPasskey,
            vec![
                REMOVAL_APPLIED,
                REMOVAL_AHEAD,
                REMOVAL_REFUSED,
                REMOVAL_RACE,
                REVOKED_REMOVAL,
                REFUSED_CHANGES,
                L_KEPT,
                L_AGAIN,
                L_ENDED,
            ],
        ),
        (
            Mode::RecordedKeptRemovalAcceptsForeign,
            vec![REMOVAL_REFUSED, REFUSED_CHANGES],
        ),
        (
            Mode::RecordedForeignKeepRemovalAcceptsForeign,
            vec![
                REMOVAL_REFUSED,
                "AUDB-68/removal-refused-for-acting-session",
                L_ACTING,
            ],
        ),
        (
            Mode::RecordedOwnerKeepRemovalAcceptsForeign,
            vec![
                REMOVAL_REFUSED,
                "AUDB-68/removal-refused-for-acting-session",
                L_ACTING,
            ],
        ),
        (
            Mode::RecordedKeptRemovalAcceptsMissing,
            vec![REMOVAL_REFUSED, REFUSED_CHANGES],
        ),
        (Mode::RecordedKeptRemovalJumps, vec![REMOVAL_AHEAD, L_KEPT]),
        (
            Mode::RecordedKeptRemovalPassesSettled,
            vec![REMOVAL_SETTLED, REMOVAL_RACE, REFUSED_CHANGES, L_KEPT],
        ),
        (
            Mode::RecordedKeptRemovalConfirmsFromSome,
            vec![REMOVAL_KEEPS, REMOVAL_RACE],
        ),
        (
            Mode::RevokedRemovalSkipsNotice,
            vec![REVOKED_REMOVAL, L_AGAIN],
        ),
        (
            Mode::RevokedRemovalSkipsRecord,
            vec![REVOKED_REMOVAL, L_AGAIN],
        ),
        (
            Mode::RecoverySkipsRecord,
            vec![
                RECOVERY_SESSIONS,
                RECOVERY_INTERRUPTED,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::RecoveryRevokesNewPasskey,
            vec![
                RECOVERY_APPLIED,
                "AUDB-68/recovery-stops-before-unapplied",
                RECOVERY_RACE,
                L_RECOVERY,
                L_REVOKED_SESSION,
                L_REVOKED_AGENT,
                "AUDB-68/recovery-without-record-needs-zero-stated",
            ],
        ),
        (
            Mode::InterruptedUnkeptRemovalEndsSessions,
            vec![L_CUT_REMOVAL, L_CUT_AGAIN],
        ),
        (
            Mode::InterruptedRevokedHolderRecoveryEndsSessions,
            vec![L_CUT_RECOVERY],
        ),
        (
            Mode::RecordedUnknownKeepRemovalKeepsPasskey,
            vec!["AUDB-68/removal-refused-for-acting-session", L_ACTING],
        ),
        (
            Mode::RecordedUnknownKeepRemovalAcceptsForeign,
            vec!["AUDB-68/removal-refused-for-acting-session", L_ACTING],
        ),
        (
            Mode::RemovalIgnoresBehindUnapplied,
            vec![REMOVAL_AHEAD, REMOVAL_SESSIONS, L_KEPT],
        ),
        (
            Mode::RecoveryIgnoresBehindUnapplied,
            vec![
                "AUDB-68/recovery-stops-before-unapplied",
                RECOVERY_SESSIONS,
                L_RECOVERY,
            ],
        ),
        (
            Mode::BehindUnappliedKeepsSessions,
            vec![REMOVAL_SESSIONS, RECOVERY_SESSIONS, L_KEPT, L_RECOVERY],
        ),
        (
            Mode::BehindUnappliedSkipsRecord,
            vec![REMOVAL_SESSIONS, RECOVERY_SESSIONS, L_KEPT, L_RECOVERY],
        ),
        (Mode::RefusedRemovalEndsActorSessions, vec![REFUSED_CHANGES]),
        (
            Mode::RefusedRemovalEndsTargetSessions,
            vec![REFUSED_CHANGES],
        ),
        (Mode::RefusedRemovalNotifies, vec![REFUSED_CHANGES]),
        (Mode::RefusedRemovalRecords, vec![REFUSED_CHANGES]),
        (
            Mode::RefusedRecoveryEndsSessions,
            vec![
                REFUSED_CHANGES,
                "AUDB-68/recovery-stating-zero-refused-with-old-passkeys",
            ],
        ),
        (
            Mode::RefusedRecoveryNotifies,
            vec![
                REFUSED_CHANGES,
                "AUDB-68/recovery-stating-zero-refused-with-old-passkeys",
            ],
        ),
        (
            Mode::SettledRemovalEndsSessions,
            vec![REFUSED_CHANGES, L_KEPT],
        ),
        (Mode::SettledRecoveryNotifies, vec![REFUSED_CHANGES]),
        (Mode::BehindRemovalKeepsLineages, vec![L_KEPT]),
        (Mode::BehindRecoveryKeepsLineages, vec![L_RECOVERY]),
        (Mode::BehindRemovalSkipsJtiRecords, vec![L_KEPT]),
        (Mode::BehindRecoverySkipsJtiRecords, vec![L_RECOVERY]),
        (Mode::BehindKeptRemovalKeepsSessions, vec![L_KEPT]),
        (Mode::BehindKeptRemovalSkipsNotice, vec![L_KEPT]),
        (Mode::BehindKeptRemovalSkipsRecord, vec![L_KEPT]),
        (Mode::SettledRemovalRevokesLineages, vec![L_KEPT]),
        (
            Mode::SettledKeptRemovalEndsSessions,
            vec![REFUSED_CHANGES, L_KEPT],
        ),
        (
            Mode::UnrecordedPasses,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRemovalPasses,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/removal-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRecoveryPasses,
            vec![
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRefusalRevokes,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRefusalRevokesLineages,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
            ],
        ),
        (
            Mode::UnrecordedRefusalUsesRecoverySession,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
            ],
        ),
        (
            Mode::UnrecordedRefusalNotifies,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRefusalRecords,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRefusalMovesApplied,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRefusalConfirms,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
            ],
        ),
        (
            Mode::UnrecordedNoneAsZero,
            vec![
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/recovery-without-record-while-unregistered",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::ZeroStatedRefused,
            vec!["AUDB-68/recovery-without-record-needs-zero-stated"],
        ),
        (
            Mode::ZeroStatedTrusted,
            vec!["AUDB-68/recovery-stating-zero-refused-with-old-passkeys"],
        ),
        (
            Mode::UnrecordedRefusedWhileUnregistered,
            vec![
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
                L_UNRECORDED,
            ],
        ),
        (
            Mode::UnrecordedRefusesAsDifferent,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRefusesAsUnregistered,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRefusesAsConsumed,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/recovery-refused-without-record",
                "AUDB-68/recovery-without-record-needs-zero-stated",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedTargetCheckedFirst,
            vec!["AUDB-68/removal-refused-without-record"],
        ),
        (
            Mode::UnrecordedKeptRemovalPasses,
            vec![
                "AUDB-68/removal-refused-without-record",
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/refused-without-record-when-ledger-id-unreadable",
            ],
        ),
        (
            Mode::UnrecordedPassesBeforeFirstApplied,
            vec![
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedRemembersUnregistered,
            vec![
                "AUDB-68/removal-without-record-while-unregistered",
                "AUDB-68/recovery-without-record-while-unregistered",
            ],
        ),
        (
            Mode::UnrecordedForeignTargetConsumed,
            vec!["AUDB-68/removal-refused-without-record"],
        ),
        (
            Mode::TargetRefusalSaysRecordRequired,
            vec![
                "AUDB-68/refused-removal-keeps-numbers",
                "AUDB-68/refused-recovery-keeps-numbers",
                "AUDB-70/recovery-refused-at-settled-gap",
                "AUDB-70/recovery-races-settle",
                "AUDB-68/refused-operation-changes-nothing",
            ],
        ),
        (
            Mode::RacedRemovalKeepsPasskey,
            vec!["AUDB-70/removal-races-settle"],
        ),
        (
            Mode::RacedRecoveryKeepsPasskey,
            vec!["AUDB-70/recovery-races-settle"],
        ),
        (Mode::RecordedRemovalChangesKeptCreation, vec![L_TIMES]),
        (Mode::RecordedRemovalChangesKeptExpiry, vec![L_TIMES]),
        (Mode::UnrecordedRecoveryForgetsConsumed, vec![L_UNRECORDED]),
        (
            Mode::UnrecordedRecoveryDropsLineageNotices,
            vec![L_UNRECORDED],
        ),
        (
            Mode::UnrecordedRecoveryDoublesLineageNotices,
            vec![L_UNRECORDED],
        ),
        (
            Mode::ZeroStatedKeepsSessions,
            vec!["AUDB-68/recovery-without-record-needs-zero-stated"],
        ),
        (
            Mode::ZeroStatedKeepsLineages,
            vec!["AUDB-68/recovery-without-record-needs-zero-stated"],
        ),
        (
            Mode::ZeroStatedSkipsNotice,
            vec!["AUDB-68/recovery-without-record-needs-zero-stated"],
        ),
        (
            Mode::ZeroStatedConfirms,
            vec!["AUDB-68/recovery-without-record-needs-zero-stated"],
        ),
        (
            Mode::UnreadablePasses,
            vec!["AUDB-68/refused-without-record-when-ledger-id-unreadable"],
        ),
        (
            Mode::UnreadableRejects,
            vec!["AUDB-68/refused-without-record-when-ledger-id-unreadable"],
        ),
        (
            Mode::UnreadableRevokes,
            vec!["AUDB-68/refused-without-record-when-ledger-id-unreadable"],
        ),
    ] {
        assert_eq!(failed_ids(&backed_report(mode)), ids, "{mode:?}");
        // 台帳の適用の表は、これらの形を見ない。
        application_report(mode).assert_clean();
    }
}

/// 操作中のセッションの条件を見ない・一部だけ見る・拒否して一部を書く形は、拒否のケースが落とす（`SESS-38`）。
#[test]
fn broken_acting_session_checks_fail_the_refusal_cases() {
    const BASE: &str = "AUDB-68/removal-refused-for-acting-session";
    const LINEAGES: &str = "AUDB-18/recorded-removal-refused-for-acting-session-keeps-lineages";
    for (mode, ids) in [
        (Mode::ActingIgnored, vec![BASE, LINEAGES]),
        (Mode::ActingUnstoredPasses, vec![BASE, LINEAGES]),
        (Mode::ActingForeignPasses, vec![BASE, LINEAGES]),
        (Mode::ActingRevokedPasses, vec![BASE, LINEAGES]),
        (
            Mode::ActingRefusalSettles,
            vec!["AUDB-68/refused-removal-keeps-numbers", BASE, LINEAGES],
        ),
        (Mode::ActingRefusalEndsSessions, vec![LINEAGES]),
        // 拒否して系列を失効させる形はセッションも失効するので、期限の 1 ミリ秒前の削除も拒まれる。
        (Mode::ActingRefusalRevokesLineages, vec![BASE, LINEAGES]),
        (Mode::ActingRefusalNotifies, vec![LINEAGES]),
    ] {
        assert_eq!(failed_ids(&backed_report(mode)), ids, "{mode:?}");
    }
}

// 記録つきの削除だけが 1 条件を省く形は、操作中のセッションの拒否のケースだけが落とす。
#[test]
fn recorded_removal_condition_faults() {
    const BASE: &str = "AUDB-68/removal-refused-for-acting-session";
    const LINEAGES: &str = "AUDB-18/recorded-removal-refused-for-acting-session-keeps-lineages";
    for mode in [
        Mode::RecordedRemovalSkipsExpiry,
        Mode::RecordedRemovalSkipsIdle,
        Mode::RecordedRemovalSkipsScope,
    ] {
        assert_eq!(
            failed_ids(&backed_report(mode)),
            [BASE, LINEAGES],
            "{mode:?}"
        );
    }
}

// 保存せずに ID だけを返す準備は、期限の 1 ミリ秒前の確認か復旧のセッションの件数で落ちる。
#[test]
fn an_unusable_seed_that_stores_nothing_is_detected() {
    const BASE: &str = "AUDB-68/removal-refused-for-acting-session";
    const LINEAGES: &str = "AUDB-18/recorded-removal-refused-for-acting-session-keeps-lineages";
    for mode in [
        Mode::UnusableSeedSkipsStore,
        Mode::UnusableRecoverySeedSkipsStore,
    ] {
        assert_eq!(
            failed_ids(&backed_report(mode)),
            [BASE, LINEAGES],
            "{mode:?}"
        );
    }
}

fn raw_report(mode: Mode) -> Report {
    block_on(suite::ledger_raw_records_report("fake", || Fake::new(mode)))
}

const RAW_READ: &str = "AUDB-68/raw-record-read-as-stored";
const RAW_APPLY: &str = "ORST-13/raw-record-not-applied";
const RAW_CONFIRM: &str = "AUDB-70/raw-record-keeps-difference";

#[test]
fn audb68_raw_record_cases_pass_correct_forms_and_candidates() {
    for mode in [
        Mode::Correct,
        Mode::Gaps,
        Mode::RefusesUnusualAppend,
        Mode::RetriesConfirmOnce,
    ] {
        let report = raw_report(mode);
        report.assert_clean();
        assert_eq!(report.executed(), 3);
    }
    let keyed = block_on(suite::ledger_raw_records_report("keyed", keyed_pair));
    keyed.assert_clean();
    assert_eq!(case_ids(&keyed), [RAW_READ, RAW_APPLY, RAW_CONFIRM]);
}

// 組の委譲を、別の型の台帳の候補でも通す。
#[test]
fn audb68_effects_cases_pass_the_paired_candidate() {
    let report = block_on(suite::ledger_effects_report("keyed", keyed_pair));
    report.assert_clean();
    assert_eq!(report.executed(), 6);
}

// 共有の保存先に前の表と前の回の記録が残っていても成り立つ。
#[test]
fn audb68_raw_record_cases_pass_repeatedly_on_one_store() {
    for mode in [Mode::Correct, Mode::Gaps] {
        let shared = Arc::new(Mutex::new(State::default()));
        let factory = || Fake(mode, Arc::clone(&shared));
        block_on(suite::tombstone_ledger("fake", factory));
        block_on(suite::ledger_application("fake", factory));
        for _ in 0..2 {
            block_on(suite::ledger_raw_records("fake", factory));
        }
    }
}

#[test]
fn audb68_broken_forms_fail_the_aimed_raw_record_cases() {
    for (mode, ids) in [
        (
            Mode::ReadFillsMissingActor,
            vec![RAW_READ, RAW_APPLY, RAW_CONFIRM],
        ),
        (
            Mode::ReadDropsRefusedRecords,
            vec![RAW_READ, RAW_APPLY, RAW_CONFIRM],
        ),
        (Mode::HidesSkippedAutomatic, vec![RAW_APPLY]),
        (Mode::AppliesAutomatic, vec![RAW_APPLY, RAW_CONFIRM]),
        (Mode::HidesSkipped, vec![RAW_APPLY, RAW_CONFIRM]),
        (Mode::AdvancesPastSkipped, vec![RAW_APPLY, RAW_CONFIRM]),
        // 3 件目は足した記録が末尾なので、後続を進める形は落ちない。
        (Mode::ContinuesAfterSkipped, vec![RAW_APPLY]),
        (Mode::AppliesSkippedDisable, vec![RAW_APPLY]),
        (Mode::ConfirmTakesAnyNumber, vec![RAW_CONFIRM]),
    ] {
        assert_eq!(failed_ids(&raw_report(mode)), ids, "{mode:?}");
    }
}

// 読み取りを壊す形は、追記の操作だけを使う 2 つの表では落ちない。
#[test]
fn audb68_broken_reads_pass_the_tables_that_only_append() {
    for mode in [Mode::ReadFillsMissingActor, Mode::ReadDropsRefusedRecords] {
        ledger_report(mode).assert_clean();
        application_report(mode).assert_clean();
    }
}

fn effects_report(mode: Mode) -> Report {
    block_on(suite::ledger_effects_report("fake", || Fake::new(mode)))
}

#[test]
fn audb68_effects_cases_pass_correct_forms() {
    for mode in [Mode::Correct, Mode::Gaps, Mode::RefusesUnusualAppend] {
        let report = effects_report(mode);
        report.assert_clean();
        assert_eq!(report.executed(), 6);
        let shared = Arc::new(Mutex::new(State::default()));
        for _ in 0..2 {
            block_on(suite::ledger_application("fake", || {
                Fake(mode, Arc::clone(&shared))
            }));
            block_on(suite::ledger_effects("fake", || {
                Fake(mode, Arc::clone(&shared))
            }));
        }
    }
}

const FX_KINDS: &str = "AUDB-68/reapply-applies-each-kind";
const FX_LATEST: &str = "ORST-5/reapply-follows-latest-state";
const FX_AGAIN: &str = "AUDB-68/reapply-again-keeps-state";
const FX_RACE: &str = "AUDB-68/concurrent-reapply-keeps-state";
const FX_LATE: &str = "ORST-5/older-record-arriving-late";
const FX_SKIP: &str = "ORST-13/skipped-record-keeps-state";

// どの形も番号と接続の一覧は正しいので、状態を読まない表には合格する。
#[test]
fn audb68_broken_effects_fail_only_the_state_table() {
    let all = vec![FX_KINDS, FX_LATEST, FX_AGAIN, FX_RACE, FX_LATE, FX_SKIP];
    let dropped = vec![FX_KINDS, FX_AGAIN, FX_RACE, FX_SKIP];
    for (mode, ids) in [
        (Mode::EffectsDropPrincipal, all.clone()),
        (Mode::EffectsDropCredential, dropped.clone()),
        (Mode::EffectsDropKey, dropped.clone()),
        (Mode::EffectsNoApiKeys, all.clone()),
        (
            Mode::EffectsApiKeysFollowLatest,
            vec![FX_LATEST, FX_AGAIN, FX_RACE, FX_SKIP],
        ),
        (Mode::EffectsRewritesStateOnRepeat, vec![FX_AGAIN, FX_RACE]),
        (Mode::EffectsStaleStateWrite, vec![FX_RACE]),
        (
            Mode::EffectsReactivatesDeleted,
            vec![FX_LATEST, FX_AGAIN, FX_SKIP],
        ),
        (Mode::EffectsOlderStopWins, vec![FX_LATE]),
        (
            Mode::EffectsRewritesCredentialTime,
            vec![FX_AGAIN, FX_RACE, FX_SKIP],
        ),
        (
            Mode::EffectsRewritesKeyTime,
            vec![FX_AGAIN, FX_RACE, FX_SKIP],
        ),
        (Mode::EffectsAppliesSkippedPrincipal, vec![FX_SKIP]),
        (Mode::EffectsAppliesSkippedCredential, vec![FX_SKIP]),
        (Mode::EffectsAppliesSkippedKey, vec![FX_SKIP]),
        (
            Mode::EffectsChangesUnrecorded,
            vec![FX_KINDS, FX_LATEST, FX_AGAIN, FX_RACE, FX_SKIP],
        ),
        (
            Mode::EffectsApiKeysOverwrite,
            vec![FX_AGAIN, FX_RACE, FX_LATE],
        ),
        (
            Mode::EffectsStateWriteClearsContact,
            vec![FX_LATEST, FX_AGAIN, FX_SKIP],
        ),
        (
            Mode::EffectsStopsDeleted,
            vec![FX_LATEST, FX_AGAIN, FX_SKIP],
        ),
        (Mode::EffectsFirstPerKind, vec![FX_AGAIN, FX_RACE, FX_SKIP]),
        (Mode::EffectsLastPerKind, vec![FX_AGAIN, FX_RACE, FX_SKIP]),
        (Mode::EffectsPicksLatestBeforeActor, vec![FX_SKIP]),
        (
            Mode::EffectsContactWriteReactivates,
            vec![FX_LATEST, FX_SKIP],
        ),
        (
            Mode::EffectsApiKeysWriteReactivates,
            vec![FX_LATEST, FX_SKIP],
        ),
        (Mode::EffectsOneApiKeysRevocation, vec![FX_LATEST, FX_SKIP]),
        (
            Mode::EffectsPicksLatestDestructive,
            vec![FX_AGAIN, FX_RACE, FX_SKIP],
        ),
        (Mode::EffectsDropsBehindSkipped, vec![FX_SKIP]),
        (Mode::EffectsTwoPerKind, vec![FX_AGAIN, FX_RACE]),
        (
            Mode::EffectsStampsApplyTime,
            vec![FX_KINDS, FX_AGAIN, FX_RACE, FX_SKIP],
        ),
        (
            Mode::EffectsTruncatesTime,
            vec![FX_KINDS, FX_AGAIN, FX_RACE, FX_SKIP],
        ),
        (
            Mode::EffectsNewerRecordMovesTime,
            vec![FX_AGAIN, FX_RACE, FX_SKIP],
        ),
        (Mode::EffectsLowersTime, vec![FX_AGAIN]),
        (Mode::EffectsCollapsesBatchPerTarget, vec![FX_AGAIN]),
    ] {
        assert_eq!(failed_ids(&effects_report(mode)), ids, "{mode:?}");
        application_report(mode).assert_clean();
        raw_report(mode).assert_clean();
    }
    let go_back = Mode::EffectsDeletedApiKeysGoBack;
    assert_eq!(
        failed_ids(&effects_report(go_back)),
        vec![FX_LATEST, FX_SKIP]
    );
    // 接続の一覧の確かめ。同じ形は適用の表でも落ちるので、上の並びに入れない。
    let connection = Mode::EffectsPicksLatestConnection;
    assert_eq!(failed_ids(&effects_report(connection)), vec![FX_SKIP]);
}

/// 削除を終端として後の API Key のまとめての失効を無視する保存先は合格する（対照。#8304）。
#[test]
fn audb68_ignoring_a_revocation_after_deletion_passes() {
    let mode = Mode::EffectsIgnoresRevocationAfterDeletion;
    effects_report(mode).assert_clean();
    application_report(mode).assert_clean();
    raw_report(mode).assert_clean();
}

/// 番号の順に届かない記録で最小の番号の時刻に合わせる保存先は合格する（対照。どの記録の時刻にするかは未定。
/// `D-2026-12-31-3` の (3)(r)）。
#[test]
fn audb68_aligning_to_the_oldest_record_passes() {
    let mode = Mode::EffectsAlignsToOldestRecord;
    effects_report(mode).assert_clean();
    application_report(mode).assert_clean();
    raw_report(mode).assert_clean();
    backed_report(mode).assert_clean();
}

fn invitations_report(store: &WithInvitations) -> Report {
    block_on(suite::ledger_invitations_report("fake", || store.clone()))
}

#[test]
fn life10_invitation_cases_pass_the_correct_form_repeatedly() {
    let store = WithInvitations::new(Broken::None);
    for _ in 0..2 {
        let report = invitations_report(&store);
        report.assert_clean();
        assert_eq!(report.executed(), 5);
    }
}

/// `Retryable` はやり直してよい失敗なので、返す保存先を落とさない（AUDB-6）。
#[test]
fn life10_a_store_returning_retryable_passes() {
    let report = invitations_report(&WithInvitations::new(Broken::BusyEveryOther));
    report.assert_clean();
    assert_eq!(report.executed(), 5);
}

#[test]
fn life10_broken_forms_fail_the_aimed_invitation_cases() {
    const ONE_BATCH: &str = "LIFE-10/reapply-stop-and-resume-in-one-batch";
    const OLDER: &str = "LIFE-10/reapply-older-stop-after-resume";
    const DELETION: &str = "LIFE-10/reapply-deletion";
    const AGAIN: &str = "LIFE-10/reapply-again-keeps-new-invitation";
    const STOP: &str = "LIFE-10/reapply-stop-then-resume-later";
    for (broken, ids) in [
        (Broken::KeepsOnStop, vec![STOP, ONE_BATCH, OLDER, AGAIN]),
        (Broken::RevokesOnResume, vec![STOP]),
        (Broken::FinalStateOnly, vec![ONE_BATCH, AGAIN]),
        (Broken::KeepsOnOlderStop, vec![OLDER]),
        (Broken::KeepsOnDeletion, vec![DELETION]),
        (Broken::RevokesAgain, vec![AGAIN]),
    ] {
        let report = invitations_report(&WithInvitations::new(broken));
        assert_eq!(failed_ids(&report), ids, "{broken:?}");
    }
}

fn identity_report(mode: Mode) -> Report {
    block_on(suite::ledger_identity_report("fake", || Fake::new(mode)))
}

const ID_UNREGISTERED: &str = "AUDB-68/ledger-id-unregistered";
const ID_OTHER: &str = "AUDB-68/ledger-id-other-ledger";
const ID_ONCE: &str = "AUDB-68/ledger-id-register-once";
const ID_RACE: &str = "AUDB-68/ledger-id-concurrent-registration";
const ID_BEHIND: &str = "AUDB-70/ledger-behind-is-not-confirmed";

// 契約どおりの形は全ケースに合格する（対照）。
#[test]
fn a_correct_form_passes_the_ledger_identity_table() {
    let report = identity_report(Mode::Correct);
    report.assert_clean();
    assert_eq!(report.executed(), 5);
}

#[test]
fn broken_ledger_identity_forms_fail_only_the_aimed_cases() {
    for (mode, want) in [
        (Mode::RegisterOverwrites, vec![ID_ONCE, ID_RACE]),
        (Mode::RegisterAcceptsOther, vec![ID_ONCE, ID_RACE]),
        // 適用の準備が同じ ID を登録し直すので、登録を使う全てのケースが落ちる。
        (
            Mode::RegisterRefusesSame,
            vec![ID_UNREGISTERED, ID_OTHER, ID_ONCE, ID_BEHIND],
        ),
        (Mode::RegisteredIsNone, vec![ID_OTHER, ID_ONCE, ID_RACE]),
        (Mode::RegisterReadsBeforeWriting, vec![ID_RACE]),
        (
            Mode::ReapplyIgnoresLedgerId,
            vec![ID_UNREGISTERED, ID_OTHER],
        ),
        (Mode::SettleIgnoresLedgerId, vec![ID_UNREGISTERED, ID_OTHER]),
        (
            Mode::ConfirmIgnoresLedgerId,
            vec![ID_UNREGISTERED, ID_OTHER],
        ),
        (Mode::UnregisteredPasses, vec![ID_UNREGISTERED]),
        (Mode::EmptySkipsLedgerId, vec![ID_UNREGISTERED, ID_OTHER]),
        (
            Mode::ReapplyWritesThenRefusesId,
            vec![ID_UNREGISTERED, ID_OTHER],
        ),
        (Mode::MarkIgnoresLedgerId, vec![ID_UNREGISTERED, ID_OTHER]),
        (
            Mode::RecordedRefusalLeavesRow,
            vec![ID_UNREGISTERED, ID_OTHER],
        ),
        (
            Mode::RecordedRefusalMovesApplied,
            vec![ID_UNREGISTERED, ID_OTHER],
        ),
        (
            Mode::RecordedRefusalConfirms,
            vec![ID_UNREGISTERED, ID_OTHER],
        ),
        (Mode::RecordedSwapsRefusals, vec![ID_UNREGISTERED, ID_OTHER]),
        (Mode::RecordedUnregisteredPasses, vec![ID_UNREGISTERED]),
        (Mode::RecordedSkipsDoneNumber, vec![ID_OTHER]),
        (Mode::RecordedRefusesAsConsumed, vec![ID_OTHER]),
        (Mode::RecordedRefusesAsUnknown, vec![ID_OTHER]),
        (Mode::OtherLedgerIsUnmatched, vec![ID_OTHER]),
        (Mode::OtherLedgerConfirms, vec![ID_OTHER]),
        (Mode::ConfirmAtOrBelowApplied, vec![ID_BEHIND]),
        (Mode::ConfirmTakesAnyNumber, vec![ID_BEHIND]),
    ] {
        assert_eq!(failed_ids(&identity_report(mode)), want, "{mode:?}");
    }
}

// 使い回した保存先は、登録を要るケースの始めの確かめで落ちる（空振りで合格しない）。
#[test]
fn a_reused_store_does_not_pass_the_ledger_identity_table() {
    let shared = Fake::new(Mode::Correct);
    let report = block_on(suite::ledger_identity_report("shared", || {
        Fake(shared.0, shared.1.clone())
    }));
    assert_eq!(failed_ids(&report), [ID_OTHER, ID_ONCE, ID_RACE, ID_BEHIND]);
}

// 台帳の ID の壊れ方は、ID の表を足す前の適用の表（再適用・欠番・番号の確かめ）には合格する。
#[test]
fn broken_ledger_identity_forms_pass_the_application_table() {
    for mode in [
        Mode::RegisterOverwrites,
        Mode::RegisterAcceptsOther,
        Mode::RegisteredIsNone,
        Mode::RegisterReadsBeforeWriting,
        Mode::ReapplyIgnoresLedgerId,
        Mode::SettleIgnoresLedgerId,
        Mode::ConfirmIgnoresLedgerId,
        Mode::UnregisteredPasses,
        Mode::EmptySkipsLedgerId,
        Mode::ReapplyWritesThenRefusesId,
        Mode::OtherLedgerIsUnmatched,
        Mode::OtherLedgerConfirms,
        Mode::MarkIgnoresLedgerId,
        Mode::RecordedRefusalLeavesRow,
        Mode::RecordedRefusalMovesApplied,
        Mode::RecordedRefusalConfirms,
        Mode::RecordedSwapsRefusals,
        Mode::RecordedUnregisteredPasses,
        Mode::RecordedSkipsDoneNumber,
        Mode::RecordedRefusesAsConsumed,
        Mode::RecordedRefusesAsUnknown,
    ] {
        assert!(failed_ids(&application_report(mode)).is_empty(), "{mode:?}");
    }
}

// 追記の戻りの台帳の ID の壊れ方と、拒否の前に失効させる形は、狙いのケースで落ちる（AUDB-68）。
#[test]
fn broken_ledger_id_forms_fail_the_append_and_recorded_cases() {
    for mode in [Mode::AppendReturnsFixedId, Mode::AppendReturnsIdPerCall] {
        assert_eq!(
            failed_ids(&ledger_report(mode)),
            ["AUDB-68/append-read-back"],
            "{mode:?}"
        );
    }
    assert_eq!(
        failed_ids(&backed_report(Mode::RecordedRefusalRevokes)),
        [
            "AUDB-68/removal-refused-for-other-ledger",
            "AUDB-68/removal-refused-while-unregistered",
            "AUDB-68/recovery-refused-for-other-ledger",
            "AUDB-68/recovery-refused-while-unregistered",
        ]
    );
}

fn settlement_report(mode: Mode) -> Report {
    block_on(suite::ledger_settlement_report("fake", || Fake::new(mode)))
}

#[test]
fn audb70_settlement_record_cases_pass_correct_forms() {
    for mode in [Mode::Correct, Mode::Gaps, Mode::RefusesUnusualAppend] {
        let report = settlement_report(mode);
        report.assert_clean();
        assert_eq!(report.executed(), 3);
        let shared = Arc::new(Mutex::new(State::default()));
        for _ in 0..2 {
            block_on(suite::ledger_settlement("fake", || {
                Fake(mode, Arc::clone(&shared))
            }));
        }
    }
}

#[test]
fn audb70_broken_settlement_records_fail_the_aimed_cases() {
    const RECORDED: &str = "AUDB-70/settlement-is-recorded";
    const FAILURE: &str = "AUDB-70/settlement-record-failure-changes-nothing";
    const REFUSED: &str = "AUDB-70/refused-settlement-leaves-no-record";
    for (mode, ids) in [
        (Mode::SettleRecordsNothing, &[RECORDED, FAILURE][..]),
        (Mode::SettleRecordsOtherOperator, &[RECORDED, FAILURE]),
        (Mode::SettleRecordsOtherTime, &[RECORDED, FAILURE]),
        (Mode::SettleRecordsDropsNumbers, &[RECORDED, FAILURE]),
        (Mode::SettleRecordsOnce, &[RECORDED]),
        (Mode::SettleIgnoresRecordFailure, &[FAILURE]),
        (Mode::SettleRecordsBeforeRefusing, &[FAILURE, REFUSED]),
        (Mode::SettleWritesBeforeRecordFailure, &[FAILURE]),
    ] {
        assert_eq!(failed_ids(&settlement_report(mode)), ids, "{mode:?}");
    }
}

/// 停止・再開・削除の表のうち、拒否を見るケース。
const REFUSALS: &[&str] = &[
    "-other-ledger",
    "-record-unregistered",
    "-missing-record",
    "/suspend-no-ledger",
    "/delete-no-ledger",
    "/after-delete",
    "-by-stopped-self",
    "-wrong-state",
    "-stale-version",
    "-deleted",
    "-dead-session",
    "-by-stopped-actor",
    "-by-removed-actor",
    "-concurrent",
];

/// 本人の停止・再開・削除の表は、正しい形と混雑の対照で落ちず、壊した形は狙いのケースだけが落ちる。
#[test]
fn principal_state_cases_fail_only_on_their_targets() {
    use principal_state::{Broken, WithStates};
    let failed = |broken: Broken| {
        let table = contract::principal_state::cases::<WithStates>();
        let report = block_on(run_cases("fake", move || WithStates::new(broken), &table));
        let mut ids: Vec<&str> = report
            .outcomes()
            .iter()
            .filter(|o| o.failure().is_some())
            .map(|o| o.id())
            .collect();
        ids.sort_unstable();
        (report.outcomes().len(), ids)
    };
    let both = |name: &str| {
        let table = contract::principal_state::cases::<WithStates>();
        table
            .iter()
            .map(|case| case.id)
            .filter(|id| id.contains(name))
            .collect::<Vec<_>>()
    };
    for (broken, names) in [
        (Broken::None, &[][..]),
        (Broken::BusyEveryOther, &[]),
        (
            Broken::IgnoresLedgerId,
            &["-other-ledger", "-record-unregistered"],
        ),
        (Broken::PassesWithoutRecord, &["-missing-record"]),
        (Broken::SuspendsWithoutLedger, &["/suspend-no-ledger"]),
        (Broken::IgnoresVersion, &["-stale-version"]),
        (Broken::AcceptsDeletedActor, &["-by-removed-actor"]),
        (Broken::RevokesEveryonesKeys, &["-revokes-api-keys"]),
        (
            Broken::IgnoresActorState,
            &["-by-stopped-actor", "-by-removed-actor", "-by-stopped-self"],
        ),
        (Broken::KeepsInvitations, &["-drops-invitations"]),
        (
            Broken::KeepsApiKeys,
            &[
                "-revokes-api-keys",
                "/suspend-concurrent",
                "/delete-concurrent",
            ],
        ),
        (Broken::FillsKeySeqOnce, &["-revokes-api-keys"]),
        (Broken::CrossesUnapplied, &["-unapplied-before"]),
        (
            Broken::ResumesDeleted,
            &["/resume-deleted", "/after-delete"],
        ),
        (Broken::IgnoresRecordOrder, &["-stale-version"]),
        (Broken::ReadsThenWrites, &["-concurrent"]),
        (Broken::WritesOnRefusal, REFUSALS),
        (Broken::RevokesOnRefusal, REFUSALS),
        (
            Broken::RefusesDeletionFromSuspended,
            &["/delete-from-suspended", "/delete-revokes-api-keys"],
        ),
        (Broken::DeletesDeleted, &["/delete-deleted"]),
        (Broken::DeletesWithoutLedger, &["/delete-no-ledger"]),
    ] {
        let mut expected: Vec<&str> = names.iter().flat_map(|name| both(name)).collect();
        expected.sort_unstable();
        assert_eq!(failed(broken), (47, expected), "{broken:?}");
    }
}
