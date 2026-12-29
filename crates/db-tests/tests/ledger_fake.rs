//! 墓標の台帳の契約ケース（TASK-616 7/8。AUDB-68）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもなく、`tests/` の中だけに置く。
//! 保存先の候補の差し替え（TASK-617 1/8）も確かめる。壊した形の一式と変異の枠への登録は TASK-617 の後の段。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialRevocation, LeasedOutboxNotice, LedgerActor,
    LedgerApplicationStore, LedgerChange, LedgerEntryKind, LedgerGaps, LedgerReapplyBatch,
    LedgerReapplyReport, LedgerRecord, LedgerSeq, LedgerSeqMatch, LedgerTarget, LedgerWriterId,
    NewLedgerEntry, OutboxEntryId, OutboxSenderId, PrincipalId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, RecoveryCompletion, RecoveryFlowStore, RecoveryStart,
    Rejection, RevocationStore, SessionRevocation, StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_db_tests::contract::ledger_pair::LedgerPair;
use fandhe_auth_db_tests::contract::ledger_raw_records::LedgerRawAppend;
use fandhe_auth_db_tests::contract::recovery_flow::{RecoveryFlowSeed, RecoverySeedPlan};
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
    /// 欠番の操作が、証拠の範囲の次の番号まで済みにする。
    SettlesPastProof,
    /// 欠番の操作が、証拠の最後まで一気に進める。
    SettleJumpsToLast,
    /// 欠番の操作が何もせず `Ok` を返す。
    SettleNoop,
    /// 後から来た記録を、区分を見ずに適用済みとして飛ばす。
    LateRecordPasses,
    /// 再適用が、適用済みの番号以下の記録を区分を見ずに飛ばす。
    LateRecordPassesBelowApplied,
    /// 印の操作が、適用済みの番号以下の印を区分を見ずに成功にする。
    MarkPassesBelowApplied,
    /// 欠番の操作が、適用済みの番号以下の番号の区分を見ずに成功にする。
    SettlePassesBelowApplied,
    /// 記録を添えた削除が、適用済みの番号より後ろの欠番を見ずに成功にする。
    RemovalPassesGapAboveApplied,
    /// 再適用が、欠番でぶつかると並びの passkey を失効させて拒む。
    ReapplyRevokesThenRefuses,
    /// 再適用が、欠番でぶつかると接続の状態だけを変えて拒む。
    ReapplyChangesConnectionsThenRefuses,
    /// 再適用が、欠番でぶつかると確かめた番号だけを動かして拒む。
    ReapplyRefusalConfirms,
    /// 印の操作が、欠番でぶつかると確かめた番号だけを動かして拒む。
    MarkRefusalConfirms,
    /// 欠番の操作が、食い違うと確かめた番号だけを動かして拒む。
    SettleRefusalConfirms,
    /// 欠番の操作が、適用済みの番号を欠番で上書きして進める。
    SettleOverwritesApplied,
    /// 欠番の操作が、食い違いのない番号を書いてから拒む。
    SettleWritesBeforeRefusing,
    /// 欠番の操作が確かめた番号も進める。
    SettleConfirms,
    /// 通常の操作が、欠番の番号の記録を黙って通す。
    LateOperationPasses,
    /// 通常の操作が、欠番の番号の記録を拒む前に passkey を失効させる。
    LateOperationWritesThenRefuses,
    /// 通常の操作が、欠番の番号の記録を拒むが、残りの記録の番号の行を残す。
    LateOperationLeavesRow,
    /// 再適用が区分を先に読んでから譲り、後で書く。重なった番号の効果は書かない。
    ReapplyReadsBeforeWriting,
    /// 欠番の操作が区分を先に読んでから譲り、後で書く。重なった番号は何もしない。
    SettleReadsBeforeWriting,
    /// 印の操作が区分を先に読んでから譲り、後で書く。重なった番号は何もしない。
    MarkReadsBeforeWriting,
    /// 記録を添えた削除が区分を先に読んでから譲り、後で書く。
    RemovalReadsBeforeWriting,
    /// 記録を添えた復旧の完了が区分を先に読んでから譲り、後で書く。
    RecoveryReadsBeforeWriting,
    /// 再適用が区分を先に調べて譲り、手前から書いて欠番でぶつかると、手前を残して拒む。
    ReapplyKeepsFrontAfterReading,
    /// 再適用が調べずに手前から書き、欠番でぶつかると、手前を残して拒む。
    ReapplyKeepsFront,
    /// 復旧の完了が区分を先に調べて譲り、欠番でぶつかると、手前の番号の行を残して拒む。
    RecoveryKeepsFrontAfterReading,
    /// 再適用が後ろの番号から書き、欠番でぶつかると、後ろを残して拒む。
    ReapplyKeepsBack,
    /// 復旧の完了が調べて譲らずに、欠番でぶつかると、手前の番号の行を残して拒む。
    RecoveryKeepsFront,
    /// 復旧の完了が、欠番でぶつかると、後ろの番号の行を残して拒む。
    RecoveryKeepsBack,
    /// 欠番の操作が手前の番号から書き、ぶつかると、手前の行を残して拒む。
    SettleKeepsFront,
    /// 欠番の番号の記録を添えた操作を拒むが、確かめた番号を進める。
    LateOperationConfirms,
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
    /// 確かめる操作が何もせず、今の確かめた番号を返す。
    ConfirmNoop,
    /// 一致を見ずに、渡された番号をそのまま入れる。
    ConfirmTakesAnyNumber,
    /// 一致でなく、適用済みの番号以下なら進める。
    ConfirmAtOrBelowApplied,
    /// 古い番号で確かめた番号を戻す。
    ConfirmGoesBack,
    /// 確かめた番号が渡された番号と等しければ、一致と返す（過去の一致を今回の一致にする）。
    MatchedByConfirmed,
    /// 適用済みの番号を確かめた番号として返す。
    ConfirmedIsApplied,
    /// 印の適用で確かめた番号も進める。
    MarkConfirms,
    /// 再適用で確かめた番号も進める。
    ReapplyConfirms,
    /// 比べた後に、適用済みの番号を記録済みの最大へ進める（未適用の記録を越える）。
    ConfirmJumpsToMax,
    /// 記録を添えた削除が確かめた番号も進める。
    RemovalConfirms,
    /// 記録を添えた復旧の完了が確かめた番号も進める。
    RecoveryConfirms,
    /// 削除が、未確認のときだけ確かめた番号も進める。
    RemovalConfirmsFromNone,
    /// 削除が、確認済みのときだけ確かめた番号も進める。
    RemovalConfirmsFromSome,
    /// 復旧の完了が、未確認のときだけ確かめた番号も進める。
    RecoveryConfirmsFromNone,
    /// 復旧の完了が、確認済みのときだけ確かめた番号も進める。
    RecoveryConfirmsFromSome,
    /// 記録を添えた削除が適用済みの番号を進めない。
    RemovalSkipsApplied,
    /// 記録を添えた復旧の完了が適用済みの番号を進めない。
    RecoverySkipsApplied,
    /// 拒否した削除が適用済みの番号を進める。
    RefusedRemovalMoves,
    /// 拒否した復旧の完了が適用済みの番号を進める。
    RefusedRecoveryMoves,
    /// 拒否した削除が、済みの番号の行だけを残す。
    RefusedRemovalLeavesRow,
    /// 拒否した復旧の完了が、済みの番号の行だけを残す。
    RefusedRecoveryLeavesRow,
    /// 削除が、未適用の記録を越えて記録の番号へ飛ぶ。
    RemovalJumps,
    /// 復旧の完了が、未適用の記録を越えて記録の番号へ飛ぶ。
    RecoveryJumps,
    /// 削除が番号を進めるだけで、passkey を失効させない。
    RemovalKeepsPasskey,
    /// 復旧の完了が番号を進めるだけで、旧い passkey を失効させない。
    RecoveryKeepsPasskey,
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
    /// 読むときに actor の欠けを人の actor に写す。
    ReadFillsMissingActor,
    /// 再適用が受けない actor の記録を、読み取りから黙って落とす。
    ReadDropsRefusedRecords,
    /// 自動の actor の記録は適用しないが、番号を返さない（actor なしだけ返す）。
    HidesSkippedAutomatic,
    /// 正しい形。最初の確かめる操作だけ `Retryable` を返す。
    RetriesConfirmOnce,
}

#[derive(Clone, Copy, PartialEq)]
enum Disposition {
    Applied,
    Gap,
}

#[derive(Default)]
struct State {
    records: Vec<LedgerRecord>,
    counter: i64,
    applied: i64,
    confirmed: i64,
    /// 済みの番号の区分と書き手の ID。
    done: BTreeMap<i64, (Disposition, Option<LedgerWriterId>)>,
    connections: BTreeMap<String, (bool, i64)>,
    confirm_retried: bool,
    /// 本人ごとの passkey（`true` は失効）。
    credentials: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, bool>>,
}

impl State {
    /// 記録済みの番号が続く所まで進める（欠番は越えない）。
    fn follow(&mut self) {
        while self.done.contains_key(&(self.applied + 1)) {
            self.applied += 1;
        }
    }

    /// `mode` が返す確かめた番号。
    fn confirmed_as(&self, mode: Mode) -> Option<LedgerSeq> {
        let value = match mode {
            Mode::ConfirmedIsApplied => self.applied,
            _ => self.confirmed,
        };
        LedgerSeq::new(value)
    }

    /// 通常の操作の記録を適用済みにする。
    fn mark_done(&mut self, records: &[LedgerRecord]) {
        self.leave_rows(records);
        self.follow();
    }

    /// 済みの番号の行だけを足す（適用済みの番号は動かさない）。
    fn leave_rows(&mut self, records: &[LedgerRecord]) {
        for record in records {
            self.done
                .entry(record.seq().get())
                .or_insert((Disposition::Applied, record.writer()));
        }
    }

    /// 欠番でない区分で記録済みの番号があるか。
    fn other_than_gap(&self, seqs: &[i64]) -> bool {
        seqs.iter()
            .any(|seq| self.done.get(seq).is_some_and(|d| d.0 != Disposition::Gap))
    }

    /// 欠番と記録済みの番号か。
    fn other_than_applied(&self, seq: i64) -> bool {
        self.done
            .get(&seq)
            .is_some_and(|d| d.0 != Disposition::Applied)
    }

    /// 欠番と記録した番号の適用すべき記録が並びにあるか。
    fn late(&self, batch: &LedgerReapplyBatch) -> bool {
        self.late_after(batch, 0)
    }

    /// `floor` より後の番号に限った [`Self::late`]。
    fn late_after(&self, batch: &LedgerReapplyBatch, floor: i64) -> bool {
        batch.records().iter().any(|r| {
            let stored = self.done.get(&r.seq().get());
            r.seq().get() > floor
                && r.kind().accepts_actor(r.actor())
                && stored.is_some_and(|(d, _)| *d != Disposition::Applied)
        })
    }

    /// 欠番と記録した番号の記録が混じるか。通常の操作は書く前に拒む。
    fn settled(&self, records: &[LedgerRecord]) -> bool {
        records.iter().any(|r| {
            let stored = self.done.get(&r.seq().get());
            stored.is_some_and(|d| d.0 == Disposition::Gap)
        })
    }

    /// 成功した通常の操作の後の番号。`removal` は削除か復旧の完了か。
    fn after_operation(&mut self, mode: Mode, records: &[LedgerRecord], removal: bool) {
        let skips = match mode {
            Mode::RemovalSkipsApplied => removal,
            Mode::RecoverySkipsApplied => !removal,
            _ => false,
        };
        if !skips {
            self.mark_done(records);
        }
        let jumps = match mode {
            Mode::RemovalJumps => removal,
            Mode::RecoveryJumps => !removal,
            _ => false,
        };
        if jumps && let Some(last) = records.last() {
            self.applied = self.applied.max(last.seq().get());
        }
        let none = self.confirmed == 0;
        let confirms = match mode {
            Mode::RemovalConfirms => removal,
            Mode::RecoveryConfirms => !removal,
            Mode::RemovalConfirmsFromNone => removal && none,
            Mode::RemovalConfirmsFromSome => removal && !none,
            Mode::RecoveryConfirmsFromNone => !removal && none,
            Mode::RecoveryConfirmsFromSome => !removal && !none,
            _ => false,
        };
        if confirms {
            self.confirmed = self.applied;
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

/// 欠けた actor を人の actor にした記録。
fn filled(record: &LedgerRecord) -> Result<LedgerRecord, StoreError> {
    let id = PrincipalId::new(b"filled".to_vec()).ok_or(StoreError::Unknown)?;
    let change = change_from(record.kind(), record.target().clone())?;
    let actor = Some(LedgerActor::Principal(id));
    Ok(LedgerRecord::new(
        record.seq(),
        change,
        actor,
        record.at_ms(),
        record.writer(),
    ))
}

fn change_of(entry: &NewLedgerEntry) -> Result<LedgerChange, StoreError> {
    change_from(entry.kind(), entry.target().clone())
}

fn change_from(kind: LedgerEntryKind, target: LedgerTarget) -> Result<LedgerChange, StoreError> {
    use LedgerEntryKind as K;
    use LedgerTarget as T;
    Ok(match (kind, target) {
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
        if self.0 == Mode::ReadDropsRefusedRecords {
            page.retain(|r| r.kind().accepts_actor(r.actor()));
        }
        if self.0 == Mode::ReadFillsMissingActor {
            for r in page.iter_mut().filter(|r| r.actor().is_none()) {
                *r = filled(r)?;
            }
        }
        Ok(page)
    }
}

impl LedgerRawAppend for Fake {
    async fn append_raw_ledger_record(
        &self,
        change: &LedgerChange,
        actor: Option<&LedgerActor>,
        at_ms: i64,
        writer: Option<LedgerWriterId>,
    ) -> Result<LedgerSeq, StoreError> {
        YieldOnce(false).await;
        let mut state = self.state();
        state.counter += if self.0 == Mode::Gaps { 3 } else { 1 };
        let seq = LedgerSeq::new(state.counter).ok_or(StoreError::Unknown)?;
        let record = LedgerRecord::new(seq, change.clone(), actor.cloned(), at_ms, writer);
        state.records.push(record);
        Ok(seq)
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
        let reads_first = self.0 == Mode::MarkReadsBeforeWriting;
        if reads_first {
            if self.state().other_than_applied(seq) {
                return Err(StoreError::Unknown);
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        if self.0 == Mode::MarkPassesBelowApplied && seq <= state.applied {
            return Ok(());
        }
        let fresh = !state.done.contains_key(&seq);
        let entry = (Disposition::Applied, mark.writer());
        let (stored_as, stored) = *state.done.entry(seq).or_insert(entry);
        if stored_as == Disposition::Applied {
            if stored != mark.writer() && self.0 != Mode::MarkIgnoresWriter {
                return Err(StoreError::Unknown);
            }
        } else if self.0 != Mode::LateRecordPasses && !reads_first {
            if self.0 == Mode::MarkRefusalConfirms {
                state.confirmed = state.applied;
            }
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
        if self.0 == Mode::MarkConfirms {
            state.confirmed = state.applied;
        }
        Ok(())
    }

    async fn confirmed_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        YieldOnce(false).await;
        Ok(self.state().confirmed_as(self.0))
    }

    async fn advance_confirmed_ledger_seq(
        &self,
        last: LedgerSeq,
    ) -> Result<LedgerSeqMatch, StoreError> {
        YieldOnce(false).await;
        let last = last.get();
        let mut state = self.state();
        if self.0 == Mode::RetriesConfirmOnce && !state.confirm_retried {
            state.confirm_retried = true;
            return Err(StoreError::Retryable);
        }
        if self.0 == Mode::ConfirmNoop {
            return Ok(LedgerSeqMatch::Unmatched {
                confirmed: state.confirmed_as(self.0),
            });
        }
        state.follow();
        let advance = match self.0 {
            Mode::ConfirmTakesAnyNumber => true,
            Mode::ConfirmAtOrBelowApplied => last <= state.applied && last > state.confirmed,
            Mode::ConfirmGoesBack => last == state.applied || last < state.confirmed,
            _ => last == state.applied && last > state.confirmed,
        };
        if advance {
            state.confirmed = last;
        }
        let matched = match self.0 {
            Mode::ConfirmTakesAnyNumber => true,
            Mode::ConfirmAtOrBelowApplied => last <= state.applied,
            Mode::MatchedByConfirmed => last == state.confirmed,
            _ => last == state.applied,
        };
        if self.0 == Mode::ConfirmJumpsToMax {
            let max = state.done.keys().next_back().copied().unwrap_or(0);
            state.applied = state.applied.max(max);
        }
        Ok(if matched {
            LedgerSeqMatch::Matched
        } else {
            LedgerSeqMatch::Unmatched {
                confirmed: state.confirmed_as(self.0),
            }
        })
    }

    async fn settle_ledger_gaps(&self, gaps: &LedgerGaps) -> Result<(), StoreError> {
        YieldOnce(false).await;
        if self.0 == Mode::SettleNoop {
            return Ok(());
        }
        let mut seqs: Vec<i64> = gaps.numbers().iter().map(|s| s.get()).collect();
        if self.0 == Mode::SettlesPastProof {
            seqs.push(gaps.through().map_or(0, LedgerSeq::get) + 1);
        }
        if self.0 == Mode::SettleReadsBeforeWriting {
            if self.state().other_than_gap(&seqs) {
                return Err(StoreError::Unknown);
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        if self.0 == Mode::SettleReadsBeforeWriting {
            seqs.retain(|seq| !state.done.contains_key(seq));
        }
        if self.0 == Mode::SettleKeepsFront {
            for &seq in &seqs {
                if state.other_than_gap(&[seq]) {
                    return Err(StoreError::Unknown);
                }
                state.done.insert(seq, (Disposition::Gap, None));
            }
        }
        if self.0 == Mode::SettlePassesBelowApplied {
            let applied = state.applied;
            seqs.retain(|&seq| seq > applied);
        }
        let other = state.other_than_gap(&seqs);
        if other && self.0 != Mode::SettleOverwritesApplied {
            if self.0 == Mode::SettleWritesBeforeRefusing {
                for &seq in &seqs {
                    state.done.entry(seq).or_insert((Disposition::Gap, None));
                }
            }
            if self.0 == Mode::SettleRefusalConfirms {
                state.confirmed = state.applied;
            }
            return Err(StoreError::Unknown);
        }
        for &seq in &seqs {
            state.done.insert(seq, (Disposition::Gap, None));
        }
        if self.0 == Mode::SettleJumpsToLast {
            let last = seqs.last().copied().unwrap_or(0);
            state.applied = state.applied.max(last);
        }
        state.follow();
        if self.0 == Mode::SettleConfirms {
            state.confirmed = state.applied;
        }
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
        if matches!(
            self.0,
            Mode::ReapplyReadsBeforeWriting | Mode::ReapplyKeepsFrontAfterReading
        ) {
            if self.state().late(batch) {
                return Err(StoreError::Unknown);
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        let checks = !matches!(
            self.0,
            Mode::LateRecordPasses
                | Mode::ReapplyReadsBeforeWriting
                | Mode::ReapplyKeepsFrontAfterReading
                | Mode::ReapplyKeepsFront
        );
        if self.0 == Mode::ReapplyKeepsBack && state.late(batch) {
            let back = batch
                .records()
                .iter()
                .rev()
                .take_while(|r| !state.other_than_applied(r.seq().get()));
            let back: Vec<LedgerRecord> = back.cloned().collect();
            state.leave_rows(&back);
            return Err(StoreError::Unknown);
        }
        let below = if self.0 == Mode::LateRecordPassesBelowApplied {
            state.applied
        } else {
            0
        };
        if checks && state.late_after(batch, below) {
            if self.0 == Mode::ReapplyRefusalConfirms {
                state.confirmed = state.applied;
            }
            if self.0 == Mode::ReapplyChangesConnectionsThenRefuses {
                for record in batch.records() {
                    let LedgerTarget::Connection(id) = record.target() else {
                        continue;
                    };
                    let disabled = record.kind() == LedgerEntryKind::ConnectionDisable;
                    let next = (disabled, record.seq().get());
                    state.connections.insert(id.as_str().to_owned(), next);
                }
            }
            if self.0 == Mode::ReapplyRevokesThenRefuses {
                for record in batch.records() {
                    let LedgerTarget::Credential(id) = record.target() else {
                        continue;
                    };
                    for own in state.credentials.values_mut() {
                        if let Some(revoked) = own.get_mut(id.as_bytes()) {
                            *revoked = true;
                        }
                    }
                }
            }
            return Err(StoreError::Unknown);
        }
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
            if seq <= below {
                if let LedgerTarget::Connection(id) = record.target()
                    && state.connections.contains_key(id.as_str())
                {
                    listed.insert((id.as_str().to_owned(), 0), false);
                }
                continue;
            }
            // 書き込みは状態へ直接入るので、ここで抜けると手前の分が残る。
            if matches!(
                self.0,
                Mode::ReapplyKeepsFrontAfterReading | Mode::ReapplyKeepsFront
            ) && state.other_than_applied(seq)
            {
                return Err(StoreError::Unknown);
            }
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
                if !(self.0 == Mode::HidesSkippedAutomatic && record.actor().is_some()) {
                    skipped.push(record.seq());
                }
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
            let entry = (Disposition::Applied, record.writer());
            state.done.entry(seq).or_insert(entry);
            if !halted {
                state.applied = state.applied.max(seq);
            }
            if self.0 == Mode::ReapplyReadsBeforeWriting && !fresh {
                if let LedgerTarget::Connection(id) = record.target() {
                    listed.insert((id.as_str().to_owned(), 0), false);
                }
                continue;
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
        if self.0 == Mode::ReapplyConfirms {
            state.confirmed = state.applied;
        }
        let applied = LedgerSeq::new(state.applied);
        Ok(LedgerReapplyReport::new(applied, skipped).with_connection_changes(off, on))
    }
}

const REFUSED: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);

/// 記録を添えた削除と復旧の完了だけを持つ。ほかの失効の操作はこの試験で呼ばない。
impl RevocationStore for Fake {
    async fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: std::num::NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn complete_outbox_notice(&self, _: &OutboxEntryId, _: i64) -> Result<bool, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> Result<(), StoreError> {
        YieldOnce(false).await;
        let (change, _) = revocation.into_parts();
        let records: Vec<LedgerRecord> = change.ledger_entry().into_iter().cloned().collect();
        let reads_first = self.0 == Mode::RemovalReadsBeforeWriting;
        if reads_first {
            if self.state().settled(&records) {
                return Err(StoreError::Unknown);
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        let above = self.0 == Mode::RemovalPassesGapAboveApplied
            && records.iter().all(|r| r.seq().get() > state.applied);
        if state.settled(&records) && self.0 != Mode::LateOperationPasses && !reads_first && !above
        {
            if self.0 == Mode::LateOperationWritesThenRefuses
                && let Some(own) = state.credentials.get_mut(change.principal().as_bytes())
                && let Some(revoked) = own.get_mut(change.credential_id().as_bytes())
            {
                *revoked = true;
            }
            if self.0 == Mode::LateOperationConfirms {
                state.confirmed = state.applied;
            }
            return Err(StoreError::Unknown);
        }
        let owned = state
            .credentials
            .get_mut(change.principal().as_bytes())
            .and_then(|own| own.get_mut(change.credential_id().as_bytes()));
        let Some(revoked) = owned else {
            if self.0 == Mode::RefusedRemovalMoves {
                state.mark_done(&records);
            }
            if self.0 == Mode::RefusedRemovalLeavesRow {
                state.leave_rows(&records);
            }
            return Err(REFUSED);
        };
        // 失効済みへの記録なしの削除は拒否する。記録があれば番号を済みにして成功する。
        if *revoked && records.is_empty() {
            return Err(REFUSED);
        }
        *revoked = self.0 != Mode::RemovalKeepsPasskey;
        state.after_operation(self.0, &records, true);
        Ok(())
    }
}

impl RecoveryFlowStore for Fake {
    /// 復旧セッションの条件はこの表の対象でないので持たない。
    async fn start_recovery(&self, _: Recorded<RecoveryStart>) -> Result<(), StoreError> {
        Ok(())
    }
    async fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> Result<(), StoreError> {
        YieldOnce(false).await;
        let (completion, _) = completion.into_parts();
        let records = completion.ledger_records().unwrap_or_default().to_vec();
        let reads_first = matches!(
            self.0,
            Mode::RecoveryReadsBeforeWriting | Mode::RecoveryKeepsFrontAfterReading
        );
        if reads_first {
            if self.state().settled(&records) {
                return Err(StoreError::Unknown);
            }
            YieldOnce(false).await;
        }
        let mut state = self.state();
        let late = state.settled(&records) && self.0 != Mode::LateOperationPasses && !reads_first;
        let writes_late = self.0 == Mode::LateOperationWritesThenRefuses;
        if matches!(
            self.0,
            Mode::RecoveryKeepsFrontAfterReading | Mode::RecoveryKeepsFront
        ) && state.settled(&records)
        {
            let front = records
                .iter()
                .take_while(|r| !state.other_than_applied(r.seq().get()))
                .count();
            state.leave_rows(&records[..front]);
            return Err(StoreError::Unknown);
        }
        if self.0 == Mode::RecoveryKeepsBack && state.settled(&records) {
            let back: Vec<LedgerRecord> = records
                .iter()
                .rev()
                .take_while(|r| !state.other_than_applied(r.seq().get()))
                .cloned()
                .collect();
            state.leave_rows(&back);
            return Err(StoreError::Unknown);
        }
        if late && self.0 == Mode::LateOperationConfirms {
            state.confirmed = state.applied;
        }
        if late && self.0 == Mode::LateOperationLeavesRow {
            state.leave_rows(&records);
        }
        if late && !writes_late {
            return Err(StoreError::Unknown);
        }
        let own = state
            .credentials
            .entry(completion.credential().principal().as_bytes().to_vec())
            .or_default();
        if late {
            own.values_mut().for_each(|revoked| *revoked = true);
            return Err(StoreError::Unknown);
        }
        let covered = own.iter().filter(|(_, revoked)| !**revoked).all(|(id, _)| {
            records.iter().any(|r| {
                matches!(r.target(), LedgerTarget::Credential(t) if t.as_bytes() == id.as_slice())
            })
        });
        if !covered {
            if self.0 == Mode::RefusedRecoveryMoves {
                state.mark_done(&records);
            }
            if self.0 == Mode::RefusedRecoveryLeavesRow {
                state.leave_rows(&records);
            }
            return Err(REFUSED);
        }
        if self.0 != Mode::RecoveryKeepsPasskey {
            own.values_mut().for_each(|revoked| *revoked = true);
        }
        own.insert(
            completion.credential().credential_id().as_bytes().to_vec(),
            false,
        );
        state.after_operation(self.0, &records, false);
        Ok(())
    }
}

impl RecoveryFlowSeed for Fake {
    async fn seed_recovery_flow(&self, plan: RecoverySeedPlan) -> Result<(), StoreError> {
        let own = plan
            .credentials
            .iter()
            .map(|c| (c.as_bytes().to_vec(), false))
            .collect();
        let principal = plan.principal.as_bytes().to_vec();
        self.state().credentials.insert(principal, own);
        Ok(())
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
    assert_eq!(block_on(pair.confirmed_ledger_seq()), Ok(None));
    let one = LedgerSeq::new(1);
    let confirmed = block_on(pair.advance_confirmed_ledger_seq(one.expect("seq")));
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
            vec![RECOVERY, RECOVERY_RACE],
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
            vec![REMOVAL, RECOVERY, REMOVAL_RACE, RECOVERY_RACE],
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
        let record = LedgerRecord::new(number, change.clone(), actor.cloned(), at_ms, writer);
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
    for mode in [Mode::Correct, Mode::Gaps, Mode::RefusesUnusualAppend] {
        let report = backed_report(mode);
        report.assert_clean();
        assert_eq!(report.executed(), 12);
    }
    let shared = Arc::new(Mutex::new(State::default()));
    for _ in 0..2 {
        block_on(suite::ledger_backed("fake", || {
            Fake(Mode::Correct, Arc::clone(&shared))
        }));
    }
}

#[test]
fn broken_backed_operations_at_a_settled_gap_fail_the_aimed_cases() {
    const REMOVAL: &str = "AUDB-70/removal-refused-at-settled-gap";
    const RECOVERY: &str = "AUDB-70/recovery-refused-at-settled-gap";
    const REMOVAL_RACE: &str = "AUDB-70/removal-races-settle";
    const RECOVERY_RACE: &str = "AUDB-70/recovery-races-settle";
    let all = vec![REMOVAL, RECOVERY, REMOVAL_RACE, RECOVERY_RACE];
    for (mode, ids) in [
        (Mode::LateOperationPasses, all.clone()),
        (Mode::LateOperationWritesThenRefuses, all),
        (Mode::LateOperationLeavesRow, vec![RECOVERY, RECOVERY_RACE]),
    ] {
        assert_eq!(failed_ids(&backed_report(mode)), ids, "{mode:?}");
    }
}

#[test]
fn broken_backed_operations_fail_only_the_aimed_cases() {
    const REMOVAL_KEEPS: &str = "AUDB-70/removal-keeps-confirmed";
    const RECOVERY_KEEPS: &str = "AUDB-70/recovery-keeps-confirmed";
    const REMOVAL_APPLIED: &str = "AUDB-68/removal-advances-applied";
    const RECOVERY_APPLIED: &str = "AUDB-68/recovery-advances-applied";
    const REMOVAL_REFUSED: &str = "AUDB-68/refused-removal-keeps-numbers";
    const RECOVERY_REFUSED: &str = "AUDB-68/refused-recovery-keeps-numbers";
    const REMOVAL_RACE: &str = "AUDB-70/removal-races-settle";
    const RECOVERY_RACE: &str = "AUDB-70/recovery-races-settle";
    // 同時に出すケースは、成功した側の効果と番号も見るので、一緒に落ちる形がある。
    for (mode, ids) in [
        (Mode::RemovalConfirms, vec![REMOVAL_KEEPS, REMOVAL_RACE]),
        (Mode::RecoveryConfirms, vec![RECOVERY_KEEPS, RECOVERY_RACE]),
        (Mode::RemovalConfirmsFromNone, vec![REMOVAL_KEEPS]),
        (
            Mode::RemovalConfirmsFromSome,
            vec![REMOVAL_KEEPS, REMOVAL_RACE],
        ),
        (Mode::RecoveryConfirmsFromNone, vec![RECOVERY_KEEPS]),
        (
            Mode::RecoveryConfirmsFromSome,
            vec![RECOVERY_KEEPS, RECOVERY_RACE],
        ),
        (
            Mode::RemovalSkipsApplied,
            vec![REMOVAL_APPLIED, REMOVAL_RACE],
        ),
        (
            Mode::RecoverySkipsApplied,
            vec![RECOVERY_APPLIED, RECOVERY_RACE],
        ),
        (Mode::RefusedRemovalMoves, vec![REMOVAL_REFUSED]),
        (Mode::RefusedRecoveryMoves, vec![RECOVERY_REFUSED]),
        (Mode::RefusedRemovalLeavesRow, vec![REMOVAL_REFUSED]),
        (Mode::RefusedRecoveryLeavesRow, vec![RECOVERY_REFUSED]),
        (
            Mode::RemovalJumps,
            vec!["AUDB-68/removal-stops-before-unapplied"],
        ),
        (
            Mode::RecoveryJumps,
            vec!["AUDB-68/recovery-stops-before-unapplied", RECOVERY_RACE],
        ),
        (
            Mode::RemovalKeepsPasskey,
            vec![REMOVAL_APPLIED, REMOVAL_RACE],
        ),
        (
            Mode::RecoveryKeepsPasskey,
            vec![RECOVERY_APPLIED, RECOVERY_RACE],
        ),
    ] {
        assert_eq!(failed_ids(&backed_report(mode)), ids, "{mode:?}");
        // 台帳の適用の表は、これらの形を見ない。
        application_report(mode).assert_clean();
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
