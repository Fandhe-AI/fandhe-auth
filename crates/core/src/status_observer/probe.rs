//! 写しを作る `probe` と、写しだけを読む `observe` の実装（`RVPG-62`・`AVLB-39`。TASK-786 3/10）。
//!
//! 役割: `probe` が状態の口（`StatusSource`）を呼んで写しを作る唯一の経路で、`observe` は写しだけを読む。
//! 本体は周期・タイマー・スレッド・ランタイムを持たず、組込み先が自分の周期で 1 回ずつ `probe().await` を呼ぶ（`DPOL-1`）。
//!
//! 契約: 失敗は `Result` で返さず写しの `DbState`・`Unknown` に出す。前の写しの値を持ち越さない。
//!
//! 同時実行: `probe` は同時に 1 つだけ実行し、実行中の呼び出しは何もせず `Skipped` を返す（`RVPG-62` の (2)）。
//!
//! 古さ: 写しの古さが有効期間を超えたら 3 欄を不明にする（`RVPG-62` (4)）。時刻は `Clock` だけから得る。
//!
//! 発行の停止の開始・終了のイベント（8/10）: 遷移を待ち行列に積み、`AuthEventSink` へ送る。送れなかった分は残し、
//! `probe` のたびに連番の順で再送する（少なくとも 1 回。重複は受け手が（インスタンス ID・連番）で除く。`AVLB-39` (2)）。
//! 送出の失敗で停止の状態を戻さない（`HOST-12`）。`observe` は待ち行列にも sink にも触れない。
//! 送出が応答しない間は `probe` も返らず、写しは古くなって `observe` は不明を返す（安全側）。期限は組込み先が持つ。
//!
//! 作らないもの: 世代と版の形は未決で、人が決める（TODO(#5685)）。停止の判定と、遷移の口の呼び手の結線も未決（TODO(#5685)）。待ち行列の上限は未決で、数値を置かない。
//!
//! 状態: 名前・形は仮称で人の確認待ち。`probe` は具象の型の固有のメソッドで、trait には置かない（dyn 互換を保つため）。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::Duration;

use super::timing::StatusTiming;
use super::{
    AppliedVersion, AuthStatus, AuthStatusObserver, DbState, HaltEvent, HaltEventDetail,
    HaltEventKind, HaltReason, HaltedOperations, InstanceId, IssuanceHalt, PendingNotices,
    RevocationGeneration, RevocationState, SnapshotAge, StatusSnapshot,
};
use crate::auth_event_sink::{AuthEventSink, SinkError};
use crate::ports::{Clock, Rng, RngError};

/// 状態の口の失敗の種別。欄・文字列・原因を持たない（`SECR-23`）。期限は組込み先が持ち、超えたら `Timeout`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum StatusSourceError {
    Error,
    Timeout,
}

/// 写しの材料を読む口。実装は組込み先（形・名前・`NoticeOutbox` との共用は未決。1/10 の 5 章 3）。
/// 既定の実装つきのメソッドを置かない（`HOST-23`）。
pub(crate) trait StatusSource: Send + Sync {
    /// DB に届くかの確認。
    fn check_db(&self) -> impl Future<Output = Result<(), StatusSourceError>> + Send;

    /// 未配送の失効通知の件数。
    fn count_pending_notices(&self) -> impl Future<Output = Result<u64, StatusSourceError>> + Send;

    /// 失効の世代と最後に反映した版。
    fn read_revocation_state(
        &self,
    ) -> impl Future<Output = Result<(RevocationGeneration, AppliedVersion), StatusSourceError>> + Send;
}

/// 停止の状態と未配送のイベント。1 つのロックで持ち、状態の書き換え・採番・待ち行列への追加を 1 回で行う。
struct HaltBook {
    halt: IssuanceHalt,
    /// 次に使う連番。尽きたら `None`（同じ値を使い回さない）。
    next_sequence: Option<u64>,
    outbox: VecDeque<HaltEvent>,
}

impl HaltBook {
    fn push(
        &mut self,
        instance_id: InstanceId,
        kind: HaltEventKind,
        at_ms: i64,
        reason: HaltReason,
        operations: HaltedOperations,
    ) -> bool {
        let Some(sequence) = self.next_sequence else {
            return false;
        };
        self.next_sequence = sequence.checked_add(1);
        let detail = HaltEventDetail::new(instance_id, sequence, at_ms, reason, operations);
        self.outbox.push_back(HaltEvent { kind, detail });
        true
    }
}

/// 遷移の口が起こした遷移。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum HaltTransition {
    /// 同じ状態の繰り返し。イベントを作らない。
    Unchanged,
    Started,
    Ended,
    /// 停止中に理由か操作が変わった（終了と開始を続けて作る）。
    Changed,
}

/// 遷移の口の結果。送出の失敗を握りつぶさず返す（`HOST-12`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct HaltReport {
    transition: HaltTransition,
    delivery: Result<(), SinkError>,
    sequence_exhausted: bool,
}

impl HaltReport {
    pub(crate) const fn transition(&self) -> HaltTransition {
        self.transition
    }

    /// 待ち行列を送り切れたか。失敗なら残りは次の `probe` で再送する。
    pub(crate) const fn delivery(&self) -> Result<(), SinkError> {
        self.delivery
    }

    /// 連番が尽きて、イベントを作れなかった。状態は書き換えてある。
    pub(crate) const fn sequence_exhausted(&self) -> bool {
        self.sequence_exhausted
    }
}

/// `probe` で写しを作り `observe` で読む観測器。写しを書く経路は `probe` だけ。
pub(crate) struct SnapshotObserver<S, C, K> {
    source: S,
    clock: C,
    sink: K,
    instance_id: InstanceId,
    // TODO(#5685): 停止の状態の書き手（判定の呼び手）は未決。遷移の口は `report_halted`・`report_running`。
    book: Mutex<HaltBook>,
    // 検査済みの設定から受ける（`timing.rs`。`RVPG-62` (5)）。
    max_age: Duration,
    snapshot: RwLock<Option<StatusSnapshot>>,
    probing: AtomicBool,
}

/// `probe` の結果。実行したか、実行中の別の呼び出しがあって飛ばしたか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum ProbeOutcome {
    Ran,
    Skipped,
}

/// 実行中の旗を `Drop` で戻す。future の取り消しや状態の口の panic でも解放される。
struct ProbeGuard<'a>(&'a AtomicBool);

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<S: StatusSource, C: Clock, K: AuthEventSink> SnapshotObserver<S, C, K> {
    /// インスタンス ID を `rng` で採る。失敗時は値を作らずそのまま返す（`HOST-2`）。
    ///
    /// 初期値が `Halted` なら開始のイベント（連番 1）を待ち行列に積む。送るのは最初の `probe` か遷移の口。
    ///
    /// `timing` は検査を通した周期と有効期間で、既定値を持たず必ず受ける（`RVPG-62` (5)）。
    ///
    /// # Errors
    ///
    /// `rng` の失敗をそのまま返す。
    pub(crate) fn new(
        source: S,
        clock: C,
        rng: &dyn Rng,
        halt: IssuanceHalt,
        sink: K,
        timing: StatusTiming,
    ) -> Result<Self, RngError> {
        let instance_id = InstanceId::generate(rng)?;
        let mut book = HaltBook {
            halt: halt.clone(),
            next_sequence: Some(1),
            outbox: VecDeque::new(),
        };
        if let IssuanceHalt::Halted {
            started_at_ms,
            reason,
            operations,
        } = halt
        {
            book.push(
                instance_id,
                HaltEventKind::Started,
                started_at_ms,
                reason,
                operations,
            );
        }
        Ok(Self {
            source,
            clock,
            sink,
            instance_id,
            book: Mutex::new(book),
            max_age: timing.max_age(),
            snapshot: RwLock::new(None),
            probing: AtomicBool::new(false),
        })
    }

    /// 1 回呼ぶと 1 回確認して写しを置き換える。呼ぶ周期は組込み先が持つ。
    ///
    /// 作った時刻は開始時点に寄せる（古さが大きく出る安全側）。DB が `Ok` でなければ件数と失効の状態は読まず不明にする。
    ///
    /// 同時に実行されるのは 1 つだけ。実行中に呼ぶと状態の口にも時計にも触れず `Skipped` を返す。
    /// future を落としても状態の口が panic しても、旗は戻る（`RVPG-62`）。
    pub(crate) async fn probe(&self) -> ProbeOutcome {
        if self
            .probing
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return ProbeOutcome::Skipped;
        }
        let _guard = ProbeGuard(&self.probing);
        let created_at_ms = self.clock.now();
        let db_state = match self.source.check_db().await {
            Ok(()) => DbState::Ok,
            Err(StatusSourceError::Timeout) => DbState::Timeout,
            Err(_) => DbState::Error,
        };
        let (pending, revocation) = if db_state == DbState::Ok {
            let pending = match self.source.count_pending_notices().await {
                Ok(n) => PendingNotices::Count(n),
                Err(_) => PendingNotices::Unknown,
            };
            let revocation = match self.source.read_revocation_state().await {
                Ok((generation, last_applied_version)) => RevocationState::Known {
                    generation,
                    last_applied_version,
                },
                Err(_) => RevocationState::Unknown,
            };
            (pending, revocation)
        } else {
            (PendingNotices::Unknown, RevocationState::Unknown)
        };
        let snapshot = StatusSnapshot::new(db_state, pending, revocation, created_at_ms);
        // ロックは全ての `.await` の後に取り、代入だけして離す。
        *self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snapshot);
        // 後続のイベントが無くても、残りを再送する（`AVLB-39` (2)）。失敗は残して次の `probe` へ。
        let _ = self.flush_halt_events().await;
        ProbeOutcome::Ran
    }

    fn lock_book(&self) -> MutexGuard<'_, HaltBook> {
        self.book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 停止に入った（または理由・操作が変わった）と報告する。判定は呼び手が行い、ここは遷移を記録して送る。
    pub(crate) async fn report_halted(
        &self,
        reason: HaltReason,
        operations: HaltedOperations,
    ) -> HaltReport {
        let (transition, exhausted) = {
            let mut book = self.lock_book();
            let id = self.instance_id;
            match book.halt.clone() {
                IssuanceHalt::Halted {
                    reason: r,
                    operations: o,
                    ..
                } if r == reason && o == operations => (HaltTransition::Unchanged, false),
                old => {
                    // 時刻はロックを取った後に読む。連番と時刻の順を逆転させない（`AVLB-39`）。
                    let now = self.clock.now();
                    let mut ok = true;
                    let transition = if let IssuanceHalt::Halted {
                        reason: r,
                        operations: o,
                        ..
                    } = old
                    {
                        ok &= book.push(id, HaltEventKind::Ended, now, r, o);
                        HaltTransition::Changed
                    } else {
                        HaltTransition::Started
                    };
                    ok &= book.push(id, HaltEventKind::Started, now, reason, operations.clone());
                    book.halt = IssuanceHalt::Halted {
                        started_at_ms: now,
                        reason,
                        operations,
                    };
                    (transition, !ok)
                }
            }
        };
        self.finish(transition, exhausted).await
    }

    /// 再開したと報告する。
    pub(crate) async fn report_running(&self) -> HaltReport {
        let (transition, exhausted) = {
            let mut book = self.lock_book();
            let id = self.instance_id;
            match book.halt.clone() {
                IssuanceHalt::Running => (HaltTransition::Unchanged, false),
                IssuanceHalt::Halted {
                    reason, operations, ..
                } => {
                    // 時刻はロックを取った後に読む（`AVLB-39`）。
                    let now = self.clock.now();
                    let ok = book.push(id, HaltEventKind::Ended, now, reason, operations);
                    book.halt = IssuanceHalt::Running;
                    (HaltTransition::Ended, !ok)
                }
            }
        };
        self.finish(transition, exhausted).await
    }

    async fn finish(&self, transition: HaltTransition, sequence_exhausted: bool) -> HaltReport {
        HaltReport {
            transition,
            delivery: self.flush_halt_events().await,
            sequence_exhausted,
        }
    }

    /// 待ち行列を先頭から送る。取り除くのは `Ok` の後で、連番が同じときだけ。失敗したら後続も残して止める。
    /// future を落とされても、同時に 2 つ走っても欠落しない（二重の送出は受け手が除く）。
    async fn flush_halt_events(&self) -> Result<(), SinkError> {
        loop {
            let head = self.lock_book().outbox.front().cloned();
            let Some(head) = head else {
                return Ok(());
            };
            // ロックは `.await` の前に離している（`HOST-25`）。
            self.sink.record(head.to_auth_event()).await?;
            let mut book = self.lock_book();
            if book
                .outbox
                .front()
                .is_some_and(|f| f.detail.sequence() == head.detail.sequence())
            {
                book.outbox.pop_front();
            }
        }
    }

    /// 未配送のイベントの件数。
    pub(crate) fn undelivered_halt_events(&self) -> usize {
        self.lock_book().outbox.len()
    }
}

#[cfg(test)]
impl<S, C, K> SnapshotObserver<S, C, K> {
    /// 試験から連番の次の値を差し替える口。
    pub(super) fn set_next_sequence(&self, next: Option<u64>) {
        self.book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_sequence = next;
    }

    pub(super) fn sink(&self) -> &K {
        &self.sink
    }

    /// 試験から写しのロックを毒化させるための口。
    pub(super) fn snapshot_lock(&self) -> &RwLock<Option<StatusSnapshot>> {
        &self.snapshot
    }

    pub(super) fn source(&self) -> &S {
        &self.source
    }
}

impl<S, C, K> SnapshotObserver<S, C, K> {
    fn halt(&self) -> IssuanceHalt {
        self.book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .halt
            .clone()
    }
}

impl<S: StatusSource, C: Clock, K: AuthEventSink> AuthStatusObserver for SnapshotObserver<S, C, K> {
    /// 古さが有効期間を超えたら 3 欄を不明にする。内側とちょうどは写しの値を返す（`RVPG-62` (4)）。
    ///
    /// 時計が写しの時刻より前を指すとき（`Clock` の契約違反）は古さを計れないので、同じく不明にする。
    /// 有効期間の 1 ms 未満の端数は切り捨てる（厳しい側）。状態の口は呼ばない。
    fn observe(&self) -> AuthStatus {
        let snapshot = *self
            .snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(snapshot) = snapshot else {
            return AuthStatus::before_first_probe(self.instance_id, self.halt());
        };
        // 写しを読んだ後に時刻を読む（先に読むと間に書かれた写しより前の時刻になりうる）。
        // i128 の厳密な差分にする（飽和させず、負は try_from の Err で不明に落ちる）。
        let elapsed = i128::from(self.clock.now()) - i128::from(snapshot.created_at_ms());
        let (age, stale) = match u64::try_from(elapsed) {
            Ok(ms) => (
                SnapshotAge::Millis(ms),
                u128::from(ms) > self.max_age.as_millis(),
            ),
            Err(_) => (SnapshotAge::Indeterminate, true),
        };
        let (db_state, pending, revocation) = if stale {
            (
                DbState::Unknown,
                PendingNotices::Unknown,
                RevocationState::Unknown,
            )
        } else {
            (
                snapshot.db_state(),
                snapshot.pending(),
                snapshot.revocation(),
            )
        };
        AuthStatus::new(
            db_state,
            pending,
            revocation,
            age,
            self.halt(),
            self.instance_id,
        )
    }
}
