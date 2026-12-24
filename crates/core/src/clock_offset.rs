//! インスタンスの時計と DB の時計の差を 1 回測って記録する（`AVLB-31`・TASK-554 1/6）。
//!
//! 契約:
//! - DB の時刻は組込み先が実装する [`DbTimeSource`] から得る。インスタンスの時刻は `Clock` から得る。
//! - 組込み先が自分の周期で [`ClockOffsetRecorder::sample`] を呼び、1 回で 1 件を記録する。
//! - 差は「インスタンス − DB」で、正はインスタンスが進んでいる。読めないときは 0 にせず不明にする。
//! - 測った差で認証・期限の判定を補正しない。
//!
//! 作らないもの: 周期・タイマー（`DPOL-1`）、監視の道具への警報の送出（組込み先）、履歴の保存（持つのは最新の 1 件）。
//! 閾値の判定は `threshold`、組込み先へ知らせる口は `alert`。
//!
//! 状態: 名前・形・置き場は仮称で人の確認待ち。差を crate の外へ出さない。
//! 型と口は全て `pub(crate)` のため、公開の可否が決まるまで組込み先からは実装も呼び出しもできない（上の契約は公開した場合の形）。
//! TODO(#652): 置き場と公開の可否（`docs/records/task-554-clock-offset.md`）。

use core::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::ports::Clock;
use crate::status_observer::InstanceId;

mod alert;
mod threshold;

pub(crate) use threshold::{TSkew, TSkewError};

/// DB の時刻の読み取りの失敗の種別。欄・文字列・原因を持たない（`SECR-23`）。期限は組込み先が持ち、超えたら `Timeout`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum DbTimeError {
    Error,
    Timeout,
}

/// DB の時刻を読む口。実装は組込み先。既定の実装つきのメソッドを置かない（`HOST-23`）。
pub(crate) trait DbTimeSource: Send + Sync {
    /// DB のホストの読み取り時点の時刻を、UTC ミリ秒で返す（`AUDB-36`）。
    ///
    /// トランザクションの開始時刻は返さない。時刻の取得の手段はこの契約では指定せず、組込み先の実装が持つ。
    /// この値を期限の判定に使わない（期限の比較は引数の時刻で行う）。
    fn read_db_time_ms(&self) -> impl Future<Output = Result<i64, DbTimeError>> + Send;
}

/// 差が不明な理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum UnknownReason {
    DbError,
    DbTimeout,
    /// 読み取りの後のインスタンスの時刻が前より小さいとき。経過時間より小さい巻き戻りは検出しない。
    ClockWentBack,
    /// 差が `i64` に収まらない。
    OutOfRange,
}

/// インスタンス − DB の差。`Debug` は値を出さない。
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum ClockOffset {
    /// DB の読み取りの前後の時計から得た幅。往復の待ちの分だけ広がる。
    Known {
        min_ms: i64,
        max_ms: i64,
    },
    Unknown(UnknownReason),
}

impl ClockOffset {
    /// `before`・`after` は読み取りの前後のインスタンスの時刻。飽和・丸めをしない。
    fn between(before: i64, db: i64, after: i64) -> Self {
        if after < before {
            return Self::Unknown(UnknownReason::ClockWentBack);
        }
        match (before.checked_sub(db), after.checked_sub(db)) {
            (Some(min_ms), Some(max_ms)) => Self::Known { min_ms, max_ms },
            _ => Self::Unknown(UnknownReason::OutOfRange),
        }
    }
}

impl fmt::Debug for ClockOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known { .. } => f.write_str("Known"),
            Self::Unknown(reason) => f.debug_tuple("Unknown").field(reason).finish(),
        }
    }
}

/// 1 回の測定の記録。`Debug` は差と時刻を出さない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClockOffsetRecord {
    instance_id: InstanceId,
    sequence: u64,
    measured_at_ms: i64,
    offset: ClockOffset,
}

impl ClockOffsetRecord {
    pub(crate) const fn instance_id(&self) -> InstanceId {
        self.instance_id
    }

    /// インスタンスごとに 1 から単調に増える。
    pub(crate) const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// 読み取りの前のインスタンスの時刻。
    pub(crate) const fn measured_at_ms(&self) -> i64 {
        self.measured_at_ms
    }

    pub(crate) const fn offset(&self) -> ClockOffset {
        self.offset
    }
}

impl fmt::Debug for ClockOffsetRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClockOffsetRecord")
            .field("instance_id", &self.instance_id)
            .field("sequence", &self.sequence)
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

/// [`ClockOffsetRecorder::sample`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum SampleOutcome {
    Recorded(ClockOffsetRecord),
    /// 別の測定が実行中で、何もしなかった。
    Skipped,
    /// 連番が尽きて記録できなかった。最新の記録は古いまま残る。
    SequenceExhausted,
}

/// 連番と最新の記録。1 つのロックで持つ。
struct Book {
    /// 次に使う連番。尽きたら `None`（同じ値を使い回さない）。
    next_sequence: Option<u64>,
    latest: Option<ClockOffsetRecord>,
}

/// 実行中の旗を `Drop` で戻す。future の取り消しや口の panic でも解放される。
struct SampleGuard<'a>(&'a AtomicBool);

impl Drop for SampleGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// 差を測って最新の 1 件を持つ記録器。
pub(crate) struct ClockOffsetRecorder<S, C> {
    source: S,
    clock: C,
    instance_id: InstanceId,
    book: Mutex<Book>,
    sampling: AtomicBool,
}

impl<S: DbTimeSource, C: Clock> ClockOffsetRecorder<S, C> {
    /// `instance_id` は呼び手が持つものを受ける。ここでは採番しない。
    pub(crate) fn new(source: S, clock: C, instance_id: InstanceId) -> Self {
        Self {
            source,
            clock,
            instance_id,
            book: Mutex::new(Book {
                next_sequence: Some(1),
                latest: None,
            }),
            sampling: AtomicBool::new(false),
        }
    }

    /// 1 回測って記録する。DB の読み取りの失敗も「不明」の 1 件にする。
    ///
    /// 同時に実行するのは 1 つだけで、実行中の呼び出しは口にも時計にも触れず `Skipped` を返す。
    /// future を途中で落とすと、記録も連番も変わらない。
    pub(crate) async fn sample(&self) -> SampleOutcome {
        if self
            .sampling
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return SampleOutcome::Skipped;
        }
        let _guard = SampleGuard(&self.sampling);
        let before = self.clock.now();
        let read = self.source.read_db_time_ms().await;
        let after = self.clock.now();
        let offset = match read {
            Ok(db) => ClockOffset::between(before, db, after),
            Err(DbTimeError::Error) => ClockOffset::Unknown(UnknownReason::DbError),
            Err(DbTimeError::Timeout) => ClockOffset::Unknown(UnknownReason::DbTimeout),
        };
        // ロックは `.await` の後に取る。
        let mut book = self.lock_book();
        let Some(sequence) = book.next_sequence else {
            return SampleOutcome::SequenceExhausted;
        };
        book.next_sequence = sequence.checked_add(1);
        let record = ClockOffsetRecord {
            instance_id: self.instance_id,
            sequence,
            measured_at_ms: before,
            offset,
        };
        book.latest = Some(record);
        SampleOutcome::Recorded(record)
    }

    /// 最後に記録した 1 件。古さは `measured_at_ms` で呼び手が見る。
    pub(crate) fn latest(&self) -> Option<ClockOffsetRecord> {
        self.lock_book().latest
    }

    fn lock_book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 試験から連番の次の値を差し替える口。
    #[cfg(test)]
    fn set_next_sequence(&self, next: Option<u64>) {
        self.lock_book().next_sequence = next;
    }
}

#[cfg(test)]
mod tests;
