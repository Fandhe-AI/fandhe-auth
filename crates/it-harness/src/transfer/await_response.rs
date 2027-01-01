//! 応答の前に転送の完了を待つ方式 (i)（TASK-482 4/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: commit 済みの発行の成功の値を、同じトランザクションで書いた記録が保存先に届くまで呼び出し元へ返さない。
//! 上限を超える・恒久的な誤りのときは成功を返さない（fail-closed。AAUD-9）。転送元の記録は消さず印も付けない。
//! 時計は引数で注入する（実際には眠らない試験のため）。環境変数・設定・feature を持たない（DPOL-30〜32）。
//!
//! 安全: 誤り・`Debug` は固定の文言と件数・時間だけで、記録の中身・位置の値・成功の値を載せない（SECR-23・AAUD-30）。
//! 名前・形は仮称で、人が確認する。方式と上限の値は `TASK-29`（AAUD-11 は検討中のまま）。

use std::fmt;
use std::time::{Duration, Instant};

use super::mode::{AwaitPolicy, TransferMode};
use super::pump::{TransferErrorKind, transfer_pass};
use super::{
    AppendOnlySink, AppendOnlySinkError, TransferSeq, TransferSource, TransferSourceError,
};

/// 待ちの時計。経過は単調で、`pause` は次の試行まで待つ。
pub trait WaitClock {
    /// 待ちを始めてからの経過。
    fn elapsed(&mut self) -> Duration;
    /// 次の試行まで待つ。
    fn pause(&mut self, interval: Duration);
}

/// 実物の時計（`Instant` と `thread::sleep`）。作った時点から数える。
#[derive(Debug)]
pub struct SystemWaitClock {
    start: Instant,
}

impl SystemWaitClock {
    /// 今から数える時計。
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl WaitClock for SystemWaitClock {
    fn elapsed(&mut self) -> Duration {
        self.start.elapsed()
    }

    fn pause(&mut self, interval: Duration) {
        std::thread::sleep(interval);
    }
}

/// 待ちの進み。件数と時間だけを持つ。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AwaitStats {
    /// 転送を流した回数（0 なら最初から保存先が届いていた）。
    pub attempts: u64,
    /// `pause` した回数。
    pub pauses: u64,
    /// 待ちの経過。
    pub elapsed: Duration,
    /// 転送で保存先に新しく書いた件数の合計。
    pub appended: u64,
}

/// 成功を返さなかった理由。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AwaitErrorKind {
    /// 恒久的な誤りで止めた。
    Transfer(TransferErrorKind),
    /// 一時的な誤りのまま、または追いつかないまま上限を超えた。最後の一時的な誤りがあれば持つ。
    TimedOut(Option<TransferErrorKind>),
    /// 待たない方式を待つ関数へ渡した（呼び出し側の誤り。成功を返さない）。
    ModeMismatch,
}

/// 待ちの誤り。成功の値は返さない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwaitError {
    /// 理由。
    pub kind: AwaitErrorKind,
    /// 止まるまでの進み。
    pub stats: AwaitStats,
}

impl fmt::Display for AwaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            AwaitErrorKind::Transfer(_) => "await stopped: permanent transfer error",
            AwaitErrorKind::TimedOut(_) => "await stopped: wait limit exceeded",
            AwaitErrorKind::ModeMismatch => "await stopped: transfer mode does not await",
        })
    }
}

impl std::error::Error for AwaitError {}

/// 一時的（上限まで試し直す）な誤りか。
fn is_transient(kind: TransferErrorKind) -> bool {
    match kind {
        TransferErrorKind::Source(TransferSourceError::Unavailable)
        | TransferErrorKind::Sink(AppendOnlySinkError::Unavailable) => true,
        TransferErrorKind::Source(TransferSourceError::Internal)
        | TransferErrorKind::Sink(
            AppendOnlySinkError::InvalidBatch
            | AppendOnlySinkError::Conflict
            | AppendOnlySinkError::Internal,
        )
        | TransferErrorKind::SourceContract => false,
    }
}

/// 保存先の最大の位置が `target` 以上か。`Unavailable` は一時的な誤りとして返す。
fn reached(sink: &dyn AppendOnlySink, target: TransferSeq) -> Result<bool, TransferErrorKind> {
    sink.last_seq()
        .map(|s| s.is_some_and(|s| s >= target))
        .map_err(TransferErrorKind::Sink)
}

/// 方式 (i) の本体。保存先が `target` に届いてから `issued` を返す。
pub fn await_before_response<T>(
    policy: &AwaitPolicy,
    issued: T,
    target: TransferSeq,
    src: &mut dyn TransferSource,
    sink: &mut dyn AppendOnlySink,
    clock: &mut dyn WaitClock,
) -> Result<(T, AwaitStats), AwaitError> {
    let mut stats = AwaitStats::default();
    let mut last_transient: Option<TransferErrorKind> = None;
    loop {
        // 再試行の前に期限を確認する（待機後に上限へ達していたら試し直さない）。
        if stats.attempts > 0 {
            stats.elapsed = clock.elapsed();
            if stats.elapsed >= policy.wait_limit().get() {
                return Err(AwaitError {
                    kind: AwaitErrorKind::TimedOut(last_transient),
                    stats,
                });
            }
        }
        // 保存先が読めない（Unavailable）間は未到達として扱い、転送を試みる。
        match reached(&*sink, target) {
            Ok(true) => {
                stats.elapsed = clock.elapsed();
                // 到達確認中に上限を超えたときも成功を返さない（fail-closed）。
                if stats.elapsed > policy.wait_limit().get() {
                    return Err(AwaitError {
                        kind: AwaitErrorKind::TimedOut(last_transient),
                        stats,
                    });
                }
                return Ok((issued, stats));
            }
            Ok(false) => {}
            Err(kind) => {
                if !is_transient(kind) {
                    stats.elapsed = clock.elapsed();
                    return Err(AwaitError {
                        kind: AwaitErrorKind::Transfer(kind),
                        stats,
                    });
                }
                last_transient = Some(kind);
            }
        }
        stats.attempts = stats.attempts.saturating_add(1);
        match transfer_pass(
            src,
            sink,
            policy.batch_limit(),
            policy.max_batches_per_attempt(),
        ) {
            Ok(p) => stats.appended = stats.appended.saturating_add(p.appended),
            Err(e) => {
                stats.appended = stats.appended.saturating_add(e.progress.appended);
                if !is_transient(e.kind) {
                    stats.elapsed = clock.elapsed();
                    return Err(AwaitError {
                        kind: AwaitErrorKind::Transfer(e.kind),
                        stats,
                    });
                }
                last_transient = Some(e.kind);
            }
        }
        let after = reached(&*sink, target);
        stats.elapsed = clock.elapsed();
        match after {
            // 上限を超えてから届いたときは成功を返さない（fail-closed）。
            Ok(true) if stats.elapsed <= policy.wait_limit().get() => {
                return Ok((issued, stats));
            }
            Ok(true) => {
                return Err(AwaitError {
                    kind: AwaitErrorKind::TimedOut(last_transient),
                    stats,
                });
            }
            Ok(false) => {}
            Err(kind) => {
                if !is_transient(kind) {
                    return Err(AwaitError {
                        kind: AwaitErrorKind::Transfer(kind),
                        stats,
                    });
                }
                last_transient = Some(kind);
            }
        }
        if stats.elapsed >= policy.wait_limit().get() {
            return Err(AwaitError {
                kind: AwaitErrorKind::TimedOut(last_transient),
                stats,
            });
        }
        // 待機は残り時間を超えない。
        let remaining = policy.wait_limit().get().saturating_sub(stats.elapsed);
        clock.pause(policy.poll_interval().min(remaining));
        stats.pauses = stats.pauses.saturating_add(1);
    }
}

/// 方式に従い、保存先が `target` に届いてから `issued` を返す。
///
/// - 成功の条件は「保存先の最大の位置 >= `target`」で、`caught_up` は使わない。転送元は地平より新しい
///   トランザクションの行を返さないことがあり、自分の記録が未転送でも `caught_up` になりうるため。
///   この条件は `TransferSource::read_after` の「返した最大の位置以下を後から返さない」契約と、
///   保存先が全部か無しで追記することに頼る。
/// - 一時的な誤り（`Unavailable`）は上限まで試し直し、超えたら `TimedOut`。恒久的な誤りは直ちに止める。
///   どちらも `issued` を返さない。転送元の記録は残り、後の `transfer_pass` が保存先の位置から追いつく（AAUD-9）。
/// - 前提: 位置が保存先の最大より前へ戻らないこと。復元で戻ると未転送でも成功を返すので、発行の経路では使わない。
pub fn respond_after_transfer<T>(
    mode: &TransferMode,
    issued: T,
    target: TransferSeq,
    src: &mut dyn TransferSource,
    sink: &mut dyn AppendOnlySink,
    clock: &mut dyn WaitClock,
) -> Result<(T, AwaitStats), AwaitError> {
    match mode {
        TransferMode::AwaitBeforeResponse(policy) => {
            await_before_response(policy, issued, target, src, sink, clock)
        }
        TransferMode::BoundedLag(_) => Err(AwaitError {
            kind: AwaitErrorKind::ModeMismatch,
            stats: AwaitStats::default(),
        }),
    }
}
