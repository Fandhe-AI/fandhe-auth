//! TASK-482 4/8: 応答の前に待つ方式 (i) の試験（AAUD-11）。メモリの参照実装と試験内の包み・偽の時計で流す。
//! 試験専用の参照実装での合格で、AAUD-11 の確定に数えない（ACPT-7・CG-2）。件数・時間は試験の条件で要件の値ではない。

use std::num::NonZeroUsize;
use std::time::Duration;

use fandhe_auth_it_harness::transfer::await_response::{
    AwaitErrorKind, WaitClock, respond_after_transfer,
};
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, TransferMode, TransferModeError, WaitLimit,
};
use fandhe_auth_it_harness::transfer::pump::{TransferErrorKind, transfer_pass};
use fandhe_auth_it_harness::transfer::{
    AppendOnlySink, AppendOnlySinkError, AppendOutcome, TransferRecord, TransferSeq,
    TransferSource, TransferSourceError,
};

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn rec(seq: u64) -> TransferRecord {
    TransferRecord::new(TransferSeq(seq), seq.to_be_bytes().to_vec())
}

fn fill(src: &mut MemoryTransferSource, from: u64, to: u64) {
    for i in from..=to {
        src.push(rec(i)).unwrap();
    }
}

fn mode(limit_ms: u64, poll_ms: u64) -> TransferMode {
    TransferMode::AwaitBeforeResponse(
        AwaitPolicy::new(
            WaitLimit::new(Duration::from_millis(limit_ms)).unwrap(),
            Duration::from_millis(poll_ms),
            nz(2),
            nz(2),
        )
        .unwrap(),
    )
}

/// `pause` で経過を進める偽の時計。実際には眠らない。
#[derive(Default)]
struct FakeClock {
    now: Duration,
    pauses: u32,
}

impl WaitClock for FakeClock {
    fn elapsed(&mut self) -> Duration {
        self.now
    }
    fn pause(&mut self, interval: Duration) {
        self.now += interval;
        self.pauses += 1;
    }
}

/// 最初の `down` 回の `append` だけ `err` を返す包み。
struct FlakySink {
    inner: MemoryAppendOnlySink,
    down: u32,
    err: AppendOnlySinkError,
}

impl AppendOnlySink for FlakySink {
    fn append(&mut self, batch: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError> {
        if self.down > 0 {
            self.down -= 1;
            return Err(self.err);
        }
        self.inner.append(batch)
    }
    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError> {
        self.inner.last_seq()
    }
    fn count(&self) -> Result<u64, AppendOnlySinkError> {
        self.inner.count()
    }
}

/// 契約に反する（`after` 以下を返す）転送元。
struct BadSource;

impl TransferSource for BadSource {
    fn read_after(
        &mut self,
        _: Option<TransferSeq>,
        _: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError> {
        Ok(vec![rec(1), rec(1)])
    }
}

#[test]
fn aaud11_await_mode_is_selected_by_typed_argument() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 5);
    let mut sink = MemoryAppendOnlySink::new();
    let mut clock = FakeClock::default();
    let (v, stats) = respond_after_transfer(
        &mode(1000, 10),
        "issued",
        TransferSeq(5),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap();
    assert_eq!(v, "issued");
    assert_eq!(sink.last_seq().unwrap(), Some(TransferSeq(5)));
    assert!(stats.attempts >= 1);
    assert_eq!(stats.appended, 5);
}

#[test]
fn aaud11_await_returns_immediately_when_already_transferred() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 3);
    let mut sink = MemoryAppendOnlySink::new();
    transfer_pass(&mut src, &mut sink, nz(10), nz(10)).unwrap();
    let mut clock = FakeClock::default();
    let (_, stats) = respond_after_transfer(
        &mode(1000, 10),
        (),
        TransferSeq(3),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap();
    assert_eq!(stats.attempts, 0);
    assert_eq!(clock.pauses, 0);
}

#[test]
fn aaud11_await_does_not_succeed_when_caught_up_but_target_absent() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 2);
    let mut sink = MemoryAppendOnlySink::new();
    let mut clock = FakeClock::default();
    // 転送元に target(3) がまだ無い。caught_up でも成功にしない。
    let err = respond_after_transfer(
        &mode(50, 10),
        "issued",
        TransferSeq(3),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    assert!(matches!(err.kind, AwaitErrorKind::TimedOut(None)));
    // 後で記録が見えるようになれば成功する。
    src.push(rec(3)).unwrap();
    let mut clock = FakeClock::default();
    let (v, _) = respond_after_transfer(
        &mode(50, 10),
        "issued",
        TransferSeq(3),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap();
    assert_eq!(v, "issued");
}

#[test]
fn aaud11_await_recovers_from_transient_sink_outage_within_limit() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 2);
    let mut sink = FlakySink {
        inner: MemoryAppendOnlySink::new(),
        down: 2,
        err: AppendOnlySinkError::Unavailable,
    };
    let mut clock = FakeClock::default();
    let (_, stats) = respond_after_transfer(
        &mode(1000, 10),
        (),
        TransferSeq(2),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap();
    assert_eq!(stats.attempts, 3);
    assert_eq!(stats.pauses, 2);
    assert_eq!(clock.pauses, 2);
}

#[test]
fn aaud11_await_times_out_when_sink_never_recovers() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 3);
    let mut sink = FlakySink {
        inner: MemoryAppendOnlySink::new(),
        down: u32::MAX,
        err: AppendOnlySinkError::Unavailable,
    };
    let mut clock = FakeClock::default();
    let err = respond_after_transfer(
        &mode(30, 10),
        "issued",
        TransferSeq(3),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    assert!(matches!(
        err.kind,
        AwaitErrorKind::TimedOut(Some(TransferErrorKind::Sink(
            AppendOnlySinkError::Unavailable
        )))
    ));
    assert_eq!(sink.inner.count().unwrap(), 0);
    // 転送元の記録は残り、健全な保存先なら欠けなく追いつく（AAUD-9・AAUD-11）。
    let mut healthy = MemoryAppendOnlySink::new();
    transfer_pass(&mut src, &mut healthy, nz(10), nz(10)).unwrap();
    assert_eq!(healthy.count().unwrap(), 3);
}

/// 待機は残り時間を超えない（poll_interval が上限より長くても上限で止まる）。
#[test]
fn aaud11_await_pause_is_clamped_to_remaining_limit() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 3);
    let mut sink = FlakySink {
        inner: MemoryAppendOnlySink::new(),
        down: u32::MAX,
        err: AppendOnlySinkError::Unavailable,
    };
    let mut clock = FakeClock::default();
    let err = respond_after_transfer(
        &mode(25, 10),
        "issued",
        TransferSeq(3),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    assert!(matches!(err.kind, AwaitErrorKind::TimedOut(_)));
    assert_eq!(clock.now, Duration::from_millis(25));
}

/// 転送中に上限を超えたら、届いていても成功を返さない。
#[test]
fn aaud11_await_does_not_succeed_after_limit_passed() {
    struct JumpClock(u32);
    impl WaitClock for JumpClock {
        fn elapsed(&mut self) -> Duration {
            self.0 += 1;
            if self.0 == 1 {
                Duration::from_millis(100)
            } else {
                Duration::ZERO
            }
        }
        fn pause(&mut self, _: Duration) {}
    }
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 2);
    let mut sink = MemoryAppendOnlySink::new();
    let mut clock = JumpClock(0);
    let err = respond_after_transfer(
        &mode(30, 10),
        "issued",
        TransferSeq(2),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    assert!(matches!(err.kind, AwaitErrorKind::TimedOut(_)));
}

/// 先頭の到達確認で届いていても、その確認中に上限を超えたら成功を返さない。
#[test]
fn aaud11_await_does_not_succeed_when_limit_passed_during_initial_check() {
    struct LateClock;
    impl WaitClock for LateClock {
        fn elapsed(&mut self) -> Duration {
            Duration::from_millis(100)
        }
        fn pause(&mut self, _: Duration) {}
    }
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 2);
    let mut sink = MemoryAppendOnlySink::new();
    transfer_pass(&mut src, &mut sink, nz(10), nz(10)).unwrap();
    let err = respond_after_transfer(
        &mode(30, 10),
        "issued",
        TransferSeq(2),
        &mut src,
        &mut sink,
        &mut LateClock,
    )
    .unwrap_err();
    assert!(matches!(err.kind, AwaitErrorKind::TimedOut(_)));
}

#[test]
fn aaud11_await_stops_immediately_on_permanent_errors() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 2);
    let mut sink = FlakySink {
        inner: MemoryAppendOnlySink::new(),
        down: u32::MAX,
        err: AppendOnlySinkError::Conflict,
    };
    let mut clock = FakeClock::default();
    let err = respond_after_transfer(
        &mode(1000, 10),
        (),
        TransferSeq(2),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    assert!(matches!(
        err.kind,
        AwaitErrorKind::Transfer(TransferErrorKind::Sink(AppendOnlySinkError::Conflict))
    ));
    assert_eq!(clock.pauses, 0);

    let mut sink = MemoryAppendOnlySink::new();
    let err = respond_after_transfer(
        &mode(1000, 10),
        (),
        TransferSeq(2),
        &mut BadSource,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    assert!(matches!(
        err.kind,
        AwaitErrorKind::Transfer(TransferErrorKind::SourceContract)
    ));
    assert_eq!(clock.pauses, 0);
}

#[test]
fn aaud11_wait_limit_and_poll_interval_reject_zero() {
    assert_eq!(
        WaitLimit::new(Duration::ZERO),
        Err(TransferModeError::InvalidWaitLimit)
    );
    let limit = WaitLimit::new(Duration::from_millis(1)).unwrap();
    assert_eq!(
        AwaitPolicy::new(limit, Duration::ZERO, nz(1), nz(1)),
        Err(TransferModeError::InvalidPollInterval)
    );
}

#[test]
fn aaud11_await_output_does_not_leak_payload() {
    const MARK: &[u8] = b"LEAK-MARK-7f3a";
    let mut src = MemoryTransferSource::new();
    src.push(TransferRecord::new(TransferSeq(1), MARK.to_vec()))
        .unwrap();
    let mut sink = FlakySink {
        inner: MemoryAppendOnlySink::new(),
        down: u32::MAX,
        err: AppendOnlySinkError::Unavailable,
    };
    let mut clock = FakeClock::default();
    let err = respond_after_transfer(
        &mode(20, 10),
        "SECRET-ISSUED-VALUE",
        TransferSeq(1),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    let text = format!("{err} {err:?} {:?}", err.stats);
    assert!(!text.contains("LEAK-MARK"));
    assert!(!text.contains("SECRET-ISSUED"));
    assert!(!text.contains(&format!("{:?}", MARK)));
}
