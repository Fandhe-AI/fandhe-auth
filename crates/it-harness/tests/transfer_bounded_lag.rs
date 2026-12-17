//! TASK-482 5/8: 遅れを許す方式 (ii) の試験（AAUD-11）。メモリの参照実装と試験内の包み・偽の時計で流す。
//! 試験専用の参照実装での合格で、AAUD-11 の確定に数えない（ACPT-7・CG-2）。件数・時間は試験の条件で要件の値ではない。

use std::num::NonZeroUsize;
use std::time::Duration;

use fandhe_auth_it_harness::transfer::await_response::{
    AwaitErrorKind, WaitClock, respond_after_transfer,
};
use fandhe_auth_it_harness::transfer::bounded_lag::respond_before_transfer;
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, LagPolicy, MaxLag, RpoExceptionRef, TransferMode, TransferModeError, WaitLimit,
};
use fandhe_auth_it_harness::transfer::pump::transfer_pass;
use fandhe_auth_it_harness::transfer::respond::{Responded, respond};
use fandhe_auth_it_harness::transfer::{
    AppendOnlySink, AppendOnlySinkError, AppendOutcome, TransferRecord, TransferSeq, TransferSource,
};

const LABEL: &str = "test-placeholder-rpo-exception";

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn rec(seq: u64) -> TransferRecord {
    TransferRecord::new(TransferSeq(seq), seq.to_be_bytes().to_vec())
}

fn fill(src: &mut MemoryTransferSource, to: u64) {
    for i in 1..=to {
        src.push(rec(i)).unwrap();
    }
}

fn lag_policy(ms: u64) -> LagPolicy {
    LagPolicy::new(
        MaxLag::new(Duration::from_millis(ms)).unwrap(),
        RpoExceptionRef::new(LABEL).unwrap(),
    )
}

fn await_mode() -> TransferMode {
    TransferMode::AwaitBeforeResponse(
        AwaitPolicy::new(
            WaitLimit::new(Duration::from_millis(30)).unwrap(),
            Duration::from_millis(10),
            nz(2),
            nz(2),
        )
        .unwrap(),
    )
}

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

/// 常に届かない保存先。
struct DownSink;

impl AppendOnlySink for DownSink {
    fn append(&mut self, _: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError> {
        Err(AppendOnlySinkError::Unavailable)
    }
    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError> {
        Err(AppendOnlySinkError::Unavailable)
    }
    fn count(&self) -> Result<u64, AppendOnlySinkError> {
        Err(AppendOnlySinkError::Unavailable)
    }
}

#[test]
fn aaud11_max_lag_is_the_configured_value() {
    for ms in [7u64, 250, 9000] {
        let d = Duration::from_millis(ms);
        let max = MaxLag::new(d).unwrap();
        assert_eq!(max.get(), d);
        let policy = LagPolicy::new(max, RpoExceptionRef::new(LABEL).unwrap());
        assert_eq!(policy.max_lag().get(), d);
        let mode = TransferMode::BoundedLag(policy);
        let TransferMode::BoundedLag(p) = mode else {
            panic!("unexpected mode");
        };
        let (_, ticket) = respond_before_transfer(&p, (), TransferSeq(1));
        assert_eq!(ticket.max_lag().get(), d);
    }
}

#[test]
fn aaud11_max_lag_rejects_zero() {
    assert_eq!(
        MaxLag::new(Duration::ZERO),
        Err(TransferModeError::InvalidMaxLag)
    );
}

#[test]
fn aaud11_rpo_exception_ref_rejects_invalid_labels() {
    // (ii) は LagPolicy::new に参照を渡さないと作れない（型で保証）。
    let long: &'static str = Box::leak("a".repeat(129).into_boxed_str());
    for bad in ["", long, "has space", "tab\there", "line\nbreak", "日本語"] {
        assert_eq!(
            RpoExceptionRef::new(bad),
            Err(TransferModeError::InvalidRpoExceptionRef)
        );
    }
    assert_eq!(RpoExceptionRef::new(LABEL).unwrap().as_str(), LABEL);
}

#[test]
fn aaud11_bounded_lag_responds_before_transfer() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 3);
    let mut clock = FakeClock::default();
    let mode = TransferMode::BoundedLag(lag_policy(500));

    let mut down = DownSink;
    let (v, r) = respond(
        &mode,
        "issued",
        TransferSeq(3),
        &mut src,
        &mut down,
        &mut clock,
    )
    .unwrap();
    assert_eq!(v, "issued");
    assert!(matches!(r, Responded::BeforeTransfer(_)));

    let mut sink = MemoryAppendOnlySink::new();
    let (v, r) = respond(
        &mode,
        "issued",
        TransferSeq(3),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap();
    assert_eq!(v, "issued");
    assert!(matches!(r, Responded::BeforeTransfer(_)));
    assert_eq!(sink.count().unwrap(), 0);
    assert_eq!(clock.pauses, 0);
}

#[test]
fn aaud11_await_mode_does_not_respond_in_same_setup() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 3);
    let mut clock = FakeClock::default();
    let mut down = DownSink;
    let e = respond(
        &await_mode(),
        (),
        TransferSeq(3),
        &mut src,
        &mut down,
        &mut clock,
    )
    .unwrap_err();
    assert!(matches!(e.kind, AwaitErrorKind::TimedOut(_)));
}

#[test]
fn aaud11_await_function_rejects_bounded_lag_mode() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 2);
    let mut sink = MemoryAppendOnlySink::new();
    let mut clock = FakeClock::default();
    let mode = TransferMode::BoundedLag(lag_policy(500));
    let e = respond_after_transfer(
        &mode,
        "issued",
        TransferSeq(2),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    assert_eq!(e.kind, AwaitErrorKind::ModeMismatch);
    assert_eq!(sink.count().unwrap(), 0);
}

#[test]
fn aaud11_bounded_lag_later_pass_catches_up_without_loss() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 5);
    let mut sink = MemoryAppendOnlySink::new();
    let mut clock = FakeClock::default();
    let mode = TransferMode::BoundedLag(lag_policy(500));
    let (_, r) = respond(&mode, (), TransferSeq(5), &mut src, &mut sink, &mut clock).unwrap();
    let Responded::BeforeTransfer(ticket) = r else {
        panic!("unexpected responded");
    };
    assert_eq!(sink.last_seq().unwrap(), None);

    transfer_pass(&mut src, &mut sink, nz(2), nz(10)).unwrap();
    assert_eq!(sink.last_seq().unwrap(), Some(ticket.target()));
    assert_eq!(sink.count().unwrap(), 5);
    let remaining = src.read_after(None, nz(100)).unwrap();
    assert_eq!(remaining.len(), 5);
}

#[test]
fn aaud11_bounded_lag_output_does_not_leak() {
    let policy = lag_policy(500);
    let mode = TransferMode::BoundedLag(policy);
    let (_, ticket) = respond_before_transfer(&policy, (), TransferSeq(987_654));
    let responded = Responded::BeforeTransfer(ticket);
    let mut src = MemoryTransferSource::new();
    let mut sink = MemoryAppendOnlySink::new();
    let mut clock = FakeClock::default();
    let err = respond_after_transfer(
        &mode,
        (),
        TransferSeq(987_654),
        &mut src,
        &mut sink,
        &mut clock,
    )
    .unwrap_err();
    let texts = [
        format!("{:?}", policy.rpo_exception()),
        format!("{policy:?}"),
        format!("{mode:?}"),
        format!("{ticket:?}"),
        format!("{responded:?}"),
        format!("{err}"),
        format!("{err:?}"),
        format!("{}", TransferModeError::InvalidMaxLag),
        format!("{}", TransferModeError::InvalidRpoExceptionRef),
    ];
    for t in texts {
        assert!(!t.contains(LABEL), "label leaked");
        assert!(!t.contains("987654"), "position leaked");
    }
}
