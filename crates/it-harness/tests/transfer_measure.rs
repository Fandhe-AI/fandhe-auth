//! TASK-29 2/8: 転送の遅れを繰り返し測る材料の試験（AAUD-11）。メモリの参照実装と、試験が進める偽の時計で流す。
//! 値は台本どおりで実測ではない。件数・時間は試験の条件で要件の値ではなく、合格は AAUD-11 の確定に数えない（ACPT-7・CG-2）。

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_it_harness::transfer::await_response::WaitClock;
use fandhe_auth_it_harness::transfer::lag::{LagClock, MeteredSink};
use fandhe_auth_it_harness::transfer::measure::{
    MeasureError, TRANSFER_MEASURE_FORMAT, TransferMeasurement, machine_conditions,
};
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, LagPolicy, MaxLag, RpoExceptionRef, TransferMode, WaitLimit,
};
use fandhe_auth_it_harness::transfer::trial::{
    ClockKind, SourceKind, TimedTransferTrial, TrialError, TrialPlan, run_timed_transfer_trial,
};
use fandhe_auth_it_harness::transfer::{
    TransferRecord, TransferSeq, TransferSource, TransferSourceError,
};

const LABEL: &str = "test-placeholder-rpo-exception";
const STEP_NS: u64 = 1_000;

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn rec(seq: u64) -> TransferRecord {
    TransferRecord::new(
        TransferSeq(seq),
        format!("payload-marker-{seq}").into_bytes(),
    )
}

#[derive(Clone)]
struct Fake(Arc<AtomicU64>);

impl LagClock for Fake {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::SeqCst))
    }
}

impl WaitClock for Fake {
    fn elapsed(&mut self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::SeqCst))
    }
    fn pause(&mut self, interval: Duration) {
        self.0.fetch_add(
            u64::try_from(interval.as_nanos()).unwrap(),
            Ordering::SeqCst,
        );
    }
}

fn bounded() -> TransferMode {
    TransferMode::BoundedLag(LagPolicy::new(
        MaxLag::new(Duration::from_micros(3)).unwrap(),
        RpoExceptionRef::new(LABEL).unwrap(),
    ))
}

fn awaiting() -> TransferMode {
    TransferMode::AwaitBeforeResponse(
        AwaitPolicy::new(
            WaitLimit::new(Duration::from_millis(30)).unwrap(),
            Duration::from_millis(10),
            nz(4),
            nz(4),
        )
        .unwrap(),
    )
}

fn plan() -> TrialPlan {
    TrialPlan::new(6, 2, 4, 4, SourceKind::Memory, ClockKind::Fake).unwrap()
}

/// 発行の列を読む転送元。`hidden` の位置は `release` が立つまで見せない。
struct Feed {
    shared: Arc<Mutex<Vec<TransferRecord>>>,
    hidden: Option<u64>,
    release: Arc<AtomicBool>,
}

impl TransferSource for Feed {
    fn read_after(
        &mut self,
        after: Option<TransferSeq>,
        limit: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError> {
        let hide = self.hidden.filter(|_| !self.release.load(Ordering::SeqCst));
        let mut out = Vec::new();
        for r in self.shared.lock().unwrap().iter() {
            if after.is_some_and(|a| r.seq() <= a) {
                continue;
            }
            if hide.is_some_and(|h| r.seq().0 >= h) {
                break;
            }
            out.push(r.clone());
            if out.len() == limit.get() {
                break;
            }
        }
        Ok(out)
    }
}

fn run(mode: &TransferMode, hidden: Option<u64>) -> TimedTransferTrial {
    run_step(mode, hidden, STEP_NS)
}

fn run_step(mode: &TransferMode, hidden: Option<u64>, step: u64) -> TimedTransferTrial {
    let t = Arc::new(AtomicU64::new(0));
    let mut sink = MeteredSink::new(MemoryAppendOnlySink::new(), Fake(t.clone()), mode);
    let mut wait = Fake(t.clone());
    let shared = Arc::new(Mutex::new(Vec::<TransferRecord>::new()));
    let release = Arc::new(AtomicBool::new(false));
    let mut feed = Feed {
        shared: shared.clone(),
        hidden,
        release: release.clone(),
    };
    let issue_log = shared.clone();
    run_timed_transfer_trial(
        mode,
        &plan(),
        &mut |i| {
            t.fetch_add(step, Ordering::SeqCst);
            let seq = u64::from(i) * 10;
            issue_log.lock().unwrap().push(rec(seq));
            Ok(TransferSeq(seq))
        },
        &mut feed,
        &mut sink,
        &mut wait,
        &mut |point| {
            release.store(true, Ordering::SeqCst);
            let mut m = MemoryTransferSource::new();
            for r in shared.lock().unwrap().iter().take(point as usize) {
                m.push(r.clone()).map_err(|_| TrialError::Restore)?;
            }
            Ok(Box::new(m))
        },
    )
    .unwrap()
}

fn measurement(mode: &TransferMode, n: usize) -> TransferMeasurement {
    let runs: Vec<_> = (0..n).map(|_| run(mode, None)).collect();
    TransferMeasurement::new(runs, vec![None; n], machine_conditions()).unwrap()
}

#[test]
fn aaud11_repeats_produce_rows_per_run() {
    let text = measurement(&awaiting(), 3).render().unwrap();
    assert!(text.starts_with(&format!("format: {TRANSFER_MEASURE_FORMAT}\n")));
    for n in 1..=3 {
        assert!(text.contains(&format!("metric: {n} response_upper n=6 ")));
        assert!(text.contains(&format!("count: {n} timed_out 0 ")));
        assert!(text.contains(&format!("trial: {n} transfer_trial_acknowledged 6 ")));
        assert!(text.contains(&format!("run_record: {n} none")));
    }
}

#[test]
fn aaud11_await_lag_bounds_follow_the_scripted_clock() {
    let t = run(&awaiting(), None);
    // 発行の呼び出し 1000 ns の中に commit があり、到達は返った直後。
    let tm = t.timing;
    assert_eq!(tm.lag_lower_at_cut.max, Some(Duration::ZERO));
    assert_eq!(tm.lag_upper_at_cut.min, Some(Duration::from_nanos(STEP_NS)));
    assert_eq!(tm.respond_call.max, Some(Duration::ZERO));
    assert_eq!(tm.response_upper.max, Some(Duration::from_nanos(STEP_NS)));
    let a = t.report.after_catch_up();
    assert_eq!((a.pending, a.max), (0, Some(Duration::ZERO)));
}

#[test]
fn aaud11_timed_out_is_counted_and_not_a_response_sample() {
    let t = run(&awaiting(), Some(30));
    assert_eq!(t.timing.failures.timed_out, 4);
    assert_eq!(t.timing.failures.total(), t.report.acks().not_acknowledged);
    assert_eq!(t.timing.response_upper.n, 2);
    assert_eq!(t.report.after_catch_up().pending, 0);
    assert_eq!(
        t.report.acks().acknowledged + t.report.acks().not_acknowledged,
        6
    );
}

#[test]
fn aaud11_worst_run_picks_the_lowest_run_on_ties_and_none_without_samples() {
    let text = measurement(&bounded(), 2).render().unwrap();
    assert!(text.contains("worst_run: lag_upper_after_catch_up by=p99_ns run=1 "));
    let none = TransferMeasurement::new(
        vec![run(&bounded(), None)],
        vec![None],
        machine_conditions(),
    )
    .unwrap()
    .render()
    .unwrap();
    // 応答の分布は (ii) でも成功が標本になるので、標本 0 件の行は無い。
    assert!(none.contains("worst_run: response_upper by=p99_ns run=1 "));
    // 全発行が待ちの上限で失敗すると応答の標本が 0 件になり、run=none。
    let empty = TransferMeasurement::new(
        vec![run(&awaiting(), Some(10))],
        vec![None],
        machine_conditions(),
    )
    .unwrap()
    .render()
    .unwrap();
    assert!(empty.contains("worst_run: response_upper by=p99_ns run=none "));
    // 2 回目の p99 が大きければ run=2。
    let second = TransferMeasurement::new(
        vec![
            run(&awaiting(), None),
            run_step(&awaiting(), None, STEP_NS * 2),
        ],
        vec![None, None],
        machine_conditions(),
    )
    .unwrap()
    .render()
    .unwrap();
    assert!(second.contains("worst_run: response_upper by=p99_ns run=2 "));
}

#[test]
fn aaud11_await_batching_is_a_condition() {
    let other = TransferMode::AwaitBeforeResponse(
        AwaitPolicy::new(
            WaitLimit::new(Duration::from_millis(30)).unwrap(),
            Duration::from_millis(10),
            nz(5),
            nz(4),
        )
        .unwrap(),
    );
    assert_eq!(
        TransferMeasurement::new(
            vec![run(&awaiting(), None), run(&other, None)],
            vec![None, None],
            machine_conditions()
        )
        .unwrap_err(),
        MeasureError::InvalidRuns
    );
    let text = measurement(&awaiting(), 1).render().unwrap();
    assert!(text.contains("condition: transfer_trial_await_batch_limit 4 "));
    assert!(text.contains("condition: transfer_trial_await_max_batches_per_attempt 4 "));
}

#[test]
fn aaud11_both_modes_share_keys_and_carry_conditions() {
    let keys = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|l| !l.starts_with("condition: transfer_trial_mode"))
            .map(|l| l.split(' ').take(3).collect::<Vec<_>>().join(" "))
            .filter(|l| l.starts_with("metric:") || l.starts_with("count:"))
            .collect()
    };
    let a = measurement(&awaiting(), 2).render().unwrap();
    let b = measurement(&bounded(), 2).render().unwrap();
    assert_eq!(keys(&a), keys(&b));
    for t in [&a, &b] {
        for k in [
            "condition: repetitions 2 ",
            "condition: concurrency 1 ",
            "condition: sink memory_reference ",
            "condition: restore model ",
            "condition_machine: cpu_count ",
            "condition_machine: memory_mib unknown ",
        ] {
            assert!(t.contains(k), "{k}");
        }
        assert!(t.contains("note: memory reference sink"));
        assert!(t.ends_with("judgment:\n"));
    }
}

#[test]
fn aaud11_output_and_debug_leak_nothing() {
    let m = measurement(&bounded(), 2);
    let text = m.render().unwrap();
    for bad in ["payload-marker", LABEL] {
        assert!(!text.contains(bad));
        assert!(!format!("{:?}", run(&bounded(), None)).contains(bad));
    }
    assert!(!text.contains("seq"));
}

#[test]
fn aaud11_rejects_invalid_runs_and_never_overwrites() {
    let m = machine_conditions();
    assert_eq!(
        TransferMeasurement::new(vec![], vec![], m.clone()).unwrap_err(),
        MeasureError::InvalidRuns
    );
    assert_eq!(
        TransferMeasurement::new(
            vec![run(&awaiting(), None), run(&bounded(), None)],
            vec![None, None],
            m.clone()
        )
        .unwrap_err(),
        MeasureError::InvalidRuns
    );
    let mut dup = machine_conditions();
    dup.push(("cpu_count", "1".to_owned()));
    assert_eq!(
        TransferMeasurement::new(vec![run(&awaiting(), None)], vec![None], dup).unwrap_err(),
        MeasureError::InvalidMachine
    );
    let mut badkey = machine_conditions();
    badkey.push(("x\njudgment: ok", "1".to_owned()));
    assert_eq!(
        TransferMeasurement::new(vec![run(&awaiting(), None)], vec![None], badkey).unwrap_err(),
        MeasureError::InvalidMachine
    );
    for bad in ["", "a\njudgment: ok", "a b", "a\tb", "caf\u{e9}"] {
        let mut mm = machine_conditions();
        mm.push(("arch", bad.to_owned()));
        assert_eq!(
            TransferMeasurement::new(vec![run(&awaiting(), None)], vec![None], mm).unwrap_err(),
            MeasureError::InvalidMachine
        );
    }
    for bad in [
        "x.txt",
        "it-run-1-2.txt",
        "it-run-1-2-a.txt",
        "it-run-1-2-3.txt\nx",
    ] {
        assert_eq!(
            TransferMeasurement::new(
                vec![run(&bounded(), None)],
                vec![Some(bad.to_owned())],
                m.clone()
            )
            .unwrap_err(),
            MeasureError::InvalidRunRecord
        );
    }
    assert!(
        TransferMeasurement::new(
            vec![run(&bounded(), None)],
            vec![Some("it-run-1-2-3.txt".into())],
            m
        )
        .is_ok()
    );
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("transfer-measure-mem");
    let meas = measurement(&bounded(), 1);
    let p1 = meas.write_new(&dir).unwrap();
    let p2 = meas.write_new(&dir).unwrap();
    assert_ne!(p1, p2);
}
