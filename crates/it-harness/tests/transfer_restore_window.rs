//! TASK-29 3/8: 復元の窓を測る材料の試験（AAUD-11）。メモリの参照実装と、試験が進める偽の時計で流す。
//! 値は台本どおりで実測ではない。件数・時間は試験の条件で要件の値ではなく、合格は AAUD-11 の確定に数えない（ACPT-7・CG-2）。

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_it_harness::transfer::await_response::{SystemWaitClock, WaitClock};
use fandhe_auth_it_harness::transfer::lag::{LagClock, MeteredSink, SystemLagClock};
use fandhe_auth_it_harness::transfer::measure::machine_conditions;
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, LagPolicy, MaxLag, RpoExceptionRef, TransferMode, WaitLimit,
};
use fandhe_auth_it_harness::transfer::trial::{
    ClockKind, SourceKind, TrialError, TrialPlan, run_restore_window_trial,
};
use fandhe_auth_it_harness::transfer::window::{
    RestorePoints, RestoreWindowMeasurement, RestoreWindowTrial, TRANSFER_RESTORE_WINDOW_FORMAT,
    WindowError,
};
use fandhe_auth_it_harness::transfer::{
    TransferRecord, TransferSeq, TransferSource, TransferSourceError,
};

const LABEL: &str = "test-placeholder-rpo-exception";
const STEP_NS: u64 = 1_000;
const ISSUANCES: u32 = 7;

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

/// 発行 7・間隔 4。切断点に未到達が 3 件残る（(ii)）。
fn plan() -> TrialPlan {
    TrialPlan::new(ISSUANCES, 4, 4, 4, SourceKind::Memory, ClockKind::Fake).unwrap()
}

fn system_plan() -> TrialPlan {
    TrialPlan::new(ISSUANCES, 4, 4, 4, SourceKind::Memory, ClockKind::System).unwrap()
}

fn points(v: &[u32]) -> RestorePoints {
    RestorePoints::new(v.to_vec(), &plan()).unwrap()
}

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

fn run(mode: &TransferMode, hidden: Option<u64>, pts: &[u32]) -> RestoreWindowTrial {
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
    run_restore_window_trial(
        mode,
        &points(pts),
        &mut |i| {
            t.fetch_add(STEP_NS, Ordering::SeqCst);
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

fn d(ns: u64) -> Option<Duration> {
    Some(Duration::from_nanos(ns))
}

const SWEEP: [u32; 5] = [0, 2, 4, 5, 7];

#[test]
fn aaud11_window_invariants_hold_at_every_point() {
    let r = run(&bounded(), None, &SWEEP);
    assert_eq!(r.points.len(), SWEEP.len());
    let mut prev_lost = u64::MAX;
    for p in &r.points {
        let l = p.loss;
        assert_eq!(l.committed, l.transferred + l.pending);
        assert_eq!(l.pending, l.restored + l.lost);
        assert_eq!(l.lost, l.lost_acknowledged + l.lost_unacknowledged);
        assert!(l.lost <= prev_lost, "lost must not grow with the point");
        prev_lost = l.lost;
        assert_eq!(p.lost_age_lower.n, l.lost);
        assert_eq!(p.lost_age_upper.n, l.lost);
    }
    let first = r.points.first().unwrap().loss;
    let last = r.points.last().unwrap().loss;
    assert!(first.pending > 0);
    assert_eq!(first.lost, first.pending);
    assert_eq!(last.lost, 0);
    assert_eq!(r.pending_age_lower.n, first.pending);
}

#[test]
fn aaud11_pending_and_lost_ages_follow_the_scripted_clock() {
    let r = run(&bounded(), None, &SWEEP);
    // 発行 i は時刻 i*1000 に進めた後に返る。a0 = (i-1)*1000、a1 = i*1000。切断点は 7000。
    // 転送は 4 件目の後に流れ、5〜7 件目が未到達。
    let p = &r.points[0].loss;
    assert_eq!((p.committed, p.transferred, p.pending), (7, 4, 3));
    assert_eq!(r.pending_age_lower.min, d(0));
    assert_eq!(r.pending_age_lower.max, d(2 * STEP_NS));
    assert_eq!(r.pending_age_upper.min, d(STEP_NS));
    assert_eq!(r.pending_age_upper.max, d(3 * STEP_NS));
    assert_eq!(r.points[0].lost_age_upper.max, d(3 * STEP_NS));
    // 点 5 では 5 件目だけが残り、失うのは 6・7 件目。
    let p5 = &r.points[3];
    assert_eq!(p5.loss.lost, 2);
    assert_eq!(p5.lost_age_lower.max, d(STEP_NS));
    assert_eq!(p5.lost_age_upper.max, d(2 * STEP_NS));
    assert_eq!(r.clock_reversed, 0);
}

#[test]
fn aaud11_await_with_timeouts_loses_only_unacknowledged() {
    let r = run(&awaiting(), Some(30), &SWEEP);
    let first = r.points[0].loss;
    assert!(first.lost > 0);
    for p in &r.points {
        assert_eq!(p.loss.lost_acknowledged, 0);
        assert_eq!(p.loss.lost, p.loss.lost_unacknowledged);
    }
}

#[test]
fn aaud11_await_without_timeouts_loses_nothing() {
    let r = run(&awaiting(), None, &SWEEP);
    for p in &r.points {
        assert_eq!(p.loss.lost, 0);
        assert_eq!(p.loss.sink_only, u64::from(ISSUANCES - p.restore_point));
    }
}

#[test]
fn aaud11_restore_points_are_validated() {
    let p = plan();
    for bad in [vec![], vec![2, 2], vec![3, 1], vec![0, ISSUANCES + 1]] {
        assert_eq!(
            RestorePoints::new(bad, &p).unwrap_err(),
            WindowError::InvalidPoints
        );
    }
    assert!(RestorePoints::new(vec![0, ISSUANCES], &p).is_ok());
}

fn measurement(mode: &TransferMode, n: usize) -> RestoreWindowMeasurement {
    let runs: Vec<_> = (0..n).map(|_| run(mode, None, &SWEEP)).collect();
    RestoreWindowMeasurement::new(runs, vec![None; n], machine_conditions()).unwrap()
}

#[test]
fn aaud11_window_record_has_rows_per_run_and_point() {
    let text = measurement(&bounded(), 2).render().unwrap();
    assert!(text.starts_with(&format!("format: {TRANSFER_RESTORE_WINDOW_FORMAT}\n")));
    assert!(text.contains("condition: restore_points 0,2,4,5,7 "));
    assert!(text.contains("condition: cut after_all_issuances "));
    for n in 1..=2 {
        assert!(text.contains(&format!("run_record: {n} none")));
        assert!(text.contains(&format!("cut: {n} pending 3 ")));
        assert!(text.contains(&format!("cut_metric: {n} pending_age_lower n=3 ")));
        assert!(text.contains(&format!("count: {n} window_clock_reversed 0 ")));
        for r in SWEEP {
            assert!(text.contains(&format!("window: {n} restore_point={r} ")));
            assert!(text.contains(&format!(
                "window_metric: {n} restore_point={r} lost_age_upper n="
            )));
        }
    }
    assert!(text.contains("window: 1 restore_point=0 transfer_restore_loss_committed=7 "));
    assert!(text.contains("worst_run: restore_point=0 by=lost run=1 "));
    assert!(text.contains("worst_run: restore_point=7 by=lost run=1 "));
    assert!(text.contains("note: memory reference sink"));
    assert!(text.ends_with("judgment:\n"));
}

#[test]
fn aaud11_window_rejects_mixed_or_invalid_runs() {
    let m = machine_conditions();
    assert_eq!(
        RestoreWindowMeasurement::new(vec![], vec![], m.clone()).unwrap_err(),
        WindowError::InvalidRuns
    );
    let mixed_mode = vec![
        run(&bounded(), None, &SWEEP),
        run(&awaiting(), None, &SWEEP),
    ];
    assert_eq!(
        RestoreWindowMeasurement::new(mixed_mode, vec![None, None], m.clone()).unwrap_err(),
        WindowError::InvalidRuns
    );
    let mixed_points = vec![
        run(&bounded(), None, &SWEEP),
        run(&bounded(), None, &[0, 7]),
    ];
    assert_eq!(
        RestoreWindowMeasurement::new(mixed_points, vec![None, None], m.clone()).unwrap_err(),
        WindowError::InvalidRuns
    );
    let one = || vec![run(&bounded(), None, &SWEEP)];
    let mut dup = machine_conditions();
    dup.push(("cpu_count", "1".to_owned()));
    assert_eq!(
        RestoreWindowMeasurement::new(one(), vec![None], dup).unwrap_err(),
        WindowError::InvalidMachine
    );
    let mut bad = machine_conditions();
    bad.push(("arch", "a\njudgment: ok".to_owned()));
    assert_eq!(
        RestoreWindowMeasurement::new(one(), vec![None], bad).unwrap_err(),
        WindowError::InvalidMachine
    );
    assert_eq!(
        RestoreWindowMeasurement::new(one(), vec![Some("x.txt".into())], m.clone()).unwrap_err(),
        WindowError::InvalidRunRecord
    );
    assert!(RestoreWindowMeasurement::new(one(), vec![Some("it-run-1-2-3.txt".into())], m).is_ok());
}

#[test]
fn aaud11_window_output_and_debug_leak_nothing() {
    let m = measurement(&bounded(), 2);
    let text = m.render().unwrap();
    let dbg = format!("{:?}{:?}", m, run(&bounded(), None, &SWEEP));
    for bad in ["payload-marker", LABEL] {
        assert!(!text.contains(bad));
        assert!(!dbg.contains(bad));
    }
    assert!(!text.contains("seq"));
}

#[test]
fn aaud11_window_write_new_never_overwrites() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("transfer-restore-window");
    let m = measurement(&bounded(), 1);
    let p1 = m.write_new(&dir).unwrap();
    let p2 = m.write_new(&dir).unwrap();
    assert_ne!(p1, p2);
}

#[test]
fn aaud11_window_runs_with_system_clocks() {
    let mode = awaiting();
    let lag = SystemLagClock::start();
    let mut sink = MeteredSink::new(MemoryAppendOnlySink::new(), lag, &mode);
    let mut wait = SystemWaitClock::start();
    let shared = Arc::new(Mutex::new(Vec::<TransferRecord>::new()));
    let release = Arc::new(AtomicBool::new(false));
    let mut feed = Feed {
        shared: shared.clone(),
        hidden: None,
        release,
    };
    let log = shared.clone();
    let r = run_restore_window_trial(
        &mode,
        &RestorePoints::new(vec![0, 3, 7], &system_plan()).unwrap(),
        &mut |i| {
            let seq = u64::from(i) * 10;
            log.lock().unwrap().push(rec(seq));
            Ok(TransferSeq(seq))
        },
        &mut feed,
        &mut sink,
        &mut wait,
        &mut |point| {
            let mut m = MemoryTransferSource::new();
            for x in shared.lock().unwrap().iter().take(point as usize) {
                m.push(x.clone()).map_err(|_| TrialError::Restore)?;
            }
            Ok(Box::new(m))
        },
    )
    .unwrap();
    for p in &r.points {
        let l = p.loss;
        assert_eq!(l.committed, l.transferred + l.pending);
        assert_eq!(l.pending, l.restored + l.lost);
    }
    let m = RestoreWindowMeasurement::new(vec![r], vec![None], machine_conditions()).unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("transfer-restore-window");
    assert!(m.write_new(&dir).unwrap().exists());
}
