//! TASK-29 4/8: 測定の実行の入口（AAUD-11）。メモリの参照実装と実の時計で、2 方式を同じ条件で複数回流して記録を書く。
//! 通常の試験では流さない（`--ignored`）。件数・回数・時間は試験の条件で要件の値ではなく、
//! 結果は AAUD-11 の確定に数えない（ACPT-7・CG-2）。合否は不変量だけで決め、値の大小では決めない（AUDB-6）。

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_it_harness::transfer::await_response::SystemWaitClock;
use fandhe_auth_it_harness::transfer::lag::{MeteredSink, SystemLagClock};
use fandhe_auth_it_harness::transfer::measure::{TransferMeasurement, machine_conditions};
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, LagPolicy, MaxLag, RpoExceptionRef, TransferMode, WaitLimit,
};
use fandhe_auth_it_harness::transfer::trial::{
    ClockKind, SourceKind, TrialError, TrialPlan, run_restore_window_trial,
    run_timed_transfer_trial,
};
use fandhe_auth_it_harness::transfer::window::{RestorePoints, RestoreWindowMeasurement};
use fandhe_auth_it_harness::transfer::{
    TransferRecord, TransferSeq, TransferSource, TransferSourceError,
};

const LABEL: &str = "test-placeholder-rpo-exception";
const ISSUANCES: u32 = 200;
const TRANSFER_EVERY: u32 = 60;
const BATCH: usize = 4;
const REPETITIONS: usize = 5;
const POINTS: [u32; 5] = [0, 50, 100, 150, 200];

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn rec(seq: u64) -> TransferRecord {
    TransferRecord::new(
        TransferSeq(seq),
        format!("payload-marker-{seq}").into_bytes(),
    )
}

/// 共通条件は両方式で揃え、30 ms の上限を遅れ上限・待ち上限にそれぞれ置く（方式固有の行を除いて M9 の行は一致）。
fn bounded() -> TransferMode {
    TransferMode::BoundedLag(LagPolicy::new(
        MaxLag::new(Duration::from_millis(30)).unwrap(),
        RpoExceptionRef::new(LABEL).unwrap(),
    ))
}

fn awaiting() -> TransferMode {
    TransferMode::AwaitBeforeResponse(
        AwaitPolicy::new(
            WaitLimit::new(Duration::from_millis(30)).unwrap(),
            Duration::from_millis(10),
            nz(BATCH),
            nz(BATCH),
        )
        .unwrap(),
    )
}

fn plan() -> TrialPlan {
    TrialPlan::new(
        ISSUANCES,
        TRANSFER_EVERY,
        ISSUANCES,
        BATCH,
        SourceKind::Memory,
        ClockKind::System,
    )
    .unwrap()
}

struct Feed(Arc<Mutex<Vec<TransferRecord>>>);

impl TransferSource for Feed {
    fn read_after(
        &mut self,
        after: Option<TransferSeq>,
        limit: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError> {
        let mut out = Vec::new();
        for r in self.0.lock().unwrap().iter() {
            if after.is_some_and(|a| r.seq() <= a) {
                continue;
            }
            out.push(r.clone());
            if out.len() == limit.get() {
                break;
            }
        }
        Ok(out)
    }
}

fn restore_model(
    shared: &Arc<Mutex<Vec<TransferRecord>>>,
    point: u32,
) -> Result<Box<dyn TransferSource>, TrialError> {
    let mut m = MemoryTransferSource::new();
    for r in shared.lock().unwrap().iter().take(point as usize) {
        m.push(r.clone()).map_err(|_| TrialError::Restore)?;
    }
    Ok(Box::new(m))
}

fn out_dir(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn measure(mode: &TransferMode) {
    let mut timed = Vec::new();
    for _ in 0..REPETITIONS {
        let mut sink = MeteredSink::new(MemoryAppendOnlySink::new(), SystemLagClock::start(), mode);
        let mut wait = SystemWaitClock::start();
        let shared = Arc::new(Mutex::new(Vec::<TransferRecord>::new()));
        let mut feed = Feed(shared.clone());
        let log = shared.clone();
        let t = run_timed_transfer_trial(
            mode,
            &plan(),
            &mut |i| {
                let seq = u64::from(i) * 10;
                log.lock().unwrap().push(rec(seq));
                Ok(TransferSeq(seq))
            },
            &mut feed,
            &mut sink,
            &mut wait,
            &mut |p| restore_model(&shared, p),
        )
        .expect("timed trial must not fail");
        assert_eq!(t.report.after_catch_up().pending, 0);
        timed.push(t);
    }
    let m = TransferMeasurement::new(timed, vec![None; REPETITIONS], machine_conditions()).unwrap();
    assert!(
        m.write_new(&out_dir("transfer-measure-run"))
            .unwrap()
            .exists()
    );

    let points = RestorePoints::new(POINTS.to_vec(), &plan()).unwrap();
    let mut windows = Vec::new();
    for _ in 0..REPETITIONS {
        let mut sink = MeteredSink::new(MemoryAppendOnlySink::new(), SystemLagClock::start(), mode);
        let mut wait = SystemWaitClock::start();
        let shared = Arc::new(Mutex::new(Vec::<TransferRecord>::new()));
        let mut feed = Feed(shared.clone());
        let log = shared.clone();
        let w = run_restore_window_trial(
            mode,
            &points,
            &mut |i| {
                let seq = u64::from(i) * 10;
                log.lock().unwrap().push(rec(seq));
                Ok(TransferSeq(seq))
            },
            &mut feed,
            &mut sink,
            &mut wait,
            &mut |p| restore_model(&shared, p),
        )
        .expect("window trial must not fail");
        let mut prev = u64::MAX;
        for p in &w.points {
            let l = p.loss;
            assert_eq!(l.committed, l.transferred + l.pending);
            assert_eq!(l.pending, l.restored + l.lost);
            assert_eq!(l.lost, l.lost_acknowledged + l.lost_unacknowledged);
            assert!(l.lost <= prev, "lost must not grow with the point");
            prev = l.lost;
        }
        windows.push(w);
    }
    let w = RestoreWindowMeasurement::new(windows, vec![None; REPETITIONS], machine_conditions())
        .unwrap();
    assert!(
        w.write_new(&out_dir("transfer-restore-window-run"))
            .unwrap()
            .exists()
    );
}

#[test]
#[ignore = "measurement run (TASK-29 4/8); run explicitly"]
fn aaud11_measure_run_await_before_response_memory_system_clock() {
    measure(&awaiting());
}

#[test]
#[ignore = "measurement run (TASK-29 4/8); run explicitly"]
fn aaud11_measure_run_bounded_lag_memory_system_clock() {
    measure(&bounded());
}
