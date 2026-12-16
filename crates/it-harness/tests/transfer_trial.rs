//! TASK-482 8/8: 2 方式の試行の入口の試験（AAUD-11）。メモリの参照実装と、試験が進める偽の時計で流す。
//! 件数・時間は試験の条件で要件の値ではなく、合格は AAUD-11 の確定に数えない（ACPT-7・CG-2）。

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_it_harness::transfer::await_response::WaitClock;
use fandhe_auth_it_harness::transfer::lag::{LagClock, MeteredSink};
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, LagPolicy, MaxLag, RpoExceptionRef, TransferMode, WaitLimit,
};
use fandhe_auth_it_harness::transfer::trial::{
    ClockKind, SourceKind, TRANSFER_TRIAL_FORMAT, TransferTrialReport, TrialError, TrialPlan,
    run_transfer_trial,
};
use fandhe_auth_it_harness::transfer::{TransferRecord, TransferSeq, TransferSource};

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

fn plan(issuances: u32, every: u32, restore_point: u32) -> TrialPlan {
    TrialPlan::new(
        issuances,
        every,
        restore_point,
        4,
        SourceKind::Memory,
        ClockKind::Fake,
    )
    .unwrap()
}

fn run(mode: &TransferMode, p: &TrialPlan) -> TransferTrialReport {
    let t = Arc::new(AtomicU64::new(0));
    let mut sink = MeteredSink::new(MemoryAppendOnlySink::new(), Fake(t.clone()), mode);
    let mut wait = Fake(t.clone());
    // 発行が足した記録を、転送元（Feed）と復元後の転送元の両方が同じ列から読む。
    let shared = Arc::new(Mutex::new(Vec::<TransferRecord>::new()));
    let mut feed = Feed {
        shared: shared.clone(),
    };
    let issue_log = shared.clone();
    run_transfer_trial(
        mode,
        p,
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
            let mut m = MemoryTransferSource::new();
            for r in shared.lock().unwrap().iter().take(point as usize) {
                m.push(r.clone()).map_err(|_| TrialError::Restore)?;
            }
            Ok(Box::new(m))
        },
    )
    .unwrap()
}

/// 発行の列を読むだけの転送元（発行と同じ列を見る）。
struct Feed {
    shared: Arc<Mutex<Vec<TransferRecord>>>,
}

impl TransferSource for Feed {
    fn read_after(
        &mut self,
        after: Option<TransferSeq>,
        limit: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, fandhe_auth_it_harness::transfer::TransferSourceError> {
        Ok(self
            .shared
            .lock()
            .unwrap()
            .iter()
            .filter(|r| after.is_none_or(|a| r.seq() > a))
            .take(limit.get())
            .cloned()
            .collect())
    }
}

fn invariants(r: &TransferTrialReport) {
    let l = r.restore_loss();
    assert_eq!(l.committed, l.transferred + l.pending);
    assert_eq!(l.pending, l.restored + l.lost);
    assert_eq!(l.lost, l.lost_acknowledged + l.lost_unacknowledged);
    let a = r.after_catch_up();
    assert_eq!(a.pending, 0);
    assert_eq!(a.transferred, a.committed);
}

#[test]
fn aaud11_trial_await_never_loses_acknowledged() {
    let r = run(&awaiting(), &plan(10, 4, 8));
    invariants(&r);
    assert_eq!(r.restore_loss().lost_acknowledged, 0);
    assert_eq!(r.acks().acknowledged, 10);
    assert_eq!(r.acks().not_acknowledged, 0);
}

#[test]
fn aaud11_trial_bounded_lag_shows_acknowledged_loss() {
    let r = run(&bounded(), &plan(10, 4, 8));
    invariants(&r);
    assert_eq!(r.restore_loss().pending, 2);
    assert_eq!(r.restore_loss().lost, 2);
    assert_eq!(r.restore_loss().lost_acknowledged, 2);
    assert_eq!(r.at_cut().pending, 2);
}

#[test]
fn aaud11_trial_plan_rejects_invalid_conditions() {
    let k = (SourceKind::Memory, ClockKind::Fake);
    assert_eq!(
        TrialPlan::new(0, 1, 0, 1, k.0, k.1),
        Err(TrialError::InvalidPlan)
    );
    assert_eq!(
        TrialPlan::new(1, 0, 0, 1, k.0, k.1),
        Err(TrialError::InvalidPlan)
    );
    assert_eq!(
        TrialPlan::new(1, 1, 0, 0, k.0, k.1),
        Err(TrialError::InvalidPlan)
    );
    assert_eq!(
        TrialPlan::new(3, 1, 4, 1, k.0, k.1),
        Err(TrialError::InvalidPlan)
    );
    assert!(TrialPlan::new(3, 1, 3, 1, k.0, k.1).is_ok());
}

#[test]
fn aaud11_trial_output_has_fixed_keys_and_no_positions() {
    for mode in [awaiting(), bounded()] {
        let r = run(&mode, &plan(10, 4, 8));
        let text = r.render().unwrap();
        assert!(text.starts_with(&format!("format: {TRANSFER_TRIAL_FORMAT}\n")));
        assert!(!text.contains(LABEL));
        assert!(!text.contains("payload-marker"));
        assert!(!format!("{r:?}").contains(LABEL));
        for line in text.lines() {
            assert!(line.contains(": "), "line shape");
        }
        let keys: Vec<String> = r.entries().unwrap().into_iter().map(|(k, _)| k).collect();
        let again: Vec<String> = run(&mode, &plan(10, 4, 8))
            .entries()
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(keys, again);
    }
    // 方式が違っても同じキーの集合と順になる。
    let a: Vec<String> = run(&awaiting(), &plan(4, 2, 2))
        .entries()
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let b: Vec<String> = run(&bounded(), &plan(4, 2, 2))
        .entries()
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(a, b);
}

#[test]
fn aaud11_trial_write_new_never_overwrites() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("transfer-trial-test");
    let r = run(&bounded(), &plan(4, 2, 2));
    let p1 = r.write_new(&dir).unwrap();
    let p2 = r.write_new(&dir).unwrap();
    assert_ne!(p1, p2);
    assert_eq!(std::fs::read_to_string(&p1).unwrap(), r.render().unwrap());
    std::fs::remove_file(p1).unwrap();
    std::fs::remove_file(p2).unwrap();
}
