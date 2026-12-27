//! 束ねない構成の対照試験（TASK-325 4/8。OCL-56・AUDB-19・AUDB-20）。
//! 入口の本番コードのまま、束ね・排他・送信前の印の 3 つを試験の側で外して実スレッドで流す。
//! 模擬の合格は確定の根拠にしない（ACPT-7）。

use std::sync::{Barrier, Mutex};
use std::thread;

use super::sharing::{Gate, GatedPort, drive};
use super::*;
use crate::contract::{VerdictError, verdict};
use crate::frame::{
    CompareConfig, CompareReport, Composition, DEFAULT_TRIALS, TrialError, TrialTally, Width,
};

pub(super) const WIDTHS: [Width; 2] = [Width::Two, Width::Eight];

/// 束ねない構成は、インスタンスを分けたうえで排他と送信前の印を効かなくする。
pub(super) fn fixture(composition: Composition, initial: RefreshId) -> Fixture {
    match composition {
        Composition::Bundled => Fixture::new(initial),
        Composition::Unbundled => {
            let fx = Fixture::with_lock(MemLock::without_exclusion(initial), initial);
            fx.store.faults.lease_expired.store(true, Ordering::SeqCst);
            fx.store.faults.ignore_mark.store(true, Ordering::SeqCst);
            fx
        }
    }
}

/// 1 試行の件数と、要求ごとの結果。
pub(super) struct Trial {
    pub(super) tally: TrialTally,
    /// 並列の要求の結果（`observed` は 0）。
    pub(super) got: Vec<Got>,
    /// 直後の更新の結果（`observed` は 1）。
    pub(super) next: Got,
    pub(super) fx: Fixture,
}

/// 全要求が送信の直前に並んでから送る。成功と拒否のほかが出たら判定不能にする（AUDB-6）。
pub(super) fn run_trial(
    trial: usize,
    composition: Composition,
    width: usize,
    provider: &FakeProvider,
) -> Result<Trial, TrialError> {
    let fx = fixture(composition, provider.initial());
    let gate = Gate {
        width,
        state: Mutex::default(),
    };
    let instances = match composition {
        Composition::Bundled => 1,
        Composition::Unbundled => width,
    };
    let entries: Vec<_> = (0..instances)
        .map(|_| {
            let port = GatedPort {
                provider,
                gate: &gate,
            };
            SessionRefresher::new(fx.store.clone(), port)
        })
        .collect();
    let start = Barrier::new(width);
    let got: Vec<Got> = thread::scope(|s| {
        let handles: Vec<_> = (0..width)
            .map(|i| {
                let entry = &entries[i % instances];
                let (start, gate) = (&start, &gate);
                s.spawn(move || {
                    start.wait();
                    let fut = Box::pin(async { view(entry.run(KEY, 0).await) });
                    drive(fut, || gate.arrive())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("request thread"))
            .collect()
    });
    // 次の更新が到達を増やすので、件数は先に取る。
    let (arrivals, max_in_flight) = (provider.arrivals(), provider.max_in_flight());
    let stored = fx.store.lock.read(KEY);
    let access = Got::Access(stored.number() + ACCESS_OFFSET);
    let rejection = Got::Failed(SessionRefreshError::Rejected);
    let renewed = got.iter().filter(|g| **g == access).count();
    let rejected = got.iter().filter(|g| **g == rejection).count();
    if renewed + rejected != width {
        return Err(TrialError::Indeterminate { trial });
    }
    let relogin_required = !provider.is_valid(stored);
    // 保存した refresh の有効性と、次の更新の結果を突き合わせる。
    let next = block_on(Box::pin(async { view(entries[0].run(KEY, 1).await) }));
    match next {
        Got::Failed(SessionRefreshError::Rejected) => assert!(relogin_required),
        Got::Access(_) => assert!(!relogin_required),
        _ => return Err(TrialError::Indeterminate { trial }),
    }
    let tally = TrialTally {
        requested: width,
        renewed,
        rejected,
        failed: 0,
        provider_arrivals: arrivals,
        max_in_flight,
        relogin_required,
    };
    Ok(Trial {
        tally,
        got,
        next,
        fx,
    })
}

pub(super) fn config(composition: Composition, width: Width) -> CompareConfig {
    CompareConfig::new(composition, width, DEFAULT_TRIALS).expect("trials > 0")
}

pub(super) fn run_all(
    composition: Composition,
    width: Width,
    provider: fn() -> FakeProvider,
) -> CompareReport {
    let config = config(composition, width);
    let tallies = (0..config.trials())
        .map(|trial| {
            run_trial(trial, composition, width.get(), &provider())
                .expect("trial")
                .tally
        })
        .collect();
    CompareReport { config, tallies }
}

/// 契約テストの同時提示と同じ形: 全件が届き、成功は 1 件、残りは拒否、系列は失効（AUDB-19）。
fn matches_the_contract(t: &TrialTally) -> bool {
    t.provider_arrivals == t.requested
        && t.renewed == 1
        && t.rejected == t.requested - 1
        && t.failed == 0
        && t.relogin_required
}

#[test]
fn unbundled_requests_require_a_new_login_in_every_trial() {
    for width in WIDTHS {
        let report = run_all(Composition::Unbundled, width, FakeProvider::new);
        assert_eq!(verdict(&report), Ok(()));
        assert_eq!(report.relogin_trials(), DEFAULT_TRIALS);
        assert!(report.tallies.iter().all(matches_the_contract));
    }
}

/// 陰性対照: 同じ流し方でも束ねると再ログインは起きず、束ねない構成の判定に落ちる。
#[test]
fn control_the_bundled_entry_fails_the_unbundled_verdict() {
    for width in WIDTHS {
        let mut report = run_all(Composition::Bundled, width, FakeProvider::new);
        report.config = config(Composition::Unbundled, width);
        assert_eq!(verdict(&report), Err(no_relogin(width)));
        assert!(!report.tallies.iter().any(matches_the_contract));
    }
}

/// 陰性対照: 再ログインは流し方ではなく、再提示で系列を失効する Provider の側から来る。
#[test]
fn control_a_provider_that_keeps_the_lineage_does_not_match_the_contract() {
    for width in WIDTHS {
        let report = run_all(
            Composition::Unbundled,
            width,
            FakeProvider::without_reuse_revocation,
        );
        assert_eq!(verdict(&report), Err(no_relogin(width)));
        assert!(!report.tallies.iter().any(matches_the_contract));
    }
}

fn no_relogin(width: Width) -> VerdictError {
    VerdictError::ReloginTrials {
        composition: Composition::Unbundled,
        width,
        relogin: 0,
        trials: DEFAULT_TRIALS,
    }
}
