//! 2 インスタンスで同じセッションを同時に更新する比較（TASK-597 5/6。AUDB-20・OCL-56・AUDB-19）。
//!
//! 幅はインスタンスごとの同時要求数で、合計は 2×幅。結果には 4/6 の `verdict` を掛ける。
//! 判定は件数だけで、文言には触れない（D-2026-12-19-2 の (3)(c)(iii)）。
//! 模擬の合格は AUDB-20・OCL-56 の根拠にならず、確定にしない（ACPT-7）。

use std::future::Future;
use std::pin::Pin;

use fandhe_auth_client::refresh_coalesce::SessionRefreshCoalescer;
use fandhe_auth_client::refresh_coalesce::shared::{SharedRefresh, SharedRefreshCoalescer};

use crate::contract::{VerdictError, verdict};
use crate::exclusion::exchange_and_store;
use crate::frame::{
    CompareConfig, CompareReport, Composition, DEFAULT_TRIALS, Outcome, TrialError, TrialTally,
    Width, block_on, join_all,
};
use crate::provider::FakeProvider;
use crate::shared::MemLock;

const KEY: u32 = 1;

type Inst = SharedRefreshCoalescer<u32, Outcome, MemLock>;
type Plain = SessionRefreshCoalescer<u32, Outcome>;

/// 1 要求の結果。`Elsewhere` は他の更新が書いた値を共有の記録から得た場合。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Got {
    Out(Outcome),
    Elsewhere,
    Err,
}

type Req<'a> = Pin<Box<dyn Future<Output = Got> + 'a>>;

/// 構成の切り替えは型付きの引数だけで行う（DPOL-30〜DPOL-32）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstanceSetup {
    SharedRecord,
    Unbundled,
    PerInstanceOnly,
    SharedWithoutExclusion,
    SharedWithoutGenerationBump,
    /// 全要求をインスタンス A だけで出す（空振り検査の対照）。
    SharedSingleInstance,
}

/// 試行ごとの追加の検査。対照は `NONE` で検査を外す。
#[derive(Clone, Copy)]
struct Checks {
    /// 同時に処理中になる提示数の期待値。
    overlap: Option<usize>,
    /// 2 インスタンスが実際に競ったことの検査（空振りの防止）。
    cross_instance: bool,
}

impl Checks {
    const NONE: Checks = Checks {
        overlap: None,
        cross_instance: false,
    };
}

fn lock_for(setup: InstanceSetup, provider: &FakeProvider) -> MemLock {
    let initial = provider.initial();
    match setup {
        InstanceSetup::SharedWithoutExclusion => MemLock::without_exclusion(initial),
        InstanceSetup::SharedWithoutGenerationBump => MemLock::without_generation_bump(initial),
        _ => MemLock::new(initial),
    }
}

fn shared_req<'a>(inst: &'a Inst, lock: &'a MemLock, provider: &'a FakeProvider) -> Req<'a> {
    let observed = lock.generation_of(KEY);
    Box::pin(async move {
        match inst
            .run(KEY, observed, move || {
                exchange_and_store(lock, provider, KEY)
            })
            .await
        {
            Ok(SharedRefresh::Renewed(o)) => Got::Out(o),
            Ok(SharedRefresh::RenewedElsewhere) => Got::Elsewhere,
            // 未知の列挙子は判定不能として数える。
            Ok(_) | Err(_) => Got::Err,
        }
    })
}

fn plain_req<'a>(inst: &'a Plain, lock: &'a MemLock, provider: &'a FakeProvider) -> Req<'a> {
    Box::pin(async move {
        match inst
            .run(KEY, move || exchange_and_store(lock, provider, KEY))
            .await
        {
            Ok(o) => Got::Out(o),
            Err(_) => Got::Err,
        }
    })
}

fn direct_req<'a>(lock: &'a MemLock, provider: &'a FakeProvider) -> Req<'a> {
    Box::pin(async move { Got::Out(exchange_and_store(lock, provider, KEY).await) })
}

/// 1 試行。保存先は共有の `lock`、Provider は 1 つで、2 インスタンスが競う。
fn run_two_instance_trial_on(
    trial: usize,
    width: usize,
    setup: InstanceSetup,
    checks: Checks,
    provider: &FakeProvider,
    lock: &MemLock,
) -> Result<TrialTally, TrialError> {
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let (pa, pb) = (Plain::new(), Plain::new());
    let mut futs: Vec<Req<'_>> = Vec::new();
    for i in 0..2 {
        for _ in 0..width {
            futs.push(match setup {
                InstanceSetup::Unbundled => direct_req(lock, provider),
                InstanceSetup::PerInstanceOnly => {
                    plain_req(if i == 0 { &pa } else { &pb }, lock, provider)
                }
                InstanceSetup::SharedSingleInstance => shared_req(&a, lock, provider),
                _ => shared_req(if i == 0 { &a } else { &b }, lock, provider),
            });
        }
    }
    let requested = futs.len();
    let got = block_on(join_all(futs));
    let count = |f: &dyn Fn(&Got) -> bool| got.iter().filter(|g| f(g)).count();
    let elsewhere = count(&|g| *g == Got::Elsewhere);
    let renewed = count(&|g| *g == Got::Out(Outcome::Renewed)) + elsewhere;
    let rejected = count(&|g| *g == Got::Out(Outcome::Rejected));
    let failed = count(&|g| matches!(g, Got::Out(Outcome::Failed) | Got::Err));
    if renewed + rejected + failed != requested {
        return Err(TrialError::Miscount { trial });
    }
    if failed > 0 {
        return Err(TrialError::Indeterminate { trial });
    }
    let max_in_flight = provider.max_in_flight();
    if checks.overlap.is_some_and(|n| max_in_flight != n) {
        return Err(TrialError::NoOverlap { trial });
    }
    let raced = lock.acquires() == 2
        && elsewhere >= 1
        && lock.max_held() == 1
        && lock.generation_of(KEY) == 1
        && lock.held_now() == 0;
    if checks.cross_instance && !raced {
        return Err(TrialError::NoOverlap { trial });
    }
    Ok(TrialTally {
        requested,
        renewed,
        rejected,
        failed,
        provider_arrivals: provider.arrivals(),
        max_in_flight,
        relogin_required: !provider.is_valid(lock.read(KEY)),
    })
}

fn run_two_instances_with(
    cfg: &CompareConfig,
    setup: InstanceSetup,
    checks: Checks,
) -> Result<CompareReport, TrialError> {
    let mut tallies = Vec::with_capacity(cfg.trials());
    for trial in 0..cfg.trials() {
        let provider = FakeProvider::new();
        let lock = lock_for(setup, &provider);
        tallies.push(run_two_instance_trial_on(
            trial,
            cfg.width.get(),
            setup,
            checks,
            &provider,
            &lock,
        )?);
    }
    Ok(CompareReport {
        config: *cfg,
        tallies,
    })
}

fn run_two_instances(cfg: &CompareConfig) -> Result<CompareReport, TrialError> {
    match cfg.composition {
        Composition::Bundled => run_two_instances_with(
            cfg,
            InstanceSetup::SharedRecord,
            Checks {
                overlap: None,
                cross_instance: true,
            },
        ),
        Composition::Unbundled => run_two_instances_with(
            cfg,
            InstanceSetup::Unbundled,
            Checks {
                overlap: Some(2 * cfg.width.get()),
                cross_instance: false,
            },
        ),
    }
}

const WIDTHS: [Width; 2] = [Width::Two, Width::Eight];

fn cfg(c: Composition, w: Width, n: usize) -> CompareConfig {
    CompareConfig::new(c, w, n).expect("trials > 0")
}

/// 対照を契約規模で流し、`c` の合否判定を掛ける。
fn controlled(setup: InstanceSetup, checks: Checks, c: Composition) -> Result<(), VerdictError> {
    let r =
        run_two_instances_with(&cfg(c, Width::Two, DEFAULT_TRIALS), setup, checks).expect("run");
    verdict(&r)
}

fn is_relogin_err(e: Result<(), VerdictError>) -> bool {
    matches!(e, Err(VerdictError::ReloginTrials { .. }))
}

#[test]
fn two_instances_shared_record_has_no_relogin_at_contract_scale() {
    for w in WIDTHS {
        let r = run_two_instances(&cfg(Composition::Bundled, w, DEFAULT_TRIALS)).expect("run");
        assert_eq!(verdict(&r), Ok(()));
        assert_eq!(r.relogin_trials(), 0);
        for t in &r.tallies {
            assert_eq!(t.requested, 2 * w.get());
            assert_eq!(t.provider_arrivals, 1);
            assert_eq!(t.renewed, t.requested);
        }
    }
}

#[test]
fn two_instances_unbundled_relogs_in_every_trial() {
    for w in WIDTHS {
        let r = run_two_instances(&cfg(Composition::Unbundled, w, DEFAULT_TRIALS)).expect("run");
        assert_eq!(verdict(&r), Ok(()));
        assert_eq!(r.relogin_trials(), DEFAULT_TRIALS);
    }
}

#[test]
fn switching_two_instance_composition_splits_the_result() {
    let counts: Vec<usize> = [Composition::Unbundled, Composition::Bundled]
        .into_iter()
        .map(|c| {
            run_two_instances(&cfg(c, Width::Two, 5))
                .expect("run")
                .relogin_trials()
        })
        .collect();
    assert_eq!(counts, vec![5, 0]);
}

#[test]
fn control_per_instance_only_fails_bundled_verdict() {
    let e = controlled(
        InstanceSetup::PerInstanceOnly,
        Checks::NONE,
        Composition::Bundled,
    );
    assert!(is_relogin_err(e));
}

#[test]
fn control_per_instance_only_overlaps_once_per_instance() {
    let checks = Checks {
        overlap: Some(2),
        cross_instance: false,
    };
    assert!(is_relogin_err(controlled(
        InstanceSetup::PerInstanceOnly,
        checks,
        Composition::Bundled
    )));
}

#[test]
fn control_without_exclusion_fails_bundled_verdict() {
    let e = controlled(
        InstanceSetup::SharedWithoutExclusion,
        Checks::NONE,
        Composition::Bundled,
    );
    assert!(is_relogin_err(e));
}

#[test]
fn control_without_generation_bump_fails_on_provider_arrivals() {
    let e = controlled(
        InstanceSetup::SharedWithoutGenerationBump,
        Checks::NONE,
        Composition::Bundled,
    );
    assert_eq!(
        e,
        Err(VerdictError::ProviderArrivals {
            trial: 0,
            arrivals: 2
        })
    );
}

#[test]
fn control_shared_record_fails_unbundled_verdict() {
    let e = controlled(
        InstanceSetup::SharedRecord,
        Checks::NONE,
        Composition::Unbundled,
    );
    assert!(is_relogin_err(e));
}

#[test]
fn control_single_instance_fails_the_cross_instance_check() {
    let checks = Checks {
        overlap: None,
        cross_instance: true,
    };
    let c = cfg(Composition::Bundled, Width::Two, 2);
    let e = run_two_instances_with(&c, InstanceSetup::SharedSingleInstance, checks).err();
    assert_eq!(e, Some(TrialError::NoOverlap { trial: 0 }));
}

#[test]
fn transient_failure_is_indeterminate_not_relogin() {
    let provider = FakeProvider::new();
    let lock = MemLock::new(provider.initial());
    lock.fail_next_acquire();
    let e = run_two_instance_trial_on(
        3,
        Width::Two.get(),
        InstanceSetup::SharedRecord,
        Checks::NONE,
        &provider,
        &lock,
    )
    .err();
    assert_eq!(e, Some(TrialError::Indeterminate { trial: 3 }));
}

#[test]
fn verdict_refuses_two_instance_result_below_contract_scale() {
    let r =
        run_two_instances(&cfg(Composition::Bundled, Width::Two, DEFAULT_TRIALS - 1)).expect("run");
    assert_eq!(
        verdict(&r),
        Err(VerdictError::BelowContractScale {
            trials: DEFAULT_TRIALS - 1
        })
    );
}
