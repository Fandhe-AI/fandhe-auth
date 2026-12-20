//! 契約規模の合否判定（TASK-597 4/6。AUDB-20・OCL-56・AUDB-19）。
//!
//! 判定は件数だけで行い、文言には触れない（D-2026-12-19-2 の (3)(c)(iii)）。
//! 模擬（`FakeProvider`）の合格は AUDB-20・OCL-56 の根拠にならず、確定にしない（ACPT-7）。

use crate::frame::{CompareReport, Composition, DEFAULT_TRIALS, Width};

#[derive(Debug, PartialEq, Eq)]
pub enum VerdictError {
    /// 契約規模に満たない結果は判定に使わない（AUDB-6）。
    BelowContractScale {
        trials: usize,
    },
    TrialCountMismatch {
        ran: usize,
        configured: usize,
    },
    ReloginTrials {
        composition: Composition,
        width: Width,
        relogin: usize,
        trials: usize,
    },
    ProviderArrivals {
        trial: usize,
        arrivals: usize,
    },
    NotAllRenewed {
        trial: usize,
        renewed: usize,
        requested: usize,
    },
}

/// OCL-56: (a) 束ねない構成は全試行で再ログイン、(b) 束ねる構成は 0 回・到達 1 件・全要求が新しい値を得る。
pub fn verdict(r: &CompareReport) -> Result<(), VerdictError> {
    let cfg = &r.config;
    if !cfg.is_contract_scale() {
        return Err(VerdictError::BelowContractScale {
            trials: cfg.trials(),
        });
    }
    if r.trials() != cfg.trials() {
        return Err(VerdictError::TrialCountMismatch {
            ran: r.trials(),
            configured: cfg.trials(),
        });
    }
    let relogin = r.relogin_trials();
    let relogin_err = || VerdictError::ReloginTrials {
        composition: cfg.composition,
        width: cfg.width,
        relogin,
        trials: r.trials(),
    };
    match cfg.composition {
        Composition::Unbundled => {
            if relogin != r.trials() {
                return Err(relogin_err());
            }
        }
        Composition::Bundled => {
            if relogin != 0 {
                return Err(relogin_err());
            }
            for (trial, t) in r.tallies.iter().enumerate() {
                if t.provider_arrivals != 1 {
                    return Err(VerdictError::ProviderArrivals {
                        trial,
                        arrivals: t.provider_arrivals,
                    });
                }
                if t.renewed != t.requested || t.rejected + t.failed != 0 {
                    return Err(VerdictError::NotAllRenewed {
                        trial,
                        renewed: t.renewed,
                        requested: t.requested,
                    });
                }
            }
        }
    }
    println!(
        "refresh-compare composition={:?} width={} trials={} relogin_trials={} contract_scale=true",
        cfg.composition,
        cfg.width.get(),
        r.trials(),
        relogin
    );
    Ok(())
}

const WIDTHS: [Width; 2] = [Width::Two, Width::Eight];

fn cfg(c: Composition, w: Width, n: usize) -> crate::frame::CompareConfig {
    crate::frame::CompareConfig::new(c, w, n).expect("trials > 0")
}

#[test]
fn contract_scale_bundled_has_no_relogin() {
    for w in WIDTHS {
        let r = crate::frame::run_all(&cfg(Composition::Bundled, w, DEFAULT_TRIALS)).expect("run");
        assert_eq!(verdict(&r), Ok(()));
        assert_eq!(r.relogin_trials(), 0);
    }
}

#[test]
fn contract_scale_unbundled_relogs_in_every_trial() {
    for w in WIDTHS {
        let r =
            crate::frame::run_all(&cfg(Composition::Unbundled, w, DEFAULT_TRIALS)).expect("run");
        assert_eq!(verdict(&r), Ok(()));
        assert_eq!(r.relogin_trials(), DEFAULT_TRIALS);
    }
}

#[test]
fn verdict_refuses_below_contract_scale() {
    for c in [Composition::Bundled, Composition::Unbundled] {
        let r = crate::frame::run_all(&cfg(c, Width::Two, DEFAULT_TRIALS - 1)).expect("run");
        assert_eq!(
            verdict(&r),
            Err(VerdictError::BelowContractScale {
                trials: DEFAULT_TRIALS - 1
            })
        );
    }
}

#[test]
fn verdict_refuses_trial_count_mismatch() {
    let mut r =
        crate::frame::run_all(&cfg(Composition::Bundled, Width::Two, DEFAULT_TRIALS)).expect("run");
    r.tallies.pop();
    assert_eq!(
        verdict(&r),
        Err(VerdictError::TrialCountMismatch {
            ran: DEFAULT_TRIALS - 1,
            configured: DEFAULT_TRIALS
        })
    );
}

fn run_with_path_and_verdict(
    path: impl Fn() -> Box<dyn crate::frame::RefreshPath>,
    expect_overlap: bool,
    c: Composition,
) -> Result<(), VerdictError> {
    let r = crate::frame::run_all_with(&cfg(c, Width::Eight, DEFAULT_TRIALS), expect_overlap, path)
        .expect("run");
    verdict(&r)
}

fn is_relogin_err(e: Result<(), VerdictError>) -> bool {
    matches!(e, Err(VerdictError::ReloginTrials { .. }))
}

#[test]
fn control_unbundled_path_fails_bundled_verdict() {
    let e = run_with_path_and_verdict(
        || Box::new(crate::paths::UnbundledPath),
        false,
        Composition::Bundled,
    );
    assert!(is_relogin_err(e));
}

#[test]
fn control_not_storing_fails_bundled_verdict() {
    let e = run_with_path_and_verdict(
        || Box::new(crate::paths::ClientBundledPath::without_store()),
        false,
        Composition::Bundled,
    );
    assert!(is_relogin_err(e));
}

#[test]
fn control_serial_path_fails_on_provider_arrivals() {
    let e = run_with_path_and_verdict(
        || Box::new(crate::paths::SerialPath::new()),
        false,
        Composition::Bundled,
    );
    assert_eq!(
        e,
        Err(VerdictError::ProviderArrivals {
            trial: 0,
            arrivals: Width::Eight.get()
        })
    );
}

#[test]
fn control_leader_only_fails_on_not_all_renewed() {
    let e = run_with_path_and_verdict(
        || Box::new(crate::paths::LeaderOnlyPath::new()),
        false,
        Composition::Bundled,
    );
    assert_eq!(
        e,
        Err(VerdictError::NotAllRenewed {
            trial: 0,
            renewed: 1,
            requested: Width::Eight.get()
        })
    );
}

#[test]
fn control_bundled_path_fails_unbundled_verdict() {
    let e = run_with_path_and_verdict(
        || Box::new(crate::paths::ClientBundledPath::new()),
        false,
        Composition::Unbundled,
    );
    assert!(is_relogin_err(e));
}
