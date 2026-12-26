//! 束ねる構成と束ねない構成の比較試験の枠（TASK-597 1/6。AUDB-20・OCL-56・AUDB-19）。
//!
//! 試験専用で、型名・ファイル名は仮称。同じセッションの更新を同時に出し、再ログインの試行数を数える。
//! 「束ねる」側は client の本実装（TASK-597 2/6）を包む。
//! 契約規模の合否判定（4/6。OCL-56 の (a)(b)）は `contract.rs`、2 インスタンスの比較（5/6）は `instances.rs`。
//! 模擬（`FakeProvider`）の合格は AUDB-20・OCL-56 の根拠にならない（ACPT-7）。

mod contract;
mod entry;
mod exclusion;
mod frame;
mod instances;
mod paths;
mod provider;
mod shared;

use frame::*;
use paths::*;
use provider::{FakeProvider, SessionRecord};

fn cfg(c: Composition, w: Width, n: usize) -> CompareConfig {
    CompareConfig::new(c, w, n).expect("trials > 0")
}

#[test]
fn config_rules() {
    assert_eq!(Width::Two.get(), 2);
    assert_eq!(Width::Eight.get(), 8);
    assert_eq!(
        CompareConfig::new(Composition::Bundled, Width::Two, 0).err(),
        Some(ConfigError::NoTrials)
    );
    assert!(cfg(Composition::Bundled, Width::Two, DEFAULT_TRIALS).is_contract_scale());
    assert!(!cfg(Composition::Bundled, Width::Two, DEFAULT_TRIALS - 1).is_contract_scale());
}

#[test]
fn unbundled_always_relogs_in() {
    for w in [Width::Two, Width::Eight] {
        let r = run_all(&cfg(Composition::Unbundled, w, DEFAULT_TRIALS)).expect("run");
        assert_eq!(
            (r.config.composition, r.config.width),
            (Composition::Unbundled, w)
        );
        assert_eq!(r.trials(), DEFAULT_TRIALS);
        assert_eq!(r.relogin_trials(), DEFAULT_TRIALS);
        for t in &r.tallies {
            assert_eq!(t.provider_arrivals, w.get());
            assert_eq!(t.max_in_flight, w.get());
            assert_eq!(t.renewed, 1);
            assert_eq!(t.rejected, w.get() - 1);
        }
    }
}

#[test]
fn bundled_never_relogs_in() {
    for w in [Width::Two, Width::Eight] {
        let r = run_all(&cfg(Composition::Bundled, w, DEFAULT_TRIALS)).expect("run");
        assert_eq!(r.relogin_trials(), 0);
        for t in &r.tallies {
            assert_eq!(t.provider_arrivals, 1);
            assert_eq!(t.renewed, w.get());
            assert_eq!(t.failed + t.rejected, 0);
        }
    }
}

#[test]
fn switching_composition_splits_the_result() {
    let counts: Vec<usize> = [Composition::Unbundled, Composition::Bundled]
        .into_iter()
        .map(|c| {
            run_all(&cfg(c, Width::Two, 5))
                .expect("run")
                .relogin_trials()
        })
        .collect();
    assert_eq!(counts, vec![5, 0]);
}

#[test]
fn control_bundled_that_sends_everything_is_counted() {
    let c = cfg(Composition::Bundled, Width::Eight, 3);
    let r = run_all_with(&c, false, || Box::new(UnbundledPath)).expect("run");
    assert_eq!(r.relogin_trials(), 3);
}

#[test]
fn control_not_storing_the_new_refresh_is_counted() {
    let c = cfg(Composition::Bundled, Width::Two, 3);
    let r = run_all_with(&c, false, || Box::new(ClientBundledPath::without_store())).expect("run");
    assert!(r.tallies.iter().all(|t| t.renewed == 2 && t.rejected == 0));
    assert_eq!(r.relogin_trials(), 3);
}

#[test]
fn control_serial_unbundled_fails_the_overlap_check() {
    let c = cfg(Composition::Unbundled, Width::Eight, 2);
    let e = run_all_with(&c, true, || Box::new(SerialPath::new())).err();
    assert_eq!(e, Some(TrialError::NoOverlap { trial: 0 }));
}

#[test]
fn transient_failure_is_indeterminate_not_relogin() {
    let provider = FakeProvider::new();
    provider.fail_next_exchange();
    let e = run_trial_on(7, 2, true, &UnbundledPath, &provider).err();
    assert_eq!(e, Some(TrialError::Indeterminate { trial: 7 }));
    assert_eq!(
        e.expect("err").to_string(),
        "trial 7: indeterminate (transient failure)"
    );
}

#[test]
fn second_wave_after_completion_reads_the_new_refresh() {
    let provider = FakeProvider::new();
    let path = ClientBundledPath::new();
    let session = SessionRecord::new(provider.initial());
    let ctx = Ctx {
        session: &session,
        provider: &provider,
    };
    for wave in 1..=2 {
        let outcomes = block_on(join_all((0..4).map(|_| path.renew(&ctx)).collect()));
        assert!(outcomes.iter().all(|o| *o == Outcome::Renewed));
        assert_eq!(provider.arrivals(), wave);
        assert!(provider.is_valid(session.read()));
    }
}
