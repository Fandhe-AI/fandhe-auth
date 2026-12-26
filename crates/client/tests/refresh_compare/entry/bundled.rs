//! 束ねる構成の契約規模の試験（TASK-325 5/8。OCL-56・AUDB-20）。流し方は `unbundled.rs` と共有する。
//! 模擬の合格は確定の根拠にしない（ACPT-7）。

use super::unbundled::{WIDTHS, config, run_all};
use super::*;
use crate::contract::{VerdictError, verdict};
use crate::frame::{Composition, DEFAULT_TRIALS};

/// OCL-56 (b): 再ログイン 0 回・Provider への到達 1 件・全要求が新しいアクセストークンを得る。
#[test]
fn bundled_requests_all_renew_without_a_new_login() {
    for width in WIDTHS {
        let report = run_all(Composition::Bundled, width, FakeProvider::new);
        assert_eq!(verdict(&report), Ok(()));
        assert_eq!(report.trials(), DEFAULT_TRIALS);
        assert_eq!(report.relogin_trials(), 0);
        for t in &report.tallies {
            assert_eq!((t.requested, t.renewed), (width.get(), width.get()));
            assert_eq!((t.rejected, t.failed), (0, 0));
            assert_eq!((t.provider_arrivals, t.max_in_flight), (1, 1));
        }
    }
}

/// 陰性対照: 同じ流し方でも束ねないと再ログインになり、束ねる構成の判定に落ちる。
#[test]
fn control_the_unbundled_entry_fails_the_bundled_verdict() {
    for width in WIDTHS {
        let mut report = run_all(Composition::Unbundled, width, FakeProvider::new);
        report.config = config(Composition::Bundled, width);
        assert_eq!(
            verdict(&report),
            Err(VerdictError::ReloginTrials {
                composition: Composition::Bundled,
                width,
                relogin: DEFAULT_TRIALS,
                trials: DEFAULT_TRIALS,
            })
        );
    }
}

/// 陰性対照: 系列を失効しない Provider で再ログインが 0 でも、束ねていなければ到達件数で落ちる。
#[test]
fn control_no_relogin_without_bundling_still_fails_on_arrivals() {
    for width in WIDTHS {
        let mut report = run_all(
            Composition::Unbundled,
            width,
            FakeProvider::without_reuse_revocation,
        );
        report.config = config(Composition::Bundled, width);
        assert_eq!(report.relogin_trials(), 0);
        assert_eq!(
            verdict(&report),
            Err(VerdictError::ProviderArrivals {
                trial: 0,
                arrivals: width.get(),
            })
        );
    }
}
