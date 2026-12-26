//! Firefox の仮想 authenticator で招待からの登録を通す E2E（`#[ignore]`。`make e2e-firefox` で流す。CI 外。TASK-247 7/8）。
//!
//! 受付と完了の判定は試験用の模擬で、WebAuthn の検証をしない。`LIFE-10`・`LIFE-11` の合格に数えない。
//! 結果は〔仮想〕で、実機・Safari に数えない（ACPT-7・ACPT-8）。geckodriver と Firefox が無ければ失敗する（DPOL-30〜32）。
#![cfg(unix)]

mod support;

use fandhe_auth_e2e_harness::{
    Browser, E2eConfig, E2eHarness, GeckoDriverComponent, GeckoDriverConfig, PasskeyOperation,
    RunningE2e,
};
use support::invite_finish::{all_runs_establish, other_challenge_is_not_established};

fn start() -> (fandhe_auth_e2e_harness::FirefoxHandle, RunningE2e) {
    let c = GeckoDriverComponent::new(GeckoDriverConfig::new("geckodriver"));
    let h = c.handle();
    let r = E2eHarness::start(
        E2eConfig::new(PasskeyOperation::Registration, Browser::Firefox).with(Box::new(c)),
    )
    .expect("start");
    (h, r)
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn registers_from_an_invitation_three_times_out_of_three_firefox() {
    all_runs_establish(start, Browser::Firefox);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn does_not_complete_when_the_host_expects_another_challenge_firefox() {
    other_challenge_is_not_established(start, Browser::Firefox);
}
