//! Firefox で JavaScript を無効にしたときの passkey の操作とログアウト・失効の form の確認（`#[ignore]`。`make e2e-firefox` で流す。CI 外。TASK-771 7/8）。
//!
//! 画面と受付は試験用で、JavaScript を切る方法は暫定・人の確認待ち（DPOL-30〜32）。結果は〔仮想〕で、`UISF-35`・`UISF-8` の合格にも
//! 実機・Safari にも数えない（ACPT-7・ACPT-8）。geckodriver と Firefox が無ければ失敗する（黙って飛ばさない）。
#![cfg(unix)]

mod support;

use fandhe_auth_e2e_harness::{
    Browser, E2eConfig, E2eHarness, GeckoDriverComponent, GeckoDriverConfig, PasskeyOperation,
};

fn start(
    c: GeckoDriverComponent,
) -> (
    fandhe_auth_e2e_harness::FirefoxHandle,
    fandhe_auth_e2e_harness::RunningE2e,
) {
    let h = c.handle();
    let r = E2eHarness::start(
        E2eConfig::new(PasskeyOperation::Registration, Browser::Firefox).with(Box::new(c)),
    )
    .expect("start");
    (h, r)
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn javascript_off_blocks_passkey_ops_and_forms_still_work_firefox() {
    let (off, r_off) = start(GeckoDriverComponent::new_javascript_off(
        GeckoDriverConfig::new("geckodriver"),
    ));
    let (on, r_on) = start(GeckoDriverComponent::new(GeckoDriverConfig::new(
        "geckodriver",
    )));
    support::nojs_host::run(&off, &on, Browser::Firefox);
    r_on.stop().expect("stop on");
    r_off.stop().expect("stop off");
}
