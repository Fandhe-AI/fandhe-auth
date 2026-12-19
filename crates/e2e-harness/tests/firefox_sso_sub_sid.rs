//! Firefox の SSO のブラウザ E2E の段階 A（`#[ignore]`。`make e2e-firefox` で流す。CI 外。TASK-330 6/8）。
//!
//! A でログインし、B へは追加のログイン 0 回で入る流れを 3 回流し、A と B の `sub`・`sid` が異ならない件数 0 を 3/3 で確かめる。
//! `sub`・`sid` は試験側の供給関数の値で、本体の導出ではない。`CLM-7` の合格・受け入れ条件 1 には数えない（経路の確認）。
//! 結果は〔仮想〕で、実機・Safari に数えない（ACPT-7・ACPT-8）。geckodriver と Firefox が無ければ失敗する（DPOL-30〜32）。
#![cfg(unix)]

mod support;

use fandhe_auth_e2e_harness::{
    Browser, E2eConfig, E2eHarness, GeckoDriverComponent, GeckoDriverConfig, PasskeyOperation,
};

fn start() -> (
    fandhe_auth_e2e_harness::FirefoxHandle,
    fandhe_auth_e2e_harness::RunningE2e,
) {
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
fn sso_sub_sid_differ_between_services_three_runs_firefox() {
    support::sso_host::scene::run(3, start, |r| r.stop().expect("stop"));
}
