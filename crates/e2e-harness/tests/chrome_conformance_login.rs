//! Chrome の仮想 authenticator で、適合性テストのログイン操作（`TASK-675` の 2/4）の手順を試験用の画面（fixture）に流す
//! E2E（`#[ignore]`。`make e2e-chrome` で流す。CI 外）。
//!
//! fixture での確認で、通常のログイン画面・suite での合格ではない（`docs/harness/conformance-login.md`）。結果は〔仮想〕で、
//! 実機・人の操作に数えない（ACPT-7・ACPT-8）。前提: Chrome と chromedriver が手元にある。無ければ失敗する（黙って飛ばさない。DPOL-30〜32）。
//! unix 限定（構成要素が `cfg(unix)`）。
#![cfg(unix)]

mod support;

use fandhe_auth_e2e_harness::{
    Browser, ChromeDriverComponent, ChromeDriverConfig, E2eConfig, E2eHarness, PasskeyOperation,
};

#[test]
#[ignore = "chromedriver と Chrome が要る。make e2e-chrome で流す"]
fn drives_fixture_login_with_chrome_virtual_authenticator() {
    let driver = ChromeDriverComponent::new(ChromeDriverConfig::new("chromedriver"));
    let handle = driver.handle();
    let running = E2eHarness::start(
        E2eConfig::new(PasskeyOperation::Registration, Browser::Chrome).with(Box::new(driver)),
    )
    .expect("start");
    support::conformance::run_fixture_scenarios(&handle);
    running.stop().expect("stop");
}
