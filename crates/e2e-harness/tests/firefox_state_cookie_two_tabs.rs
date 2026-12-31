//! Firefox の 2 つのタブで認可要求を重ねて始め、両方の戻りが成立するかを確かめる（`#[ignore]`。`make e2e-firefox` で流す。CI 外。TASK-538）。
//!
//! 2 件とも成立しないか、片方の完了がもう片方の Cookie を壊せば失敗にする。
//! 結果は〔仮想〕で、`CSRF-49` の合格にも実機・Safari・https にも数えない（ACPT-7・ACPT-8）。
//! geckodriver と Firefox が無ければ失敗する（黙って飛ばさない。DPOL-30〜32）。
#![cfg(unix)]

mod support;

use fandhe_auth_e2e_harness::{
    Browser, E2eConfig, E2eHarness, GeckoDriverComponent, GeckoDriverConfig, PasskeyOperation,
};
use support::two_tabs_host::scene;

fn try_start() -> Result<
    (
        fandhe_auth_e2e_harness::FirefoxHandle,
        fandhe_auth_e2e_harness::RunningE2e,
    ),
    fandhe_auth_e2e_harness::E2eError,
> {
    let c = GeckoDriverComponent::new(GeckoDriverConfig::new("geckodriver"));
    let h = c.handle();
    let r = E2eHarness::start(
        E2eConfig::new(PasskeyOperation::Registration, Browser::Firefox).with(Box::new(c)),
    )?;
    Ok((h, r))
}

fn start() -> (
    fandhe_auth_e2e_harness::FirefoxHandle,
    fandhe_auth_e2e_harness::RunningE2e,
) {
    // ドライバが起動直後に終了して起動に失敗することがある（原因は未確認）。計測の前の起動だけを、合わせて 3 回まで試す。
    for _ in 0..2 {
        if let Ok(started) = try_start() {
            return started;
        }
    }
    try_start().expect("start")
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn state_cookie_two_tabs_both_complete_firefox() {
    scene::run(Browser::Firefox, start, |r| r.stop().expect("stop"));
}
