//! Firefox で `state` の Cookie の `SameSite` の 2 構成を比べる（`#[ignore]`。`make e2e-firefox` で流す。CI 外。TASK-538）。
//!
//! 失敗にするのは測り方が壊れたときだけで、Cookie が付いたか・消えたかは記録だけ（値の採否は人が決める）。
//! 結果は〔仮想〕で、`CSRF-49` の合格にも実機・Safari・https にも数えない（ACPT-7・ACPT-8）。
//! geckodriver と Firefox が無ければ失敗する（黙って飛ばさない。DPOL-30〜32）。
#![cfg(unix)]

mod support;

use fandhe_auth_e2e_harness::{
    Browser, E2eConfig, E2eHarness, GeckoDriverComponent, GeckoDriverConfig, PasskeyOperation,
};
use support::same_site_host::{Config, scene};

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
fn state_cookie_same_site_lax_ten_runs_firefox() {
    scene::run(Browser::Firefox, Config::Lax, start, |r| {
        r.stop().expect("stop")
    });
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn state_cookie_same_site_strict_ten_runs_firefox() {
    scene::run(Browser::Firefox, Config::Strict, start, |r| {
        r.stop().expect("stop")
    });
}
