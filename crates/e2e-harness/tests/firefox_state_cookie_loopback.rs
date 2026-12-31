//! Firefox で loopback の http の `state` の Cookie（`__Host-`）の保存・送信・消去を測る（`#[ignore]`。`make e2e-firefox` で流す。CI 外。TASK-538）。
//!
//! 失敗にするのは測り方が壊れたときだけで、Cookie が保存されたかは記録だけ（扱いは人が決める）。
//! 結果は〔仮想〕で、`CSRF-49` の合格にも実機・Safari・https にも数えない（ACPT-7・ACPT-8）。
//! geckodriver と Firefox が無ければ失敗する（黙って飛ばさない。DPOL-30〜32）。
#![cfg(unix)]

mod support;

use fandhe_auth_e2e_harness::{
    Browser, E2eConfig, E2eHarness, GeckoDriverComponent, GeckoDriverConfig, PasskeyOperation,
};
use support::loopback_cookie_host::{HostKind, scene};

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

fn run(kind: HostKind) {
    scene::run(Browser::Firefox, kind, start, |r| r.stop().expect("stop"));
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn state_cookie_loopback_localhost_firefox() {
    run(HostKind::Localhost);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn state_cookie_loopback_sub_localhost_firefox() {
    run(HostKind::SubLocalhost);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn state_cookie_loopback_ipv4_literal_firefox() {
    run(HostKind::Ipv4Literal);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn state_cookie_loopback_ipv6_literal_firefox() {
    run(HostKind::Ipv6Literal);
}
