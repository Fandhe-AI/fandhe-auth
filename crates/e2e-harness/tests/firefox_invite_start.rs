//! Firefox の 2 セッションから招待の開始が届くことの確認（`#[ignore]`。`make e2e-firefox` で流す。CI 外。TASK-246 6/6 段階 A）。
//!
//! 受付は試験用で、判定は固定の応答。招待の再使用の拒否を示す試験ではなく、`LIFE-4`・`LIFE-9` の合格に数えない。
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
fn delivers_invite_start_from_two_sessions_with_fixed_answers_firefox() {
    let (a, ra) = start();
    let (b, rb) = start();
    support::invite_host::two_sessions::run(&a, &b, Browser::Firefox);
    rb.stop().expect("stop b");
    ra.stop().expect("stop a");
}
