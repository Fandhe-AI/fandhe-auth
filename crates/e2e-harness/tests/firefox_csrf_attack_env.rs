//! Firefox のブラウザ攻撃の E2E の環境の自己確認（`#[ignore]`。`make e2e-firefox` で流す。CI 外。TASK-524 1/8・3/8〜7/8）。
//!
//! 自己確認: ログイン済みの `SameSite=Lax` の Cookie が、同一サイトの別 origin・別サイトの攻撃元ページのリンクの遷移で付くことを 3 回流して確かめる。
//! 自己確認は Gate の判定を当てない。攻撃の試験（3/8・4/8）は Gate を当て、対照（5/8）は当てない。陽性対照（6/8・7/8）は Gate を当てる。結果は〔仮想〕で、実機・Safari・組込み先の本番の経路に数えない
//! （CSRF-2・CSRF-3・D-2026-12-19-11・ACPT-7・ACPT-8）。geckodriver と Firefox が無ければ失敗する（DPOL-30〜32）。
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
fn csrf_attack_env_cookie_attached_three_runs_firefox() {
    support::csrf_attack_env::scene::run(3, start, |r| r.stop().expect("stop"));
}

/// 同一サイトの別 origin からの攻撃（`CSRF-2`）。3 種の form を 50 回ずつ送り、全て 403・状態が変わった回 0 を確かめる。
/// 結果は〔仮想〕で、実機・Safari・組込み先の本番の経路に数えない（`D-2026-12-19-11`・ACPT-7・ACPT-8）。
#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn csrf_same_site_attack_rejected_fifty_runs_firefox() {
    support::csrf_attack_env::scene_same_site::run(50, start, |r| r.stop().expect("stop"));
}

/// 別サイトからの攻撃（`CSRF-3`）。3 種の form を 50 回ずつ送り、全て 403・状態が変わった回 0 を確かめる。
/// 結果は〔仮想〕で、実機・Safari・組込み先の本番の経路に数えない（`D-2026-12-19-11`・ACPT-7・ACPT-8）。
#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn csrf_cross_site_attack_rejected_fifty_runs_firefox() {
    support::csrf_attack_env::scene_cross_site::run(50, start, |r| r.stop().expect("stop"));
}

/// Gate の無い対照への同一サイトの別 origin からの攻撃（`CSRF-2` の検出力の確認）。3 種の form を 10 回ずつ送り、form ごとに 10/10 で状態が変わることを確かめる。
/// 結果は〔仮想〕で、実機・Safari・組込み先の本番の経路に数えない（`D-2026-12-19-11`・ACPT-7・ACPT-8）。
#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn csrf_same_site_attack_succeeds_ungated_ten_runs_firefox() {
    support::csrf_attack_env::scene_ungated_same_site::run(10, start, |r| r.stop().expect("stop"));
}

/// Gate を当てた環境で、同一 origin の素の form からの失効とログアウトを 10 回ずつ送り、全て成功し 403 が 0 件であることを確かめる（`CSRF-6` の対照）。
/// 結果は〔仮想〕で、実機・Safari・組込み先の本番の経路に数えない（`D-2026-12-19-11`・ACPT-7・ACPT-8）。
#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn csrf_same_origin_form_succeeds_ten_runs_firefox() {
    support::csrf_attack_env::scene_same_origin_form::run(10, start, |r| r.stop().expect("stop"));
}

/// Gate を当てた環境で、同一 origin の JSON の名前変更を 10 回送り、全て成功し 403 が 0 件であることを確かめる（`CSRF-6` の対照）。
/// 結果は〔仮想〕で、実機・Safari・組込み先の本番の経路に数えない（`D-2026-12-19-11`・ACPT-7・ACPT-8）。
#[test]
#[ignore = "geckodriver と Firefox が要る。make e2e-firefox で流す"]
fn csrf_same_origin_json_succeeds_ten_runs_firefox() {
    support::csrf_attack_env::scene_same_origin_json::run(10, start, |r| r.stop().expect("stop"));
}
