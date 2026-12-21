//! Firefox の仮想 authenticator で、handle なしのログインと resident key の試験を流す（`#[ignore]`。CI 外。TASK-33 2/8）。
//!
//! 前提: geckodriver と Firefox が手元にある。無ければ失敗する（黙って飛ばさない。DPOL-30〜32）。Firefox に pref・flag を足さない（DPOL-30〜32）。
//! 各試験は 1 セッション 1 回を 10 回流す（手順は `docs/harness/handle-less-login.md`）。
//! 結果は〔仮想〕で、実機・Safari に数えない（ACPT-7・ACPT-8）。サーバー側の検証は `TASK-716` 待ちで、`PKEY-30` の確定を主張しない。
//! 流し方: `cargo test -p fandhe-auth-e2e-harness --locked --test firefox_handle_less -- --ignored --test-threads=1 --show-output`。
//! unix 限定（構成要素が `cfg(unix)`）。
#![cfg(unix)]

mod support;

use fandhe_auth_e2e_harness::{Browser, Mediation};
use support::handle_less::{Case, h1, h2_h3, h4, h5};

const BROWSER: Browser = Browser::Firefox;

#[test]
#[ignore = "geckodriver と Firefox が要る。10 セッション流す"]
fn h1_resident_key_registration_firefox() {
    h1(BROWSER);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。10 セッション流す"]
fn h2_modal_handle_less_login_firefox() {
    h2_h3(BROWSER, Mediation::Modal);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。10 セッション流す"]
fn h3_conditional_handle_less_login_firefox() {
    h2_h3(BROWSER, Mediation::Conditional);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。10 セッション流す"]
fn h4_h2_non_resident_modal_is_not_accepted_firefox() {
    h4(BROWSER, Mediation::Modal);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。10 セッション流す"]
fn h4_h3_non_resident_conditional_is_not_accepted_firefox() {
    h4(BROWSER, Mediation::Conditional);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。10 セッション流す"]
fn h5_a_handle_input_login_after_handle_less_case_a_firefox() {
    h5(BROWSER, Case::A);
}

#[test]
#[ignore = "geckodriver と Firefox が要る。10 セッション流す"]
fn h5_b_handle_input_login_after_handle_less_case_b_firefox() {
    h5(BROWSER, Case::B);
}
