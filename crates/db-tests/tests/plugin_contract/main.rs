//! TASK-718 3/10: Plugin の入口を模擬 Plugin に流す（〔仮想〕〔モック〕。`PLG-36`・`PLG-44` を確定にしない）。

mod mock;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginRegisterError, PluginRegistry,
};
use fandhe_auth_db_tests::contract::plugin::PluginUnderTest;
use fandhe_auth_db_tests::contract::plugin::common::common_cases;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_db_tests::suite;
use mock::{Mock, Mode};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn mock(method: ExternalAuthMethod, mode: Mode) -> Mock {
    let id = match method {
        ExternalAuthMethod::OAuth => "mock-oauth",
        ExternalAuthMethod::Saml => "mock-saml",
        _ => "mock-oidc",
    };
    Mock { id, method, mode }
}

#[test]
fn honest_oidc_and_oauth_plugins_pass() {
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        let report = block_on(suite::plugin_report("mock", || mock(method, Mode::Honest)));
        report.assert_clean();
        assert_eq!(report.method(), method);
        assert_eq!(
            report.plugin_id(),
            mock(method, Mode::Honest).descriptor().plugin_id()
        );
        assert_eq!(report.contract_version(), PluginContractVersion::CURRENT);
        // db-tests の版の定数が workspace の版からずれないこと。
        assert_eq!(report.core_version(), env!("CARGO_PKG_VERSION"));
    }
}

fn saml() -> Mock {
    mock(ExternalAuthMethod::Saml, Mode::Honest)
}

#[test]
fn saml_runs_the_common_cases_but_is_not_registrable() {
    let run = block_on(run_cases("saml", saml, &common_cases::<Mock>()));
    assert!(run.executed() > 0);
    assert_eq!(run.failed(), 0, "{:?}", run.outcomes());
    assert_eq!(
        PluginRegistry::new().register(saml().descriptor()),
        Err(PluginRegisterError::MethodNotRegistrable)
    );
}

#[test]
#[should_panic(expected = "empty tables=[\"plugin::saml::saml_cases\"]")]
fn saml_does_not_pass_the_entry() {
    block_on(suite::plugin("saml", saml));
}

#[test]
fn a_plugin_that_always_fails_fails_every_case() {
    for method in [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ] {
        let report = block_on(suite::plugin_report("err", || {
            mock(method, Mode::AlwaysErr)
        }));
        assert!(report.executed() > 0);
        assert_eq!(report.failed(), report.executed());
    }
}

fn failed_ids(method: ExternalAuthMethod, mode: Mode) -> BTreeSet<&'static str> {
    let report = block_on(suite::plugin_report("lax", || mock(method, mode)));
    report
        .tables()
        .iter()
        .flat_map(|(_, run)| run.outcomes())
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

#[test]
fn a_plugin_that_verifies_nothing_fails_the_negative_cases() {
    let common = [
        "PLG-20/connection",
        "HOST-8/allowlist",
        "PLG-30/malformed",
        "LIB-7/transport",
    ];
    let oidc = [
        "PLG-7/nonce",
        "PLG-8/signature",
        "PLG-9/issuer-audience",
        "PLG-10/time",
    ];
    for (method, own) in [
        (ExternalAuthMethod::Oidc, &oidc[..]),
        (ExternalAuthMethod::OAuth, &["PLG-14/token"][..]),
    ] {
        let expected: BTreeSet<_> = common.iter().chain(own).copied().collect();
        assert_eq!(failed_ids(method, Mode::NoVerify), expected);
    }
}

#[test]
fn a_plugin_that_ignores_reauthentication_fails_only_that_case() {
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        assert_eq!(
            failed_ids(method, Mode::IgnoreReauth),
            BTreeSet::from(["PLG-39/reauthentication"])
        );
    }
}

/// 失敗の状態コードの応答にも正常系と同じヘッダが付くこと。付かないと、別の理由の拒否で合格する。
#[test]
fn a_plugin_that_ignores_the_status_fails_only_the_transport_case() {
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        assert_eq!(
            failed_ids(method, Mode::IgnoreStatus),
            BTreeSet::from(["LIB-7/transport"])
        );
    }
}

#[test]
#[should_panic(expected = "descriptor changed")]
fn a_changing_descriptor_does_not_pass() {
    let calls = Cell::new(0);
    block_on(suite::plugin("changing", || {
        let first = calls.replace(calls.get() + 1) == 0;
        Mock {
            id: if first { "before" } else { "after" },
            method: ExternalAuthMethod::Oidc,
            mode: Mode::Honest,
        }
    }));
}
