//! TASK-718 7/10: spec が名指しする変異のうち、表に無かったものと、組の対応（`LIB-13`・`PLG-36`・`PLG-44`。
//! 〔モック〕。確定にしない）。

use std::collections::BTreeSet;

use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_db_tests::contract::plugin::common::common_cases;
use fandhe_auth_db_tests::contract::plugin::oauth::oauth_cases;
use fandhe_auth_db_tests::contract::plugin::oidc::oidc_cases;
use fandhe_auth_db_tests::runner::{Case, run_cases};

use crate::check::{Check, Edit, Param, When};
use crate::mock::{Mock, Mode, Shape};
use crate::table::{self, CONNECTION, STATELESS};
use crate::{block_on, failure_of, failures, survivors, two_calls};

const ALL_METHODS: [ExternalAuthMethod; 3] = [
    ExternalAuthMethod::Oidc,
    ExternalAuthMethod::OAuth,
    ExternalAuthMethod::Saml,
];

/// 接続の取り違えと、問い合わせない成立は、3 方式の模擬のどれでも落ちる。
#[test]
fn mutants_that_reselect_the_connection_or_skip_the_provider_fail() {
    for method in ALL_METHODS {
        for (check, case, reason) in [
            (
                Check::ConnectionByIssuer,
                STATELESS,
                "outcome has another connection id",
            ),
            (
                Check::FirstConnection,
                CONNECTION,
                "outcome has another connection id",
            ),
            (Check::FirstIssuer, CONNECTION, "outcome has another issuer"),
            (
                Check::ReusesLastLogin,
                STATELESS,
                "completed without asking the identity provider",
            ),
        ] {
            let mode = Mode::Skip(check, When::Always);
            for shape in [Shape::default(), two_calls()] {
                let found = failure_of(method, mode, shape, case).unwrap_or_default();
                assert!(found.starts_with(reason), "{method:?} {check:?} {found}");
            }
        }
    }
}

#[test]
fn a_plugin_that_declares_it_always_asks_but_does_not_fails() {
    let mode = Mode::Skip(Check::DeclaresAlwaysOnly, When::Always);
    let found = failure_of(
        ExternalAuthMethod::OAuth,
        mode,
        Shape::default(),
        table::REAUTH,
    );
    assert_eq!(
        found.as_deref(),
        Some("declares it always asks but does not [again/new]")
    );
}

/// SAML 型の模擬でも、共通の組の変異は落ちる（`PLG-44`）。件数は減らさない（`AUDB-6`）。
#[test]
fn common_mutants_of_the_saml_mock_fail() {
    let mut count = 0;
    let mut wrong = Vec::new();
    for calls in [1, 2] {
        let shape = if calls == 2 {
            two_calls()
        } else {
            Shape::default()
        };
        let honest = || Mock::new(ExternalAuthMethod::Saml, Mode::Honest, shape);
        let run = block_on(run_cases("saml", honest, &common_cases::<Mock>()));
        assert!(run.executed() > 0);
        assert_eq!(run.failed(), 0, "{calls}: {:?}", run.outcomes());
        let rows = table::saml_rows(calls);
        count += rows.len();
        wrong.extend(survivors(
            ExternalAuthMethod::Saml,
            shape,
            When::Always,
            &rows,
        ));
    }
    assert!(wrong.is_empty(), "{} of {count}: {wrong:#?}", wrong.len());
    assert_eq!(count, 72);
    println!("mutants Saml: {count}");
}

/// 検知できない形: SAML の登録は版を見る前に方式で拒否するので、版の誤りは SAML 型では落ちない。
#[test]
fn an_unsupported_version_is_not_detected_on_the_saml_mock() {
    let mode = Mode::Skip(Check::UnsupportedVersion, When::Always);
    let found = failure_of(
        ExternalAuthMethod::Saml,
        mode,
        Shape::default(),
        table::DESCRIPTOR,
    );
    assert_eq!(found, None);
}

#[test]
fn a_saml_mock_that_verifies_nothing_fails_the_common_negative_cases() {
    let found = failures(ExternalAuthMethod::Saml, Mode::NoVerify, Shape::default());
    let failed: BTreeSet<_> = found.into_iter().map(|(id, _)| id).collect();
    // 記述子のケースは応答の中身を見ないので、落ちない。
    let expected: BTreeSet<&str> = common_cases::<Mock>()
        .iter()
        .map(|c| c.id)
        .filter(|&id| id != table::DESCRIPTOR)
        .collect();
    assert_eq!(expected.len(), 8);
    assert_eq!(failed, expected);
}

/// 共通の組は方式の組の代わりにならない（`LIB-13`）。
#[test]
fn method_mutants_pass_the_common_cases_and_fail_their_own() {
    let method_url = Check::Url(Param::Method, Edit::Drop);
    for (method, own, checks) in [
        (
            ExternalAuthMethod::Oidc,
            oidc_cases as fn() -> Vec<Case<Mock>>,
            &[
                (Check::Unsigned, &["PLG-8/signature"][..]),
                (Check::NonceFlow, &["PLG-7/nonce"][..]),
                (method_url, &["PLG-6/pkce", "PLG-39/reauthentication"][..]),
            ][..],
        ),
        (
            ExternalAuthMethod::OAuth,
            oauth_cases as fn() -> Vec<Case<Mock>>,
            &[
                (Check::TokenAudience, &["PLG-14/token"][..]),
                (
                    method_url,
                    &["PLG-6/exchange", "PLG-39/reauthentication"][..],
                ),
            ][..],
        ),
    ] {
        for &(check, ids) in checks {
            let mode = Mode::Skip(check, When::Always);
            let make = || Mock::new(method, mode, Shape::default());
            let common = block_on(run_cases("common", make, &common_cases::<Mock>()));
            assert!(common.executed() > 0);
            assert_eq!(
                common.failed(),
                0,
                "{method:?} {check:?}: {:?}",
                common.outcomes()
            );
            let run = block_on(run_cases("own", make, &own()));
            let failed: Vec<_> = run
                .outcomes()
                .iter()
                .filter_map(|o| o.failure().map(|why| (o.id(), why.to_string())))
                .collect();
            let found: BTreeSet<&str> = failed.iter().map(|&(id, _)| id).collect();
            let expected: BTreeSet<&str> = ids.iter().copied().collect();
            assert_eq!(found, expected, "{method:?} {check:?}: {failed:?}");
            println!("group={method:?} check={check:?} common=passed own={failed:?}");
        }
    }
}
