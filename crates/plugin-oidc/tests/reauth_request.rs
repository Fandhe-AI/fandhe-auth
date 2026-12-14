//! OIDC の再認証の要求の試験（`PLG-39`。TASK-746 2/6）。公開 API だけを使う。

use core::time::Duration;

use fandhe_auth_core::external_login::FlowPurpose;
use fandhe_auth_plugin_oidc::reauth::reauth_params;

fn pairs(p: FlowPurpose, m: Option<Duration>) -> Vec<(&'static str, String)> {
    reauth_params(p.reauth_requirement(), m).query_pairs()
}

#[test]
fn plg_39_step_up_adds_prompt_login() {
    let p = reauth_params(FlowPurpose::StepUp.reauth_requirement(), None);
    assert_eq!(p.prompt(), Some("login"));
    assert_eq!(p.max_age_secs(), None);
    assert_eq!(p.query_pairs(), vec![("prompt", "login".to_owned())]);
}

#[test]
fn plg_39_step_up_reflects_given_max_age() {
    assert_eq!(
        pairs(FlowPurpose::StepUp, Some(Duration::from_secs(300))),
        vec![
            ("prompt", "login".to_owned()),
            ("max_age", "300".to_owned())
        ]
    );
}

#[test]
fn plg_39_max_age_boundaries_round_down() {
    let zero = pairs(FlowPurpose::StepUp, Some(Duration::ZERO));
    assert_eq!(zero[1], ("max_age", "0".to_owned()));
    let frac = pairs(FlowPurpose::StepUp, Some(Duration::from_millis(299_900)));
    assert_eq!(frac[1], ("max_age", "299".to_owned()));
}

#[test]
fn plg_39_non_step_up_adds_nothing_even_with_max_age() {
    for purpose in [FlowPurpose::Login, FlowPurpose::Link] {
        let p = reauth_params(purpose.reauth_requirement(), Some(Duration::from_secs(300)));
        assert_eq!(p.prompt(), None);
        assert_eq!(p.max_age_secs(), None);
        assert!(p.query_pairs().is_empty());
    }
}

#[test]
fn plg_39_prompt_value_is_only_login() {
    for purpose in [FlowPurpose::Login, FlowPurpose::Link, FlowPurpose::StepUp] {
        let p = reauth_params(purpose.reauth_requirement(), None);
        assert!(matches!(p.prompt(), None | Some("login")));
    }
}
