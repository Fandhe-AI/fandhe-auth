//! 再認証の要求の印の試験（`PLG-39` の core の部分。TASK-746 2/6）。

use super::{FlowPurpose, ReauthRequirement};

#[test]
fn plg_39_step_up_requires_reauth() {
    assert_eq!(
        FlowPurpose::StepUp.reauth_requirement(),
        ReauthRequirement::Required
    );
}

#[test]
fn plg_39_login_and_link_do_not_require_reauth() {
    assert_eq!(
        FlowPurpose::Login.reauth_requirement(),
        ReauthRequirement::NotRequired
    );
    assert_eq!(
        FlowPurpose::Link.reauth_requirement(),
        ReauthRequirement::NotRequired
    );
}

#[test]
fn plg_39_is_required_matches_variant() {
    assert!(ReauthRequirement::Required.is_required());
    assert!(!ReauthRequirement::NotRequired.is_required());
}
