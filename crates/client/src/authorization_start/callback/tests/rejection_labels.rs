//! 拒否の理由の記録用の綴りの試験（`OCL-55`）。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。

use std::collections::HashSet;

use super::*;
use crate::thin_verifier::tests::ALL_REJECTIONS;

fn all_callback_rejections() -> Vec<CallbackRejected> {
    use CallbackRejected as R;
    // 列挙子を足したらこの match が壊れ、下の一覧の更新を促す。
    fn _exhaustive(r: CallbackRejected) {
        match r {
            R::StateMismatch
            | R::StateNotFound
            | R::StateAlreadyUsed
            | R::StateStoreUnavailable
            | R::StateValueRejected
            | R::BrowserBindingMissing
            | R::BrowserBindingMismatch
            | R::RequestExpired
            | R::RequestNotYetStarted
            | R::IssParamMissing
            | R::IssParamMismatch
            | R::CodeMissing
            | R::CodeExchangeRejected
            | R::CodeExchangeUnavailable
            | R::IdToken(_)
            | R::NonceMismatch
            | R::AtHashMissing
            | R::AtHashMismatch => {}
        }
    }
    let mut all = vec![
        R::StateMismatch,
        R::StateNotFound,
        R::StateAlreadyUsed,
        R::StateStoreUnavailable,
        R::StateValueRejected,
        R::BrowserBindingMissing,
        R::BrowserBindingMismatch,
        R::RequestExpired,
        R::RequestNotYetStarted,
        R::IssParamMissing,
        R::IssParamMismatch,
        R::CodeMissing,
        R::CodeExchangeRejected,
        R::CodeExchangeUnavailable,
        R::NonceMismatch,
        R::AtHashMissing,
        R::AtHashMismatch,
    ];
    all.extend(ALL_REJECTIONS.map(R::IdToken));
    all
}

#[test]
fn ocl55_every_rejection_has_a_distinct_label() {
    let all = all_callback_rejections();
    let mut labels = HashSet::new();
    for rejected in &all {
        let label = rejected.record_label();
        assert!(
            !label.is_empty()
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_' || c == ':'),
            "{rejected:?}"
        );
        assert!(labels.insert(label), "duplicated: {rejected:?}");
    }
    assert_eq!(labels.len(), 32);
}

#[test]
fn ocl55_labels_of_the_six_mismatches_are_fixed() {
    use CallbackRejected as R;
    let pairs = [
        (R::StateMismatch, "state_mismatch"),
        (R::IssParamMismatch, "iss_param_mismatch"),
        (R::IssParamMissing, "iss_param_missing"),
        (R::CodeExchangeRejected, "code_exchange_rejected"),
        (R::NonceMismatch, "nonce_mismatch"),
        (R::AtHashMismatch, "at_hash_mismatch"),
    ];
    for (rejected, label) in pairs {
        assert_eq!(rejected.record_label(), label);
    }
}

#[test]
fn ocl55_id_token_labels_follow_the_verifier_spelling() {
    for reason in ALL_REJECTIONS {
        let label = CallbackRejected::IdToken(reason).record_label();
        assert_eq!(
            label.split_once(':'),
            Some(("id_token", reason.as_str())),
            "{reason:?}"
        );
    }
    assert_eq!(ALL_REJECTIONS.len(), 15);
}

#[test]
fn iss_parameter_and_iss_claim_have_different_labels() {
    let parameter = CallbackRejected::IssParamMismatch.record_label();
    let claim = CallbackRejected::IdToken(Rejection::IssMismatch).record_label();
    assert_ne!(parameter, claim);
    assert_eq!(claim, "id_token:iss_mismatch");
}
