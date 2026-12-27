//! 本番の招待の経路で、前段の許可を使い回せないことの試験（TASK-815 6/8。HOST-26）。
//!
//! 検査は `attempt_gate::single_use_contract`。入口は `verify_invitation` の 1 本で、照会への到達も見る。

use super::{format, run, runtime_value};
use crate::attempt_gate::AttemptKind;
use crate::attempt_gate::single_use_contract::{
    ALL_SCENES, Attempt, MIN_JUDGED_ALL, REFUSING_SCENES, RecordingGate, Subject, check,
};
use crate::db_contract::{
    InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, StoreError,
};
use crate::invitation::{
    InviteRecord, InviteRecordView, InviteRejectReason, InviteUseState, check_value_reason,
    verify_invitation,
};
use fandhe_auth_secret::SecretString;

/// 提示する値の形。
#[derive(Clone, Copy)]
enum Input {
    Valid,
    Missing,
    Malformed,
}

impl Input {
    fn value(self, i: usize) -> Option<SecretString> {
        match self {
            Self::Valid => Some(SecretString::new(runtime_value(i))),
            Self::Missing => None,
            Self::Malformed => Some(SecretString::new(format!("{} x", runtime_value(i)))),
        }
    }
}

/// 有効な招待を返し、到達を記録する保存先。書き込みの操作は呼ばれない。
struct ReachLookup<'a> {
    gate: &'a RecordingGate,
    number: usize,
}

#[cfg(test)]
impl InvitationStore for ReachLookup<'_> {
    async fn redeem_invitation(
        &self,
        _: Recorded<InvitationRedemption>,
        _: i64,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> Result<PrincipalId, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn find_invitation(&self, _: &PresentedInvitation) -> Result<InviteRecord, StoreError> {
        self.gate.reached(self.number);
        let view = InviteRecordView::new(i64::MAX, InviteUseState::Unused);
        Ok(InviteRecord::Found(view))
    }
}

struct InvitationSubject(Input);

impl Subject for InvitationSubject {
    fn kind(&self) -> AttemptKind {
        AttemptKind::Invitation
    }

    fn principal_tag(&self, _: usize) -> Option<usize> {
        None
    }

    fn observes_reach(&self) -> bool {
        true
    }

    async fn verify(&self, gate: &RecordingGate, attempt: Attempt) -> bool {
        let value = self
            .0
            .value(attempt.value)
            .and_then(PresentedInvitation::new);
        let lookup = ReachLookup {
            gate,
            number: attempt.number,
        };
        verify_invitation(gate, &lookup, value, &format(), 0)
            .await
            .is_ok()
    }
}

// 値の形の前提: 不正な形は、許可されても成立しない。
#[test]
fn malformed_input_is_rejected() {
    let value = Input::Malformed.value(1);
    let r = run(check_value_reason(
        &super::allow(),
        value.as_ref(),
        &format(),
    ));
    assert_eq!(r, Err(InviteRejectReason::Malformed));
}

// HOST-26: 検証 1 回につき 1 回問い、前の許可を次の検証・別の値・別の要求・別の種類に使わない。
#[test]
fn host_26_verify_does_not_reuse_permission() {
    let report = check(|| InvitationSubject(Input::Valid), &ALL_SCENES);
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    assert!(report.judged >= MIN_JUDGED_ALL);
}

// HOST-26: 値なし・不正な形でも、値を見る前に 1 回問う（応答なしなら pending）。
#[test]
fn host_26_bad_input_still_asks_first() {
    for input in [Input::Missing, Input::Malformed] {
        let report = check(|| InvitationSubject(input), &REFUSING_SCENES);
        assert!(report.violations.is_empty(), "{:?}", report.violations);
        assert!(report.judged >= 7);
    }
}
