//! 本番の招待の経路で、前段の許可を使い回せないことの試験（TASK-815 6/8。HOST-26）。
//!
//! 検査は `attempt_gate::single_use_contract`。`check_invite_value` は照会が無いので、成否・呼び出し・pending だけを見る。

use super::{format, run, runtime_value};
use crate::attempt_gate::AttemptKind;
use crate::attempt_gate::single_use_contract::{
    ALL_SCENES, Attempt, MIN_JUDGED_ALL, REFUSING_SCENES, RecordingGate, Subject, check,
};
use crate::invitation::{
    InviteLookup, InviteLookupFailed, InviteRecord, InviteRecordView, InviteUseState,
    check_invite_value, redeem_invite_start,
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

/// 有効な招待を返し、到達を記録する照会。
struct ReachLookup<'a> {
    gate: &'a RecordingGate,
    number: usize,
}

impl InviteLookup for ReachLookup<'_> {
    fn find(&self, _: &SecretString) -> Result<InviteRecord, InviteLookupFailed> {
        self.gate.reached(self.number);
        let view = InviteRecordView::new(i64::MAX, InviteUseState::Unused);
        Ok(InviteRecord::Found(view))
    }
}

struct Redeem(Input);

impl Subject for Redeem {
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
        let value = self.0.value(attempt.value);
        let lookup = ReachLookup {
            gate,
            number: attempt.number,
        };
        redeem_invite_start(gate, value.as_ref(), &format(), &lookup, 0)
            .await
            .is_ok()
    }
}

struct CheckValue(Input);

impl Subject for CheckValue {
    fn kind(&self) -> AttemptKind {
        AttemptKind::Invitation
    }

    fn principal_tag(&self, _: usize) -> Option<usize> {
        None
    }

    fn observes_reach(&self) -> bool {
        false
    }

    async fn verify(&self, gate: &RecordingGate, attempt: Attempt) -> bool {
        let value = self.0.value(attempt.value);
        check_invite_value(gate, value.as_ref(), &format())
            .await
            .is_ok()
    }
}

// 値の形の前提: 不正な形は、許可されても成立しない。
#[test]
fn malformed_input_is_rejected() {
    let value = Input::Malformed.value(1);
    let r = run(check_invite_value(
        &super::allow(),
        value.as_ref(),
        &format(),
    ));
    assert!(r.is_err());
}

// HOST-26: 検証 1 回につき 1 回問い、前の許可を次の検証・別の値・別の要求・別の種類に使わない。
#[test]
fn host_26_redeem_does_not_reuse_permission() {
    let report = check(|| Redeem(Input::Valid), &ALL_SCENES);
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    assert!(report.judged >= MIN_JUDGED_ALL);
}

// HOST-26: 公開の入口も同じ（照会の順序は観測しない）。
#[test]
fn host_26_check_value_does_not_reuse_permission() {
    let report = check(|| CheckValue(Input::Valid), &ALL_SCENES);
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    assert!(report.judged >= MIN_JUDGED_ALL);
}

// HOST-26: 値なし・不正な形でも、値を見る前に 1 回問う（応答なしなら pending）。
#[test]
fn host_26_bad_input_still_asks_first() {
    for input in [Input::Missing, Input::Malformed] {
        for report in [
            check(|| Redeem(input), &REFUSING_SCENES),
            check(|| CheckValue(input), &REFUSING_SCENES),
        ] {
            assert!(report.violations.is_empty(), "{:?}", report.violations);
            assert!(report.judged >= 7);
        }
    }
}
