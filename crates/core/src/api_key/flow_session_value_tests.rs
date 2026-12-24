//! 旧い値・攻撃者が決めた値・復旧セッションの値で、状態を変える要求が 1 件も成功しないことの試験
//! （`SESS-10`・`SESS-11`・`LIFE-29`・`THRT-25`・`AMTH-24`）。保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。

use std::collections::BTreeSet;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::ApiKeyPrefix;
use super::expiry::{ApiKeyLifetimePolicy, RequestedExpiry};
use super::flow::{
    AdminRevokeRequest, ApiKeyOperationRejected, FlowDeps, IssueRequest, OpFailure, RevokeRequest,
    issue_api_key_with_session, revoke_api_key_with_session, revoke_others_api_key_with_session,
};
use super::format_tests::{FailingRng, Recording};
use super::memory_store::MemoryApiKeyStore;
use super::session_gate::GateRefusal;
use super::store::{ApiKeyId, ApiKeyName, ApiKeyScope, ApiKeyStore};
use super::store_contract_tests::run;
use super::verify_tests::{EXP, mint, plain, prefix, put, verify};
use crate::auth_event_sink::AuthEvent;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::db_contract::SessionScope;
use crate::host_authorizer::Decision;
use crate::host_authorizer::fake::{FakeHostAuthorizer, Injected as HostInjected};
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};
use crate::session_value::SessionReauthError;
use crate::session_value::completion_tests::{
    Model, attempt_reauthentication, authentication_of, grant_standard, person, presented,
    renew_by_reauthentication,
};
use crate::session_value::recovery_rejection_tests::{
    ALL_PATHS, EndingPath, complete_if_on_path, login_on_path, prepare_recovery,
};
use crate::session_value::rejection_tests::{ALL_SENT, Sent, TRIALS, complete_presenting, prepare};

/// 要求の時刻。完了（100）から窓の内に置き、鮮度の拒否と混ぜない。
const NOW: i64 = 200;
const WINDOW: Duration = Duration::from_millis(1_000);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Issue,
    RevokeOwn,
    RevokeOthers,
}

const ALL_OPS: [Op; 3] = [Op::Issue, Op::RevokeOwn, Op::RevokeOthers];

/// 本人 1 の鍵 1 件を持つ保存先と、口の呼び出しの観測。
struct Fixture {
    keys: MemoryApiKeyStore,
    raw: SecretString,
    sink: FakeAuthEventSink,
    host: FakeHostAuthorizer,
    pre: ApiKeyPrefix,
}

impl Fixture {
    fn new() -> Self {
        let keys = MemoryApiKeyStore::new();
        let mut k = mint(1);
        put(&keys, &k, 1);
        Self {
            raw: SecretString::new(plain(&mut k)),
            keys,
            sink: FakeAuthEventSink::always(Injected::Accept),
            host: FakeHostAuthorizer::always(HostInjected::Respond(Decision::Allow)),
            pre: prefix(),
        }
    }

    fn key_count(&self, owner: u8) -> usize {
        run(self.keys.list_api_keys(&person(owner)))
            .expect("listed")
            .len()
    }

    /// 元の鍵が有効なままか。
    fn target_is_live(&self) -> bool {
        verify(&self.keys, self.raw.expose(), NOW).is_ok()
    }

    fn call(
        &self,
        op: Op,
        sessions: &Model,
        value: &SecretString,
        rng: &dyn Rng,
    ) -> Result<(), ApiKeyOperationRejected> {
        let sha = Recording::new();
        let deps = FlowDeps {
            keys: &self.keys,
            sessions,
            sink: &self.sink,
            host: &self.host,
            rng,
            sha: &sha,
        };
        let p = presented(value);
        let window = Some(WINDOW);
        let target = ApiKeyId::from_bytes([1; 16]);
        let (out, recorded) = match op {
            Op::Issue => {
                let req = IssueRequest {
                    presented: &p,
                    prefix: &self.pre,
                    name: ApiKeyName::new("ci").expect("name"),
                    scope: ApiKeyScope::new(["read".to_owned()]).expect("scope"),
                    expiry: RequestedExpiry::AtMs(EXP),
                    lifetime: ApiKeyLifetimePolicy::default(),
                    now_ms: NOW,
                    window,
                };
                let (out, rec) = run(issue_api_key_with_session(&deps, req));
                (out.map(|_| ()), rec)
            }
            Op::RevokeOwn => {
                let req = RevokeRequest {
                    presented: &p,
                    key_id: target,
                    now_ms: NOW,
                    window,
                };
                run(revoke_api_key_with_session(&deps, req))
            }
            Op::RevokeOthers => {
                let req = AdminRevokeRequest {
                    presented: &p,
                    owner: person(1),
                    key_id: target,
                    now_ms: NOW,
                    window,
                };
                run(revoke_others_api_key_with_session(&deps, req))
            }
        };
        assert!(recorded.is_ok(), "recorded");
        out
    }

    /// `value` の操作がセッションの門で拒否され、副作用が無いことを確かめ、外向きの表示を返す。
    /// - 前提: 口を一度も呼んでいない `Fixture` に使う
    fn assert_session_refused(
        &self,
        op: Op,
        sessions: &Model,
        value: &SecretString,
        label: &str,
    ) -> (String, String) {
        // 乱数の口は常に失敗させる。門を越えて乱数を引けば理由が変わる。
        let rng = FailingRng(RngError::Unavailable);
        let err = self
            .call(op, sessions, value, &rng)
            .expect_err("must be refused");
        assert!(
            matches!(err.reason(), OpFailure::Gate(GateRefusal::SessionInvalid)),
            "{label}: reason"
        );
        assert_eq!(self.host.calls(), 0, "{label}: host");
        assert_eq!(self.key_count(1), 1, "{label}: keys");
        assert_eq!(self.key_count(2), 0, "{label}: keys");
        assert!(self.target_is_live(), "{label}: target");
        let events = self.sink.received();
        assert!(
            matches!(&events[..], [AuthEvent::ApiKeyRejected { detail }]
                if detail.reason_code() == Some("session_invalid")),
            "{label}: one event"
        );
        (err.to_string(), format!("{err:?}"))
    }

    /// 操作の成功が保存先に現れたか（`owner` は操作者の本人）。
    fn took_effect(&self, op: Op, owner: u8) -> bool {
        match op {
            Op::Issue => self.key_count(owner) == if owner == 1 { 2 } else { 1 },
            Op::RevokeOwn | Op::RevokeOthers => !self.target_is_live(),
        }
    }
}

// 陽性対照の前提: 完了の前の旧い値と、攻撃者自身の値は状態を変えられる。
#[test]
fn live_sessions_change_state_before_the_completion() {
    let cases: [(Sent, u8, &[Op]); 2] = [
        (Sent::Previous, 1, &ALL_OPS),
        // 自分のキーの失効は、他の本人の鍵には届かない（`SESS-29`）。
        (Sent::AttackerSession, 2, &[Op::Issue, Op::RevokeOthers]),
    ];
    for (kind, owner, ops) in cases {
        for &op in ops {
            let (sessions, keys) = (Model::default(), Fixture::new());
            let sent = prepare(&sessions, kind, 0);
            let out = keys.call(op, &sessions, &sent, &FixedRng::new(11));
            assert!(out.is_ok(), "{kind:?} {op:?}");
            assert!(keys.took_effect(op, owner), "{kind:?} {op:?}: effect");
        }
    }
}

/// `current` に通常のスコープを保存して操作し、成功して保存先に現れることを確かめる。
fn assert_current_value_takes_effect(
    keys: &Fixture,
    op: Op,
    sessions: &Model,
    current: &SecretString,
    label: &str,
) {
    grant_standard(sessions, current, NOW);
    let out = keys.call(op, sessions, current, &FixedRng::new(11));
    assert!(out.is_ok(), "{label}: current value");
    assert!(keys.took_effect(op, 1), "{label}: effect");
}

// SESS-10・SESS-11: 送った値の成功と副作用は 0 件で、現在の値は成功する。分類と操作ごとに各試行で確かめる。
#[test]
fn stale_and_attacker_chosen_values_change_nothing() {
    let mut outward = BTreeSet::new();
    for kind in ALL_SENT {
        for op in ALL_OPS {
            for trial in 0..TRIALS {
                let (sessions, keys) = (Model::default(), Fixture::new());
                let sent = prepare(&sessions, kind, trial);
                let current = complete_presenting(&sessions, &sent, trial);
                let label = format!("{kind:?} {op:?} #{trial}");
                outward.insert(keys.assert_session_refused(op, &sessions, &sent, &label));
                assert_current_value_takes_effect(&keys, op, &sessions, &current, &label);
            }
        }
    }
    assert_eq!(outward.len(), 1, "THRT-25");
}

// 陰性対照: 失効を無視する保存先では旧い値の操作が成功し、上の検査が違反になる。
#[test]
fn ignored_revocation_lets_the_old_value_change_state() {
    for op in ALL_OPS {
        let sessions = Model::ignoring_revocation();
        let keys = Fixture::new();
        let sent = prepare(&sessions, Sent::Previous, 0);
        complete_presenting(&sessions, &sent, 0);
        let out = keys.call(op, &sessions, &sent, &FixedRng::new(11));
        assert!(out.is_ok(), "{op:?}");
        assert!(keys.took_effect(op, 1), "{op:?}: effect");
    }
}

// LIFE-29・AMTH-24・SESS-10: 復旧の値の操作は、有効な間も終わった後も成功せず、副作用は 0 件。
// 失効の無視だけではスコープの拒否が残るので、使用済み化の証拠は `recovery_rejection_tests` が持つ。
#[test]
fn a_recovery_value_changes_nothing() {
    let mut outward = BTreeSet::new();
    for op in ALL_OPS {
        for trial in 0..TRIALS {
            let (sessions, keys) = (Model::default(), Fixture::new());
            let sent = prepare_recovery(&sessions, trial);
            let label = format!("live {op:?} #{trial}");
            outward.insert(keys.assert_session_refused(op, &sessions, &sent, &label));
        }

        for path in ALL_PATHS {
            for trial in 0..TRIALS {
                let (sessions, keys) = (Model::default(), Fixture::new());
                let sent = prepare_recovery(&sessions, trial);
                complete_if_on_path(&sessions, path, &sent);
                let current = login_on_path(&sessions, path, &sent, trial);
                let label = format!("{path:?} {op:?} #{trial}");
                outward.insert(keys.assert_session_refused(op, &sessions, &sent, &label));
                assert_current_value_takes_effect(&keys, op, &sessions, &current, &label);
            }
        }
    }
    assert_eq!(outward.len(), 1, "THRT-25");
}

// 陰性対照: 復旧のスコープを通常と読む保存先では、復旧の値の操作が成功する。
// 失効の無視を重ねると、復旧の完了の後も成功する。
#[test]
fn a_store_widening_recovery_sessions_is_detected() {
    for op in ALL_OPS {
        let (sessions, keys) = (Model::reading_recovery_as_standard(), Fixture::new());
        let sent = prepare_recovery(&sessions, 0);
        let out = keys.call(op, &sessions, &sent, &FixedRng::new(11));
        assert!(out.is_ok(), "live {op:?}");
        assert!(keys.took_effect(op, 1), "live {op:?}: effect");

        let sessions = Model::reading_recovery_as_standard().also_ignoring_revocation();
        let keys = Fixture::new();
        let sent = prepare_recovery(&sessions, 0);
        complete_if_on_path(&sessions, EndingPath::Completed, &sent);
        let out = keys.call(op, &sessions, &sent, &FixedRng::new(11));
        assert!(out.is_ok(), "completed {op:?}");
        assert!(keys.took_effect(op, 1), "completed {op:?}: effect");
    }
}

/// 再認証を試みる時刻。復旧の開始・完了の後で、要求の時刻より前。
const REAUTH_AT: i64 = 150;

// LIFE-29・SESS-12: 再認証を試みた復旧セッションは広がらず、各操作は拒否され副作用は 0 件。
#[test]
fn life29_a_reauthentication_attempt_does_not_widen_a_recovery_session() {
    for op in ALL_OPS {
        let (sessions, keys) = (Model::default(), Fixture::new());
        let sent = prepare_recovery(&sessions, 0);
        let before = authentication_of(&sessions, &sent, NOW).auth_time_ms();
        let out = attempt_reauthentication(&sessions, &sent, REAUTH_AT);
        assert!(out == Err(SessionReauthError::Invalid), "{op:?}: refused");
        let after = authentication_of(&sessions, &sent, NOW).auth_time_ms();
        assert!(before < REAUTH_AT && after == before, "{op:?}: auth_time");
        let scope = authentication_of(&sessions, &sent, NOW).scope();
        assert!(
            scope == Some(SessionScope::RecoveryPasskeyRegistration),
            "{op:?}: scope"
        );
        keys.assert_session_refused(op, &sessions, &sent, &format!("{op:?}"));
    }
}

// 陽性対照: 通常のセッションでは、同じ再認証で `auth_time` が進み、操作が成功する。
#[test]
fn life29_control_a_standard_session_is_reauthenticated_and_operates() {
    for op in ALL_OPS {
        let (sessions, keys) = (Model::default(), Fixture::new());
        let sent = prepare(&sessions, Sent::Previous, 0);
        let before = authentication_of(&sessions, &sent, NOW).auth_time_ms();
        let out = attempt_reauthentication(&sessions, &sent, REAUTH_AT);
        assert!(out.is_ok(), "{op:?}: reauthentication");
        let after = authentication_of(&sessions, &sent, NOW).auth_time_ms();
        assert!(
            before < REAUTH_AT && after == REAUTH_AT,
            "{op:?}: auth_time"
        );
        let out = keys.call(op, &sessions, &sent, &FixedRng::new(11));
        assert!(out.is_ok(), "{op:?}");
        assert!(keys.took_effect(op, 1), "{op:?}: effect");
    }
}

/// 引き継ぐ再認証で作る値の seed の始まり。完了の seed と重ねない。
const RENEW_SEED: u64 = 500_000;

// SESS-12・THRT-25: 引き継ぐ再認証の後、旧い値の操作の成功と副作用は 0 件で、新しい値は成功する。
#[test]
fn a_value_replaced_by_reauthentication_changes_nothing() {
    let mut outward = BTreeSet::new();
    for op in ALL_OPS {
        for trial in 0..TRIALS {
            let (sessions, keys) = (Model::default(), Fixture::new());
            let old = prepare(&sessions, Sent::Previous, trial);
            let new = renew_by_reauthentication(&sessions, &old, RENEW_SEED + trial, REAUTH_AT);
            let label = format!("{op:?} #{trial}");
            outward.insert(keys.assert_session_refused(op, &sessions, &old, &label));
            // 入れ替えはスコープを保つので、保存し直さずに操作する。
            let out = keys.call(op, &sessions, &new, &FixedRng::new(11));
            assert!(out.is_ok(), "{label}: new value");
            assert!(keys.took_effect(op, 1), "{label}: effect");
        }
    }
    assert_eq!(outward.len(), 1, "THRT-25");
}

// 陰性対照: 旧い値を残す保存先では、旧い値の操作が成功し、上の検査が違反になる。
#[test]
fn a_store_keeping_the_replaced_value_is_detected() {
    for op in ALL_OPS {
        let (sessions, keys) = (Model::keeping_old_on_renewal(), Fixture::new());
        let old = prepare(&sessions, Sent::Previous, 0);
        renew_by_reauthentication(&sessions, &old, RENEW_SEED, REAUTH_AT);
        let out = keys.call(op, &sessions, &old, &FixedRng::new(11));
        assert!(out.is_ok(), "{op:?}");
        assert!(keys.took_effect(op, 1), "{op:?}: effect");
    }
}

// 陰性対照: 再認証の記録でスコープを広げる保存先は、入口を通すと呼ばれない。直接呼ぶと広がり、上の検査が破れる。
#[test]
fn life29_control_a_widened_recovery_session_is_detected_after_reauthentication() {
    for op in ALL_OPS {
        let (sessions, keys) = (Model::widening_on_reauthentication(), Fixture::new());
        let sent = prepare_recovery(&sessions, 0);
        let scope = || authentication_of(&sessions, &sent, NOW).scope();
        assert!(
            scope() == Some(SessionScope::RecoveryPasskeyRegistration),
            "{op:?}: scope before"
        );
        let out = attempt_reauthentication(&sessions, &sent, REAUTH_AT);
        assert!(out == Err(SessionReauthError::Invalid), "{op:?}: refused");
        assert!(
            scope() == Some(SessionScope::RecoveryPasskeyRegistration),
            "{op:?}: scope after the entry"
        );
        sessions.record_reauthentication_directly(&sent, REAUTH_AT);
        assert!(
            scope() == Some(SessionScope::Standard),
            "{op:?}: scope after the store"
        );
        let out = keys.call(op, &sessions, &sent, &FixedRng::new(11));
        assert!(out.is_ok(), "{op:?}");
        assert!(keys.took_effect(op, 1), "{op:?}: effect");
    }
}
