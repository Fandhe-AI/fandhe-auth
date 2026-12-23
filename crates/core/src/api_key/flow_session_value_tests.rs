//! 完了の後に、旧い値と攻撃者が決めた値で状態を変える要求が 1 件も成功しないことの試験
//! （`SESS-10`・`SESS-11`・`THRT-25`・`AMTH-24`）。保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。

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
use crate::host_authorizer::Decision;
use crate::host_authorizer::fake::{FakeHostAuthorizer, Injected as HostInjected};
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};
use crate::session_value::completion_tests::{Model, grant_standard, person, presented};
use crate::session_value::rejection_tests::{ALL_SENT, Sent, complete_presenting, prepare};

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

// SESS-10・SESS-11: 送った値の成功と副作用は 0 件で、現在の値は成功する。
#[test]
fn stale_and_attacker_chosen_values_change_nothing() {
    let mut outward = BTreeSet::new();
    for kind in ALL_SENT {
        for op in ALL_OPS {
            let (sessions, keys) = (Model::default(), Fixture::new());
            let sent = prepare(&sessions, kind, 0);
            let current = complete_presenting(&sessions, &sent, 0);
            // 乱数の口は常に失敗させる。門を越えて乱数を引けば理由が変わる。
            let rng = FailingRng(RngError::Unavailable);
            let err = keys
                .call(op, &sessions, &sent, &rng)
                .expect_err("must be refused");
            assert!(
                matches!(err.reason(), OpFailure::Gate(GateRefusal::SessionInvalid)),
                "{kind:?} {op:?}: reason"
            );
            outward.insert((err.to_string(), format!("{err:?}")));
            assert_eq!(keys.host.calls(), 0, "{kind:?} {op:?}: host");
            assert_eq!(keys.key_count(1), 1, "{kind:?} {op:?}: keys");
            assert_eq!(keys.key_count(2), 0, "{kind:?} {op:?}: keys");
            assert!(keys.target_is_live(), "{kind:?} {op:?}: target");
            let events = keys.sink.received();
            assert!(
                matches!(&events[..], [AuthEvent::ApiKeyRejected { detail }]
                    if detail.reason_code() == Some("session_invalid")),
                "{kind:?} {op:?}: one event"
            );

            grant_standard(&sessions, &current, NOW);
            let out = keys.call(op, &sessions, &current, &FixedRng::new(11));
            assert!(out.is_ok(), "{kind:?} {op:?}: current value");
            assert!(keys.took_effect(op, 1), "{kind:?} {op:?}: effect");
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
