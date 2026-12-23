//! 照合の期限の試験（`AMTH-19`・`HOST-1`・`THRT-25`）。時刻は決まった順に返す `Clock` で与える。
//! 〔モック〕の合格で `AMTH-19` を満たしたことにしない（`ACPT-7`）。

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::audit::{VerifyDeps, verify_api_key_recorded};
use super::expiry::{ApiKeyLifetimePolicy, RequestedExpiry};
use super::format_tests::Recording;
use super::memory_store::MemoryApiKeyStore;
use super::principal::ApiKeyPrincipal;
use super::reject::ApiKeyRejected;
use super::scope_tests::{granted, scope_of};
use super::store::*;
use super::store_contract_tests::run;
use super::verify::ApiKeyVerifyError;
use super::verify_tests::{EXP, mint, plain, prefix, put};
use crate::auth_event_sink::AuthEvent;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::db_contract::PrincipalId;
use crate::host_authorizer::Decision;
use crate::host_authorizer::fake::{FakeHostAuthorizer, Injected as HostInjected};
use crate::ports::Clock;

const ID: u8 = 7;

/// 用意した時刻を順に返し、読んだ回数を数える。尽きた後に読まれたら試験を失敗させる。
struct ScriptedClock {
    script: Mutex<VecDeque<i64>>,
    reads: AtomicUsize,
}

impl ScriptedClock {
    fn new(script: &[i64]) -> Self {
        Self {
            script: Mutex::new(script.iter().copied().collect()),
            reads: AtomicUsize::new(0),
        }
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl Clock for ScriptedClock {
    fn now(&self) -> i64 {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.script
            .lock()
            .unwrap()
            .pop_front()
            .expect("clock read more than scripted")
    }
}

/// 1 回の照合の結果。
struct Attempt {
    out: Result<ApiKeyPrincipal, ApiKeyRejected>,
    reads: usize,
    asked: usize,
    /// `(理由コード, キー ID があるか, at_ms)`。
    events: Vec<(Option<&'static str>, bool, i64)>,
}

fn attempt(store: &MemoryApiKeyStore, raw: &str, script: &[i64], decision: Decision) -> Attempt {
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let host = FakeHostAuthorizer::always(HostInjected::Respond(decision));
    let (pre, sha) = (prefix(), Recording::new());
    let clock = ScriptedClock::new(script);
    let deps = VerifyDeps {
        store,
        sink: &sink,
        host: &host,
        prefix: &pre,
        sha: &sha,
        clock: &clock,
    };
    let (out, recorded) = run(verify_api_key_recorded(&deps, raw, scope_of(&["read"])));
    recorded.unwrap();
    let events = sink
        .received()
        .iter()
        .map(|e| match e {
            AuthEvent::ApiKeyRejected { detail } | AuthEvent::ApiKeyAccepted { detail } => (
                detail.reason_code(),
                detail.key_id().is_some(),
                detail.at_ms(),
            ),
            other => panic!("unexpected event {other:?}"),
        })
        .collect();
    Attempt {
        out,
        reads: clock.reads(),
        asked: host.calls(),
        events,
    }
}

/// 期限が `EXP` のキーを 1 本置く。
fn stored() -> (MemoryApiKeyStore, String) {
    let store = MemoryApiKeyStore::new();
    let mut k = mint(1);
    put(&store, &k, ID);
    let raw = plain(&mut k);
    (store, raw)
}

#[test]
fn host1_key_is_accepted_only_before_its_expiry() {
    let (store, raw) = stored();
    let before = attempt(&store, &raw, &[EXP - 1, EXP - 1], Decision::Allow);
    assert!(before.out.is_ok());
    assert_eq!((before.reads, before.asked), (2, 1));
    for now in [EXP, EXP + 1] {
        let a = attempt(&store, &raw, &[now], Decision::Allow);
        assert!(a.out.is_err());
        // 引き当てで拒否するので、組込み先に問わない。
        assert_eq!((a.reads, a.asked), (1, 0));
        assert_eq!(a.events, vec![(Some("not_accepted"), false, now)]);
    }
}

#[test]
fn amth19_key_expiring_while_waiting_for_the_host_is_refused() {
    let (store, raw) = stored();
    for later in [EXP, EXP + 1] {
        let a = attempt(&store, &raw, &[EXP - 1, later], Decision::Allow);
        let err = a.out.err().unwrap();
        assert_eq!(err.reason(), ApiKeyVerifyError::NotAccepted);
        assert_eq!((a.reads, a.asked), (2, 1));
        assert_eq!(a.events, vec![(Some("not_accepted"), true, later)]);
    }
}

#[test]
fn amth19_accepted_key_is_recorded_with_the_deciding_time() {
    let (store, raw) = stored();
    let a = attempt(&store, &raw, &[EXP - 2, EXP - 1], Decision::Allow);
    assert!(a.out.is_ok());
    assert_eq!(a.reads, 2);
    assert_eq!(a.events, vec![(None, true, EXP - 1)]);
}

#[test]
fn host1_clock_going_back_does_not_revive_an_expired_key() {
    let (store, raw) = stored();
    let a = attempt(&store, &raw, &[EXP, 0], Decision::Allow);
    assert!(a.out.is_err());
    assert_eq!((a.reads, a.asked), (1, 0));
}

#[test]
fn amth19_scope_refusal_keeps_its_reason_and_reads_the_clock_once() {
    let (store, raw) = stored();
    let a = attempt(&store, &raw, &[EXP - 1], Decision::Deny);
    assert!(a.out.is_err());
    assert_eq!((a.reads, a.asked), (1, 1));
    assert_eq!(
        a.events,
        vec![(Some("scope_exceeds_grantor"), true, EXP - 1)]
    );
}

#[test]
fn amth19_key_issued_with_the_default_lifetime_ends_after_30_days() {
    const END: i64 = 30 * 24 * 60 * 60 * 1_000;
    let store = MemoryApiKeyStore::new();
    let mut k = mint(1);
    let expiry = ApiKeyLifetimePolicy::default()
        .resolve(0, RequestedExpiry::UseDefault)
        .unwrap();
    let new = NewApiKey::new(
        &k,
        ApiKeyId::from_bytes([ID; 16]),
        granted(PrincipalId::new(vec![1]).unwrap(), scope_of(&["read"])),
        ApiKeyName::new("ci").unwrap(),
        expiry,
    );
    run(store.issue_api_key(new.into_recorded())).unwrap();
    let raw = plain(&mut k);
    let before = attempt(&store, &raw, &[END - 1, END - 1], Decision::Allow);
    assert!(before.out.is_ok());
    assert!(attempt(&store, &raw, &[END], Decision::Allow).out.is_err());
}

#[test]
fn thrt25_both_expiry_refusals_look_like_an_unknown_key() {
    let (store, raw) = stored();
    let unknown = plain(&mut mint(2));
    let mut seen = std::collections::BTreeSet::new();
    for (value, script) in [
        (&unknown, &[EXP - 1][..]),
        (&raw, &[EXP][..]),
        (&raw, &[EXP - 1, EXP][..]),
    ] {
        let e = attempt(&store, value, script, Decision::Allow)
            .out
            .err()
            .unwrap();
        seen.insert((e.to_string(), format!("{e:?}")));
    }
    assert_eq!(seen.len(), 1);
}
