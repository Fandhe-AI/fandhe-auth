//! scope と付与者の権限の照合の試験（`AMTH-19`・`HOST-15`・`THRT-25`）。〔モック〕の合格で `AMTH-19` を満たしたことにしない（`ACPT-7`）。
//! ほかの api_key の試験が使う補助（検査を通した値・許可の fake での照合）も置く。

use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Waker};
use std::time::Duration;

use super::IssuedApiKey;
use super::audit::{VerifyDeps, verify_api_key_recorded};
use super::expiry::{ApiKeyLifetimePolicy, RequestedExpiry};
use super::expiry_tests::expiry;
use super::flow::{
    ApiKeyOperationRejected, FlowDeps, IssueRequest, OpFailure, issue_api_key_with_session,
};
use super::format_tests::Recording;
use super::memory_store::MemoryApiKeyStore;
use super::principal::ApiKeyPrincipal;
use super::reject::ApiKeyRejected;
use super::scope::{CurrentScope, GrantedScope, ScopeRefusal, check_grant};
use super::session_gate_tests::{FakeSessions, presented};
use super::store::*;
use super::store_contract_tests::run;
use super::verify::ApiKeyVerifyError;
use super::verify_tests::{EXP, mint, plain, prefix};
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::auth_event_sink::{AuthEvent, SinkError};
use crate::db_contract::PrincipalId;
use crate::dpop::thumbprint::Sha256Port;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected as HostInjected};
use crate::host_authorizer::{AdminAction, AdminDenyReason, Decision, HostAuthorizer};
use crate::ports::fixed::{FixedClock, FixedRng};
use crate::ports::{Rng, RngError};

assert_not_impl!(GrantedScope: Clone);
assert_not_impl!(GrantedScope: Default);
assert_not_impl!(CurrentScope: Clone);
assert_not_impl!(CurrentScope: Default);

const NOW: i64 = 5_000;
const ALLOW: HostInjected = HostInjected::Respond(Decision::Allow);
const DENY: HostInjected = HostInjected::Respond(Decision::Deny);
/// 記録・表示に出ないことを確かめるための scope の目印。
const MARKER: &str = "zz-scope-marker";

fn allow() -> FakeHostAuthorizer {
    FakeHostAuthorizer::always(ALLOW)
}

pub(super) fn scope_of(items: &[&str]) -> ApiKeyScope {
    ApiKeyScope::new(items.iter().map(|s| (*s).to_owned())).unwrap()
}

/// 許可の fake で本物の `check_grant` を通した値。
pub(super) fn granted(owner: PrincipalId, scope: ApiKeyScope) -> GrantedScope {
    run(check_grant(&allow(), owner, scope)).unwrap()
}

/// 許可の fake を使う照合。要る scope は `read`。
pub(super) fn verify_allowing<S: ApiKeyStore>(
    store: &S,
    sink: &FakeAuthEventSink,
    raw: &str,
    sha: &dyn Sha256Port,
    now_ms: i64,
) -> (
    Result<ApiKeyPrincipal, ApiKeyRejected>,
    Result<(), SinkError>,
) {
    let (host, prefix, clock) = (allow(), prefix(), FixedClock::new(now_ms));
    let deps = VerifyDeps {
        store,
        sink,
        host: &host,
        prefix: &prefix,
        sha,
        clock: &clock,
    };
    run(verify_api_key_recorded(&deps, raw, scope_of(&["read"])))
}

fn owner() -> PrincipalId {
    PrincipalId::new(vec![1]).unwrap()
}

/// `(理由コード, キー ID があるか)` の列。
fn codes(sink: &FakeAuthEventSink) -> Vec<(Option<&'static str>, bool)> {
    sink.received()
        .iter()
        .map(|e| match e {
            AuthEvent::ApiKeyRejected { detail } | AuthEvent::ApiKeyAccepted { detail } => {
                (detail.reason_code(), detail.key_id().is_some())
            }
            other => panic!("unexpected event {other:?}"),
        })
        .collect()
}

/// 問い合わせの列。`(actor, 操作, resource)`。
fn asked(host: &FakeHostAuthorizer) -> Vec<(String, AdminAction, String)> {
    host.requests()
        .into_iter()
        .map(|(a, act, r)| (a.as_str().to_owned(), act, r.as_str().to_owned()))
        .collect()
}

fn delegate(resource: &str) -> (String, AdminAction, String) {
    (
        "AQ".to_owned(),
        AdminAction::DelegateApiKeyScope,
        resource.to_owned(),
    )
}

/// 乱数の呼び出しを数える。
struct CountRng(FixedRng, AtomicUsize);

impl Rng for CountRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.fill(buf)
    }
}

struct ScopeRig {
    keys: MemoryApiKeyStore,
    sink: FakeAuthEventSink,
    rng: CountRng,
    sha: Recording,
}

impl ScopeRig {
    fn new() -> Self {
        Self {
            keys: MemoryApiKeyStore::new(),
            sink: FakeAuthEventSink::always(Injected::Accept),
            rng: CountRng(FixedRng::new(11), AtomicUsize::new(0)),
            sha: Recording::new(),
        }
    }

    async fn start(
        &self,
        host: &FakeHostAuthorizer,
        items: &[&str],
        expires_at_ms: i64,
    ) -> Result<IssuedApiKey, ApiKeyOperationRejected> {
        let sessions = FakeSessions::ok(1, NOW);
        let deps = FlowDeps {
            keys: &self.keys,
            sessions: &sessions,
            sink: &self.sink,
            host,
            rng: &self.rng,
            sha: &self.sha,
        };
        let (p, pre) = (presented(), prefix());
        let req = IssueRequest {
            presented: &p,
            prefix: &pre,
            name: ApiKeyName::new("ci").unwrap(),
            scope: scope_of(items),
            expiry: RequestedExpiry::AtMs(expires_at_ms),
            lifetime: ApiKeyLifetimePolicy::default(),
            now_ms: NOW,
            window: Some(Duration::from_millis(1_000)),
        };
        let (out, rec) = issue_api_key_with_session(&deps, req).await;
        rec.unwrap();
        out.map(|(_, k)| k)
    }

    fn rng_calls(&self) -> usize {
        self.rng.1.load(Ordering::SeqCst)
    }

    fn assert_no_side_effects(&self) {
        assert_eq!(self.rng_calls(), 0);
        assert_eq!(self.sha.calls(), 0);
        assert!(self.keys.change_kinds().is_empty());
        assert!(run(self.keys.list_api_keys(&owner())).unwrap().is_empty());
    }
}

/// 持ち主 1・ID 7 のキーを置き、平文を返す。
fn put_scoped(store: &MemoryApiKeyStore, items: &[&str]) -> String {
    let mut k = mint(1);
    let new = NewApiKey::new(
        &k,
        ApiKeyId::from_bytes([7; 16]),
        granted(owner(), scope_of(items)),
        ApiKeyName::new("ci").unwrap(),
        expiry(0, EXP),
    );
    run(store.issue_api_key(new.into_recorded())).unwrap();
    plain(&mut k)
}

fn verify_with<H: HostAuthorizer>(
    store: &MemoryApiKeyStore,
    sink: &FakeAuthEventSink,
    host: &H,
    raw: &str,
    required: &[&str],
    now_ms: i64,
) -> Result<ApiKeyPrincipal, ApiKeyRejected> {
    let (pre, sha) = (prefix(), Recording::new());
    let clock = FixedClock::new(now_ms);
    let deps = VerifyDeps {
        store,
        sink,
        host,
        prefix: &pre,
        sha: &sha,
        clock: &clock,
    };
    let (out, rec) = run(verify_api_key_recorded(&deps, raw, scope_of(required)));
    rec.unwrap();
    out
}

#[test]
fn amth19_issue_refuses_the_whole_request_when_one_scope_is_not_held() {
    // 不許可が先頭でも末尾でも全体を拒否し、以降は問わない。除いた発行はしない。
    for (script, expected) in [
        (vec![ALLOW, ALLOW, DENY], vec!["read", "write"]),
        (vec![ALLOW, DENY, ALLOW], vec!["read"]),
    ] {
        let rig = ScopeRig::new();
        let host = FakeHostAuthorizer::scripted(script);
        let out = run(rig.start(&host, &["read", "write"], EXP));
        assert!(matches!(
            out.err().unwrap().reason(),
            OpFailure::Scope(ScopeRefusal::Host(AdminDenyReason::Denied))
        ));
        let got = asked(&host);
        assert_eq!(got[0].1, AdminAction::IssueApiKey);
        let want: Vec<_> = expected.iter().map(|r| delegate(r)).collect();
        assert_eq!(got[1..], want[..]);
        rig.assert_no_side_effects();
        assert_eq!(
            codes(&rig.sink),
            vec![(Some("scope_exceeds_grantor"), false)]
        );
    }
}

#[test]
fn host15_issue_refuses_every_failure_of_the_scope_question() {
    let expected = [
        "scope_exceeds_grantor",
        "host_unavailable",
        "host_timeout",
        "host_failed",
    ];
    let mut outward = std::collections::BTreeSet::new();
    for (inj, code) in ALL_FAILURES.into_iter().zip(expected) {
        let rig = ScopeRig::new();
        let host = FakeHostAuthorizer::scripted([ALLOW, inj]);
        let err = run(rig.start(&host, &["read"], EXP)).err().unwrap();
        outward.insert((err.to_string(), format!("{err:?}")));
        assert_eq!(host.calls(), 2);
        rig.assert_no_side_effects();
        assert_eq!(codes(&rig.sink), vec![(Some(code), false)]);
    }
    assert_eq!(outward.len(), 1);
}

#[test]
fn host15_issue_stays_pending_without_an_answer() {
    let rig = ScopeRig::new();
    let host = FakeHostAuthorizer::scripted([ALLOW, HostInjected::NoResponse]);
    {
        let mut f = pin!(rig.start(&host, &["read"], EXP));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..3 {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
    }
    assert_eq!(host.calls(), 2);
    rig.assert_no_side_effects();
    assert!(rig.sink.received().is_empty());
}

#[test]
fn amth19_issue_stores_exactly_the_requested_scope_when_all_are_held() {
    let rig = ScopeRig::new();
    let host = allow();
    assert!(run(rig.start(&host, &["write", "read"], EXP)).is_ok());
    assert_eq!(asked(&host)[1..], [delegate("read"), delegate("write")]);
    // 拒否時の 0 回の陽性対照。
    assert!(rig.rng_calls() > 0 && rig.sha.calls() > 0);
    let list = run(rig.keys.list_api_keys(&owner())).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(
        list[0].scope().items(),
        scope_of(&["read", "write"]).items()
    );
}

#[test]
fn amth19_invalid_expiry_is_refused_before_asking_about_scope() {
    let rig = ScopeRig::new();
    let host = allow();
    assert!(run(rig.start(&host, &["read"], NOW)).is_err());
    assert_eq!(host.calls(), 1);
    assert_eq!(codes(&rig.sink), vec![(Some("invalid_expiry"), false)]);
}

#[test]
fn amth19_use_is_refused_after_the_grantor_loses_the_permission() {
    let store = MemoryApiKeyStore::new();
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let raw = put_scoped(&store, &["read"]);
    let host = FakeHostAuthorizer::scripted([ALLOW, DENY, ALLOW]);
    for accepted in [true, false, true] {
        let out = verify_with(&store, &sink, &host, &raw, &["read"], 5);
        assert_eq!(out.is_ok(), accepted);
    }
    // 結果をキャッシュせず、毎回持ち主について問う。
    assert_eq!(asked(&host), vec![delegate("read"); 3]);
    assert_eq!(
        codes(&sink),
        vec![
            (None, true),
            (Some("scope_exceeds_grantor"), true),
            (None, true)
        ]
    );
}

#[test]
fn amth19_scope_outside_the_key_is_refused_without_asking() {
    let store = MemoryApiKeyStore::new();
    let raw = put_scoped(&store, &["read"]);
    // 付与者が何でも持っていても、キーの scope の外は拒否する。
    for required in [&["admin"][..], &["admin", "read"][..]] {
        let sink = FakeAuthEventSink::always(Injected::Accept);
        let host = allow();
        let err = verify_with(&store, &sink, &host, &raw, required, 5)
            .err()
            .unwrap();
        assert_eq!(
            err.reason(),
            ApiKeyVerifyError::Scope(ScopeRefusal::NotInKey)
        );
        assert_eq!(host.calls(), 0);
        assert_eq!(codes(&sink), vec![(Some("scope_not_in_key"), true)]);
    }
}

#[test]
fn host15_use_refuses_every_failure_and_stays_pending_without_an_answer() {
    let store = MemoryApiKeyStore::new();
    let raw = put_scoped(&store, &["read"]);
    let expected = [
        "scope_exceeds_grantor",
        "host_unavailable",
        "host_timeout",
        "host_failed",
    ];
    for (inj, code) in ALL_FAILURES.into_iter().zip(expected) {
        let sink = FakeAuthEventSink::always(Injected::Accept);
        let host = FakeHostAuthorizer::always(inj);
        assert!(verify_with(&store, &sink, &host, &raw, &["read"], 5).is_err());
        assert_eq!(host.calls(), 1);
        assert_eq!(codes(&sink), vec![(Some(code), true)]);
    }
    // 要る scope の 2 つ目だけが不許可でも全体を拒否する。
    {
        let store = MemoryApiKeyStore::new();
        let raw = put_scoped(&store, &["read", "write"]);
        let sink = FakeAuthEventSink::always(Injected::Accept);
        let host = FakeHostAuthorizer::scripted([ALLOW, DENY]);
        assert!(verify_with(&store, &sink, &host, &raw, &["read", "write"], 5).is_err());
        assert_eq!(asked(&host), vec![delegate("read"), delegate("write")]);
        assert_eq!(codes(&sink), vec![(Some("scope_exceeds_grantor"), true)]);
    }
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let host = FakeHostAuthorizer::always(HostInjected::NoResponse);
    let (pre, sha) = (prefix(), Recording::new());
    let clock = FixedClock::new(5);
    let deps = VerifyDeps {
        store: &store,
        sink: &sink,
        host: &host,
        prefix: &pre,
        sha: &sha,
        clock: &clock,
    };
    let mut f = pin!(verify_api_key_recorded(&deps, &raw, scope_of(&["read"])));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..3 {
        assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    assert!(sink.received().is_empty());
}

#[test]
fn amth19_unaccepted_keys_never_reach_the_host() {
    let store = MemoryApiKeyStore::new();
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let raw = put_scoped(&store, &["read"]);
    let unknown = plain(&mut mint(2));
    let host = allow();
    assert!(verify_with(&store, &sink, &host, "not-a-key", &["read"], 5).is_err());
    assert!(verify_with(&store, &sink, &host, &unknown, &["read"], 5).is_err());
    assert!(verify_with(&store, &sink, &host, &raw, &["read"], EXP).is_err());
    let rev = ApiKeyRevocation::new(owner(), ApiKeyId::from_bytes([7; 16]), 6);
    run(store.revoke_api_key(rev.into_recorded())).unwrap();
    assert!(verify_with(&store, &sink, &host, &raw, &["read"], 7).is_err());
    assert_eq!(host.calls(), 0);
}

#[test]
fn amth19_principal_carries_only_the_rechecked_scope() {
    let store = MemoryApiKeyStore::new();
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let raw = put_scoped(&store, &["read", "write"]);
    let host = allow();
    let p = verify_with(&store, &sink, &host, &raw, &["write"], 5).unwrap();
    assert_eq!(p.scope().items(), scope_of(&["write"]).items());
    assert_eq!(asked(&host), vec![delegate("write")]);
}

#[test]
fn thrt25_scope_refusals_look_like_any_other_and_hide_the_scope() {
    let store = MemoryApiKeyStore::new();
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let raw = put_scoped(&store, &[MARKER]);
    let unknown = plain(&mut mint(2));
    let deny = FakeHostAuthorizer::always(DENY);
    let outs = [
        verify_with(&store, &sink, &allow(), &unknown, &[MARKER], 5),
        verify_with(&store, &sink, &deny, &raw, &[MARKER], 5),
        verify_with(&store, &sink, &allow(), &raw, &["zz-other"], 5),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for out in outs {
        let e = out.err().unwrap();
        seen.insert((e.to_string(), format!("{e:?}")));
    }
    assert_eq!(seen.len(), 1);
    for ev in sink.received() {
        let AuthEvent::ApiKeyRejected { detail } = &ev else {
            panic!("unexpected event");
        };
        assert!(!format!("{ev:?}{detail:?}").contains("zz-"));
        assert!(
            detail
                .field_bytes()
                .iter()
                .all(|f| !f.windows(3).any(|w| w == b"zz-"))
        );
    }
    let g = granted(owner(), scope_of(&[MARKER]));
    assert_eq!(format!("{g:?}"), "GrantedScope(..)");
}
