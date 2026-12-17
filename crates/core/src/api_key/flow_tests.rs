//! 発行・失効の流れの試験（`AMTH-24`・`AMTH-22`・`THRT-25`・`HOST-12`・`SESS-29`）。〔モック〕の合格で `AMTH-24` を満たしたことにしない（`ACPT-7`）。
//! 完全な鍵の形の固定の文字列は書かない。

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::flow::{
    ApiKeyOperationRejected, FlowDeps, IssueRequest, OpFailure, RevokeRequest,
    issue_api_key_with_session, revoke_api_key_with_session,
};
use super::format_tests::{FailingRng, Recording};
use super::memory_store::MemoryApiKeyStore;
use super::session_gate::GateRefusal;
use super::session_gate_tests::{FakeSessions, presented, principal};
use super::store::*;
use super::store_contract_tests::run;
use super::verify_tests::{EXP, Failing, mint, plain, prefix, put, verify};
use super::*;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::auth_event_sink::{AuthEvent, SinkError};
use crate::db_contract::{Recorded, SessionScope, StoreError};
use crate::ports::RngError;
use crate::ports::fixed::FixedRng;

assert_not_impl!(ApiKeyOperationRejected: PartialEq);
assert_not_impl!(ApiKeyOperationRejected: core::hash::Hash);
assert_not_impl!(ApiKeyOperationRejected: Default);
assert_not_impl!(ApiKeyOperationRejected: From<StoreError>);
assert_not_impl!(ApiKeyOperationRejected: From<RngError>);

const NOW: i64 = 5_000;
const W: i64 = 1_000;

/// 書き込みの呼び出しを数える包み。
struct Counting {
    inner: MemoryApiKeyStore,
    writes: AtomicUsize,
}

impl Counting {
    fn new() -> Self {
        Self {
            inner: MemoryApiKeyStore::new(),
            writes: AtomicUsize::new(0),
        }
    }
    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
impl ApiKeyStore for Counting {
    async fn issue_api_key(&self, n: Recorded<NewApiKey<'_>>) -> Result<(), StoreError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.issue_api_key(n).await
    }
    async fn lookup_api_key(
        &self,
        h: &ApiKeyHash,
        now: i64,
    ) -> Result<Option<ApiKeyRecord>, StoreError> {
        self.inner.lookup_api_key(h, now).await
    }
    async fn revoke_api_key(&self, r: Recorded<ApiKeyRevocation>) -> Result<(), StoreError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.revoke_api_key(r).await
    }
    async fn list_api_keys(&self, o: &PrincipalId) -> Result<Vec<ApiKeySummary>, StoreError> {
        self.inner.list_api_keys(o).await
    }
    async fn record_api_key_use(&self, id: &ApiKeyId, now: i64) -> Result<(), StoreError> {
        self.inner.record_api_key_use(id, now).await
    }
}

use crate::db_contract::PrincipalId;

/// 乱数の呼び出しを数える包み。
struct CountingRng(FixedRng, AtomicUsize);

impl crate::ports::Rng for CountingRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.fill(buf)
    }
}

fn rng() -> CountingRng {
    CountingRng(FixedRng::new(11), AtomicUsize::new(0))
}

fn window() -> Option<Duration> {
    Some(Duration::from_millis(W.unsigned_abs()))
}

fn issue_req<'a>(
    p: &'a crate::db_contract::PresentedSession,
    w: Option<Duration>,
    exp: i64,
    pre: &'a ApiKeyPrefix,
) -> IssueRequest<'a> {
    IssueRequest {
        presented: p,
        prefix: pre,
        name: ApiKeyName::new("ci").unwrap(),
        scope: ApiKeyScope::new(["read".to_owned()]).unwrap(),
        expires_at_ms: exp,
        now_ms: NOW,
        window: w,
    }
}

fn codes(sink: &FakeAuthEventSink) -> Vec<(String, Option<String>, bool)> {
    sink.received()
        .iter()
        .map(|e| match e {
            AuthEvent::ApiKeyRejected { detail } => (
                detail.operation().to_owned(),
                detail.reason_code().map(str::to_owned),
                detail.key_id().is_some(),
            ),
            other => panic!("unexpected event {other:?}"),
        })
        .collect()
}

type SessCase = (&'static str, FakeSessions, Option<Duration>, &'static str);

/// 門を通らない全ての形。期待は監査の理由コード。
fn gate_cases() -> Vec<SessCase> {
    let ok = |t: i64| FakeSessions::ok(1, t);
    let with_info = |i| FakeSessions { info: i, ..ok(NOW) };
    let with_auth = |a| FakeSessions { auth: a, ..ok(NOW) };
    vec![
        (
            "no session",
            with_auth(Ok(None)),
            window(),
            "session_invalid",
        ),
        (
            "auth unknown",
            with_auth(Err(StoreError::Unknown)),
            window(),
            "store_failure",
        ),
        (
            "auth retryable",
            with_auth(Err(StoreError::Retryable)),
            window(),
            "store_failure",
        ),
        (
            "info none",
            with_info(Ok(None)),
            window(),
            "session_invalid",
        ),
        (
            "info unknown",
            with_info(Err(StoreError::Unknown)),
            window(),
            "store_failure",
        ),
        (
            "scope unsaved",
            with_info(Ok(Some((NOW, None)))),
            window(),
            "session_invalid",
        ),
        (
            "recovery",
            with_info(Ok(Some((
                NOW,
                Some(SessionScope::RecoveryPasskeyRegistration),
            )))),
            window(),
            "session_invalid",
        ),
        ("future", ok(NOW + 1), window(), "reauth_required"),
        ("elapsed = W", ok(NOW - W), window(), "reauth_required"),
        (
            "elapsed = W+1",
            ok(NOW - W - 1),
            window(),
            "reauth_required",
        ),
        ("window unset", ok(NOW), None, "window_invalid"),
        (
            "window zero",
            ok(NOW),
            Some(Duration::ZERO),
            "window_invalid",
        ),
        (
            "window huge",
            ok(NOW),
            Some(Duration::MAX),
            "window_invalid",
        ),
    ]
}

#[test]
fn amth24_issue_refused_by_gate_has_no_side_effects() {
    let pre = prefix();
    let mut all = BTreeSet::new();
    for (name, sess, w, code) in gate_cases() {
        let keys = Counting::new();
        let sink = FakeAuthEventSink::always(Injected::Accept);
        let r = rng();
        let sha = Recording::new();
        let deps = FlowDeps {
            keys: &keys,
            sessions: &sess,
            sink: &sink,
            rng: &r,
            sha: &sha,
        };
        let p = presented();
        let (out, rec) = run(issue_api_key_with_session(
            &deps,
            issue_req(&p, w, EXP, &pre),
        ));
        let err = out.err().unwrap_or_else(|| panic!("{name}"));
        all.insert((err.to_string(), format!("{err:?}")));
        assert!(rec.is_ok(), "{name}");
        assert_eq!(r.1.load(Ordering::SeqCst), 0, "{name}: rng");
        assert_eq!(sha.calls(), 0, "{name}: sha");
        assert_eq!(keys.writes(), 0, "{name}: write");
        assert_eq!(sess.unused.load(Ordering::SeqCst), 0, "{name}");
        assert_eq!(
            codes(&sink),
            vec![("issue".to_owned(), Some(code.to_owned()), false)],
            "{name}"
        );
        assert!(
            run(keys.list_api_keys(&principal(1))).unwrap().is_empty(),
            "{name}"
        );
    }
    // THRT-25: 外向きは 1 種類。
    assert_eq!(all.len(), 1);
}

#[test]
fn amth24_revoke_refused_by_gate_keeps_the_key() {
    let pre = prefix();
    let mut all = BTreeSet::new();
    for (name, sess, w, code) in gate_cases() {
        let keys = Counting::new();
        let mut k = mint(1);
        put(&keys.inner, &k, 1);
        let raw = plain(&mut k);
        let sink = FakeAuthEventSink::always(Injected::Accept);
        let r = rng();
        let sha = Recording::new();
        let deps = FlowDeps {
            keys: &keys,
            sessions: &sess,
            sink: &sink,
            rng: &r,
            sha: &sha,
        };
        let p = presented();
        let req = RevokeRequest {
            presented: &p,
            key_id: ApiKeyId::from_bytes([1; 16]),
            now_ms: NOW,
            window: w,
        };
        let (out, rec) = run(revoke_api_key_with_session(&deps, req));
        let err = out.err().unwrap_or_else(|| panic!("{name}"));
        all.insert((err.to_string(), format!("{err:?}")));
        assert!(rec.is_ok(), "{name}");
        assert_eq!(keys.writes(), 0, "{name}: write");
        assert_eq!(sess.unused.load(Ordering::SeqCst), 0, "{name}");
        assert_eq!(
            codes(&sink),
            vec![("revoke".to_owned(), Some(code.to_owned()), true)],
            "{name}"
        );
        assert!(
            verify(&keys.inner, &raw, NOW).is_ok(),
            "{name}: still valid"
        );
    }
    assert_eq!(all.len(), 1);
    let _ = pre;
}

#[test]
fn amth24_gate_refusal_keeps_its_internal_classification() {
    let pre = prefix();
    let sess = FakeSessions {
        auth: Err(StoreError::Unknown),
        ..FakeSessions::ok(1, NOW)
    };
    let keys = Counting::new();
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let (r, sha, p) = (rng(), Recording::new(), presented());
    let deps = FlowDeps {
        keys: &keys,
        sessions: &sess,
        sink: &sink,
        rng: &r,
        sha: &sha,
    };
    let (out, _) = run(issue_api_key_with_session(
        &deps,
        issue_req(&p, window(), EXP, &pre),
    ));
    assert!(matches!(
        out.unwrap_err().reason(),
        OpFailure::Gate(GateRefusal::SessionStore(StoreError::Unknown))
    ));
}

#[test]
fn amth24_issue_succeeds_inside_window_for_the_session_principal() {
    let pre = prefix();
    for elapsed in [0, W - 1] {
        let keys = Counting::new();
        let sess = FakeSessions::ok(4, NOW - elapsed);
        let sink = FakeAuthEventSink::always(Injected::Accept);
        let r = rng();
        let sha = Recording::new();
        let deps = FlowDeps {
            keys: &keys,
            sessions: &sess,
            sink: &sink,
            rng: &r,
            sha: &sha,
        };
        let p = presented();
        let (out, rec) = run(issue_api_key_with_session(
            &deps,
            issue_req(&p, window(), EXP, &pre),
        ));
        let (id, mut issued) = out.unwrap();
        assert!(rec.is_ok());
        assert!(sink.received().is_empty());
        assert_eq!(keys.writes(), 1);
        // 持ち主はセッションの本人。
        let mine = run(keys.list_api_keys(&principal(4))).unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].id().as_bytes(), id.as_bytes());
        assert!(run(keys.list_api_keys(&principal(5))).unwrap().is_empty());
        let raw = plain(&mut issued);
        assert!(verify(&keys, &raw, NOW).is_ok());
    }
}

#[test]
fn amth24_revoke_succeeds_inside_window_and_key_stops_working() {
    for elapsed in [0, W - 1] {
        let keys = Counting::new();
        let mut k = mint(2);
        put(&keys.inner, &k, 2);
        let raw = plain(&mut k);
        let sess = FakeSessions::ok(1, NOW - elapsed);
        let sink = FakeAuthEventSink::always(Injected::Accept);
        let r = rng();
        let sha = Recording::new();
        let deps = FlowDeps {
            keys: &keys,
            sessions: &sess,
            sink: &sink,
            rng: &r,
            sha: &sha,
        };
        let p = presented();
        let req = RevokeRequest {
            presented: &p,
            key_id: ApiKeyId::from_bytes([2; 16]),
            now_ms: NOW,
            window: window(),
        };
        let (out, rec) = run(revoke_api_key_with_session(&deps, req));
        assert!(out.is_ok() && rec.is_ok());
        assert!(sink.received().is_empty());
        assert!(verify(&keys.inner, &raw, NOW).is_err());
    }
}

#[test]
fn sess29_revoking_another_principals_key_is_refused() {
    let keys = Counting::new();
    let mut k = mint(3);
    put(&keys.inner, &k, 3);
    let raw = plain(&mut k);
    // 鍵の持ち主は本人 1。セッションは本人 2 で、新しく有効。
    let sess = FakeSessions::ok(2, NOW);
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let r = rng();
    let sha = Recording::new();
    let deps = FlowDeps {
        keys: &keys,
        sessions: &sess,
        sink: &sink,
        rng: &r,
        sha: &sha,
    };
    let p = presented();
    let req = RevokeRequest {
        presented: &p,
        key_id: ApiKeyId::from_bytes([3; 16]),
        now_ms: NOW,
        window: window(),
    };
    let (out, _) = run(revoke_api_key_with_session(&deps, req));
    assert!(out.is_err());
    assert_eq!(
        codes(&sink),
        vec![("revoke".to_owned(), Some("not_applicable".to_owned()), true)]
    );
    assert!(verify(&keys.inner, &raw, NOW).is_ok());
}

#[test]
fn amth22_issue_failures_after_the_gate_record_once_and_stay_uniform() {
    let pre = prefix();
    let sess = FakeSessions::ok(1, NOW);
    let p = presented();
    let sha = Recording::new();

    // 不正な期限（発行の時刻以下）。保存へ進まない。
    let keys = Counting::new();
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let r = rng();
    let deps = FlowDeps {
        keys: &keys,
        sessions: &sess,
        sink: &sink,
        rng: &r,
        sha: &sha,
    };
    let (out, _) = run(issue_api_key_with_session(
        &deps,
        issue_req(&p, window(), NOW, &pre),
    ));
    let e1 = out.err().unwrap();
    assert_eq!(keys.writes(), 0);
    assert_eq!(codes(&sink)[0].1.as_deref(), Some("invalid_expiry"));

    // 乱数の失敗。
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let fr = FailingRng(RngError::Unavailable);
    let deps = FlowDeps {
        keys: &keys,
        sessions: &sess,
        sink: &sink,
        rng: &fr,
        sha: &sha,
    };
    let (out, _) = run(issue_api_key_with_session(
        &deps,
        issue_req(&p, window(), EXP, &pre),
    ));
    let e2 = out.err().unwrap();
    assert_eq!(
        codes(&sink),
        vec![("issue".to_owned(), Some("rng_failure".to_owned()), false)]
    );

    // 保存の失敗。
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let deps = FlowDeps {
        keys: &Failing,
        sessions: &sess,
        sink: &sink,
        rng: &r,
        sha: &sha,
    };
    let (out, _) = run(issue_api_key_with_session(
        &deps,
        issue_req(&p, window(), EXP, &pre),
    ));
    let e3 = out.err().unwrap();
    assert_eq!(
        codes(&sink),
        vec![("issue".to_owned(), Some("store_failure".to_owned()), true)]
    );

    for e in [&e1, &e2, &e3] {
        assert_eq!(e.to_string(), "api key operation rejected");
        assert_eq!(format!("{e:?}"), "ApiKeyOperationRejected");
    }
}

#[test]
fn host12_sink_failure_does_not_change_the_outward_result() {
    let pre = prefix();
    let sess = FakeSessions::ok(1, NOW - W);
    let p = presented();
    let keys = Counting::new();
    let sink = FakeAuthEventSink::always(Injected::Fail(SinkError::Timeout));
    let r = rng();
    let sha = Recording::new();
    let deps = FlowDeps {
        keys: &keys,
        sessions: &sess,
        sink: &sink,
        rng: &r,
        sha: &sha,
    };
    let (out, rec) = run(issue_api_key_with_session(
        &deps,
        issue_req(&p, window(), EXP, &pre),
    ));
    assert!(out.is_err());
    assert_eq!(rec, Err(SinkError::Timeout));
    assert_eq!(sink.calls(), 1);
}
