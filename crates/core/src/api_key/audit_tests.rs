//! 発行・照合・失効の監査の項目の試験（`AMTH-22`・`HOST-13`・`THRT-25`・`HOST-12`）。完全な鍵の形の固定の文字列は書かない。

use super::audit::{
    ApiKeyOperation, ApiKeyReason, IssueFailure, issue_failure_event, revoke_failure_event,
    verify_event,
};
use super::expiry_tests::expiry;
use super::memory_store::MemoryApiKeyStore;
use super::scope_tests::{granted, verify_allowing};
use super::store::*;
use super::store_contract_tests::run;
use super::verify_tests::{EXP, Failing, mint, plain, prefix, put};
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::auth_event_sink::{ApiKeyEventDetail, AuthEvent, SinkError};
use crate::db_contract::{AuditDetail, ChangeKind, PrincipalId, Rejection, StoreError};
use crate::ports::RngError;

fn detail(ev: &AuthEvent) -> (&ApiKeyEventDetail, bool) {
    match ev {
        AuthEvent::ApiKeyAccepted { detail } => (detail, true),
        AuthEvent::ApiKeyRejected { detail } => (detail, false),
        other => panic!("unexpected event {other:?}"),
    }
}

fn verify_recorded<S: ApiKeyStore>(
    s: &S,
    sink: &FakeAuthEventSink,
    raw: &str,
    now: i64,
) -> (bool, Result<(), SinkError>) {
    let sha = super::format_tests::Recording::new();
    let (res, rec) = verify_allowing(s, sink, raw, &sha, now);
    (res.is_ok(), rec)
}

#[test]
fn amth22_verify_success_and_failure_each_record_once() {
    let store = MemoryApiKeyStore::new();
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let mut ok = mint(1);
    put(&store, &ok, 1);
    let good = plain(&mut ok);
    let mut unknown = mint(2);
    let unknown = plain(&mut unknown);

    let cases: [(&str, bool, Option<&str>); 4] = [
        (&good, true, None),
        ("not-a-key", false, Some("malformed")),
        (&unknown, false, Some("not_accepted")),
        (&good, false, Some("not_accepted")), // 期限切れ
    ];
    let nows = [5, 5, 5, EXP];
    for ((raw, accepted, code), now) in cases.iter().zip(nows) {
        let (outward_ok, rec) = verify_recorded(&store, &sink, raw, now);
        assert_eq!(outward_ok, *accepted);
        assert!(rec.is_ok());
        let got = sink.received();
        let (d, is_ok) = detail(got.last().unwrap());
        assert_eq!(is_ok, *accepted);
        assert_eq!(d.reason_code(), *code);
        assert_eq!(d.operation(), "verify");
        assert_eq!(d.at_ms(), now);
        assert_eq!(d.key_id().is_some(), *accepted);
    }
    assert_eq!(sink.received().len(), cases.len());
    assert_eq!(sink.calls(), cases.len());
}

#[test]
fn amth22_checksum_and_store_failures_have_own_codes() {
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let mut k = mint(3);
    let raw = plain(&mut k);
    let (ok, _) = verify_recorded(&Failing, &sink, &raw, 5);
    assert!(!ok);
    let mut bad = raw.clone();
    // 末尾の文字は値が限られるので、その 1 つ前を変える。
    let tail = bad.pop().unwrap();
    let c = bad.pop().unwrap();
    bad.push(if c == 'A' { 'B' } else { 'A' });
    bad.push(tail);
    let store = MemoryApiKeyStore::new();
    let _ = verify_recorded(&store, &sink, &bad, 5);
    let got = sink.received();
    assert_eq!(detail(&got[0]).0.reason_code(), Some("store_failure"));
    assert_eq!(detail(&got[1]).0.reason_code(), Some("checksum_mismatch"));
}

#[test]
fn amth22_reason_codes_are_distinct_static_codes() {
    let mut seen = std::collections::BTreeSet::new();
    for r in ApiKeyReason::ALL {
        assert!(AuditDetail::new(r.as_str()).is_some(), "{}", r.as_str());
        assert!(seen.insert(r.as_str()));
    }
    for op in [
        ApiKeyOperation::Issue,
        ApiKeyOperation::Verify,
        ApiKeyOperation::Revoke,
    ] {
        assert!(AuditDetail::new(op.as_str()).is_some());
    }
    assert_eq!(seen.len(), ApiKeyReason::ALL.len());
}

#[test]
fn amth22_issue_failure_events() {
    let id = ApiKeyId::from_bytes([9; 16]);
    let cases = [
        (IssueFailure::Rng(RngError::Unavailable), "rng_failure"),
        (IssueFailure::Rng(RngError::Timeout), "rng_failure"),
        (
            IssueFailure::Store(StoreError::Rejected(Rejection::AlreadyRegistered)),
            "duplicate",
        ),
        (IssueFailure::Store(StoreError::Unknown), "store_failure"),
        (IssueFailure::Store(StoreError::Retryable), "store_failure"),
    ];
    for (f, code) in cases {
        let ev = issue_failure_event(f, None, 42);
        let (d, ok) = detail(&ev);
        assert!(!ok);
        assert_eq!(d.operation(), "issue");
        assert_eq!(d.reason_code(), Some(code));
        assert_eq!(d.at_ms(), 42);
        assert!(d.key_id().is_none());
    }
    let ev = issue_failure_event(IssueFailure::Store(StoreError::Unknown), Some(&id), 1);
    assert_eq!(detail(&ev).0.key_id(), Some(&[9; 16]));
}

#[test]
fn amth22_revoke_failure_events_do_not_distinguish_causes() {
    let store = MemoryApiKeyStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    // 未知・他の本人・失効済みは同じ拒否 → 同じコード（SESS-29）。
    let mut k = mint(4);
    put(&store, &k, 4);
    let _ = plain(&mut k);
    let rev = |who: &PrincipalId, id: &ApiKeyId, at| {
        run(store.revoke_api_key(
            ApiKeyRevocation::new(who.clone(), ApiKeyId::from_bytes(*id.as_bytes()), at)
                .into_recorded(),
        ))
    };
    let other = PrincipalId::new(vec![2]).unwrap();
    let existing = ApiKeyId::from_bytes([4; 16]);
    let unknown = ApiKeyId::from_bytes([77; 16]);
    let mut codes = Vec::new();
    // 各呼びで要求した ID をそのまま事象に渡し、事象の key_id が要求の ID と一致することを確かめる。
    for (who, req, at) in [
        (&owner, &unknown, 1),
        (&other, &existing, 2),
        (&owner, &existing, 3),
        (&owner, &existing, 4),
    ] {
        if let Err(e) = rev(who, req, at) {
            let ev = revoke_failure_event(e, req, 9);
            let (d, ok) = detail(&ev);
            assert!(!ok);
            assert_eq!(d.operation(), "revoke");
            assert_eq!(d.key_id(), Some(req.as_bytes()));
            codes.push(d.reason_code());
        }
    }
    assert_eq!(codes, vec![Some("not_applicable"); 3]);
    let ev = revoke_failure_event(StoreError::Unknown, &existing, 9);
    assert_eq!(detail(&ev).0.reason_code(), Some("store_failure"));
}

#[test]
fn amth22_issue_and_revoke_success_are_recorded_in_contract() {
    // HOST-11: 成功は契約の中の記録。件数は操作の数と一致し、拒否は記録を残さない。
    let store = MemoryApiKeyStore::new();
    let k = mint(5);
    put(&store, &k, 5);
    assert_eq!(store.change_kinds(), vec![ChangeKind::Issuance]);
    let dup = NewApiKey::new(
        &k,
        ApiKeyId::from_bytes([5; 16]),
        granted(
            PrincipalId::new(vec![1]).unwrap(),
            ApiKeyScope::new(["read".to_owned()]).unwrap(),
        ),
        ApiKeyName::new("ci").unwrap(),
        expiry(0, EXP),
    );
    assert!(run(store.issue_api_key(dup.into_recorded())).is_err());
    assert_eq!(store.change_kinds().len(), 1);
    let owner = PrincipalId::new(vec![1]).unwrap();
    let rv = |at| ApiKeyRevocation::new(owner.clone(), ApiKeyId::from_bytes([5; 16]), at);
    run(store.revoke_api_key(rv(3).into_recorded())).unwrap();
    assert!(run(store.revoke_api_key(rv(4).into_recorded())).is_err());
    assert_eq!(
        store.change_kinds(),
        vec![ChangeKind::Issuance, ChangeKind::Revocation]
    );
}

#[test]
fn thrt25_host12_sink_failure_does_not_change_outward_result() {
    let store = MemoryApiKeyStore::new();
    let mut k = mint(6);
    put(&store, &k, 6);
    let good = plain(&mut k);
    for fail in [SinkError::Retryable, SinkError::Unknown, SinkError::Timeout] {
        let sink = FakeAuthEventSink::always(Injected::Fail(fail));
        let (ok, rec) = verify_recorded(&store, &sink, &good, 5);
        assert!(ok);
        assert_eq!(rec, Err(fail));
        let (ok, rec) = verify_recorded(&store, &sink, "bad", 5);
        assert!(!ok);
        assert_eq!(rec, Err(fail));
    }
}

#[test]
fn secr23_aaud42_detail_debug_hides_values() {
    let store = MemoryApiKeyStore::new();
    let mut k = mint(7);
    put(&store, &k, 0x5a);
    let raw = plain(&mut k);
    let res = run(super::verify::verify_api_key(
        &store,
        &raw,
        &prefix(),
        &super::format_tests::Recording::new(),
        5,
    ));
    let res = res.unwrap();
    let ev = verify_event(Ok(res.id()), 5);
    let out = format!("{ev:?}{ev:#?}");
    assert_eq!(out, "ApiKeyAcceptedApiKeyAccepted");
    let d = detail(&ev).0;
    assert_eq!(
        format!("{d:?}{d:#?}"),
        "ApiKeyEventDetail(..)ApiKeyEventDetail(..)"
    );
}
