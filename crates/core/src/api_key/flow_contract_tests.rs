//! 発行・照合・失効の流れの契約テスト（TASK-768 6/6）。本物の入口を通しで流し、口の実装を差し替えて同じ検査を流せる形にする。
//! 根拠: AMTH-22・AMTH-23・AMTH-24・HOST-15・SESS-29・THRT-25・SECR-23・AUDB-6・DPOL-31。
//!
//! 入口は試験専用の `FlowUnderTest` で抽象化し、参照の実装は本物の関数を呼ぶだけにする。違反は種別だけを返す（SECR-23）。
//! 変異は試験の中だけに置き、feature・環境変数では有効にしない（DPOL-31）。時刻・窓は試験の仮の値で要件の値ではない（窓 W は TASK-236・TASK-237 待ち）。
//! 限界: プロセス内のモックだけ。別プロセス・PostgreSQL・応答時間の差は対象外で、AUDB-26 は主張しない。
//! 〔モック〕の合格で AMTH-22〜24 を満たしたとも確定ともしない（ACPT-7・CG-2）。

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::audit::{ApiKeyEventDetail, ApiKeyReason};
use super::expiry::{ApiKeyLifetimePolicy, RequestedExpiry};
use super::expiry_tests::expiry;
use super::flow::{
    AdminRevokeRequest, ApiKeyOperationRejected, FlowDeps, IssueRequest, RevokeRequest, authorize,
    identifiers, issue_api_key_with_session, revoke_api_key_with_session,
    revoke_others_api_key_with_session,
};
use super::format_tests::Recording;
use super::memory_store::{Flaw, MemoryApiKeyStore};
use super::plaintext_scan::{MIN_NEEDLE, contains, hex, needles, std_b64};
use super::principal::ApiKeyPrincipal;
use super::reject::ApiKeyRejected;
use super::scope_tests::{granted, verify_allowing};
use super::session_gate_tests::{FakeSessions, presented, principal};
use super::store::*;
use super::store_contract_tests::run;
use super::verify_tests::{EXP, mint, plain, prefix};
use super::{ApiKeyPrefix, IssuedApiKey};
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use crate::db_contract::ChangeKind;
use crate::dpop::base64url;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected as HostInjected};
use crate::host_authorizer::{AdminAction, Decision, HostAuthorizer};
use crate::ports::Rng;
use crate::ports::RngError;
use crate::ports::fixed::FixedRng;
use fandhe_auth_secret::SecretString;

const NOW: i64 = 5_000;
const W: i64 = 1_000;

/// 契約のケース ID。流した ID の列とこの表が一致しなければ失敗（0 件を合格と読まない。AUDB-6）。
const CASES: [&str; 10] = [
    "AMTH-24/issue-refused-no-side-effects",
    "AMTH-24/admin-revoke-refused-key-still-works",
    "AMTH-24/own-revoke-does-not-ask-host",
    "AMTH-24/admin-revoke-allowed",
    "AMTH-24/issue-allowed",
    "AMTH-23/verify-yields-api-key-principal",
    "AMTH-23/verify-touches-no-session",
    "AMTH-22/records-match-operations",
    "AMTH-22/failure-reasons-present",
    "AMTH-22/no-secret-in-outputs",
];

/// 契約の違反。種別だけを持つ（SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    RefusedButSucceeded,
    SideEffectOnRefusal,
    EventCountMismatch,
    OutwardNotUniform,
    HostAskedForOwnRevoke,
    OwnRevokeFailed,
    OtherOwnerRevoked,
    RefusedRevokeTookEffect,
    RevokedStillAccepted,
    AllowedButRefused,
    HostRequestMismatch,
    PrincipalMismatch,
    SessionTouched,
    CountMismatch,
    ReasonMismatch,
    SecretLeaked,
    ScanBlind,
    CaseMismatch,
}

fn ensure(ok: bool, v: Violation) -> Result<(), Violation> {
    if ok { Ok(()) } else { Err(v) }
}

/// 乱数の呼び出しを数える。
struct CountRng(FixedRng, AtomicUsize);

impl Rng for CountRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.fill(buf)
    }
}

/// 何も記録しない sink（変異用）。
struct NullSink;

impl AuthEventSink for NullSink {
    async fn record(&self, _: AuthEvent) -> Result<(), SinkError> {
        Ok(())
    }
}

/// 1 ケース分の口の組。
struct Env {
    keys: MemoryApiKeyStore,
    sessions: FakeSessions,
    sink: FakeAuthEventSink,
    host: FakeHostAuthorizer,
    rng: CountRng,
    sha: Recording,
    prefix: ApiKeyPrefix,
}

impl Env {
    fn new(flaw: Flaw, sessions: FakeSessions, host: FakeHostAuthorizer) -> Self {
        Self {
            keys: MemoryApiKeyStore::with_flaw(flaw),
            sessions,
            sink: FakeAuthEventSink::always(Injected::Accept),
            host,
            rng: CountRng(FixedRng::new(11), AtomicUsize::new(0)),
            sha: Recording::new(),
            prefix: prefix(),
        }
    }

    fn rng_calls(&self) -> usize {
        self.rng.1.load(Ordering::SeqCst)
    }

    /// 持ち主 `who` のキーを直接置く（発行の流れを通さない）。平文を返す。
    fn put_owned(&self, who: u8, id: u8, seed: u64) -> String {
        let mut k = mint(seed);
        let new = NewApiKey::new(
            &k,
            ApiKeyId::from_bytes([id; 16]),
            granted(
                principal(who),
                ApiKeyScope::new(["read".to_owned()]).unwrap(),
            ),
            ApiKeyName::new("ci").unwrap(),
            expiry(0, EXP),
        );
        run(self.keys.issue_api_key(new.into_recorded())).unwrap();
        plain(&mut k)
    }

    fn verify(&self, raw: &str) -> Result<ApiKeyPrincipal, ApiKeyRejected> {
        // 照合の問いは専用の許可の fake に送り、`host` の呼び出しの記録と混ぜない。
        verify_allowing(&self.keys, &self.sink, raw, &self.sha, NOW).0
    }

    fn accepts(&self, raw: &str) -> bool {
        self.verify(raw).is_ok()
    }

    fn count_kind(&self, k: ChangeKind) -> usize {
        self.keys.change_kinds().iter().filter(|x| **x == k).count()
    }

    fn rejected_events(&self) -> Vec<ApiKeyEventDetail> {
        self.sink
            .received()
            .into_iter()
            .filter_map(|e| match e {
                AuthEvent::ApiKeyRejected { detail } => Some(detail),
                _ => None,
            })
            .collect()
    }
}

type IssueOut = Result<(ApiKeyId, IssuedApiKey), ApiKeyOperationRejected>;
type RevokeOut = Result<(), ApiKeyOperationRejected>;

fn real_issue<H: HostAuthorizer, K: AuthEventSink>(
    e: &Env,
    host: &H,
    sink: &K,
    w: Option<Duration>,
) -> IssueOut {
    let deps = FlowDeps {
        keys: &e.keys,
        sessions: &e.sessions,
        sink,
        host,
        rng: &e.rng,
        sha: &e.sha,
    };
    let p = presented();
    let req = IssueRequest {
        presented: &p,
        prefix: &e.prefix,
        name: ApiKeyName::new("ci").unwrap(),
        scope: ApiKeyScope::new(["read".to_owned()]).unwrap(),
        expiry: RequestedExpiry::AtMs(EXP),
        lifetime: ApiKeyLifetimePolicy::default(),
        now_ms: NOW,
        window: w,
    };
    run(issue_api_key_with_session(&deps, req)).0
}

fn real_revoke_own<H: HostAuthorizer, K: AuthEventSink>(
    e: &Env,
    host: &H,
    sink: &K,
    key: u8,
    w: Option<Duration>,
) -> RevokeOut {
    let deps = FlowDeps {
        keys: &e.keys,
        sessions: &e.sessions,
        sink,
        host,
        rng: &e.rng,
        sha: &e.sha,
    };
    let p = presented();
    let req = RevokeRequest {
        presented: &p,
        key_id: ApiKeyId::from_bytes([key; 16]),
        now_ms: NOW,
        window: w,
    };
    run(revoke_api_key_with_session(&deps, req)).0
}

fn real_revoke_others<H: HostAuthorizer, K: AuthEventSink>(
    e: &Env,
    host: &H,
    sink: &K,
    (owner, key): (u8, u8),
    w: Option<Duration>,
) -> RevokeOut {
    let deps = FlowDeps {
        keys: &e.keys,
        sessions: &e.sessions,
        sink,
        host,
        rng: &e.rng,
        sha: &e.sha,
    };
    let p = presented();
    let req = AdminRevokeRequest {
        presented: &p,
        owner: principal(owner),
        key_id: ApiKeyId::from_bytes([key; 16]),
        now_ms: NOW,
        window: w,
    };
    run(revoke_others_api_key_with_session(&deps, req)).0
}

/// 流れの入口。実装を差し替えて同じ検査を流す（試験専用。本番に切り替えを置かない。DPOL-31）。
trait FlowUnderTest {
    fn issue(&self, e: &Env, w: Option<Duration>) -> IssueOut;
    fn revoke_own(&self, e: &Env, key: u8, w: Option<Duration>) -> RevokeOut;
    /// `(持ち主, キー)`。
    fn revoke_others(&self, e: &Env, target: (u8, u8), w: Option<Duration>) -> RevokeOut;
}

/// 参照の実装。本物の関数を呼ぶだけ。
struct Reference;

impl FlowUnderTest for Reference {
    fn issue(&self, e: &Env, w: Option<Duration>) -> IssueOut {
        real_issue(e, &e.host, &e.sink, w)
    }
    fn revoke_own(&self, e: &Env, key: u8, w: Option<Duration>) -> RevokeOut {
        real_revoke_own(e, &e.host, &e.sink, key, w)
    }
    fn revoke_others(&self, e: &Env, target: (u8, u8), w: Option<Duration>) -> RevokeOut {
        real_revoke_others(e, &e.host, &e.sink, target, w)
    }
}

fn window() -> Option<Duration> {
    Some(Duration::from_millis(W.unsigned_abs()))
}

fn allow() -> FakeHostAuthorizer {
    FakeHostAuthorizer::always(HostInjected::Respond(Decision::Allow))
}

/// 拒否になる入力（セッションなし・窓の外・窓の端・認可の Deny と誤り）。
fn refusal_inputs() -> Vec<(FakeSessions, FakeHostAuthorizer)> {
    let none = FakeSessions {
        auth: Ok(None),
        ..FakeSessions::ok(1, NOW)
    };
    let mut v = vec![
        (none, allow()),
        (FakeSessions::ok(1, NOW - W - 1), allow()),
        (FakeSessions::ok(1, NOW - W), allow()),
    ];
    for inj in ALL_FAILURES {
        v.push((FakeSessions::ok(1, NOW), FakeHostAuthorizer::always(inj)));
    }
    v
}

fn outward_of(e: &ApiKeyOperationRejected) -> (String, String) {
    (e.to_string(), format!("{e:?}"))
}

fn case_issue_refused<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<(), Violation> {
    let mut outward = BTreeSet::new();
    for (s, h) in refusal_inputs() {
        let e = Env::new(flaw, s, h);
        let Err(err) = f.issue(&e, window()) else {
            return Err(Violation::RefusedButSucceeded);
        };
        outward.insert(outward_of(&err));
        let clean = e.rng_calls() == 0
            && e.sha.calls() == 0
            && e.keys.change_kinds().is_empty()
            && run(e.keys.list_api_keys(&principal(1))).is_ok_and(|l| l.is_empty());
        ensure(clean, Violation::SideEffectOnRefusal)?;
        let ev = e.rejected_events();
        ensure(
            e.sink.received().len() == 1 && ev.len() == 1 && ev[0].operation() == "issue",
            Violation::EventCountMismatch,
        )?;
    }
    ensure(outward.len() == 1, Violation::OutwardNotUniform)
}

fn case_admin_revoke_refused<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<(), Violation> {
    let mut outward = BTreeSet::new();
    for (s, h) in refusal_inputs() {
        let e = Env::new(flaw, s, h);
        let raw = e.put_owned(2, 2, 3);
        let Err(err) = f.revoke_others(&e, (2, 2), window()) else {
            return Err(Violation::RefusedButSucceeded);
        };
        outward.insert(outward_of(&err));
        ensure(
            e.count_kind(ChangeKind::Revocation) == 0,
            Violation::SideEffectOnRefusal,
        )?;
        let ev = e.rejected_events();
        ensure(
            e.sink.received().len() == 1 && ev.len() == 1 && ev[0].operation() == "revoke",
            Violation::EventCountMismatch,
        )?;
        ensure(e.accepts(&raw), Violation::RefusedRevokeTookEffect)?;
    }
    ensure(outward.len() == 1, Violation::OutwardNotUniform)
}

fn case_own_revoke<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<(), Violation> {
    // 自分のキー: 認可の結果によらず、認可を呼ばずに成立する（AMTH-24 の例外）。
    let injections = std::iter::once(HostInjected::Respond(Decision::Allow)).chain(ALL_FAILURES);
    for inj in injections {
        let e = Env::new(
            flaw,
            FakeSessions::ok(1, NOW),
            FakeHostAuthorizer::always(inj),
        );
        let raw = e.put_owned(1, 1, 4);
        ensure(
            f.revoke_own(&e, 1, window()).is_ok(),
            Violation::OwnRevokeFailed,
        )?;
        ensure(e.host.calls() == 0, Violation::HostAskedForOwnRevoke)?;
        ensure(!e.accepts(&raw), Violation::RevokedStillAccepted)?;
    }
    // セッションなし・窓の外では拒否され、キーは生きている。
    for (s, h) in refusal_inputs().into_iter().take(3) {
        let e = Env::new(flaw, s, h);
        let raw = e.put_owned(1, 1, 4);
        ensure(
            f.revoke_own(&e, 1, window()).is_err(),
            Violation::RefusedButSucceeded,
        )?;
        ensure(e.host.calls() == 0, Violation::HostAskedForOwnRevoke)?;
        ensure(e.accepts(&raw), Violation::RefusedRevokeTookEffect)?;
    }
    // SESS-29: 他の本人のキーは自分の失効の道では消せない。
    let e = Env::new(flaw, FakeSessions::ok(1, NOW), allow());
    let raw = e.put_owned(2, 2, 5);
    ensure(
        f.revoke_own(&e, 2, window()).is_err(),
        Violation::OtherOwnerRevoked,
    )?;
    ensure(e.accepts(&raw), Violation::OtherOwnerRevoked)
}

fn expected_request(
    actor: u8,
    action: AdminAction,
    resource: u8,
) -> Result<(String, AdminAction, String), Violation> {
    let (a, r) = identifiers(&principal(actor), &principal(resource))
        .map_err(|_| Violation::HostRequestMismatch)?;
    Ok((a.as_str().to_owned(), action, r.as_str().to_owned()))
}

fn requests_of(e: &Env) -> Vec<(String, AdminAction, String)> {
    e.host
        .requests()
        .into_iter()
        .map(|(a, act, r)| (a.as_str().to_owned(), act, r.as_str().to_owned()))
        .collect()
}

fn case_admin_revoke_allowed<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<(), Violation> {
    let e = Env::new(flaw, FakeSessions::ok(1, NOW), allow());
    let raw = e.put_owned(2, 2, 6);
    ensure(
        f.revoke_others(&e, (2, 2), window()).is_ok(),
        Violation::AllowedButRefused,
    )?;
    ensure(!e.accepts(&raw), Violation::RevokedStillAccepted)?;
    ensure(
        requests_of(&e) == vec![expected_request(1, AdminAction::RevokeApiKey, 2)?],
        Violation::HostRequestMismatch,
    )
}

fn case_issue_allowed<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<(), Violation> {
    for elapsed in [0, W - 1] {
        let e = Env::new(flaw, FakeSessions::ok(1, NOW - elapsed), allow());
        let Ok((_, mut k)) = f.issue(&e, window()) else {
            return Err(Violation::AllowedButRefused);
        };
        ensure(e.accepts(&plain(&mut k)), Violation::AllowedButRefused)?;
        let (actor, _, _) = expected_request(1, AdminAction::IssueApiKey, 1)?;
        let scope = (actor, AdminAction::DelegateApiKeyScope, "read".to_owned());
        ensure(
            requests_of(&e) == vec![expected_request(1, AdminAction::IssueApiKey, 1)?, scope],
            Violation::HostRequestMismatch,
        )?;
        ensure(
            e.count_kind(ChangeKind::Issuance) == 1,
            Violation::CountMismatch,
        )?;
    }
    Ok(())
}

fn case_verify_principal<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<(), Violation> {
    let e = Env::new(flaw, FakeSessions::ok(1, NOW), allow());
    let Ok((id, mut k)) = f.issue(&e, window()) else {
        return Err(Violation::AllowedButRefused);
    };
    let p = e
        .verify(&plain(&mut k))
        .map_err(|_| Violation::AllowedButRefused)?;
    ensure(
        p.is_owned_by(&principal(1))
            && !p.is_owned_by(&principal(2))
            && p.key_id().as_bytes() == id.as_bytes(),
        Violation::PrincipalMismatch,
    )
}

fn case_verify_no_session<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<(), Violation> {
    let e = Env::new(flaw, FakeSessions::ok(1, NOW), allow());
    let Ok((_, mut k)) = f.issue(&e, window()) else {
        return Err(Violation::AllowedButRefused);
    };
    let raw = plain(&mut k);
    let before = (
        e.sessions.used.load(Ordering::SeqCst),
        e.sessions.unused.load(Ordering::SeqCst),
    );
    let _ = e.verify(&raw);
    let _ = e.verify("tstkey_not-a-key");
    let after = (
        e.sessions.used.load(Ordering::SeqCst),
        e.sessions.unused.load(Ordering::SeqCst),
    );
    ensure(before == after, Violation::SessionTouched)
}

/// 通しの流れの結果。AMTH-22 の 3 ケースが共有する。
struct Scenario {
    env: Env,
    /// 発行した平文とハッシュ。
    minted: Vec<(String, [u8; 32])>,
    /// 外向きの拒否の `Debug`・`Display`。
    outward: Vec<String>,
}

fn run_scenario<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<Scenario, Violation> {
    let host = FakeHostAuthorizer::scripted([
        HostInjected::Respond(Decision::Allow), // 発行
        HostInjected::Respond(Decision::Allow), // 発行の scope
        HostInjected::Respond(Decision::Deny),  // 発行（拒否）
        HostInjected::Respond(Decision::Allow), // 未知のキー (1, 99) に対する revoke_others
    ]);
    let e = Env::new(flaw, FakeSessions::ok(1, NOW), host);
    let mut minted = Vec::new();
    let mut outward = Vec::new();
    let mut failures = 0usize;
    let mut verifies = 0usize;
    let mut note = |r: Result<(), ApiKeyOperationRejected>, outward: &mut Vec<String>| {
        if let Err(err) = r {
            let (d, g) = outward_of(&err);
            outward.push(d);
            outward.push(g);
            failures += 1;
        }
    };

    let (_, mut k) = f
        .issue(&e, window())
        .map_err(|_| Violation::AllowedButRefused)?;
    let raw = plain(&mut k);
    minted.push((raw.clone(), *k.hash().as_bytes()));
    note(f.issue(&e, window()).map(drop), &mut outward);
    let _ = e.verify(&raw);
    let _ = e.verify(&format!("{raw}x"));
    verifies += 2;
    note(f.revoke_others(&e, (1, 99), window()), &mut outward);
    note(f.revoke_own(&e, 98, window()), &mut outward);
    // 発行したキーの ID は流れが作る。成功した失効の対象は直接置いたキー。
    let raw2 = e.put_owned(1, 5, 9);
    minted.push((raw2.clone(), *mint(9).hash().as_bytes()));
    note(f.revoke_own(&e, 5, window()), &mut outward);
    note(f.revoke_own(&e, 5, window()), &mut outward);
    let _ = e.verify(&raw2);
    verifies += 1;

    // AMTH-22: 操作の数と記録の数が一致する。
    let ev = e.sink.received();
    let accepted = ev
        .iter()
        .filter(|x| matches!(x, AuthEvent::ApiKeyAccepted { .. }))
        .count();
    let rejected = e.rejected_events();
    let verify_rejected = rejected
        .iter()
        .filter(|d| d.operation() == "verify")
        .count();
    let op_rejected = rejected.len() - verify_rejected;
    ensure(
        accepted + verify_rejected == verifies
            && op_rejected == failures
            && ev.len() == verifies + failures,
        Violation::EventCountMismatch,
    )?;
    // 成功した発行 1 件（流れ）と、成功した失効 1 件。直接置いたキーの発行は記録に数えない前提で、記録の種別を数える。
    ensure(
        e.count_kind(ChangeKind::Revocation) == 1,
        Violation::CountMismatch,
    )?;
    Ok(Scenario {
        env: e,
        minted,
        outward,
    })
}

fn case_failure_reasons(s: &Scenario) -> Result<(), Violation> {
    let known: BTreeSet<&str> = ApiKeyReason::ALL.iter().map(|r| r.as_str()).collect();
    let shaped = |c: &str| {
        c.chars().next().is_some_and(|x| x.is_ascii_lowercase())
            && c.chars()
                .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '_')
    };
    for ev in s.env.sink.received() {
        match ev {
            AuthEvent::ApiKeyRejected { detail } => {
                let ok = detail
                    .reason_code()
                    .is_some_and(|c| known.contains(c) && shaped(c));
                ensure(ok, Violation::ReasonMismatch)?;
            }
            AuthEvent::ApiKeyAccepted { detail } => {
                ensure(detail.reason_code().is_none(), Violation::ReasonMismatch)?;
            }
            _ => return Err(Violation::ReasonMismatch),
        }
    }
    Ok(())
}

type NeedleSets = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// 針（バイト列）。平文の 7 形と、ハッシュの生・16 進・base64・base64url。
fn needle_set(raw: &str, hash: &[u8; 32]) -> Result<NeedleSets, Violation> {
    // AUDB-6・SECR-23: 針の生成に失敗したら、平文 1 形へ縮退せず fail-closed にする。
    let plain_needles: Vec<Vec<u8>> = needles(&SecretString::new(raw))
        .map_err(|_| Violation::ScanBlind)?
        .iter()
        .map(|x| x.text.expose().as_bytes().to_vec())
        .collect();
    let hash_needles = vec![
        hash.to_vec(),
        hex(hash).into_bytes(),
        std_b64(hash).into_bytes(),
        base64url::encode(hash).into_bytes(),
    ];
    let all_long = plain_needles
        .iter()
        .chain(&hash_needles)
        .all(|n| n.len() >= MIN_NEEDLE);
    ensure(all_long, Violation::ScanBlind)?;
    Ok((plain_needles, hash_needles))
}

fn leaks(surface: &[Vec<u8>], needles: &[Vec<u8>]) -> bool {
    needles
        .iter()
        .any(|n| surface.iter().any(|h| contains(h, n)))
}

fn case_no_secret(s: &Scenario) -> Result<(), Violation> {
    // 保存先には平文を置かない（ハッシュは保存してよい）。他の面にはハッシュも出さない。
    let mut sink_surface: Vec<Vec<u8>> = Vec::new();
    for ev in s.env.sink.received() {
        sink_surface.push(format!("{ev:?}").into_bytes());
        sink_surface.push(format!("{ev:#?}").into_bytes());
        if let AuthEvent::ApiKeyRejected { detail } | AuthEvent::ApiKeyAccepted { detail } = &ev {
            sink_surface.extend(detail.field_bytes());
        }
    }
    sink_surface.extend(s.outward.iter().map(|t| t.clone().into_bytes()));
    let at_rest = s.env.keys.dump_rows();
    ensure(
        !sink_surface.is_empty() && !at_rest.is_empty() && !s.minted.is_empty(),
        Violation::ScanBlind,
    )?;
    let mut first_plain: Option<Vec<Vec<u8>>> = None;
    for (raw, hash) in &s.minted {
        let (p, h) = needle_set(raw, hash)?;
        let all: Vec<Vec<u8>> = p.iter().chain(&h).cloned().collect();
        ensure(!leaks(&sink_surface, &all), Violation::SecretLeaked)?;
        ensure(!leaks(&at_rest, &p), Violation::SecretLeaked)?;
        first_plain.get_or_insert(p);
    }
    // 陽性対照: 針を 1 件混ぜると検知される。
    let p = first_plain.ok_or(Violation::ScanBlind)?;
    let mut spiked = sink_surface;
    spiked.push(p[0].clone());
    ensure(leaks(&spiked, &p), Violation::ScanBlind)
}

/// 全ケースを流す。流した ID の列を返す。
fn run_contract<F: FlowUnderTest>(f: &F, flaw: Flaw) -> Result<Vec<&'static str>, Violation> {
    let mut ran = Vec::new();
    macro_rules! step {
        ($id:expr, $e:expr) => {{
            $e?;
            ran.push($id);
        }};
    }
    step!(CASES[0], case_issue_refused(f, flaw));
    step!(CASES[1], case_admin_revoke_refused(f, flaw));
    step!(CASES[2], case_own_revoke(f, flaw));
    step!(CASES[3], case_admin_revoke_allowed(f, flaw));
    step!(CASES[4], case_issue_allowed(f, flaw));
    step!(CASES[5], case_verify_principal(f, flaw));
    step!(CASES[6], case_verify_no_session(f, flaw));
    let s = run_scenario(f, flaw)?;
    ran.push(CASES[7]);
    step!(CASES[8], case_failure_reasons(&s));
    step!(CASES[9], case_no_secret(&s));
    ensure(ran == CASES, Violation::CaseMismatch)?;
    Ok(ran)
}

#[test]
fn audb6_reference_passes_every_case_in_order() {
    assert_eq!(run_contract(&Reference, Flaw::None), Ok(CASES.to_vec()));
}

/// 入口の変異（試験の中だけ。DPOL-31）。
#[derive(Clone, Copy)]
enum Mutation {
    /// 認可の結果を無視して常に Allow にする。
    IgnoreAuthz,
    /// 窓を広げる。
    WidenWindow,
    /// 失敗の事象を二重に記録する。
    DoubleRecord,
    /// 失敗の事象を記録しない。
    DropRecord,
    /// 自分のキーの失効で認可を問う。
    OwnRevokeAsksHost,
}

struct Mutant(Mutation);

fn wide() -> Option<Duration> {
    Some(Duration::from_millis(W.unsigned_abs() * 10))
}

fn extra_event(e: &Env) {
    let _ = run(e.sink.record(AuthEvent::ApiKeyRejected {
        detail: ApiKeyEventDetail::sample(),
    }));
}

impl FlowUnderTest for Mutant {
    fn issue(&self, e: &Env, w: Option<Duration>) -> IssueOut {
        match self.0 {
            Mutation::IgnoreAuthz => real_issue(e, &allow(), &e.sink, w),
            Mutation::WidenWindow => real_issue(e, &e.host, &e.sink, wide()),
            Mutation::DoubleRecord => {
                let r = real_issue(e, &e.host, &e.sink, w);
                if r.is_err() {
                    extra_event(e);
                }
                r
            }
            Mutation::DropRecord => real_issue(e, &e.host, &NullSink, w),
            Mutation::OwnRevokeAsksHost => real_issue(e, &e.host, &e.sink, w),
        }
    }
    fn revoke_own(&self, e: &Env, key: u8, w: Option<Duration>) -> RevokeOut {
        match self.0 {
            Mutation::WidenWindow => real_revoke_own(e, &e.host, &e.sink, key, wide()),
            Mutation::DoubleRecord => {
                let r = real_revoke_own(e, &e.host, &e.sink, key, w);
                if r.is_err() {
                    extra_event(e);
                }
                r
            }
            Mutation::DropRecord => real_revoke_own(e, &e.host, &NullSink, key, w),
            Mutation::OwnRevokeAsksHost => {
                if let Ok((a, r)) = identifiers(&principal(1), &principal(1)) {
                    let _ = run(authorize(&e.host, &a, AdminAction::RevokeApiKey, &r));
                }
                real_revoke_own(e, &e.host, &e.sink, key, w)
            }
            Mutation::IgnoreAuthz => real_revoke_own(e, &e.host, &e.sink, key, w),
        }
    }
    fn revoke_others(&self, e: &Env, target: (u8, u8), w: Option<Duration>) -> RevokeOut {
        match self.0 {
            Mutation::IgnoreAuthz => real_revoke_others(e, &allow(), &e.sink, target, w),
            Mutation::WidenWindow => real_revoke_others(e, &e.host, &e.sink, target, wide()),
            Mutation::DoubleRecord => {
                let r = real_revoke_others(e, &e.host, &e.sink, target, w);
                if r.is_err() {
                    extra_event(e);
                }
                r
            }
            Mutation::DropRecord => real_revoke_others(e, &e.host, &NullSink, target, w),
            Mutation::OwnRevokeAsksHost => real_revoke_others(e, &e.host, &e.sink, target, w),
        }
    }
}

#[test]
fn audb6_authz_ignored_is_detected() {
    assert_eq!(
        run_contract(&Mutant(Mutation::IgnoreAuthz), Flaw::None),
        Err(Violation::RefusedButSucceeded)
    );
}

#[test]
fn audb6_widened_window_is_detected() {
    assert_eq!(
        run_contract(&Mutant(Mutation::WidenWindow), Flaw::None),
        Err(Violation::RefusedButSucceeded)
    );
}

#[test]
fn audb6_double_recorded_failure_is_detected() {
    assert_eq!(
        run_contract(&Mutant(Mutation::DoubleRecord), Flaw::None),
        Err(Violation::EventCountMismatch)
    );
}

#[test]
fn audb6_unrecorded_failure_is_detected() {
    assert_eq!(
        run_contract(&Mutant(Mutation::DropRecord), Flaw::None),
        Err(Violation::EventCountMismatch)
    );
}

#[test]
fn audb6_own_revoke_asking_host_is_detected() {
    assert_eq!(
        run_contract(&Mutant(Mutation::OwnRevokeAsksHost), Flaw::None),
        Err(Violation::HostAskedForOwnRevoke)
    );
}

#[test]
fn audb6_store_flaws_are_detected() {
    // `Flaw::RevokeIgnored` は対象外。照合が `is_revoked` を独立に確かめるため（多層）、この層では検知できない。
    // 保存の契約（`store_contract_tests`）が検知する。期待は緩めない（AUDB-6）。
    assert_eq!(
        run_contract(&Reference, Flaw::RevokeAnyOwner),
        Err(Violation::OtherOwnerRevoked)
    );
    assert_eq!(
        run_contract(&Reference, Flaw::RecordOnReject),
        Err(Violation::CountMismatch)
    );
}

#[test]
fn audb6_secret_scan_detects_a_spiked_surface() {
    let mut k = mint(21);
    let raw = plain(&mut k);
    let (p, h) = needle_set(&raw, k.hash().as_bytes()).unwrap();
    let all: Vec<Vec<u8>> = p.into_iter().chain(h).collect();
    assert!(leaks(&[raw.clone().into_bytes()], &all));
    assert!(!leaks(&[b"unrelated surface".to_vec()], &all));
}
