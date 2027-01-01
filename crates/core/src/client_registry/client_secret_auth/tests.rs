//! `client_secret_basic` の認証の規則の試験。照合の口は代わりの実装〔モック〕で、argon2 の確かめではない。

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use fandhe_auth_secret::SecretString;

use super::super::client_secret::{phc_fixture, uses_client_secret};
use super::{
    AuthenticatedClient, ClientAuthRejected, ClientSecretVerdict, ClientSecretVerifyPort,
    PresentedMethod, authenticate_client_secret_basic, authenticate_client_secret_post,
};
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::attempt_gate::single_use_contract::{
    ALL_SCENES, Attempt, MIN_JUDGED_ALL, REFUSING_SCENES, RecordingGate, Subject, check,
};
use crate::attempt_gate::{AttemptDecision, AttemptKind};
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationValue as V, StatelessExceptionLifetimeMax,
};
use crate::provider_profile::ProviderProfile;

/// secret を使う登録の `client_id`。並びの番号が、ハッシュと secret の番号になる。
pub(super) const BASIC: [&str; 3] = ["basic-a", "basic-b", "basic-c"];
/// secret を使う自社 RP の登録の `client_id` と、そのハッシュ・secret の番号。
pub(super) const FIRST_PARTY: &str = "first-party";
pub(super) const FIRST_PARTY_N: usize = BASIC.len();
/// secret では認証できない提示先（未登録・public・`private_key_jwt`）。
const NOT_SECRET: [&str; 3] = ["unknown", "public", "jwt"];

pub(super) fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

/// 実行時に組み立てる secret（`SECR-23`）。
pub(super) fn secret(i: usize) -> SecretString {
    SecretString::new(runtime_text("s", i))
}

/// 実行ごとに変わる文字列。同じ実行の中では、同じ引数に同じ値を返す。
pub(super) fn runtime_text(label: &str, i: usize) -> String {
    use std::hash::{BuildHasher, Hasher};
    static SEED: std::sync::OnceLock<std::collections::hash_map::RandomState> =
        std::sync::OnceLock::new();
    let mut h = SEED.get_or_init(Default::default).build_hasher();
    h.write_usize(i);
    format!("{label}{i}-{:016x}", h.finish())
}

pub(super) fn entry(id: &str, client_type: &str, extra: Vec<(&str, V)>) -> RegistrationEntry {
    entry_marked(false, id, client_type, extra)
}

pub(super) fn entry_marked(
    first_party: bool,
    id: &str,
    client_type: &str,
    extra: Vec<(&str, V)>,
) -> RegistrationEntry {
    let list = |v: &str| V::TextList(vec![v.to_owned()]);
    let mut items = vec![
        ("client_id", V::Text(id.to_owned())),
        ("client_name", V::Text("n".to_owned())),
        ("client_type", V::Text(client_type.to_owned())),
        ("redirect_uris", list("https://x.example/cb")),
        ("default_scopes", list("openid")),
        ("grantable_scopes", list("openid")),
        ("token_lifetime_secs", V::Integer(11)),
        ("declared_max_lifetime_secs", V::Integer(22)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(first_party)),
        ("stateless_verification_only", V::Flag(false)),
    ];
    items.extend(extra);
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

pub(super) fn method(name: &str) -> (&'static str, V) {
    ("token_endpoint_auth_method", V::Text(name.to_owned()))
}

pub(super) fn load(entries: Vec<RegistrationEntry>) -> LoadedRegistrations {
    load_registrations(
        entries,
        ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

/// secret を使う自社 RP の登録（読み込みは受理する。`OCL-29` の期待の外の構成）。
pub(super) fn first_party_basic() -> RegistrationEntry {
    let hash = V::Secret(SecretString::new(phc_fixture(FIRST_PARTY_N)));
    let extra = vec![method("client_secret_basic"), ("client_secret_hash", hash)];
    entry_marked(true, FIRST_PARTY, "confidential", extra)
}

pub(super) fn without_secret_clients() -> Vec<RegistrationEntry> {
    let jwk = V::TextList(vec!["jwk".to_owned()]);
    vec![
        entry("public", "public", vec![]),
        entry(
            "jwt",
            "confidential",
            vec![method("private_key_jwt"), ("verification_keys", jwk)],
        ),
    ]
}

/// secret を使わない 2 件と自社 RP の 1 件の後ろに、使う 3 件を置く。
pub(super) fn registrations() -> LoadedRegistrations {
    let mut entries = without_secret_clients();
    entries.push(first_party_basic());
    entries.extend(BASIC.iter().enumerate().map(|(i, id)| {
        let hash = V::Secret(SecretString::new(phc_fixture(i)));
        entry(
            id,
            "confidential",
            vec![method("client_secret_basic"), ("client_secret_hash", hash)],
        )
    }));
    load(entries)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answers {
    /// `i` 番のハッシュと `i` 番の secret の組だけを一致とする。
    Table,
    AlwaysMatch,
    AlwaysUnavailable,
}

pub(super) struct FakePort {
    answers: Answers,
    calls: AtomicUsize,
}

impl FakePort {
    pub(super) fn new(answers: Answers) -> Self {
        Self {
            answers,
            calls: AtomicUsize::new(0),
        }
    }

    pub(super) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ClientSecretVerifyPort for FakePort {
    fn verify_client_secret(
        &self,
        stored: &SecretString,
        presented: &SecretString,
    ) -> ClientSecretVerdict {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.answers {
            Answers::Table => {
                let pair = (0..=FIRST_PARTY_N).any(|i| {
                    stored.expose() == phc_fixture(i) && presented.expose() == secret(i).expose()
                });
                if pair {
                    ClientSecretVerdict::Match
                } else {
                    ClientSecretVerdict::Mismatch
                }
            }
            Answers::AlwaysMatch => ClientSecretVerdict::Match,
            Answers::AlwaysUnavailable => ClientSecretVerdict::Unavailable,
        }
    }
}

pub(super) fn allow() -> FakeAttemptGate {
    FakeAttemptGate::always(Injected::Respond(AttemptDecision::Allow))
}

/// 本番の関数の代わりに検査へ掛ける、誤った照合。
#[derive(Debug, Clone, Copy)]
enum Mutant {
    SkipPort,
    UnavailableAsMatch,
    KeepDummyAnswer,
    NoCallWithoutTarget,
}

/// 誤った照合。通したら `Some(client_id)`。
fn mutant(
    m: Mutant,
    port: &dyn ClientSecretVerifyPort,
    regs: &LoadedRegistrations,
    client_id: &str,
    presented: &SecretString,
) -> Option<String> {
    let eligible =
        |r: &super::super::ClientRegistration| !r.first_party_rp() && uses_client_secret(r);
    let usable = regs.get(client_id).filter(|r| eligible(r));
    let named = |r: &super::super::ClientRegistration| r.client_id().as_str().to_owned();
    if matches!(m, Mutant::SkipPort) {
        return usable.map(named);
    }
    if matches!(m, Mutant::NoCallWithoutTarget) && usable.is_none() {
        return None;
    }
    let stored = usable
        .or_else(|| regs.iter().find(|r| eligible(r)))?
        .client_secret_hash()?;
    let verdict = port.verify_client_secret(stored, presented);
    let accepted = match m {
        Mutant::UnavailableAsMatch => verdict != ClientSecretVerdict::Mismatch,
        _ => verdict == ClientSecretVerdict::Match,
    };
    let target = match m {
        Mutant::KeepDummyAnswer => regs.get(client_id),
        _ => usable,
    };
    target.filter(|_| accepted).map(named)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    Accepted,
    Refused,
    PortCalls,
}

/// 規則の期待を当てる。`m` が `None` なら本番の関数。
fn violations(m: Option<Mutant>, answers: Answers) -> BTreeSet<Why> {
    let regs = registrations();
    // (提示する client_id, secret の番号, 通るべきか)
    let mut cases = vec![
        (BASIC[0], 0, true),
        (BASIC[1], 1, true),
        (BASIC[0], 9, false),
        (BASIC[0], 1, false),
    ];
    // 代わりのハッシュの持ち主（先頭の basic）の正しい secret を提示する。
    cases.extend(NOT_SECRET.map(|id| (id, 0, false)));
    // 近い綴りは一致にしない。
    cases.extend(["BASIC-A", " basic-a", "basic-a ", "basic-", ""].map(|id| (id, 0, false)));
    let mut found = BTreeSet::new();
    for (id, n, ok) in cases {
        let port = FakePort::new(answers);
        let presented = secret(n);
        let got = match m {
            Some(m) => mutant(m, &port, &regs, id, &presented),
            None => run(authenticate_client_secret_basic(
                &allow(),
                &port,
                &regs,
                id,
                &presented,
            ))
            .ok()
            .map(|c| c.registration().client_id().as_str().to_owned()),
        };
        match got {
            Some(got) if !ok || got != id => found.insert(Why::Accepted),
            None if ok => found.insert(Why::Refused),
            _ => false,
        };
        if port.calls() != 1 {
            found.insert(Why::PortCalls);
        }
    }
    found
}

#[test]
fn ocl18_only_the_matching_secret_of_the_named_client_is_accepted() {
    assert_eq!(violations(None, Answers::Table), BTreeSet::new());
}

#[test]
fn ocl18_wrong_port_and_wrong_verification_are_detected() {
    use Why::{Accepted, PortCalls, Refused};
    let table: [(Option<Mutant>, Answers, &[Why]); 5] = [
        (None, Answers::AlwaysMatch, &[Accepted]),
        (
            Some(Mutant::SkipPort),
            Answers::Table,
            &[Accepted, PortCalls],
        ),
        (
            Some(Mutant::UnavailableAsMatch),
            Answers::AlwaysUnavailable,
            &[Accepted],
        ),
        (Some(Mutant::KeepDummyAnswer), Answers::Table, &[Accepted]),
        (
            Some(Mutant::NoCallWithoutTarget),
            Answers::Table,
            &[PortCalls],
        ),
    ];
    for (m, answers, want) in table {
        assert_eq!(
            violations(m, answers),
            want.iter().copied().collect(),
            "{m:?} {answers:?}"
        );
    }
    // 本番の関数は、計算できないときに正しい secret でも通さない。
    assert_eq!(
        violations(None, Answers::AlwaysUnavailable),
        BTreeSet::from([Refused])
    );
}

// 口が常に一致を返しても、secret を使わない提示先は通らない（代わりの答えを捨てる）。
#[test]
fn ocl18_always_matching_port_does_not_admit_non_secret_clients() {
    let regs = registrations();
    for id in NOT_SECRET {
        let port = FakePort::new(Answers::AlwaysMatch);
        let got = run(authenticate_client_secret_basic(
            &allow(),
            &port,
            &regs,
            id,
            &secret(0),
        ));
        assert_eq!(got.err(), Some(ClientAuthRejected), "{id}");
        assert_eq!(port.calls(), 1, "{id}");
    }
}

// 自社 RP は正しい secret を出しても、口が常に一致を返しても通らない。
#[test]
fn ocl29_first_party_rp_is_not_authenticated_by_secret() {
    for (regs, port_calls) in [(registrations(), 1), (load(vec![first_party_basic()]), 0)] {
        for answers in [Answers::Table, Answers::AlwaysMatch] {
            let gate = allow();
            let port = FakePort::new(answers);
            let got = run(authenticate_client_secret_basic(
                &gate,
                &port,
                &regs,
                FIRST_PARTY,
                &secret(FIRST_PARTY_N),
            ));
            assert_eq!(got.err(), Some(ClientAuthRejected), "{answers:?}");
            assert_eq!(port.calls(), port_calls, "{answers:?}");
            assert_eq!(
                gate.requests(),
                vec![(AttemptKind::ClientAuthentication, None)],
                "{answers:?}"
            );
        }
    }
}

#[test]
fn ocl18_without_any_secret_client_the_port_is_not_called() {
    let regs = load(without_secret_clients());
    for id in NOT_SECRET {
        let gate = allow();
        let port = FakePort::new(Answers::AlwaysMatch);
        let got = run(authenticate_client_secret_basic(
            &gate,
            &port,
            &regs,
            id,
            &secret(0),
        ));
        assert!(got.is_err(), "{id}");
        assert_eq!(port.calls(), 0, "{id}");
        assert_eq!(
            gate.requests(),
            vec![(AttemptKind::ClientAuthentication, None)],
            "{id}"
        );
    }
}

#[test]
fn host_26_asks_once_and_deny_stops_before_the_port() {
    let regs = registrations();
    for (answer, accepted, port_calls) in [
        (AttemptDecision::Allow, true, 1),
        (AttemptDecision::Deny, false, 0),
    ] {
        let gate = FakeAttemptGate::always(Injected::Respond(answer));
        let port = FakePort::new(Answers::Table);
        let got = run(authenticate_client_secret_basic(
            &gate,
            &port,
            &regs,
            BASIC[0],
            &secret(0),
        ));
        assert_eq!(got.is_ok(), accepted);
        assert_eq!(port.calls(), port_calls);
        assert_eq!(
            gate.requests(),
            vec![(AttemptKind::ClientAuthentication, None)]
        );
    }
}

#[test]
fn host_26_no_response_never_reaches_the_port() {
    let regs = registrations();
    let gate = FakeAttemptGate::always(Injected::NoResponse);
    let port = FakePort::new(Answers::AlwaysMatch);
    let presented = secret(0);
    {
        let mut f = pin!(authenticate_client_secret_basic(
            &gate, &port, &regs, BASIC[0], &presented
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..3 {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
    }
    assert_eq!(port.calls(), 0);
}

/// 照合への到達を記録する口。
struct ReachPort<'a> {
    gate: &'a RecordingGate,
    number: usize,
}

impl ClientSecretVerifyPort for ReachPort<'_> {
    fn verify_client_secret(
        &self,
        stored: &SecretString,
        presented: &SecretString,
    ) -> ClientSecretVerdict {
        self.gate.reached(self.number);
        FakePort::new(Answers::Table).verify_client_secret(stored, presented)
    }
}

/// `client_id` を固定しなければ、試行の値で `BASIC` を選ぶ。
pub(super) struct ClientSubject {
    pub(super) regs: LoadedRegistrations,
    pub(super) client_id: Option<&'static str>,
    pub(super) method: PresentedMethod,
}

impl Subject for ClientSubject {
    fn kind(&self) -> AttemptKind {
        AttemptKind::ClientAuthentication
    }

    fn principal_tag(&self, _: usize) -> Option<usize> {
        None
    }

    fn observes_reach(&self) -> bool {
        true
    }

    async fn verify(&self, gate: &RecordingGate, attempt: Attempt) -> bool {
        let port = ReachPort {
            gate,
            number: attempt.number,
        };
        let client_id = self.client_id.unwrap_or(BASIC[attempt.value]);
        let presented = secret(attempt.value);
        let regs = &self.regs;
        match self.method {
            PresentedMethod::Basic => {
                authenticate_client_secret_basic(gate, &port, regs, client_id, &presented).await
            }
            PresentedMethod::Post => {
                authenticate_client_secret_post(gate, &port, regs, client_id, &presented).await
            }
        }
        .is_ok()
    }
}

#[test]
fn host_26_verify_does_not_reuse_permission() {
    let make = || ClientSubject {
        regs: registrations(),
        client_id: None,
        method: PresentedMethod::Basic,
    };
    let report = check(make, &ALL_SCENES);
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    assert!(report.judged >= MIN_JUDGED_ALL);
}

#[test]
fn host_26_unregistered_client_still_asks_first() {
    let make = || ClientSubject {
        regs: registrations(),
        client_id: Some("unknown"),
        method: PresentedMethod::Basic,
    };
    let report = check(make, &REFUSING_SCENES);
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    assert!(report.judged >= 7);
}

#[test]
fn secr23_debug_shows_no_client_or_secret() {
    let regs = registrations();
    let port = FakePort::new(Answers::Table);
    let ok: AuthenticatedClient<'_> = run(authenticate_client_secret_basic(
        &allow(),
        &port,
        &regs,
        BASIC[0],
        &secret(0),
    ))
    .unwrap();
    assert_eq!(format!("{ok:?}"), "AuthenticatedClient(..)");
    assert_eq!(format!("{ClientAuthRejected:?}"), "ClientAuthRejected");
}
