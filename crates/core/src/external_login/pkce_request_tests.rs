//! 認可の要求への PKCE の付与の試験（TASK-730 3/8）。
//! 根拠: PLG-6（S256 のみ・PKCE の無い要求の拒否）・PLG-43（方式の自己申告で省かない・例外なし）・
//! HOST-2（乱数の失敗で始めない）・DPOL-47（SHA-256 は試験でも計算しない）・SECR-11。
//! 代替の `Rng`・`Sha256Port` は試験ファイルの中だけに置く（DPOL-28〜32）。
//! 合格は PLG-6 を満たした証拠ではない（CG-2・ACPT-7）。

use super::pkce::{
    ChallengeMethod, PkceRejectReason, check_authorization_pkce, code_challenge,
    generate_code_verifier, pkce_for_method,
};
use super::{
    BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding, ConnectionId, ConnectionLookup,
    FlowId, FlowPurpose, PluginId, RegisteredConnection, begin_external_login,
};
use crate::dpop::thumbprint::Sha256Port;
use crate::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry,
};
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 入力を記録し、決まった 32 バイトを返す代替の口。
struct Recording(Mutex<Vec<SecretString>>);

impl Sha256Port for Recording {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        // SECR-10: 入力は verifier そのもの（ASCII）なので、秘密値の型で保持する。
        self.0.lock().unwrap().push(SecretString::new(
            String::from_utf8_lossy(input).into_owned(),
        ));
        [0xfb; 32]
    }
}

/// n 回目（1 始まり）の `fill` から失敗する代替。呼び出し回数を数える。
struct FailFrom(usize, AtomicUsize);

impl Rng for FailFrom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self.1.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= self.0 {
            return Err(RngError::Unavailable);
        }
        buf.fill(n as u8);
        Ok(())
    }
}

struct Calls(AtomicUsize);

impl Rng for Calls {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        buf.fill(3);
        Ok(())
    }
}

struct Any(PluginId);

impl ConnectionLookup for Any {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        Some(RegisteredConnection::new(id.clone(), self.0.clone()))
    }
}

struct Exact(&'static str);

impl ConnectionLookup for Exact {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        (id.as_str() == self.0).then(|| {
            RegisteredConnection::new(
                ConnectionId::new(self.0).unwrap(),
                PluginId::new("p").unwrap(),
            )
        })
    }
}

fn registry(method: ExternalAuthMethod) -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.register(PluginDescriptor::new_with_subject_source(
        PluginId::new("p").unwrap(),
        method,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
        if method == ExternalAuthMethod::OAuth {
            crate::plugin_registry::SubjectSource::OauthStableId
        } else {
            crate::plugin_registry::SubjectSource::OidcSub
        },
    ))
    .unwrap();
    r
}

fn request(id: &str) -> BeginRequest {
    let value: String = ["binding", "for", "pkce", "test"].join("-");
    BeginRequest::new(
        ConnectionId::new(id).unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(value)),
    )
}

fn begin<L: ConnectionLookup>(
    id: &str,
    lookup: &L,
    plugins: &PluginRegistry,
    rng: &dyn Rng,
    digest: &dyn Sha256Port,
) -> Result<super::BeginOutcome, super::BeginError> {
    begin_external_login(
        &request(id),
        lookup,
        plugins,
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(1_000),
        BeginPorts {
            rng,
            binding: &super::binding_tests::MapPort::new(),
            digest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
}

#[test]
fn plg6_oidc_and_oauth_begin_always_carries_s256_challenge() {
    for m in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        let digest = Recording(Mutex::new(vec![]));
        let out = begin(
            "c",
            &Any(PluginId::new("p").unwrap()),
            &registry(m),
            &super::state_tests::Seq::new(),
            &digest,
        )
        .unwrap();
        let c = out.code_challenge();
        assert_eq!(c.method(), ChallengeMethod::S256);
        assert_eq!(c.as_str().len(), 43);
        assert!(!c.as_str().contains(['=', '+', '/']));
    }
}

#[test]
fn plg6_challenge_is_digest_of_generated_verifier() {
    let digest = Recording(Mutex::new(vec![]));
    let out = begin(
        "c",
        &Any(PluginId::new("p").unwrap()),
        &registry(ExternalAuthMethod::Oidc),
        &super::state_tests::Seq::new(),
        &digest,
    )
    .unwrap();
    let seen = digest.0.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].expose().len(), 64);
    assert!(seen[0].expose().bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(out.code_challenge().as_str().starts_with("-_v7-_v7"));
}

#[test]
fn plg6_verifier_is_not_kept_in_outcome_or_flow_state() {
    let digest = Recording(Mutex::new(vec![]));
    let out = begin(
        "c",
        &Any(PluginId::new("p").unwrap()),
        &registry(ExternalAuthMethod::Oidc),
        &super::state_tests::Seq::new(),
        &digest,
    )
    .unwrap();
    let verifier = digest.0.lock().unwrap()[0].expose().to_owned();
    for text in [
        format!("{out:?}"),
        format!("{out:#?}"),
        format!("{:?}", out.flow_state()),
        format!("{:#?}", out.flow_state()),
    ] {
        assert!(!text.contains(&verifier));
    }
}

#[test]
fn host2_verifier_rng_failure_after_state_starts_nothing() {
    let rng = FailFrom(2, AtomicUsize::new(0));
    let e = begin(
        "c",
        &Any(PluginId::new("p").unwrap()),
        &registry(ExternalAuthMethod::Oidc),
        &rng,
        &Recording(Mutex::new(vec![])),
    )
    .unwrap_err();
    assert_eq!(e.reason(), BeginRejectReason::RandomUnavailable);
    assert_eq!(rng.1.load(Ordering::Relaxed), 2);
    assert_eq!(e.to_string(), "external login could not be started");
    assert_eq!(format!("{e:?}"), "BeginError");
}

/// 要求と異なる接続 ID の登録を返す代替（`LookupMismatch` の経路）。
struct Mismatch;

impl ConnectionLookup for Mismatch {
    fn lookup(&self, _id: &ConnectionId) -> Option<RegisteredConnection> {
        Some(RegisteredConnection::new(
            ConnectionId::new("different").unwrap(),
            PluginId::new("p").unwrap(),
        ))
    }
}

#[test]
fn plg6_rejections_consume_neither_rng_nor_digest() {
    let ok = registry(ExternalAuthMethod::Oidc);
    let cases: [(&str, Box<dyn ConnectionLookup>, BeginRejectReason); 3] = [
        (
            "unknown",
            Box::new(Exact("other")),
            BeginRejectReason::ConnectionUnknown,
        ),
        (
            "c",
            Box::new(Any(PluginId::new("absent").unwrap())),
            BeginRejectReason::PluginNotRegistered,
        ),
        ("c", Box::new(Mismatch), BeginRejectReason::LookupMismatch),
    ];
    for (id, lookup, reason) in &cases {
        let rng = Calls(AtomicUsize::new(0));
        let digest = Recording(Mutex::new(vec![]));
        let e = begin(id, lookup, &ok, &rng, &digest).unwrap_err();
        assert_eq!(e.reason(), *reason);
        assert_eq!(rng.0.load(Ordering::Relaxed), 0);
        assert!(digest.0.lock().unwrap().is_empty());
    }
}

impl ConnectionLookup for Box<dyn ConnectionLookup> {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        self.as_ref().lookup(id)
    }
}

#[test]
fn plg43_method_decision_is_exhaustive() {
    assert!(pkce_for_method(ExternalAuthMethod::Oidc).is_ok());
    assert!(pkce_for_method(ExternalAuthMethod::OAuth).is_ok());
    assert!(pkce_for_method(ExternalAuthMethod::Saml).is_err());
    // ワイルドカードなし。方式が増えるとここが壊れ、PKCE の扱いを決め直させる。
    // SAML の記述子は今は登録できない（D-2026-12-02-4）ので、開始の入口では確かめられない。
    for m in [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ] {
        match m {
            ExternalAuthMethod::Oidc | ExternalAuthMethod::OAuth | ExternalAuthMethod::Saml => {}
        }
    }
}

fn expected() -> super::pkce::CodeChallenge {
    let v = generate_code_verifier(&Calls(AtomicUsize::new(0))).unwrap();
    code_challenge(&v, &Recording(Mutex::new(vec![])))
}

fn reason(params: &[(&str, &str)]) -> Option<PkceRejectReason> {
    check_authorization_pkce(params, &expected())
        .err()
        .map(|e| e.reason())
}

#[test]
fn plg6_authorization_request_requires_exactly_s256_and_matching_challenge() {
    let c = expected();
    let c = c.as_str();
    let ok = [
        ("response_type", "code"),
        ("code_challenge", c),
        ("code_challenge_method", "S256"),
        ("state", "x"),
    ];
    assert!(check_authorization_pkce(&ok, &expected()).is_ok());

    use PkceRejectReason as R;
    assert_eq!(
        reason(&[("code_challenge_method", "S256")]),
        Some(R::ChallengeMissing)
    );
    assert_eq!(reason(&[("code_challenge", c)]), Some(R::MethodMissing));
    for m in ["plain", "s256", "S256 ", "", "S512"] {
        assert_eq!(
            reason(&[("code_challenge", c), ("code_challenge_method", m)]),
            Some(R::MethodNotS256),
            "method {m:?}"
        );
    }
    let flipped: String = c
        .chars()
        .enumerate()
        .map(|(i, ch)| {
            if i == 0 {
                if ch == 'a' { 'b' } else { 'a' }
            } else {
                ch
            }
        })
        .collect();
    for ch in ["", "other", flipped.as_str()] {
        assert_eq!(
            reason(&[("code_challenge", ch), ("code_challenge_method", "S256")]),
            Some(R::ChallengeMismatch)
        );
    }
    assert_eq!(
        reason(&[
            ("code_challenge", c),
            ("code_challenge", c),
            ("code_challenge_method", "S256")
        ]),
        Some(R::ChallengeDuplicated)
    );
    assert_eq!(
        reason(&[
            ("code_challenge", c),
            ("code_challenge_method", "S256"),
            ("code_challenge_method", "S256")
        ]),
        Some(R::MethodDuplicated)
    );
    assert_eq!(
        reason(&[("Code_Challenge", c), ("code_challenge_method", "S256")]),
        Some(R::ChallengeMissing)
    );
}

#[test]
fn plg6_rejection_output_is_uniform_and_value_free() {
    let c = expected();
    let probe = ["needle", "value", "xyz"].join("-");
    let probe = probe.as_str();
    let a = check_authorization_pkce(
        &[("code_challenge", probe), ("code_challenge_method", "S256")],
        &c,
    )
    .unwrap_err();
    let b = check_authorization_pkce(&[("code_challenge_method", probe)], &c).unwrap_err();
    assert_eq!(a.to_string(), b.to_string());
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert!(!a.to_string().contains(probe) && !format!("{a:?}").contains(probe));
}

#[test]
fn plg6_no_per_connection_exception() {
    let regs = [
        registry(ExternalAuthMethod::Oidc),
        registry(ExternalAuthMethod::OAuth),
    ];
    // 100 は試験のパラメータで、要件の値ではない。
    for i in 0..100 {
        let id = format!("conn-{i}");
        for reg in &regs {
            let out = begin(
                &id,
                &Any(PluginId::new("p").unwrap()),
                reg,
                &super::state_tests::Seq::new(),
                &Recording(Mutex::new(vec![])),
            )
            .unwrap();
            assert_eq!(out.code_challenge().as_str().len(), 43);
        }
    }
    // 発見的な走査で、人のレビュー（TASK-83）の代わりにならない。
    let banned = [
        "skip_pkce",
        "pkce_optional",
        "without_pkce",
        "disable_pkce",
        "allow_plain",
        "Plain",
        "pkce_exempt",
        "no_pkce",
    ];
    for src in [
        include_str!("../external_login.rs"),
        include_str!("pkce.rs"),
    ] {
        for line in src.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for b in banned {
                assert!(!line.contains(b), "banned identifier {b}: {line}");
            }
        }
    }
}
