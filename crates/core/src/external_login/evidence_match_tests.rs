//! OIDC・OAuth 2.0 の根拠の照合の試験。根拠: `PLG-1`・`PLG-9`・`PLG-32`・`PLG-41`・`PLG-43`。
//! 値は合成で、要件の値ではない。合格は〔モック〕の範囲で、確定の根拠にしない（`ACPT-7`・`CG-2`）。

use core::sync::atomic::Ordering;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::binding::{BrowserBindingVerified, verify_browser_binding};
use super::complete_error::CompleteRejectReason as R;
use super::completion_target::verify_completion_target;
use super::connection_registry::ConnectionRegistry;
use super::connection_status::{ConnectionActiveVerified, verify_connection_active};
use super::connection_status_tests::enabled;
use super::connection_validate::{
    ConnectionConfig, MethodConfig, ValidConnection, validate_connection,
};
use super::evidence_match::{
    EvidenceMatched, OAuthItem, OidcItem, RowOwner, check_rows_for_test, row_owner, verify_evidence,
};
use super::method_check::{CheckId, CheckItem, CheckStage, ContractSuite, method_check_table};
use super::nonce::verify_id_token_nonce;
use super::nonce_tests::{BINDING, Rig, oauth_registry};
use super::oauth_connection_check::OAuthConnectionConfig;
use super::oidc_connection_check::OidcConnectionConfig;
use super::pkce_exchange::CodeExchangeAccepted;
use super::plugin_check_tests::registry_of;
use super::reauth_check::{StepUpNotSatisfied, VerifiedAuthTime, check_step_up_result};
use super::{
    BeginOutcome, BrowserBinding, ClientSecretMethod, ConnectionId, FlowPurpose, PluginId,
};
use crate::external_assertion::verified_evidence::{
    EvidenceAuthTime, OAuthEvidence, OidcEvidence, SamlEvidence, VerifiedEvidence,
};
use crate::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalAssertion, ExternalSubject,
    UntrustedExternalInput, VerificationScope,
};
use crate::outbound_http::OutboundAllowlist;
use crate::plugin_registry::{ExternalAuthMethod, PluginRegistry, SubjectSource};

// 実装があると候補が 2 つになり推論できずコンパイルが落ちる。
macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

// PLG-43: 照合済みの印は複製できず、観測値からも作れない。
assert_not_impl!(EvidenceMatched<'static, 'static>: Clone);
assert_not_impl!(EvidenceMatched<'static, 'static>: Default);
assert_not_impl!(EvidenceMatched<'static, 'static>: From<VerifiedEvidence>);
assert_not_impl!(VerifiedEvidence: Default);
assert_not_impl!(VerifiedEvidence: core::str::FromStr);
assert_not_impl!(VerifiedEvidence: From<UntrustedExternalInput>);

pub(super) const ISSUER: &str = "https://idp.example/tenant";
const CLIENT: &str = "client-a";
const ALG: &str = "ES256";
pub(super) const CONN: &str = "corp-idp";
pub(super) const PLUGIN: &str = "plugin-a";
const OWN: &[&str] = &["https://auth.example"];

fn cid(value: &str) -> ConnectionId {
    ConnectionId::new(value).unwrap()
}

fn connection(
    conn: &str,
    plugin: &str,
    method: MethodConfig,
    plugins: &PluginRegistry,
) -> ValidConnection {
    let config = ConnectionConfig {
        connection_id: cid(conn),
        plugin_id: PluginId::new(plugin).unwrap(),
        method,
    };
    validate_connection(config, plugins, OWN).expect("valid connection")
}

/// 接続ごとの戻り先。戻り先は接続どうしで重ねられない。`CONN` は開始の試験が照らす値のまま。
fn redirect_of(conn: &str) -> String {
    if conn == CONN {
        "https://rp.example/callback".to_owned()
    } else {
        format!("https://rp.example/callback/{conn}")
    }
}

fn oidc_connection(conn: &str, plugin: &str) -> ValidConnection {
    oidc_connection_with(conn, plugin, ISSUER, CLIENT)
}

fn oidc_connection_with(conn: &str, plugin: &str, issuer: &str, client: &str) -> ValidConnection {
    oidc_connection_to(conn, plugin, issuer, client, redirect_of(conn))
}

fn oidc_connection_to(
    conn: &str,
    plugin: &str,
    issuer: &str,
    client: &str,
    redirect: String,
) -> ValidConnection {
    let discovery = format!("{issuer}/.well-known/openid-configuration");
    let jwks = "https://keys.example/jwks";
    let token = "https://idp.example/token";
    let method = MethodConfig::Oidc {
        config: OidcConnectionConfig {
            issuer: Some(issuer.to_owned()),
            client_id: Some(client.to_owned()),
            id_token_signing_alg: Some(ALG.to_owned()),
            jwks_uri: Some(jwks.to_owned()),
            token_endpoint: Some(token.to_owned()),
            code_challenge_methods: vec!["S256".to_owned()],
            client_secret_method: Some(ClientSecretMethod::ClientSecretBasic),
            authorization_endpoint: Some("https://idp.example/authorize".to_owned()),
            redirect_uri: Some(redirect),
            allowed_scopes: vec!["openid".to_owned()],
        },
        allowlist: OutboundAllowlist::new(cid(conn), [discovery.as_str(), jwks, token]).unwrap(),
    };
    connection(conn, plugin, method, &registry_of(&[plugin]))
}

fn oauth_connection() -> ValidConnection {
    oauth_connection_with(CONN, ISSUER, CLIENT)
}

fn oauth_connection_with(conn: &str, namespace: &str, client: &str) -> ValidConnection {
    let authorize = "https://idp.example/authorize";
    let token = "https://idp.example/token";
    let userinfo = "https://api.example/userinfo";
    let method = MethodConfig::OAuth {
        config: OAuthConnectionConfig {
            client_id: Some(client.to_owned()),
            authorization_endpoint: Some(authorize.to_owned()),
            token_endpoint: Some(token.to_owned()),
            userinfo_endpoint: Some(userinfo.to_owned()),
            code_challenge_methods: vec!["S256".to_owned()],
            subject_source: Some(SubjectSource::OauthStableId),
            client_secret_method: Some(ClientSecretMethod::ClientSecretPost),
            redirect_uri: Some(redirect_of(conn)),
            identity_namespace: Some(namespace.to_owned()),
            allowed_scopes: vec!["profile".to_owned()],
        },
        allowlist: OutboundAllowlist::new(cid(conn), [authorize, token, userinfo]).unwrap(),
    };
    connection(conn, PLUGIN, method, &oauth_registry())
}

/// 全て一致する観測値。試験ごとに 1 項目だけ変える。
#[derive(Clone)]
struct Observed {
    iss: Option<&'static str>,
    aud: &'static [&'static str],
    azp: Option<&'static str>,
    alg: Option<&'static str>,
}

const MATCHING: Observed = Observed {
    iss: Some(ISSUER),
    aud: &[CLIENT],
    azp: None,
    alg: Some(ALG),
};

fn oidc_evidence(o: &Observed, nonce: Option<&str>) -> AuthEvidence {
    oidc_evidence_at(o, nonce, None)
}

fn oidc_evidence_at(o: &Observed, nonce: Option<&str>, auth_time: Option<i64>) -> AuthEvidence {
    let owned = |v: Option<&str>| v.map(str::to_owned);
    AuthEvidence::with_verified(VerifiedEvidence::Oidc(OidcEvidence::new(
        &VerificationScope::new(),
        owned(o.iss),
        o.aud.iter().map(|a| (*a).to_owned()).collect(),
        owned(o.azp),
        owned(o.alg),
        nonce.map(|n| SecretString::new(n.to_owned())),
        auth_time,
    )))
}

fn oauth_observed(audience: Option<&str>, subject: Option<&str>) -> AuthEvidence {
    AuthEvidence::with_verified(VerifiedEvidence::OAuth(OAuthEvidence::new(
        &VerificationScope::new(),
        audience.map(str::to_owned),
        subject.map(str::to_owned),
    )))
}

fn oauth_evidence() -> AuthEvidence {
    oauth_observed(Some(CLIENT), Some("subject"))
}

fn saml_evidence() -> AuthEvidence {
    let v = |s: &str| Some(s.to_owned());
    AuthEvidence::with_verified(VerifiedEvidence::Saml(SamlEvidence::new(
        &VerificationScope::new(),
        v("request"),
        v(CLIENT),
        v("https://sp.example/acs"),
        v("https://sp.example/acs"),
        v("element"),
    )))
}

fn assertion(conn: &str, issuer: &str, evidence: AuthEvidence) -> ExternalAssertion {
    ExternalAssertion::new(
        &VerificationScope::new(),
        cid(conn),
        AssertionIssuer::new(issuer).unwrap(),
        ExternalSubject::new("subject").unwrap(),
        evidence,
    )
}

fn assertion_with(subject: &str, evidence: AuthEvidence) -> ExternalAssertion {
    ExternalAssertion::new(
        &VerificationScope::new(),
        cid(CONN),
        AssertionIssuer::new(ISSUER).unwrap(),
        ExternalSubject::new(subject).unwrap(),
        evidence,
    )
}

/// 開始した流れの `nonce`（試験では認可の要求へ載った値の代わり）。
fn nonce_of(out: &BeginOutcome) -> String {
    out.nonce().unwrap().expose().to_owned()
}

fn start(rig: &Rig) -> BeginOutcome {
    rig.start(&registry_of(&[PLUGIN]))
}

/// 本番の結び付けの照合。
fn bind<'a>(rig: &Rig, out: &'a BeginOutcome) -> BrowserBindingVerified<'a> {
    let binding = BrowserBinding::new(SecretString::new(BINDING.to_string()));
    verify_browser_binding(
        super::pkce_tests::restored(out.flow_state()),
        Some(&binding),
        &rig.bind,
    )
    .unwrap()
}

/// 本番の順（接続・目的 → 接続の状態）で、接続が有効な印を作る。
fn activate<'a>(bound: &BrowserBindingVerified<'a>) -> ConnectionActiveVerified<'a> {
    let id = bound.flow_state().connection_id();
    let purpose = bound.flow_state().purpose();
    let target = verify_completion_target(bound, id, purpose).unwrap();
    verify_connection_active(&target, &enabled()).unwrap()
}

/// [`oidc_setup`] の Plugin の識別子を差し替えた版（接続 ID は同じ）。
pub(super) fn oidc_connections_of_plugin(plugin: &str) -> ConnectionRegistry {
    registry(oidc_connection(CONN, plugin))
}

fn registry(connection: ValidConnection) -> ConnectionRegistry {
    let mut r = ConnectionRegistry::new();
    r.register_for_test(connection).expect("first registration");
    r
}

fn oidc_plugins() -> PluginRegistry {
    registry_of(&[PLUGIN])
}

/// 完了の時点の接続の登録簿と Plugin の登録簿。
struct Registered {
    connections: ConnectionRegistry,
    plugins: PluginRegistry,
}

fn oidc_registered() -> Registered {
    Registered {
        connections: registry(oidc_connection(CONN, PLUGIN)),
        plugins: oidc_plugins(),
    }
}

fn oauth_registered() -> Registered {
    Registered {
        connections: registry(oauth_connection()),
        plugins: oauth_registry(),
    }
}

fn judge(
    rig: &Rig,
    out: &BeginOutcome,
    registered: &Registered,
    assertion: &ExternalAssertion,
) -> Result<(), R> {
    let bound = bind(rig, out);
    let Registered {
        connections,
        plugins,
    } = registered;
    let active = activate(&bound);
    let exchanged = rig.exchange(&bound, assertion);
    match verify_evidence(
        &bound,
        &active,
        &exchanged,
        &rig.nonce,
        connections,
        plugins,
        assertion,
    ) {
        Ok(matched) => {
            assert!(core::ptr::eq(matched.flow_state(), bound.flow_state()));
            assert!(core::ptr::eq(matched.assertion(), assertion));
            assert_eq!(format!("{matched:?}"), "EvidenceMatched");
            Ok(())
        }
        Err(error) => {
            // PLG-32: 外向きの表示は分類によらず同じ。
            let fixed = super::CompleteError::new(R::StateMissing);
            assert_eq!(error.to_string(), fixed.to_string());
            assert_eq!(format!("{error:?}"), format!("{fixed:?}"));
            Err(error.reason())
        }
    }
}

/// 流れを 1 つ始め、その流れの `nonce` から結果を作って照らす。
fn check(registered: &Registered, build: impl FnOnce(&str) -> ExternalAssertion) -> Result<(), R> {
    let rig = Rig::new();
    let out = start(&rig);
    let assertion = build(&nonce_of(&out));
    judge(&rig, &out, registered, &assertion)
}

/// OAuth 2.0 の Plugin で流れを始めて照らす（`nonce` を持たない）。
fn check_oauth(registered: &Registered, assertion: &ExternalAssertion) -> Result<(), R> {
    let rig = Rig::new();
    let out = rig.start(&oauth_registry());
    assert!(out.nonce().is_none());
    judge(&rig, &out, registered, assertion)
}

fn observed(o: Observed) -> Result<(), R> {
    check(&oidc_registered(), |n| {
        assertion(CONN, ISSUER, oidc_evidence(&o, Some(n)))
    })
}

/// 他の module の試験向け: `CONN` の OIDC の接続の登録簿と Plugin の登録簿。
pub(super) fn oidc_setup() -> (ConnectionRegistry, PluginRegistry) {
    let Registered {
        connections,
        plugins,
    } = oidc_registered();
    (connections, plugins)
}

/// [`oidc_setup`] の接続 ID と issuer を差し替える版。接続は 1 つなので、戻り先は ID に依らない。
pub(super) fn oidc_setup_at(conn: &str, issuer: &str) -> (ConnectionRegistry, PluginRegistry) {
    let redirect = redirect_of(CONN);
    let connection = oidc_connection_to(conn, PLUGIN, issuer, CLIENT, redirect);
    (registry(connection), oidc_plugins())
}

/// [`matching_assertion_of`] の issuer（根拠の `iss` と同じ値）を差し替える版。
pub(super) fn matching_assertion_at(
    issuer: &'static str,
    subject: &str,
    nonce: &str,
) -> ExternalAssertion {
    let observed = Observed {
        iss: Some(issuer),
        ..MATCHING
    };
    ExternalAssertion::new(
        &VerificationScope::new(),
        cid(CONN),
        AssertionIssuer::new(issuer).unwrap(),
        ExternalSubject::new(subject).unwrap(),
        oidc_evidence(&observed, Some(nonce)),
    )
}

/// 他の module の試験向け: `CONN` の OAuth 2.0 の接続の登録簿と Plugin の登録簿。
pub(super) fn oauth_setup() -> (ConnectionRegistry, PluginRegistry) {
    let Registered {
        connections,
        plugins,
    } = oauth_registered();
    (connections, plugins)
}

/// 他の module の試験向け: 交換の印があれば照合に通る OAuth 2.0 の結果。
pub(super) fn matching_oauth_assertion_of(subject: &str) -> ExternalAssertion {
    let evidence = oauth_observed(Some(CLIENT), Some(subject));
    assertion_with(subject, evidence)
}

/// 他の module の試験向け: `nonce` が合えば照合に通る OIDC の結果。
pub(super) fn matching_assertion(nonce: &str) -> ExternalAssertion {
    matching_assertion_of("subject", nonce)
}

/// [`matching_assertion`] の subject を指定する版。
pub(super) fn matching_assertion_of(subject: &str, nonce: &str) -> ExternalAssertion {
    assertion_with(subject, oidc_evidence(&MATCHING, Some(nonce)))
}

/// 本番の照合を通した印を貸す（他の module の試験の準備用）。
pub(super) fn with_matched<T>(subject: &str, f: impl FnOnce(&EvidenceMatched<'_, '_>) -> T) -> T {
    let rig = Rig::new();
    let out = start(&rig);
    let evidence = oidc_evidence(&MATCHING, Some(&nonce_of(&out)));
    lend_mark(&rig, &out, &oidc_registered(), subject, evidence, f)
}

/// [`with_matched`] の目的を指定する版。開始の口はログイン以外を拒否するので、開始の後に差し替える〔仮想〕。
pub(super) fn with_matched_for<T>(
    purpose: FlowPurpose,
    subject: &str,
    f: impl FnOnce(&EvidenceMatched<'_, '_>) -> T,
) -> T {
    let rig = Rig::new();
    let mut out = start(&rig);
    out.flow_state.purpose = purpose;
    let evidence = oidc_evidence(&MATCHING, Some(&nonce_of(&out)));
    lend_mark(&rig, &out, &oidc_registered(), subject, evidence, f)
}

/// [`with_matched`] の OAuth 2.0 版。
pub(super) fn with_oauth_matched<T>(
    subject: &str,
    f: impl FnOnce(&EvidenceMatched<'_, '_>) -> T,
) -> T {
    let rig = Rig::new();
    let out = rig.start(&oauth_registry());
    let evidence = oauth_observed(Some(CLIENT), Some(subject));
    lend_mark(&rig, &out, &oauth_registered(), subject, evidence, f)
}

fn lend_mark<T>(
    rig: &Rig,
    out: &BeginOutcome,
    registered: &Registered,
    subject: &str,
    evidence: AuthEvidence,
    f: impl FnOnce(&EvidenceMatched<'_, '_>) -> T,
) -> T {
    let assertion = ExternalAssertion::new(
        &VerificationScope::new(),
        cid(CONN),
        AssertionIssuer::new(ISSUER).unwrap(),
        ExternalSubject::new(subject).unwrap(),
        evidence,
    );
    let bound = bind(rig, out);
    let active = activate(&bound);
    let exchanged = rig.exchange(&bound, &assertion);
    let matched = verify_evidence(
        &bound,
        &active,
        &exchanged,
        &rig.nonce,
        &registered.connections,
        &registered.plugins,
        &assertion,
    );
    f(&matched.expect("matching evidence"))
}

/// 全て一致する観測値で、`nonce` だけを指定した結果。
fn with_nonce(nonce: Option<&str>) -> ExternalAssertion {
    assertion(CONN, ISSUER, oidc_evidence(&MATCHING, nonce))
}

#[test]
fn plg43_nonce_must_come_from_the_same_evidence() {
    let rig = Rig::new();
    let oidc = oidc_registered();
    let first = start(&rig);
    let second = start(&rig);
    let (mine, other) = (nonce_of(&first), nonce_of(&second));
    assert!(mine != other);

    // 応答 T1 の `nonce` で印が取れても、この流れの `nonce` を持たない応答 T2 は通らない。
    let presented = SecretString::new(mine.clone());
    assert!(verify_id_token_nonce(&bind(&rig, &first), Some(&presented), &rig.nonce).is_ok());

    let rejected = [
        ("T2 without nonce", with_nonce(None)),
        ("another flow's nonce", with_nonce(Some(&other))),
        ("empty nonce", with_nonce(Some(""))),
    ];
    for (name, t2) in rejected {
        let got = judge(&rig, &first, &oidc, &t2);
        assert_eq!(got, Err(R::PluginRejected), "{name}");
    }
    let good = with_nonce(Some(&mine));
    assert_eq!(judge(&rig, &first, &oidc, &good), Ok(()));

    rig.nonce.fail_matches.store(true, Ordering::Relaxed);
    let got = judge(&rig, &first, &oidc, &good);
    assert_eq!(got, Err(R::DependencyUnavailable));
}

#[test]
fn plg43_evidence_equality_does_not_compare_nonce_values() {
    let value = ["observed", "nonce"].join("-");
    let one = oidc_evidence(&MATCHING, Some(&value));
    assert!(one == one.clone());
    assert!(one != oidc_evidence(&MATCHING, Some(&value)));
    assert!(oidc_evidence(&MATCHING, None) == oidc_evidence(&MATCHING, None));
}

#[test]
fn plg43_matching_evidence_yields_the_mark() {
    assert_eq!(observed(MATCHING), Ok(()));
    let multiple = Observed {
        aud: &["other", CLIENT],
        azp: Some(CLIENT),
        ..MATCHING
    };
    assert_eq!(observed(multiple), Ok(()));
}

#[test]
fn plg43_each_observed_item_is_compared() {
    use R::{EvidenceMismatch as Differs, EvidenceMissing as Missing};
    let m = MATCHING;
    let alg = |alg| Observed { alg, ..m.clone() };
    let iss = |iss| Observed { iss, ..m.clone() };
    let aud = |aud| Observed { aud, ..m.clone() };
    let azp = |aud, azp| Observed {
        aud,
        azp,
        ..m.clone()
    };
    let cases = [
        ("alg other", alg(Some("RS256")), Differs),
        ("alg none", alg(Some("none")), Differs),
        ("alg hs", alg(Some("HS256")), Differs),
        ("alg case", alg(Some("es256")), Differs),
        ("alg missing", alg(None), Missing),
        ("alg empty", alg(Some("")), Differs),
        ("alg padded", alg(Some(" ES256 ")), Differs),
        (
            "iss slash",
            iss(Some("https://idp.example/tenant/")),
            Differs,
        ),
        ("iss case", iss(Some("https://IDP.example/tenant")), Differs),
        ("iss other", iss(Some("https://evil.example")), Differs),
        ("iss missing", iss(None), Missing),
        ("iss empty", iss(Some("")), Differs),
        (
            "iss padded",
            iss(Some(" https://idp.example/tenant ")),
            Differs,
        ),
        ("aud other", azp(&["other"], Some(CLIENT)), Differs),
        ("aud empty", aud(&[]), Missing),
        ("aud empty string", aud(&[""]), Differs),
        ("aud padded", aud(&[" client-a "]), Differs),
        ("aud case", aud(&["Client-A"]), Differs),
        ("azp other", azp(&[CLIENT], Some("other")), Differs),
        ("azp empty", azp(&[CLIENT], Some("")), Differs),
        ("azp padded", azp(&[CLIENT], Some(" client-a ")), Differs),
        ("azp case", azp(&[CLIENT], Some("Client-A")), Differs),
        ("azp missing", aud(&[CLIENT, "other"]), Differs),
        ("azp missing, repeated aud", aud(&[CLIENT, CLIENT]), Differs),
    ];
    for (name, o, expected) in cases {
        assert_eq!(observed(o), Err(expected), "{name}");
    }
}

#[test]
fn plg43_assertion_issuer_must_match_too() {
    let got = check(&oidc_registered(), |n| {
        let evidence = oidc_evidence(&MATCHING, Some(n));
        assertion(CONN, "https://evil.example", evidence)
    });
    assert_eq!(got, Err(R::EvidenceMismatch));
}

#[test]
fn plg43_declaration_without_evidence_is_missing() {
    let got = check(&oidc_registered(), |_| {
        assertion(CONN, ISSUER, AuthEvidence::new(EvidenceKind::Oidc))
    });
    assert_eq!(got, Err(R::EvidenceMissing));
}

#[test]
fn plg43_method_confusion_is_rejected() {
    let oidc = oidc_registered();
    for evidence in [
        oauth_evidence(),
        saml_evidence(),
        AuthEvidence::new(EvidenceKind::OAuth),
    ] {
        let got = check(&oidc, |_| assertion(CONN, ISSUER, evidence));
        assert_eq!(got, Err(R::MethodConfused));
    }
    // 流れは OIDC で始めていて、完了の接続と記述子だけが OAuth。
    let oauth = oauth_registered();
    for evidence in [oidc_evidence(&MATCHING, None), oauth_evidence()] {
        let got = check(&oauth, |_| assertion(CONN, ISSUER, evidence));
        assert_eq!(got, Err(R::MethodConfused));
    }
    for evidence in [
        oidc_evidence(&MATCHING, None),
        saml_evidence(),
        AuthEvidence::new(EvidenceKind::Oidc),
    ] {
        let got = check_oauth(&oauth, &assertion(CONN, ISSUER, evidence));
        assert_eq!(got, Err(R::MethodConfused));
    }
    let declared = AuthEvidence::new(EvidenceKind::OAuth);
    let got = check_oauth(&oauth, &assertion(CONN, ISSUER, declared));
    assert_eq!(got, Err(R::EvidenceMissing));
}

// PLG-7: OAuth で始めた流れ（`nonce` なし）は、OIDC の接続では完了できない。
#[test]
fn plg43_oauth_flow_cannot_complete_as_oidc() {
    let rig = Rig::new();
    let out = rig.start(&oauth_registry());
    let other = nonce_of(&start(&rig));
    for nonce in [None, Some(other.as_str())] {
        let got = judge(&rig, &out, &oidc_registered(), &with_nonce(nonce));
        assert_eq!(got, Err(R::MethodConfused));
    }
}

#[test]
fn plg43_matching_oauth_evidence_yields_the_mark() {
    let good = assertion(CONN, ISSUER, oauth_evidence());
    assert_eq!(check_oauth(&oauth_registered(), &good), Ok(()));
}

// PLG-43: 名前空間（`assertion.issuer()`）は接続の値と完全一致だけ。
#[test]
fn plg43_oauth_identity_namespace_must_match_exactly() {
    let oauth = oauth_registered();
    for issuer in [
        "https://evil.example",
        "https://idp.example/tenant/",
        "https://IDP.example/tenant",
        " https://idp.example/tenant",
    ] {
        let got = check_oauth(&oauth, &assertion(CONN, issuer, oauth_evidence()));
        assert_eq!(got, Err(R::EvidenceMismatch), "{issuer:?}");
    }
}

#[test]
fn plg43_each_oauth_item_is_compared() {
    use R::{EvidenceMismatch as Differs, EvidenceMissing as Missing};
    let (client, subject) = (Some(CLIENT), Some("subject"));
    let cases = [
        ("audience missing", None, subject, Missing),
        ("audience other app", Some("client-b"), subject, Differs),
        ("audience empty", Some(""), subject, Differs),
        ("audience case", Some("Client-A"), subject, Differs),
        ("audience padded", Some(" client-a "), subject, Differs),
        ("subject missing", client, None, Missing),
        ("subject other", client, Some("other"), Differs),
        ("subject empty", client, Some(""), Differs),
        ("subject case", client, Some("Subject"), Differs),
        ("subject padded", client, Some(" subject "), Differs),
    ];
    let oauth = oauth_registered();
    for (name, audience, userinfo, expected) in cases {
        let observed = assertion(CONN, ISSUER, oauth_observed(audience, userinfo));
        assert_eq!(check_oauth(&oauth, &observed), Err(expected), "{name}");
    }
}

const CONN_B: &str = "other-idp";
const ISSUER_B: &str = "https://idp-b.example/tenant";
const CLIENT_B: &str = "client-b";
/// 取り違えの試験の (接続 ID・issuer・client_id)。
const PAIRS: [(&str, &str, &str); 2] = [(CONN, ISSUER, CLIENT), (CONN_B, ISSUER_B, CLIENT_B)];

/// 2 件の接続を指定の順で登録する。
fn two(build: impl Fn(&str, &str, &str) -> ValidConnection, reversed: bool) -> ConnectionRegistry {
    let mut order = PAIRS;
    if reversed {
        order.reverse();
    }
    let mut r = ConnectionRegistry::new();
    for (conn, issuer, client) in order {
        r.register_for_test(build(conn, issuer, client)).unwrap();
    }
    r
}

// PLG-1・PLG-42: 登録済みの接続が 2 件あっても、期待値は流れが固定した接続から取る。
#[test]
fn plg42_two_registered_connections_are_not_mixed_up() {
    for reversed in [false, true] {
        let registered = Registered {
            connections: two(
                |conn, issuer, client| oidc_connection_with(conn, PLUGIN, issuer, client),
                reversed,
            ),
            plugins: oidc_plugins(),
        };
        for (own, other) in [(PAIRS[0], PAIRS[1]), (PAIRS[1], PAIRS[0])] {
            let rig = Rig::new();
            let out = rig.start_on(&registered.connections, own.0, &oidc_plugins());
            let nonce = nonce_of(&out);
            let run = |issuer: &'static str, client: &'static str| {
                let o = Observed {
                    iss: Some(issuer),
                    aud: if client == CLIENT {
                        &[CLIENT]
                    } else {
                        &[CLIENT_B]
                    },
                    ..MATCHING
                };
                let evidence = oidc_evidence(&o, Some(&nonce));
                judge(&rig, &out, &registered, &assertion(own.0, issuer, evidence))
            };
            assert_eq!(run(own.1, own.2), Ok(()), "{reversed} {}", own.0);
            let got = run(other.1, other.2);
            assert_eq!(got, Err(R::EvidenceMismatch), "{reversed} {}", own.0);
            // 発行元は自分のもので、宛先だけが相手のもの（同じ提供元に登録が 2 つある形）。
            let got = run(own.1, other.2);
            assert_eq!(got, Err(R::EvidenceMismatch), "{reversed} {}", own.0);
        }
    }
}

#[test]
fn plg42_two_oauth_connections_are_not_mixed_up() {
    for reversed in [false, true] {
        let registered = Registered {
            connections: two(oauth_connection_with, reversed),
            plugins: oauth_registry(),
        };
        for (own, other) in [(PAIRS[0], PAIRS[1]), (PAIRS[1], PAIRS[0])] {
            let rig = Rig::new();
            let out = rig.start_on(&registered.connections, own.0, &oauth_registry());
            let run = |conn: &str, namespace: &str, client: &str| {
                let evidence = oauth_observed(Some(client), Some("subject"));
                judge(
                    &rig,
                    &out,
                    &registered,
                    &assertion(conn, namespace, evidence),
                )
            };
            assert_eq!(run(own.0, own.1, own.2), Ok(()), "{reversed} {}", own.0);
            // 名前空間・発行先のどちらか、または両方が相手のもの。
            for (namespace, client) in [(other.1, other.2), (other.1, own.2), (own.1, other.2)] {
                let got = run(own.0, namespace, client);
                assert_eq!(got, Err(R::EvidenceMismatch), "{reversed} {}", own.0);
            }
            let got = run(other.0, other.1, other.2);
            assert_eq!(got, Err(R::ConnectionMismatch), "{reversed} {}", own.0);
        }
    }
}

// PLG-40: 別の流れで取った「接続が有効」の印は流用できない。
#[test]
fn plg40_active_mark_of_another_flow_is_rejected() {
    let registered = oidc_registered();
    let rig = Rig::new();
    let first = start(&rig);
    let second = start(&rig);
    let good = with_nonce(Some(&nonce_of(&first)));
    let bound = bind(&rig, &first);
    let other = bind(&rig, &second);
    let exchanged = rig.exchange(&bound, &good);
    let run = |active: &ConnectionActiveVerified<'_>| {
        verify_evidence(
            &bound,
            active,
            &exchanged,
            &rig.nonce,
            &registered.connections,
            &registered.plugins,
            &good,
        )
        .map(|_| ())
        .map_err(|e| e.reason())
    };
    assert_eq!(run(&activate(&bound)), Ok(()));
    assert_eq!(run(&activate(&other)), Err(R::FlowMismatch));
}

// PLG-6: OAuth 2.0 は、同じ接続の別の流れの印・別の呼び出しの印では通らない（印は型で必須）。
#[test]
fn plg6_oauth_needs_the_exchange_mark_of_the_same_flow() {
    let oauth = oauth_registered();
    let rig = Rig::new();
    let first = rig.start(&oauth_registry());
    let second = rig.start(&oauth_registry());
    let good = assertion(CONN, ISSUER, oauth_evidence());
    let bound_a = bind(&rig, &first);
    let bound_b = bind(&rig, &second);
    let active_b = activate(&bound_b);
    let run = |exchanged: &CodeExchangeAccepted<'_>| {
        verify_evidence(
            &bound_b,
            &active_b,
            exchanged,
            &rig.nonce,
            &oauth.connections,
            &oauth.plugins,
            &good,
        )
        .map(|_| ())
        .map_err(|e| e.reason())
    };
    let (mark_a, mark_b) = (rig.exchange(&bound_a, &good), rig.exchange(&bound_b, &good));
    assert_eq!(run(&mark_b), Ok(()));
    assert_eq!(run(&mark_a), Err(R::FlowMismatch));
    // 同じ流れの印でも、別の呼び出しの結果とは組にならない。
    let elsewhere = assertion(CONN, ISSUER, oauth_evidence());
    let other_call = rig.exchange(&bound_b, &elsewhere);
    assert_eq!(run(&other_call), Err(R::FlowMismatch));
}

// PLG-6: OIDC も交換の印は同じ流れのものだけ（印は型で必須）。
#[test]
fn plg6_oidc_rejects_the_exchange_mark_of_another_flow() {
    let oidc = oidc_registered();
    let rig = Rig::new();
    let first = start(&rig);
    let second = start(&rig);
    let good = with_nonce(Some(&nonce_of(&second)));
    let bound_a = bind(&rig, &first);
    let bound_b = bind(&rig, &second);
    let active_b = activate(&bound_b);
    let run = |exchanged: &CodeExchangeAccepted<'_>| {
        verify_evidence(
            &bound_b,
            &active_b,
            exchanged,
            &rig.nonce,
            &oidc.connections,
            &oidc.plugins,
            &good,
        )
        .map(|_| ())
        .map_err(|e| e.reason())
    };
    let (mark_a, mark_b) = (rig.exchange(&bound_a, &good), rig.exchange(&bound_b, &good));
    assert_eq!(run(&mark_b), Ok(()));
    assert_eq!(run(&mark_a), Err(R::FlowMismatch));
}

// 型は空文字だけを拒むので、空白だけの subject は照合の側で欠落にする。
#[test]
fn blank_subject_is_rejected_as_missing() {
    for blank in [" ", " \t\n", "\u{3000}"] {
        let subject = ExternalSubject::new(blank).unwrap();
        let with_subject = |evidence| {
            ExternalAssertion::new(
                &VerificationScope::new(),
                cid(CONN),
                AssertionIssuer::new(ISSUER).unwrap(),
                subject.clone(),
                evidence,
            )
        };
        let got = check(&oidc_registered(), |n| {
            with_subject(oidc_evidence(&MATCHING, Some(n)))
        });
        assert_eq!(got, Err(R::EvidenceMissing), "oidc {blank:?}");
        let observed = with_subject(oauth_observed(Some(CLIENT), Some(blank)));
        let got = check_oauth(&oauth_registered(), &observed);
        assert_eq!(got, Err(R::EvidenceMissing), "oauth {blank:?}");
    }
}

// PLG-42: 期待値は登録簿の接続からだけ取る。同じ ID の別の接続に合わせた根拠は通らない。
#[test]
fn plg42_expected_values_come_from_the_registered_connection() {
    let other_issuer = "https://evil.example";
    let other_client = Observed {
        aud: &["client-b"],
        ..MATCHING
    };
    let got = observed(other_client.clone());
    assert_eq!(got, Err(R::EvidenceMismatch));
    let got = check(&oidc_registered(), |n| {
        let o = Observed {
            iss: Some(other_issuer),
            ..MATCHING
        };
        assertion(CONN, other_issuer, oidc_evidence(&o, Some(n)))
    });
    assert_eq!(got, Err(R::EvidenceMismatch));

    let mut registered = oidc_registered();
    let replaced = oidc_connection_with(CONN, PLUGIN, ISSUER, "client-b");
    assert!(registered.connections.register_for_test(replaced).is_err());
    let got = check(&registered, |n| {
        assertion(CONN, ISSUER, oidc_evidence(&other_client, Some(n)))
    });
    assert_eq!(got, Err(R::EvidenceMismatch));
}

#[test]
fn plg1_other_connection_or_plugin_is_rejected() {
    use R::{ConnectionMismatch as Differs, ConnectionUnknown as Unknown};
    let cases = [
        // 接続と結果はそろっていて、どちらも流れが固定した接続と違う。
        (oidc_connection("other", PLUGIN), "other", Unknown),
        // 流れの接続が登録簿に無い。
        (oidc_connection("other", PLUGIN), CONN, Unknown),
        (oidc_connection(CONN, "plugin-b"), CONN, Differs),
        // 結果の接続 ID だけが違う。
        (oidc_connection(CONN, PLUGIN), "other", Differs),
    ];
    for (connection, conn, expected) in cases {
        let registered = Registered {
            connections: registry(connection),
            plugins: oidc_plugins(),
        };
        let got = check(&registered, |n| {
            assertion(conn, ISSUER, oidc_evidence(&MATCHING, Some(n)))
        });
        assert_eq!(got, Err(expected));
    }
}

#[test]
fn plg43_descriptor_method_must_match_the_connection() {
    let cases = [
        (oidc_connection(CONN, PLUGIN), oauth_registry()),
        (oidc_connection(CONN, PLUGIN), registry_of(&[])),
        (oauth_connection(), oidc_plugins()),
    ];
    for (connection, plugins) in cases {
        let registered = Registered {
            connections: registry(connection),
            plugins,
        };
        let got = check(&registered, |n| {
            assertion(CONN, ISSUER, oidc_evidence(&MATCHING, Some(n)))
        });
        assert_eq!(got, Err(R::DescriptorMethodMismatch));
    }
}

// PLG-41・PLG-43: 実行時の行の受け持ちが表と過不足なく合う。
#[test]
fn plg41_every_runtime_row_has_the_expected_owner() {
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        let table = method_check_table(method);
        let rows = table.common.iter().chain(table.specific);
        for row in rows.filter(|r| r.stage == CheckStage::CoreRuntime) {
            use CheckId as I;
            use RowOwner::{OAuth, Oidc, OtherStage, Pairing};
            // 期待値は項目名で直接並べる（表の根拠 ID から導かない）。
            let expected = match (method, row.id) {
                (_, I::EvidenceMatch) => Pairing,
                (ExternalAuthMethod::Oidc, I::Nonce) => Oidc(OidcItem::Nonce),
                (ExternalAuthMethod::Oidc, I::Iss) => Oidc(OidcItem::Iss),
                (ExternalAuthMethod::Oidc, I::Aud) => Oidc(OidcItem::Aud),
                (ExternalAuthMethod::Oidc, I::Alg) => Oidc(OidcItem::Alg),
                (ExternalAuthMethod::Oidc, I::Azp) => Oidc(OidcItem::Azp),
                (ExternalAuthMethod::OAuth, I::AccessTokenAudience) => {
                    OAuth(OAuthItem::AccessTokenAudience)
                }
                (ExternalAuthMethod::OAuth, I::UserinfoSubject) => {
                    OAuth(OAuthItem::UserinfoSubject)
                }
                (
                    _,
                    I::StartSelectionBinding
                    | I::FlowResultBinding
                    | I::State
                    | I::SingleUse
                    | I::FlowExpiry
                    | I::StableSubject
                    | I::SecretRedaction
                    | I::DisabledConnectionRejection
                    | I::UniformOutwardRejection
                    | I::PkceS256
                    | I::UnsignedStrengthRejection
                    | I::StepUpSatisfaction,
                ) => OtherStage,
                (method, id) => panic!("unexpected runtime row: {method:?} {id:?}"),
            };
            assert_eq!(row_owner(row.id), expected, "{method:?} {:?}", row.id);
        }
    }
}

// PLG-43: 照合の無い行と方式の違う行は素通りしない。
#[test]
fn plg43_unhandled_or_foreign_rows_are_rejected() {
    let rig = Rig::new();
    let out = start(&rig);
    let bound = bind(&rig, &out);
    let registered = oidc_registered();
    let assertion = with_nonce(Some(&nonce_of(&out)));
    let run = |rows: &[CheckItem]| {
        check_rows_for_test(
            rows,
            &bound,
            &rig.nonce,
            &registered.connections,
            &assertion,
        )
        .map_err(|e| e.reason())
    };
    assert_eq!(run(&[]), Ok(()));
    let saml = method_check_table(ExternalAuthMethod::Saml);
    let saml_only = saml
        .specific
        .iter()
        .filter(|r| r.stage == CheckStage::CoreRuntime && row_owner(r.id) == RowOwner::Unhandled);
    let synthetic = [
        CheckId::IdTokenSignature,
        CheckId::AccessTokenAudience,
        CheckId::UserinfoSubject,
    ]
    .map(|id| CheckItem {
        id,
        stage: CheckStage::CoreRuntime,
        suite: ContractSuite::Common,
        refs: &[],
    });
    let mut count = 0;
    for row in saml_only.chain(&synthetic) {
        assert_eq!(run(&[*row]), Err(R::EvidenceMissing), "{:?}", row.id);
        count += 1;
    }
    assert_eq!(count, 8);
}

#[test]
fn secr23_evidence_debug_hides_observed_values() {
    let nonce = ["nonce", "marker"].join("-");
    let observed = Observed {
        iss: Some("iss-marker"),
        aud: &["aud-marker"],
        azp: Some("azp-marker"),
        alg: Some("alg-marker"),
    };
    let evidence = oidc_evidence(&observed, Some(&nonce));
    // 外側の伏せに頼らず、variant の中身の型の `Debug` も直接見る。
    let inner = |evidence: &AuthEvidence| match evidence.verified() {
        Some(VerifiedEvidence::Oidc(e)) => format!("{e:#?}"),
        Some(VerifiedEvidence::OAuth(e)) => format!("{e:#?}"),
        Some(VerifiedEvidence::Saml(e)) => format!("{e:#?}"),
        None => panic!("evidence"),
    };
    let outputs = [
        inner(&evidence),
        inner(&saml_evidence()),
        inner(&oauth_evidence()),
        format!("{evidence:?}"),
        format!("{evidence:#?}"),
        format!("{:?}", evidence.verified()),
        format!("{:#?}", evidence.verified()),
        format!("{:#?}", saml_evidence().verified()),
        format!("{:#?}", oauth_evidence().verified()),
    ];
    for out in outputs {
        for value in [
            "marker",
            CLIENT,
            "subject",
            "request",
            "element",
            "sp.example",
        ] {
            assert!(!out.contains(value));
        }
    }
}

#[test]
fn plg43_kind_follows_the_variant() {
    assert_eq!(oidc_evidence(&MATCHING, None).kind(), EvidenceKind::Oidc);
    assert_eq!(oauth_evidence().kind(), EvidenceKind::OAuth);
    assert_eq!(saml_evidence().kind(), EvidenceKind::Saml);
}

/// 本番の照合を通した印から、認証の時刻を取り出す。
fn matched_auth_time(secs: Option<i64>) -> Option<VerifiedAuthTime> {
    let rig = Rig::new();
    let out = start(&rig);
    let evidence = oidc_evidence_at(&MATCHING, Some(&nonce_of(&out)), secs);
    lend_mark(
        &rig,
        &out,
        &oidc_registered(),
        "subject",
        evidence,
        VerifiedAuthTime::from_matched,
    )
}

// PLG-39: 時刻は秒からミリ秒にして運ぶ。
#[test]
fn plg_39_matched_evidence_carries_the_auth_time_in_millis() {
    for (secs, ms) in [(0, 0), (2, 2_000), (1_700_000_000, 1_700_000_000_000)] {
        assert_eq!(
            matched_auth_time(Some(secs)),
            Some(VerifiedAuthTime::for_test(ms))
        );
    }
    let max = i64::MAX / 1000;
    assert_eq!(
        matched_auth_time(Some(max)),
        Some(VerifiedAuthTime::for_test(max * 1000))
    );
}

// PLG-39: 欠落・負・ミリ秒で表せない値は不明。丸めない。
#[test]
fn plg_39_missing_or_out_of_range_auth_time_is_unknown() {
    let over = i64::MAX / 1000 + 1;
    for (n, secs) in [None, Some(-1), Some(i64::MIN), Some(over), Some(i64::MAX)]
        .into_iter()
        .enumerate()
    {
        assert_eq!(matched_auth_time(secs), None, "case {n}");
    }
}

// PLG-39: OAuth 2.0 と SAML の根拠、根拠の無い申告は時刻を持たない。
#[test]
fn plg_39_oauth_and_saml_evidence_have_no_auth_time() {
    for (n, evidence) in [oauth_evidence(), saml_evidence()].iter().enumerate() {
        let verified = evidence.verified().expect("verified evidence");
        assert!(
            verified.auth_time() == EvidenceAuthTime::Unknown,
            "case {n}"
        );
    }
    assert!(AuthEvidence::new(EvidenceKind::Oidc).verified().is_none());
}

// PLG-39: 照合した根拠の時刻だけが再認証の検査を通し、不明は通らない。
#[test]
fn plg_39_matched_auth_time_feeds_the_step_up_check() {
    let check = |at| {
        check_step_up_result(
            FlowPurpose::StepUp,
            EvidenceKind::Oidc,
            at,
            10_000,
            10_000,
            Some(Duration::from_secs(60)),
        )
    };
    assert!(check(matched_auth_time(Some(10))).is_ok());
    assert_eq!(
        check(matched_auth_time(None)).unwrap_err(),
        StepUpNotSatisfied::AuthTimeMissing
    );
}

// SECR-23: 時刻の値を `Debug` に出さない。
#[test]
fn secr_23_auth_time_debug_has_no_value() {
    let secs = 1_234_567_891;
    let evidence = oidc_evidence_at(&MATCHING, None, Some(secs));
    let at = evidence.verified().unwrap().auth_time();
    let verified = matched_auth_time(Some(secs));
    let satisfied = check_step_up_result(
        FlowPurpose::StepUp,
        EvidenceKind::Oidc,
        verified,
        0,
        secs * 1000,
        Some(Duration::from_secs(60)),
    );
    assert!(satisfied.is_ok());
    for text in [
        format!("{evidence:?}"),
        format!("{at:?}"),
        format!("{verified:?}"),
        format!("{satisfied:?}"),
    ] {
        assert!(!text.contains("1234567891"));
    }
}

// PLG-43 の操作 (3)・PLG-13・PLG-39: OAuth 2.0 の根拠は、step-up の充足の経路で受理されない。
// 件数は行の操作に合わせた試験の量で、要件の値ではない。
#[test]
fn plg43_3_oauth_evidence_never_satisfies_step_up() {
    const CASES: i64 = 100;
    // 合成の現在時刻。全ての `at` より後で、窓の内。
    const NOW_MS: i64 = 1_000;
    const WINDOW: Duration = Duration::from_secs(300);
    let check = |kind, at| {
        let time = Some(VerifiedAuthTime::for_test(at));
        check_step_up_result(FlowPurpose::StepUp, kind, time, 0, NOW_MS, Some(WINDOW))
    };
    let oidc = with_matched("subject", |m| m.assertion().evidence().kind());
    let mut count = 0;
    for at in 0..CASES {
        let subject = format!("subject-{at}");
        let kind = with_oauth_matched(&subject, |matched| {
            assert!(
                VerifiedAuthTime::from_matched(matched).is_none(),
                "case {at}"
            );
            matched.assertion().evidence().kind()
        });
        let rejected = Err(StepUpNotSatisfied::MethodWithoutSignedTime);
        assert_eq!(check(kind, at), rejected, "case {at}");
        // 陽性対照: 同じ時刻と窓で、OIDC の種別なら満たす。
        assert!(check(oidc, at).is_ok(), "case {at}");
        count += 1;
    }
    assert_eq!(count, CASES);
}

mod negative_tests {
    //! 根拠の照合の負の試験（`PLG-43` の操作 (1)〜(5)）。印が出る入力が 0 件であることを、分類の完全一致で見る。
    //! `CASES` は spec の操作の件数に合わせた試験の量で、要件の値ではない。値は合成で、合格は〔モック〕の範囲（`ACPT-7`）。
    //! 失敗の表示には添字と項目名だけを出し、`nonce` の値を出さない（`SECR-23`）。

    use std::collections::BTreeSet;

    use super::*;

    const CASES: usize = 100;

    fn near(value: &str) -> BTreeSet<String> {
        let inserts = [
            "a", "b", "x", "A", "0", "1", "2", "-", "_", ".", "/", ":", " ", "\t",
        ];
        super::super::connection_validate_tests::near(value, &inserts)
    }

    /// 観測値を持つ OIDC の根拠。
    fn oidc_observed(
        iss: Option<&str>,
        aud: &[&str],
        azp: Option<&str>,
        alg: Option<&str>,
        nonce: Option<&str>,
    ) -> AuthEvidence {
        let owned = |v: Option<&str>| v.map(str::to_owned);
        AuthEvidence::with_verified(VerifiedEvidence::Oidc(OidcEvidence::new(
            &VerificationScope::new(),
            owned(iss),
            aud.iter().map(|a| (*a).to_owned()).collect(),
            owned(azp),
            owned(alg),
            nonce.map(|n| SecretString::new(n.to_owned())),
            None,
        )))
    }

    /// 識別子（subject）だけを指定する結果。発行元と接続は `CONN` のもの。
    fn assertion_of(subject: &str, evidence: AuthEvidence) -> ExternalAssertion {
        ExternalAssertion::new(
            &VerificationScope::new(),
            cid(CONN),
            AssertionIssuer::new(ISSUER).unwrap(),
            ExternalSubject::new(subject).unwrap(),
            evidence,
        )
    }

    /// 根拠の 6 種（中身つき 3 種と、申告だけ 3 種）。中身つきの OIDC と OAuth は、合う値を持つ。
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Sent {
        Oidc,
        OAuth,
        Saml,
        Declared(EvidenceKind),
    }

    const SENT: [Sent; 6] = [
        Sent::Oidc,
        Sent::OAuth,
        Sent::Saml,
        Sent::Declared(EvidenceKind::Oidc),
        Sent::Declared(EvidenceKind::OAuth),
        Sent::Declared(EvidenceKind::Saml),
    ];

    const METHODS: [ExternalAuthMethod; 2] = [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth];

    fn evidence_of(sent: Sent, nonce: &str, subject: &str) -> AuthEvidence {
        match sent {
            Sent::Oidc => oidc_evidence(&MATCHING, Some(nonce)),
            Sent::OAuth => oauth_observed(Some(CLIENT), Some(subject)),
            Sent::Saml => saml_evidence(),
            Sent::Declared(kind) => AuthEvidence::new(kind),
        }
    }

    fn registered_of(method: ExternalAuthMethod) -> Registered {
        match method {
            ExternalAuthMethod::Oidc => oidc_registered(),
            _ => oauth_registered(),
        }
    }

    fn plugins_of(method: ExternalAuthMethod) -> PluginRegistry {
        match method {
            ExternalAuthMethod::Oidc => oidc_plugins(),
            _ => oauth_registry(),
        }
    }

    /// 指定の方式で始めた流れと、結果に載せる `nonce`（`nonce` の無い流れには別の流れの値）。
    fn flow_of(rig: &Rig, method: ExternalAuthMethod) -> (BeginOutcome, String) {
        let out = rig.start(&plugins_of(method));
        let nonce = match method {
            ExternalAuthMethod::Oidc => nonce_of(&out),
            _ => nonce_of(&start(rig)),
        };
        (out, nonce)
    }

    /// 方式をそろえた正しい組は通る。
    fn assert_matching_passes() {
        for method in METHODS {
            let rig = Rig::new();
            let (out, nonce) = flow_of(&rig, method);
            let registered = registered_of(method);
            let sent = match method {
                ExternalAuthMethod::Oidc => Sent::Oidc,
                _ => Sent::OAuth,
            };
            let good = assertion_of("subject", evidence_of(sent, &nonce, "subject"));
            let got = judge(&rig, &out, &registered, &good);
            assert_eq!(got, Ok(()), "{method:?}");
        }
    }

    // PLG-43 の操作 (1): 根拠の項目の欠け。
    #[test]
    fn plg43_1_missing_items_are_never_accepted() {
        const NONCE: u8 = 1;
        const ISS: u8 = 2;
        const AUD: u8 = 4;
        const ALG_BIT: u8 = 8;
        let registered = Registered {
            connections: two(
                |conn, issuer, client| oidc_connection_with(conn, PLUGIN, issuer, client),
                false,
            ),
            plugins: oidc_plugins(),
        };
        let mut seen = BTreeSet::new();
        for (conn, issuer, client) in PAIRS {
            let rig = Rig::new();
            let out = rig.start_on(&registered.connections, conn, &oidc_plugins());
            let nonce = nonce_of(&out);
            // `aud` が複数で `azp` が無い形は、欠けではなく不一致になるので入れない。
            let shapes: [(Vec<&str>, Option<&str>); 7] = [
                (vec![client], None),
                (vec![client], Some(client)),
                (vec!["other", client], Some(client)),
                (vec![client, "other"], Some(client)),
                (vec![client, client], Some(client)),
                (vec!["other", "third", client], Some(client)),
                (vec![client, "other", "third"], Some(client)),
            ];
            let run = |mask: u8, aud: &[&str], azp: Option<&str>| {
                let has = |bit: u8| mask & bit == 0;
                let evidence = oidc_observed(
                    has(ISS).then_some(issuer),
                    if has(AUD) { aud } else { &[] },
                    azp,
                    has(ALG_BIT).then_some(ALG),
                    has(NONCE).then_some(nonce.as_str()),
                );
                judge(&rig, &out, &registered, &assertion(conn, issuer, evidence))
            };
            for (aud, azp) in &shapes {
                assert_eq!(run(0, aud, *azp), Ok(()), "{conn}");
            }
            for mask in 1..16_u8 {
                let expected = if mask & NONCE != 0 {
                    R::PluginRejected
                } else {
                    R::EvidenceMissing
                };
                for (aud, azp) in &shapes {
                    let aud: &[&str] = if mask & AUD == 0 { aud } else { &[] };
                    if seen.insert((conn, mask, aud.to_vec(), *azp)) {
                        assert_eq!(run(mask, aud, *azp), Err(expected), "{conn} mask {mask}");
                    }
                }
            }
        }

        let mut count = seen.len();
        let oauth = oauth_registered();
        for (audience, subject) in [(None, Some("subject")), (Some(CLIENT), None), (None, None)] {
            let observed = assertion(CONN, ISSUER, oauth_observed(audience, subject));
            assert_eq!(check_oauth(&oauth, &observed), Err(R::EvidenceMissing));
            count += 1;
        }
        assert!(count >= CASES, "{count}");
        assert_matching_passes();
    }

    // PLG-43 の操作 (2): OIDC の 1 項目だけの不一致。
    #[test]
    fn plg43_2_each_oidc_item_mismatch_is_never_accepted() {
        let oidc = oidc_registered();
        let rig = Rig::new();
        let out = start(&rig);
        let nonce = nonce_of(&out);
        let run = |issuer: &str, evidence: AuthEvidence| {
            judge(&rig, &out, &oidc, &assertion(CONN, issuer, evidence))
        };
        let observed = |iss: &str, aud: &str, azp: Option<&str>, alg: &str| {
            oidc_observed(Some(iss), &[aud], azp, Some(alg), Some(&nonce))
        };
        assert_eq!(
            run(ISSUER, observed(ISSUER, CLIENT, Some(CLIENT), ALG)),
            Ok(())
        );

        let mut issuers = near(ISSUER);
        issuers.retain(|v| AssertionIssuer::new(v.as_str()).is_ok());
        let items = [
            ("iss", near(ISSUER)),
            ("assertion issuer", issuers),
            ("aud", near(CLIENT)),
            ("azp", near(CLIENT)),
            ("alg", near(ALG)),
        ];
        for (item, values) in items {
            assert!(values.len() >= CASES, "{item} {}", values.len());
            for (n, v) in values.iter().enumerate() {
                let (issuer, evidence) = match item {
                    "iss" => (ISSUER, observed(v, CLIENT, None, ALG)),
                    "assertion issuer" => (v.as_str(), observed(ISSUER, CLIENT, None, ALG)),
                    "aud" => (ISSUER, observed(ISSUER, v, None, ALG)),
                    "azp" => (ISSUER, observed(ISSUER, CLIENT, Some(v), ALG)),
                    _ => (ISSUER, observed(ISSUER, CLIENT, None, v)),
                };
                let got = run(issuer, evidence);
                assert_eq!(got, Err(R::EvidenceMismatch), "{item} {n}");
            }
        }
    }

    // PLG-43 の操作 (2)・PLG-7 の操作 (2)(4): 別の流れの `nonce` と、自分の `nonce` を 1 か所変えた値。
    #[test]
    fn plg43_2_nonce_of_another_flow_is_never_accepted() {
        let oidc = oidc_registered();
        let rig = Rig::new();
        let out = start(&rig);
        let mine = nonce_of(&out);
        let mut others = near(&mine);
        // 代替の乱数は周期を持つので、別の流れは値が重ならない範囲で作る。
        for n in 2..5 {
            let other = nonce_of(&start(&rig));
            assert!(other != mine, "flow {n}");
            others.insert(other);
        }
        assert!(others.len() >= CASES, "{}", others.len());
        for (n, nonce) in others.iter().enumerate() {
            let got = judge(&rig, &out, &oidc, &with_nonce(Some(nonce)));
            assert_eq!(got, Err(R::PluginRejected), "case {n}");
        }
        let good = with_nonce(Some(&mine));
        assert_eq!(judge(&rig, &out, &oidc, &good), Ok(()));
    }

    // PLG-43 の操作 (2): OAuth 2.0 の 1 項目だけの不一致。
    #[test]
    fn plg43_2_each_oauth_item_mismatch_is_never_accepted() {
        let oauth = oauth_registered();
        let rig = Rig::new();
        let out = rig.start(&oauth_registry());
        let good = assertion(CONN, ISSUER, oauth_evidence());
        assert_eq!(judge(&rig, &out, &oauth, &good), Ok(()));
        let mut namespaces = near(ISSUER);
        namespaces.retain(|v| AssertionIssuer::new(v.as_str()).is_ok());
        let items = [
            ("namespace", namespaces),
            ("audience", near(CLIENT)),
            ("subject", near("subject")),
        ];
        for (item, values) in items {
            assert!(values.len() >= CASES, "{item} {}", values.len());
            for (n, v) in values.iter().enumerate() {
                let (namespace, evidence) = match item {
                    "namespace" => (v.as_str(), oauth_evidence()),
                    "audience" => (ISSUER, oauth_observed(Some(v), Some("subject"))),
                    _ => (ISSUER, oauth_observed(Some(CLIENT), Some(v))),
                };
                let observed = assertion(CONN, namespace, evidence);
                let got = judge(&rig, &out, &oauth, &observed);
                assert_eq!(got, Err(R::EvidenceMismatch), "{item} {n}");
            }
        }
    }

    // PLG-43 の操作 (3): 接続の方式・流れの方式・根拠の種別の取り違え。
    #[test]
    fn plg43_3_method_confusion_is_never_accepted() {
        use ExternalAuthMethod::{OAuth, Oidc};
        let mut combos = 0;
        let mut count = 0;
        for connection in METHODS {
            let registered = registered_of(connection);
            for flow in METHODS {
                let rig = Rig::new();
                let (out, nonce) = flow_of(&rig, flow);
                for sent in SENT {
                    // 正しい組と、方式のそろった申告だけの組（操作 (5)）は、ここの対象にしない。
                    let excluded = match (connection, sent) {
                        (Oidc, Sent::Oidc | Sent::Declared(EvidenceKind::Oidc)) => flow == Oidc,
                        (OAuth, Sent::OAuth | Sent::Declared(EvidenceKind::OAuth)) => flow == OAuth,
                        _ => false,
                    };
                    if excluded {
                        continue;
                    }
                    combos += 1;
                    // OAuth で始めた流れでも、中身の無い OIDC の申告は中身の欠けで拒む。
                    let expected = match (connection, sent) {
                        (Oidc, Sent::Declared(EvidenceKind::Oidc)) => R::EvidenceMissing,
                        _ => R::MethodConfused,
                    };
                    for n in 0..CASES {
                        let subject = format!("subject-{n}");
                        let evidence = evidence_of(sent, &nonce, &subject);
                        let got = judge(&rig, &out, &registered, &assertion_of(&subject, evidence));
                        let case = (connection, flow, sent, n);
                        assert_eq!(got, Err(expected), "{case:?}");
                        count += 1;
                    }
                }
            }
        }
        assert_eq!(combos, 20);
        assert_eq!(count, combos * CASES);
        assert_matching_passes();
    }

    // PLG-43 の操作 (4): 記述子の方式が接続と違う、または記述子が無い。
    #[test]
    fn plg43_4_descriptor_mismatch_is_never_accepted() {
        let mut count = 0;
        for connection in METHODS {
            let other = match connection {
                ExternalAuthMethod::Oidc => oauth_registry(),
                _ => oidc_plugins(),
            };
            for plugins in [other, registry_of(&[])] {
                let registered = Registered {
                    connections: registered_of(connection).connections,
                    plugins,
                };
                for flow in METHODS {
                    let rig = Rig::new();
                    let (out, nonce) = flow_of(&rig, flow);
                    for sent in SENT {
                        for n in 0..3 {
                            let subject = format!("subject-{n}");
                            let evidence = evidence_of(sent, &nonce, &subject);
                            let got =
                                judge(&rig, &out, &registered, &assertion_of(&subject, evidence));
                            let case = (connection, flow, sent, n);
                            assert_eq!(got, Err(R::DescriptorMethodMismatch), "{case:?}");
                            count += 1;
                        }
                    }
                }
            }
        }
        assert!(count >= CASES, "{count}");
        assert_matching_passes();
    }

    // PLG-43 の操作 (5): 種別の申告だけで、観測値が無い。
    #[test]
    fn plg43_5_declaration_alone_is_never_accepted() {
        let mut count = 0;
        for method in METHODS {
            let registered = registered_of(method);
            let rig = Rig::new();
            let (out, _) = flow_of(&rig, method);
            let kind = match method {
                ExternalAuthMethod::Oidc => EvidenceKind::Oidc,
                _ => EvidenceKind::OAuth,
            };
            for n in 0..60 {
                let declared = assertion_of(&format!("subject-{n}"), AuthEvidence::new(kind));
                let got = judge(&rig, &out, &registered, &declared);
                assert_eq!(got, Err(R::EvidenceMissing), "{method:?} {n}");
                count += 1;
            }
        }
        assert!(count >= CASES, "{count}");
        assert_matching_passes();
    }
}
