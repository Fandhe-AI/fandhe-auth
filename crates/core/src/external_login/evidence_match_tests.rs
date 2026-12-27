//! OIDC の根拠の照合の試験。根拠: `PLG-1`・`PLG-9`・`PLG-32`・`PLG-43`。
//! 値は合成で、要件の値ではない。合格は〔モック〕の範囲で、確定の根拠にしない（`ACPT-7`・`CG-2`）。

use core::sync::atomic::Ordering;

use fandhe_auth_secret::SecretString;

use super::binding::{BrowserBindingVerified, verify_browser_binding};
use super::complete_error::CompleteRejectReason as R;
use super::connection_validate::{
    ConnectionConfig, MethodConfig, ValidConnection, validate_connection,
};
use super::evidence_match::{EvidenceMatched, verify_oidc_evidence};
use super::nonce::verify_id_token_nonce;
use super::nonce_tests::{BINDING, Rig, oauth_registry};
use super::oauth_connection_check::OAuthConnectionConfig;
use super::oidc_connection_check::OidcConnectionConfig;
use super::plugin_check_tests::registry_of;
use super::{BeginOutcome, BrowserBinding, ClientSecretMethod, ConnectionId, PluginId};
use crate::external_assertion::verified_evidence::{
    OAuthEvidence, OidcEvidence, SamlEvidence, VerifiedEvidence,
};
use crate::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalAssertion, ExternalSubject,
    UntrustedExternalInput, VerificationScope,
};
use crate::outbound_http::OutboundAllowlist;
use crate::plugin_registry::{PluginRegistry, SubjectSource};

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
const PLUGIN: &str = "plugin-a";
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

fn oidc_connection(conn: &str, plugin: &str) -> ValidConnection {
    let discovery = format!("{ISSUER}/.well-known/openid-configuration");
    let jwks = "https://keys.example/jwks";
    let token = "https://idp.example/token";
    let method = MethodConfig::Oidc {
        config: OidcConnectionConfig {
            issuer: Some(ISSUER.to_owned()),
            client_id: Some(CLIENT.to_owned()),
            id_token_signing_alg: Some(ALG.to_owned()),
            jwks_uri: Some(jwks.to_owned()),
            token_endpoint: Some(token.to_owned()),
            code_challenge_methods: vec!["S256".to_owned()],
            client_secret_method: Some(ClientSecretMethod::ClientSecretBasic),
        },
        allowlist: OutboundAllowlist::new(cid(conn), [discovery.as_str(), jwks, token]).unwrap(),
    };
    connection(conn, plugin, method, &registry_of(&[plugin]))
}

fn oauth_connection() -> ValidConnection {
    let authorize = "https://idp.example/authorize";
    let token = "https://idp.example/token";
    let userinfo = "https://api.example/userinfo";
    let method = MethodConfig::OAuth {
        config: OAuthConnectionConfig {
            client_id: Some(CLIENT.to_owned()),
            authorization_endpoint: Some(authorize.to_owned()),
            token_endpoint: Some(token.to_owned()),
            userinfo_endpoint: Some(userinfo.to_owned()),
            code_challenge_methods: vec!["S256".to_owned()],
            subject_source: Some(SubjectSource::OauthStableId),
            client_secret_method: Some(ClientSecretMethod::ClientSecretPost),
        },
        allowlist: OutboundAllowlist::new(cid(CONN), [authorize, token, userinfo]).unwrap(),
    };
    connection(CONN, PLUGIN, method, &oauth_registry())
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
    let owned = |v: Option<&str>| v.map(str::to_owned);
    AuthEvidence::with_verified(VerifiedEvidence::Oidc(OidcEvidence::new(
        &VerificationScope::new(),
        owned(o.iss),
        o.aud.iter().map(|a| (*a).to_owned()).collect(),
        owned(o.azp),
        owned(o.alg),
        nonce.map(|n| SecretString::new(n.to_owned())),
    )))
}

fn oauth_evidence() -> AuthEvidence {
    AuthEvidence::with_verified(VerifiedEvidence::OAuth(OAuthEvidence::new(
        &VerificationScope::new(),
        Some(CLIENT.to_owned()),
        Some("subject".to_owned()),
    )))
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

/// 開始した流れの `nonce`（試験では認可の要求へ載った値の代わり）。
fn nonce_of(out: &BeginOutcome) -> String {
    out.nonce().unwrap().expose().to_owned()
}

fn start(rig: &Rig, flow: &str) -> BeginOutcome {
    rig.start(flow, &registry_of(&[PLUGIN]))
}

/// 本番の結び付けの照合。
fn bind<'a>(rig: &Rig, out: &'a BeginOutcome) -> BrowserBindingVerified<'a> {
    let binding = BrowserBinding::new(SecretString::new(BINDING.to_string()));
    verify_browser_binding(out.flow_state(), Some(&binding), &rig.bind).unwrap()
}

fn judge(
    rig: &Rig,
    out: &BeginOutcome,
    connection: &ValidConnection,
    assertion: &ExternalAssertion,
) -> Result<(), R> {
    let bound = bind(rig, out);
    match verify_oidc_evidence(&bound, &rig.nonce, connection, assertion) {
        Ok(matched) => {
            assert!(core::ptr::eq(matched.flow_state(), out.flow_state()));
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
fn check(
    connection: &ValidConnection,
    build: impl FnOnce(&str) -> ExternalAssertion,
) -> Result<(), R> {
    let rig = Rig::new();
    let out = start(&rig, "flow-1");
    let assertion = build(&nonce_of(&out));
    judge(&rig, &out, connection, &assertion)
}

fn observed(o: Observed) -> Result<(), R> {
    check(&oidc_connection(CONN, PLUGIN), |n| {
        assertion(CONN, ISSUER, oidc_evidence(&o, Some(n)))
    })
}

/// 本番の照合を通した印を貸す（他の module の試験の準備用）。
pub(super) fn with_matched<T>(subject: &str, f: impl FnOnce(&EvidenceMatched<'_, '_>) -> T) -> T {
    let rig = Rig::new();
    let out = start(&rig, "flow-1");
    let assertion = ExternalAssertion::new(
        &VerificationScope::new(),
        cid(CONN),
        AssertionIssuer::new(ISSUER).unwrap(),
        ExternalSubject::new(subject).unwrap(),
        oidc_evidence(&MATCHING, Some(&nonce_of(&out))),
    );
    let connection = oidc_connection(CONN, PLUGIN);
    let bound = bind(&rig, &out);
    let matched = verify_oidc_evidence(&bound, &rig.nonce, &connection, &assertion);
    f(&matched.expect("matching evidence"))
}

/// 全て一致する観測値で、`nonce` だけを指定した結果。
fn with_nonce(nonce: Option<&str>) -> ExternalAssertion {
    assertion(CONN, ISSUER, oidc_evidence(&MATCHING, nonce))
}

#[test]
fn plg43_nonce_must_come_from_the_same_evidence() {
    let rig = Rig::new();
    let oidc = oidc_connection(CONN, PLUGIN);
    let first = start(&rig, "flow-1");
    let second = start(&rig, "flow-2");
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
    let got = check(&oidc_connection(CONN, PLUGIN), |n| {
        let evidence = oidc_evidence(&MATCHING, Some(n));
        assertion(CONN, "https://evil.example", evidence)
    });
    assert_eq!(got, Err(R::EvidenceMismatch));
}

#[test]
fn plg43_declaration_without_evidence_is_missing() {
    let got = check(&oidc_connection(CONN, PLUGIN), |_| {
        assertion(CONN, ISSUER, AuthEvidence::new(EvidenceKind::Oidc))
    });
    assert_eq!(got, Err(R::EvidenceMissing));
}

#[test]
fn plg43_method_confusion_is_rejected() {
    let oidc = oidc_connection(CONN, PLUGIN);
    for evidence in [
        oauth_evidence(),
        saml_evidence(),
        AuthEvidence::new(EvidenceKind::OAuth),
    ] {
        let got = check(&oidc, |_| assertion(CONN, ISSUER, evidence));
        assert_eq!(got, Err(R::MethodConfused));
    }
    let oauth = oauth_connection();
    for evidence in [oidc_evidence(&MATCHING, None), oauth_evidence()] {
        let got = check(&oauth, |_| assertion(CONN, ISSUER, evidence));
        assert_eq!(got, Err(R::MethodConfused));
    }
}

#[test]
fn plg1_other_connection_or_plugin_is_rejected() {
    let cases = [
        // 接続と結果はそろっていて、どちらも流れが固定した接続と違う。
        (oidc_connection("other", PLUGIN), "other"),
        // 接続の ID だけが違う。
        (oidc_connection("other", PLUGIN), CONN),
        (oidc_connection(CONN, "plugin-b"), CONN),
        // 結果の接続 ID だけが違う。
        (oidc_connection(CONN, PLUGIN), "other"),
    ];
    for (connection, conn) in cases {
        let got = check(&connection, |n| {
            assertion(conn, ISSUER, oidc_evidence(&MATCHING, Some(n)))
        });
        assert_eq!(got, Err(R::ConnectionMismatch));
    }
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
