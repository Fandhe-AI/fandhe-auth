//! 骨格の単体試験。最小の確認はこのファイル、段ごとの境界・拒否の表・値の秘匿は子 module（TASK-672 3/6）。
//! 相手は `for_test` と偽の口で、解析も本物の署名も無い。件数つきの契約テストは別の TASK が持つ。

use std::cell::{Cell, RefCell};
use std::time::Duration;

use fandhe_auth_secret::SecretString;

mod allowed_alg_source;
mod confidential_hs;
mod cross_verifier_agreement;
mod derivation_scan;
mod discovery_control;
mod downstream_negative_cases;
mod downstream_negative_run;
mod downstream_positive_data;
mod downstream_positive_run;
mod iat_future;
mod id_token;
pub(crate) mod id_token_fakes;
mod issuer_development;
mod issuer_production;
mod jwks_refresh;
mod logout_token_length;
mod policy_values_wiring;
mod redaction;
mod rejection_matrix;
mod settings_required;
mod sign50_audience_per_service;
mod sign50_policy_values;
mod signature_scan;
mod stages;

use super::*;

const ISS: &str = "https://issuer.example";
const AUD: &str = "svc";
const NOW: i64 = 1_000;

const KINDS: [TokenKind; 3] = [TokenKind::Id, TokenKind::Access, TokenKind::Logout];
const ALGS: [AllowedAlg; 2] = [AllowedAlg::Es256, AllowedAlg::Rs256];

/// `Rejection` の全ての変種（試験で共用する）。
pub(crate) const ALL_REJECTIONS: [Rejection; 15] = [
    Rejection::TooLong,
    Rejection::Malformed,
    Rejection::AlgNotAllowed,
    Rejection::MissingKid,
    Rejection::UnknownKid,
    Rejection::KeyAlgMismatch,
    Rejection::TypMismatch,
    Rejection::BadSignature,
    Rejection::IssMismatch,
    Rejection::AudMismatch,
    Rejection::Expired,
    Rejection::NotYetValid,
    Rejection::IssuedInFuture,
    Rejection::MissingClaim,
    Rejection::ForbiddenClaim,
];

// 変種を足したらこの match が壊れ、ALL_REJECTIONS の更新を促す。
fn _exhaustive(r: Rejection) {
    match r {
        Rejection::TooLong
        | Rejection::Malformed
        | Rejection::AlgNotAllowed
        | Rejection::MissingKid
        | Rejection::UnknownKid
        | Rejection::KeyAlgMismatch
        | Rejection::TypMismatch
        | Rejection::BadSignature
        | Rejection::IssMismatch
        | Rejection::AudMismatch
        | Rejection::Expired
        | Rejection::NotYetValid
        | Rejection::IssuedInFuture
        | Rejection::MissingClaim
        | Rejection::ForbiddenClaim => {}
    }
}

/// ID トークンの許容幅は試験用の仮の値（5 秒）。
fn policy_kind(kind: TokenKind) -> PolicyKind {
    match kind {
        TokenKind::Id => PolicyKind::Id(IatFutureTolerance::new(Duration::from_secs(5)).unwrap()),
        TokenKind::Access => PolicyKind::Access,
        TokenKind::Logout => PolicyKind::Logout,
    }
}

fn policy_with(kind: TokenKind, allowed: Vec<AllowedAlg>) -> VerifierPolicy {
    VerifierPolicy::new(
        ExpectedIssuer::new(ISS).unwrap(),
        ExpectedAudience::new(AUD).unwrap(),
        policy_kind(kind),
        allowed,
        64,
    )
    .unwrap()
}

/// D のモデル。広告された名前の列をそのまま許可リストにする。
fn allowed_from_discovery(advertised: &[&str]) -> Vec<AllowedAlg> {
    advertised
        .iter()
        .filter_map(|n| AllowedAlg::from_exact_name(n))
        .collect()
}

fn policy(kind: TokenKind) -> VerifierPolicy {
    policy_with(kind, vec![AllowedAlg::Es256])
}

fn alg_name(alg: AllowedAlg) -> &'static str {
    match alg {
        AllowedAlg::Es256 => "ES256",
        AllowedAlg::Rs256 => "RS256",
    }
}

fn other_alg(alg: AllowedAlg) -> AllowedAlg {
    match alg {
        AllowedAlg::Es256 => AllowedAlg::Rs256,
        AllowedAlg::Rs256 => AllowedAlg::Es256,
    }
}

fn key_for(kid: &str, alg: AllowedAlg) -> JwkEntry {
    JwkEntry {
        kid: kid.into(),
        alg: Some(alg),
        use_sig: true,
        kty_matches: true,
    }
}

fn jws_with(
    alg: &str,
    typ: Option<&str>,
    kid: Option<&str>,
    entries: Vec<(String, ClaimValue)>,
    signature: &str,
) -> DecodedJws {
    DecodedJws::for_test(alg, typ, kid, ClaimSet::new(entries).unwrap(), signature)
}

/// 名前のクレームを外し、値があれば足した並び。
fn with_claim(kind: TokenKind, name: &str, value: Option<ClaimValue>) -> Vec<(String, ClaimValue)> {
    let mut c: Vec<_> = claims(kind)
        .into_iter()
        .filter(|(n, _)| n != name)
        .collect();
    if let Some(v) = value {
        c.push((name.to_owned(), v));
    }
    c
}

/// 鍵に結び付く偽の口。署名の文字列が `sig-for-<kid>` のときだけ受理し、呼び出しを数える。
struct KeyBoundPort {
    alg: AllowedAlg,
    calls: Cell<usize>,
    last_kid: RefCell<Option<String>>,
}

impl KeyBoundPort {
    fn new(alg: AllowedAlg) -> Self {
        Self {
            alg,
            calls: Cell::new(0),
            last_kid: RefCell::new(None),
        }
    }
}

impl ThinJwsVerifyPort for KeyBoundPort {
    fn alg(&self) -> AllowedAlg {
        self.alg
    }
    fn verify(
        &self,
        key: &JwkEntry,
        _: &SecretString,
        signature: &SecretString,
    ) -> Result<(), SignatureRejected> {
        self.calls.set(self.calls.get() + 1);
        *self.last_kid.borrow_mut() = Some(key.kid.clone());
        if signature.expose() == format!("sig-for-{}", key.kid) {
            Ok(())
        } else {
            Err(SignatureRejected)
        }
    }
}

/// 段 2 から 5 を通しで流す。
fn run_with(
    policy: &VerifierPolicy,
    jws: DecodedJws,
    keys: &[JwkEntry],
    port: &dyn ThinJwsVerifyPort,
    now: i64,
) -> Result<AcceptedClaims, Rejection> {
    let h = check_header(policy, jws)?;
    let sel = select_key(h, keys)?;
    let acc = verify_signature(sel, port)?;
    check_claims(acc, now)
}

/// 正しい署名の `k1` の鍵・ES256 で `entries` を通す（`typ` は種別どおり）。
fn run_valid_sig(
    kind: TokenKind,
    entries: Vec<(String, ClaimValue)>,
) -> Result<AcceptedClaims, Rejection> {
    let port = KeyBoundPort::new(AllowedAlg::Es256);
    let j = jws_with("ES256", Some(kind.typ()), Some("k1"), entries, "sig-for-k1");
    run_with(
        &policy(kind),
        j,
        &[key_for("k1", AllowedAlg::Es256)],
        &port,
        NOW,
    )
}

fn s(v: &str) -> ClaimValue {
    ClaimValue::Str(SecretString::new(v))
}

fn claims(kind: TokenKind) -> Vec<(String, ClaimValue)> {
    let extra = (kind == TokenKind::Logout).then(|| ("sid".to_owned(), s("x")));
    kind.required_claims()
        .iter()
        .map(|n| {
            let v = match *n {
                "iss" => s(ISS),
                "aud" => s(AUD),
                "exp" => ClaimValue::Int(NOW + 10),
                "iat" => ClaimValue::Int(NOW - 10),
                "events" => ClaimValue::Object(vec![SecretString::new(BACKCHANNEL_LOGOUT_EVENT)]),
                _ => s("x"),
            };
            ((*n).to_owned(), v)
        })
        .chain(extra)
        .collect()
}

struct FakePort {
    alg: AllowedAlg,
    ok: bool,
}

impl ThinJwsVerifyPort for FakePort {
    fn alg(&self) -> AllowedAlg {
        self.alg
    }
    fn verify(
        &self,
        _: &JwkEntry,
        _: &SecretString,
        _: &SecretString,
    ) -> Result<(), SignatureRejected> {
        if self.ok {
            Ok(())
        } else {
            Err(SignatureRejected)
        }
    }
}

fn key() -> JwkEntry {
    JwkEntry {
        kid: "k1".into(),
        alg: Some(AllowedAlg::Es256),
        use_sig: true,
        kty_matches: true,
    }
}

fn jws(kind: TokenKind, entries: Vec<(String, ClaimValue)>) -> DecodedJws {
    DecodedJws::for_test(
        "ES256",
        Some(kind.typ()),
        Some("k1"),
        ClaimSet::new(entries).unwrap(),
        "sig",
    )
}

fn run(
    kind: TokenKind,
    entries: Vec<(String, ClaimValue)>,
    ok: bool,
) -> Result<AcceptedClaims, Rejection> {
    let p = policy(kind);
    let h = check_header(&p, jws(kind, entries))?;
    let k = key();
    let keys = [k];
    let sel = select_key(h, &keys)?;
    let acc = verify_signature(
        sel,
        &FakePort {
            alg: AllowedAlg::Es256,
            ok,
        },
    )?;
    check_claims(acc, NOW)
}

#[test]
fn policy_values_are_validated() {
    // SIGN-50: https 以外・空は作れない。none・HS 系は表せない（OCL-52）
    assert!(ExpectedIssuer::new("http://a").is_err());
    assert!(ExpectedIssuer::new("https://").is_err());
    assert!(ExpectedAudience::new("").is_err());
    assert_eq!(AllowedAlg::from_exact_name("none"), None);
    assert_eq!(AllowedAlg::from_exact_name("HS256"), None);
    assert_eq!(AllowedAlg::from_exact_name("es256"), None);
    assert_eq!(
        AllowedAlg::from_exact_name("RS256"),
        Some(AllowedAlg::Rs256)
    );
    let (i, a) = (
        ExpectedIssuer::new(ISS).unwrap(),
        ExpectedAudience::new(AUD).unwrap(),
    );
    assert_eq!(
        VerifierPolicy::new(i.clone(), a.clone(), policy_kind(TokenKind::Id), vec![], 1)
            .unwrap_err(),
        PolicyRejected::NoAllowedAlg
    );
    assert_eq!(
        VerifierPolicy::new(i, a, policy_kind(TokenKind::Id), vec![AllowedAlg::Es256], 0)
            .unwrap_err(),
        PolicyRejected::MaxLenZero
    );
}

#[test]
fn kind_fixes_typ() {
    // SIGN-9
    assert_eq!(TokenKind::Id.typ(), "JWT");
    assert_eq!(TokenKind::Access.typ(), "at+jwt");
    assert_eq!(TokenKind::Logout.typ(), "logout+jwt");
}

#[test]
fn shape_checks_length_and_parts() {
    let p = policy(TokenKind::Id);
    let t = |v: &str| PresentedToken::new(SecretString::new(v));
    assert!(check_shape(&p, t("a.b.c")).is_ok());
    assert_eq!(check_shape(&p, t("")).unwrap_err(), Rejection::TooLong);
    assert_eq!(
        check_shape(&p, t(&"a".repeat(65))).unwrap_err(),
        Rejection::TooLong
    );
    assert_eq!(check_shape(&p, t("a.b")).unwrap_err(), Rejection::Malformed);
    assert_eq!(
        check_shape(&p, t("a..c")).unwrap_err(),
        Rejection::Malformed
    );
    assert_eq!(
        check_shape(&p, t("a.b.c.d")).unwrap_err(),
        Rejection::Malformed
    );
}

#[test]
fn debug_does_not_leak() {
    // SECR-11
    let t = PresentedToken::new(SecretString::new("secret-token-value"));
    assert!(!format!("{t:?}").contains("secret-token-value"));
    let c = ClaimSet::new(vec![("sub".into(), s("personal"))]).unwrap();
    assert!(!format!("{c:?}").contains("personal"));
}

#[test]
fn header_rejections() {
    let p = policy(TokenKind::Access);
    let mk = |alg: &str, typ: Option<&str>, kid: Option<&str>| {
        DecodedJws::for_test(alg, typ, kid, ClaimSet::new(vec![]).unwrap(), "s")
    };
    // SIGN-5・SIGN-10
    assert_eq!(
        check_header(&p, mk("none", Some("at+jwt"), Some("k"))).unwrap_err(),
        Rejection::AlgNotAllowed
    );
    assert_eq!(
        check_header(&p, mk("RS256", Some("at+jwt"), Some("k"))).unwrap_err(),
        Rejection::AlgNotAllowed
    );
    assert_eq!(
        check_header(&p, mk("ES256", Some("JWT"), Some("k"))).unwrap_err(),
        Rejection::TypMismatch
    );
    assert_eq!(
        check_header(&p, mk("ES256", None, Some("k"))).unwrap_err(),
        Rejection::TypMismatch
    );
    assert_eq!(
        check_header(&p, mk("ES256", Some("at+jwt"), None)).unwrap_err(),
        Rejection::MissingKid
    );
    assert_eq!(
        check_header(&p, mk("ES256", Some("at+jwt"), Some(""))).unwrap_err(),
        Rejection::MissingKid
    );
}

#[test]
fn key_selection() {
    let p = policy(TokenKind::Id);
    let h = || check_header(&p, jws(TokenKind::Id, claims(TokenKind::Id))).unwrap();
    assert!(select_key(h(), &[key()]).is_ok());
    assert_eq!(select_key(h(), &[]).unwrap_err(), Rejection::UnknownKid);
    assert_eq!(
        select_key(h(), &[key(), key()]).unwrap_err(),
        Rejection::Malformed
    );
    let mut k = key();
    k.use_sig = false;
    assert_eq!(select_key(h(), &[k]).unwrap_err(), Rejection::UnknownKid);
    let mut k = key();
    k.alg = Some(AllowedAlg::Rs256);
    assert_eq!(
        select_key(h(), &[k]).unwrap_err(),
        Rejection::KeyAlgMismatch
    );
}

#[test]
fn signature_port_stage() {
    let p = policy(TokenKind::Id);
    let keys = [key()];
    let sel = |sig: &str| {
        let d = DecodedJws::for_test(
            "ES256",
            Some("JWT"),
            Some("k1"),
            ClaimSet::new(vec![]).unwrap(),
            sig,
        );
        select_key(check_header(&p, d).unwrap(), &keys).unwrap()
    };
    let port = |alg, ok| FakePort { alg, ok };
    assert_eq!(
        verify_signature(sel("sig"), &port(AllowedAlg::Es256, false)).unwrap_err(),
        Rejection::BadSignature
    );
    assert_eq!(
        verify_signature(sel("sig"), &port(AllowedAlg::Rs256, true)).unwrap_err(),
        Rejection::KeyAlgMismatch
    );
    assert!(verify_signature(sel("sig"), &port(AllowedAlg::Es256, true)).is_ok());
    assert_eq!(
        verify_signature(sel(""), &port(AllowedAlg::Es256, true)).unwrap_err(),
        Rejection::BadSignature
    );
}

#[test]
fn claims_accept_each_kind() {
    for kind in [TokenKind::Id, TokenKind::Access, TokenKind::Logout] {
        let ok = run(kind, claims(kind), true).unwrap();
        assert!(ok.claims().get("iss").is_some());
    }
}

#[test]
fn claims_rejections() {
    let k = TokenKind::Access;
    let with = |name: &str, v: Option<ClaimValue>| {
        let mut c: Vec<_> = claims(k).into_iter().filter(|(n, _)| n != name).collect();
        if let Some(v) = v {
            c.push((name.to_owned(), v));
        }
        c
    };
    // SIGN-5・SIGN-11・SIGN-17
    assert_eq!(
        run(k, with("iss", Some(s("https://other"))), true).unwrap_err(),
        Rejection::IssMismatch
    );
    assert_eq!(
        run(k, with("aud", Some(s("other"))), true).unwrap_err(),
        Rejection::AudMismatch
    );
    assert!(
        run(
            k,
            with(
                "aud",
                Some(ClaimValue::StrArray(vec![
                    SecretString::new("a"),
                    SecretString::new(AUD)
                ]))
            ),
            true
        )
        .is_ok()
    );
    assert_eq!(
        run(k, with("exp", Some(ClaimValue::Int(NOW))), true).unwrap_err(),
        Rejection::Expired
    );
    assert_eq!(
        run(k, with("exp", Some(s("1"))), true).unwrap_err(),
        Rejection::Malformed
    );
    // クレームの形: iat は整数、sub・jti・scope は空でない文字列
    for bad in [s("1"), ClaimValue::Int(1)] {
        let name = if matches!(bad, ClaimValue::Int(_)) {
            "jti"
        } else {
            "iat"
        };
        assert_eq!(
            run(k, with(name, Some(bad)), true).unwrap_err(),
            Rejection::Malformed
        );
    }
    for name in ["sub", "scope", "client_id"] {
        assert_eq!(
            run(k, with(name, Some(s(""))), true).unwrap_err(),
            Rejection::Malformed
        );
    }
    assert_eq!(
        run(k, with("jti", None), true).unwrap_err(),
        Rejection::MissingClaim
    );
    assert_eq!(
        run(k, with("nonce", Some(s("n"))), true).unwrap_err(),
        Rejection::ForbiddenClaim
    );
    assert_eq!(
        run(k, claims(k), false).unwrap_err(),
        Rejection::BadSignature
    );
}

// SIGN-16: `nbf` の照合は全種別に当たる（許容 0）。
#[test]
fn nbf_is_checked_for_every_kind() {
    for kind in [TokenKind::Id, TokenKind::Access, TokenKind::Logout] {
        let with = |v| with_claim(kind, "nbf", Some(v));
        assert!(run(kind, with(ClaimValue::Int(NOW)), true).is_ok());
        assert_eq!(
            run(kind, with(ClaimValue::Int(NOW + 1)), true).unwrap_err(),
            Rejection::NotYetValid
        );
        assert_eq!(
            run(kind, with(s("1")), true).unwrap_err(),
            Rejection::Malformed
        );
        assert_eq!(
            run(kind, with(ClaimValue::Other), true).unwrap_err(),
            Rejection::Malformed
        );
    }
}

#[test]
fn logout_needs_backchannel_event() {
    let k = TokenKind::Logout;
    let mut c: Vec<_> = claims(k)
        .into_iter()
        .filter(|(n, _)| n != "events")
        .collect();
    c.push((
        "events".into(),
        ClaimValue::Object(vec![SecretString::new("other")]),
    ));
    assert_eq!(run(k, c, true).unwrap_err(), Rejection::MissingClaim);
}

#[test]
fn logout_needs_sub_or_sid() {
    // OpenID Connect Back-Channel Logout 1.0 の 2.4: sub・sid のどちらも無いものは拒否
    let k = TokenKind::Logout;
    let base = || -> Vec<_> { claims(k).into_iter().filter(|(n, _)| n != "sid").collect() };
    assert_eq!(run(k, base(), true).unwrap_err(), Rejection::MissingClaim);
    let mut c = base();
    c.push(("sub".into(), s("x")));
    assert!(run(k, c, true).is_ok());
    let mut c = base();
    c.push(("sid".into(), s("x")));
    assert!(run(k, c, true).is_ok());
}

#[test]
fn claim_set_rejects_duplicates() {
    assert!(
        ClaimSet::new(vec![
            ("a".into(), ClaimValue::Other),
            ("a".into(), ClaimValue::Other)
        ])
        .is_none()
    );
}

#[test]
fn rejection_names_are_stable() {
    assert_eq!(Rejection::KeyAlgMismatch.as_str(), "key_alg_mismatch");
    assert_eq!(Rejection::TooLong.to_string(), "too_long");
    assert_eq!(Rejection::NotYetValid.as_str(), "not_yet_valid");
}
