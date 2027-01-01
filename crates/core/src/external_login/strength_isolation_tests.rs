//! 外部の認証強度が再認証の関門とセッションの鮮度の起点に届かないことの試験（`IDLK-17`・`IDLK-24`・`PLG-13`・`PLG-16`）。
//!
//! 型の試験は、`From`・`TryFrom` の変換が無いことと署名を見る。固有のメソッドや自由関数の追加は検出しない。
//! 関門の試験は、つながっていない部品を並べるだけで、結線の誤りは単独では検出できない
//! （`tests/external_strength_scan.rs` が受け持つ）。合格は〔モック〕の範囲で、確定の根拠にしない（`ACPT-7`・`CG-2`）。
//! 失敗の表示には場合の名前と時刻だけを出す（`SECR-23`・`IDLK-18`）。

use fandhe_auth_secret::SecretString;
use std::time::Duration;

use super::ConnectionId;
use super::FlowPurpose;
use super::accepted_login::AcceptedLogin;
use super::evidence_match::EvidenceMatched;
use super::linked_login::ExternalLinkedLogin;
use super::oidc_strength::{
    ClaimReading as R, ExternalStrength, MappedStrength, OidcStrengthTrust, SignedOidcClaims,
    decide_oidc_strength,
};
use super::oidc_strength_tests as oidc;
use super::reauth_check::{StepUpSatisfied, VerifiedAuthTime, check_step_up_result};
use super::saml_strength::{
    SamlAuthnContext, SamlStrengthTrust, SignatureCoverage as Cov, decide_saml_strength,
};
use super::saml_strength_tests as saml;
use crate::db_contract::{SessionAuthentication, SessionReauthentication};
use crate::external_assertion::verified_evidence::{
    OAuthEvidence, OidcEvidence, SamlEvidence, VerifiedEvidence,
};
use crate::external_assertion::{
    AssertionIssuer, AuthEvidence, EvidenceKind, ExternalAssertion, ExternalSubject,
    UntrustedExternalInput, VerificationScope,
};
use crate::ports::fixed::FixedRng;
use crate::reauth_gate::{ReauthGateRefusal, SessionHolder, check_recent_auth, require_fresh};
use crate::session_value::ActiveAuthentication;
use crate::session_value::completion_tests::{
    Model, Request, attempt_reauthentication, block_on, grant_standard, lifetime_until_expiry,
    presented, run_with,
};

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

// IDLK-17・IDLK-24: 外部の側の型から、鮮度の起点になる型への変換が無い。
macro_rules! assert_no_freshness_from {
    ($($source:ty),+ $(,)?) => { $(
        assert_not_impl!($source: TryInto<ActiveAuthentication>);
        assert_not_impl!($source: TryInto<SessionReauthentication>);
        assert_not_impl!($source: TryInto<SessionAuthentication>);
        assert_not_impl!($source: TryInto<SessionHolder>);
    )+ };
}

assert_no_freshness_from!(
    ExternalStrength,
    &'static ExternalStrength,
    MappedStrength,
    &'static MappedStrength,
    ExternalAssertion,
    &'static ExternalAssertion,
    AuthEvidence,
    &'static AuthEvidence,
    EvidenceKind,
    &'static EvidenceKind,
    StepUpSatisfied,
    &'static StepUpSatisfied,
    VerifiedAuthTime,
    &'static VerifiedAuthTime,
    AcceptedLogin,
    &'static AcceptedLogin,
    ExternalLinkedLogin,
    &'static ExternalLinkedLogin,
    VerifiedEvidence,
    &'static VerifiedEvidence,
    EvidenceMatched<'static, 'static>,
    &'static EvidenceMatched<'static, 'static>,
);

// PLG-16: 検証前の値と文字列から、強度の材料と強度への変換が無い。
macro_rules! assert_no_strength_from {
    ($($source:ty),+ $(,)?) => { $(
        assert_not_impl!($source: TryInto<SignedOidcClaims>);
        assert_not_impl!($source: TryInto<SamlAuthnContext>);
        assert_not_impl!($source: TryInto<ExternalStrength>);
        assert_not_impl!($source: TryInto<MappedStrength>);
    )+ };
}

assert_no_strength_from!(
    UntrustedExternalInput,
    &'static UntrustedExternalInput,
    String,
    &'static str,
    VerifiedEvidence,
    &'static VerifiedEvidence,
);

// PLG-16: 認証根拠は種別と、照合に使う観測値だけで、強度の材料（`amr`・`acr`）を持たない。
const _: fn(EvidenceKind) -> AuthEvidence = AuthEvidence::new;
const _: fn(VerifiedEvidence) -> AuthEvidence = AuthEvidence::with_verified;
type Text = Option<String>;
type Nonce = Option<SecretString>;
type Secs = Option<i64>;
const _: fn(&VerificationScope, Text, Vec<String>, Text, Text, Nonce, Secs) -> OidcEvidence =
    OidcEvidence::new;
const _: fn(&VerificationScope, Text, Text) -> OAuthEvidence = OAuthEvidence::new;
const _: fn(&VerificationScope, Text, Text, Text, Text, Text) -> SamlEvidence = SamlEvidence::new;
// PLG-16: 強度の材料は `VerificationScope` を持つ検証の側だけが作る。
const _: fn(&VerificationScope, R<Vec<String>>, R<String>) -> SignedOidcClaims =
    SignedOidcClaims::new;
const _: fn(&VerificationScope, Cov, R<Vec<String>>) -> SamlAuthnContext = SamlAuthnContext::new;
// IDLK-17: 鮮度の判定はセッション・時刻・窓だけを受ける。
const _: fn(&SessionHolder, i64, Option<Duration>) -> Result<(), ReauthGateRefusal> =
    check_recent_auth;

const WHO: u8 = 1;
const SEED: u8 = 1;
const DONE: i64 = 100;
const WINDOW_MS: i64 = 1_000;
const WINDOW: Option<Duration> = Some(Duration::from_millis(1_000));

fn assertion_kind(kind: EvidenceKind) -> EvidenceKind {
    let assertion = ExternalAssertion::new(
        &VerificationScope::new(),
        ConnectionId::new("tst-connection").expect("connection"),
        AssertionIssuer::new("tst-issuer").expect("issuer"),
        ExternalSubject::new("tst-subject").expect("subject"),
        AuthEvidence::new(kind),
    );
    assertion.evidence().kind()
}

fn oidc_strength(kind: EvidenceKind, trust: &OidcStrengthTrust) -> ExternalStrength {
    let claims = oidc::claims(oidc::amr(&["m1"]), oidc::acr("c-strong"));
    decide_oidc_strength(assertion_kind(kind), trust, &claims)
}

fn saml_strength(trust: &SamlStrengthTrust) -> ExternalStrength {
    let context = saml::read(Cov::Covered, saml::refs(&["t:ref:strong"]));
    decide_saml_strength(assertion_kind(EvidenceKind::Saml), trust, &context)
}

/// 外部ログインの完了と同じ形（起点なし）で作り、通常のスコープを付けたセッション。
///
/// スコープが無いと拒否が「セッションが無効」になり、起点を見ないまま通ってしまう。
fn external_session() -> (Model, fandhe_auth_secret::SecretString) {
    let model = Model::default();
    let value = run_with(
        &model,
        None,
        ActiveAuthentication::Absent,
        Request {
            rng: &FixedRng::new(u64::from(SEED)),
            lineage: SEED,
            principal: WHO,
            at_ms: DONE,
            lifetime: lifetime_until_expiry(DONE),
        },
    )
    .expect("completed");
    grant_standard(&model, &value, DONE);
    (model, value)
}

fn gate(
    model: &Model,
    value: &fandhe_auth_secret::SecretString,
    now_ms: i64,
) -> Option<ReauthGateRefusal> {
    block_on(require_fresh(model, &presented(value), now_ms, WINDOW)).err()
}

// IDLK-17・IDLK-24・PLG-13: 強度が強い値でも「不明」でも、重要な操作の関門は再認証を要求する。
#[test]
fn idlk_17_no_external_strength_satisfies_the_reauthentication_gate() {
    let strong = ExternalStrength::Mapped(oidc::strong());
    let cases = [
        (
            "trusted oidc",
            oidc_strength(EvidenceKind::Oidc, &oidc::trusted()),
            strong.clone(),
        ),
        ("trusted saml", saml_strength(&saml::trusted()), strong),
        (
            "untrusted oidc",
            oidc_strength(EvidenceKind::Oidc, &OidcStrengthTrust::NotTrusted),
            ExternalStrength::Unknown,
        ),
        (
            "oauth",
            oidc_strength(EvidenceKind::OAuth, &oidc::trusted()),
            ExternalStrength::Unknown,
        ),
    ];
    for (name, got, expected) in cases {
        assert_eq!(got, expected, "{name}");
        let (model, value) = external_session();
        let last = DONE + WINDOW_MS - 1;
        for now_ms in [DONE, last] {
            assert_eq!(
                gate(&model, &value, now_ms),
                Some(ReauthGateRefusal::ReauthRequired),
                "{name} now={now_ms}"
            );
        }
        // 陽性対照: 同じセッションは passkey の再認証の後は通る。
        attempt_reauthentication(&model, &value, last).expect("reauthenticated");
        assert_eq!(gate(&model, &value, last), None, "{name}");
    }
}

// IDLK-17・PLG-39: 外部の step-up を満たした結果があっても、重要な操作の鮮度にはならない。
#[test]
fn idlk_17_external_step_up_does_not_give_freshness() {
    for kind in [EvidenceKind::Oidc, EvidenceKind::Saml] {
        let (model, value) = external_session();
        let auth_time = VerifiedAuthTime::for_test(DONE);
        let satisfied = check_step_up_result(
            FlowPurpose::StepUp,
            assertion_kind(kind),
            Some(auth_time),
            DONE,
            DONE,
            WINDOW,
        );
        assert!(satisfied.is_ok(), "{kind:?}: step-up is satisfied");
        assert_eq!(
            gate(&model, &value, DONE),
            Some(ReauthGateRefusal::ReauthRequired),
            "{kind:?}"
        );
    }
}
