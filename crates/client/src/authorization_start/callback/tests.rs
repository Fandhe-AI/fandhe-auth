//! コールバックの照合の試験（`OCL-47`・`OCL-59` の (a)）。全て偽の口〔モック〕で、値は実行時に作る。
//! 本物の SHA-256・署名・Provider は使わない。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。

use std::hash::{DefaultHasher, Hasher};
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::super::provider_metadata::{
    MetadataFetchFailed, ProviderMetadata, ProviderMetadataSource,
};
use super::super::request_values::{RandomFailed, RandomSource, at_hash, base64url};
use super::super::tests::FixedClock;
use super::super::{
    AuthorizationRedirect, AuthorizationSettings, AuthorizationStarter, StartedAuthorization,
};
use super::*;

mod browser_binding;
mod id_token_wiring;
mod mismatched_callbacks;
mod normal_callbacks;
mod rejection_labels;
mod same_site;
mod sealed_values;
mod state_reuse;
mod two_tabs;
use crate::thin_verifier::{
    AllowedAlg, ClaimSet, DecodedJws, ExpectedAudience, IatFutureTolerance, JwkEntry, PolicyKind,
    SignatureRejected, ThinJwsVerifyPort, VerifierPolicy, check_claims, check_header, select_key,
    verify_signature,
};

const ISSUER: &str = "https://issuer.example";
const TOKEN_ENDPOINT: &str = "https://issuer.example/token";
const REDIRECT: &str = "https://rp.example/callback";
const CLIENT: &str = "client-a";
const NOW: i64 = 1_000;
/// 時計のずれの許容幅（秒）。
const TOLERANCE: i64 = 5;
const CLOCK: FixedClock = FixedClock(Some(NOW));

/// 待たない future だけを駆動する。
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("pending"),
    }
}

/// 偽の SHA-256。任意の長さの入力を受ける（暗号の強さは持たない）。
struct FakeSha;

impl Sha256Port for FakeSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        for (lane, chunk) in (0u8..).zip(out.chunks_mut(8)) {
            let mut hasher = DefaultHasher::new();
            hasher.write_u8(lane);
            hasher.write(input);
            chunk.copy_from_slice(&hasher.finish().to_be_bytes());
        }
        out
    }
}

#[derive(Default)]
struct CountingRandom(AtomicUsize);

impl RandomSource for CountingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomFailed> {
        let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        buf.fill(0);
        buf[..8].copy_from_slice(&(n as u64).to_be_bytes());
        Ok(())
    }
}

struct Source;

impl ProviderMetadataSource for Source {
    fn fetch(
        &self,
        _: &ExpectedIssuer,
    ) -> impl Future<Output = Result<ProviderMetadata, MetadataFetchFailed>> + Send {
        std::future::ready(Ok(ProviderMetadata {
            issuer: ISSUER.to_owned(),
            authorization_endpoint: "https://issuer.example/authorize".to_owned(),
            token_endpoint: TOKEN_ENDPOINT.to_owned(),
            code_challenge_methods: vec!["S256".to_owned()],
        }))
    }
}

fn settings_for(client_id: &str, redirect_uri: &str) -> AuthorizationSettings {
    settings_with_tolerance(client_id, redirect_uri, TOLERANCE)
}

fn settings_with_tolerance(
    client_id: &str,
    redirect_uri: &str,
    secs: i64,
) -> AuthorizationSettings {
    AuthorizationSettings::new(
        ExpectedIssuer::new(ISSUER).unwrap(),
        client_id,
        redirect_uri,
        vec!["openid".to_owned()],
        IatFutureTolerance::new(Duration::from_secs(secs.unsigned_abs())).unwrap(),
    )
    .unwrap()
}

fn starter_for(client_id: &str, redirect_uri: &str) -> AuthorizationStarter {
    starter_with(settings_for(client_id, redirect_uri))
}

fn starter_with(settings: AuthorizationSettings) -> AuthorizationStarter {
    ready(AuthorizationStarter::from_metadata_source(
        settings, &Source,
    ))
    .unwrap()
}

/// 同じ開始の口から `N` 件の要求を作る（値は全て異なる）。
fn start<const N: usize>() -> [StartedAuthorization; N] {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    std::array::from_fn(|_| starter.start(&random, &FakeSha, &CLOCK).unwrap())
}

fn param(started: &StartedAuthorization, name: &str) -> String {
    redirect_param(&started.redirect, name)
}

/// 認可要求の URL の引数（対象の値は符号化されない文字だけ）。
fn redirect_param(redirect: &AuthorizationRedirect, name: &str) -> String {
    let (_, query) = redirect.expose().split_once('?').unwrap();
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .unwrap()
        .to_owned()
}

fn runtime_value(label: &str) -> String {
    format!("{label}-{}", std::process::id())
}

/// 本番の関数を使わずに作る `at_hash` の期待値。
fn left_half(access_token: &str) -> String {
    base64url(&FakeSha.digest(access_token.as_bytes())[..16])
}

/// 偽の Provider の交換。`code_verifier` が開始時の `code_challenge` に合わなければ拒む。
struct Exchange {
    challenge: String,
    failure: Option<CodeExchangeFailed>,
    /// 成功の応答で返すトークン。
    id_token: SecretString,
    access_token: SecretString,
    /// 送り先・`client_id`・`redirect_uri` と認可コード。
    calls: Mutex<Vec<([String; 3], SecretString)>>,
}

impl Exchange {
    fn for_request(started: &StartedAuthorization) -> Self {
        Self::with_challenge(param(started, "code_challenge"))
    }

    fn with_challenge(challenge: String) -> Self {
        Self {
            challenge,
            failure: None,
            id_token: SecretString::new(
                [
                    runtime_value("id"),
                    runtime_value("id"),
                    runtime_value("id"),
                ]
                .join("."),
            ),
            access_token: SecretString::new(runtime_value("access")),
            calls: Mutex::default(),
        }
    }

    fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl CodeExchangePort for Exchange {
    fn exchange(
        &self,
        request: CodeExchangeRequest<'_>,
    ) -> impl Future<Output = Result<ExchangedTokens, CodeExchangeFailed>> + Send {
        let target = [
            request.token_endpoint(),
            request.client_id(),
            request.redirect_uri(),
        ]
        .map(str::to_owned);
        self.calls
            .lock()
            .unwrap()
            .push((target, request.code().clone()));
        let digest = FakeSha.digest(request.expose_code_verifier().as_bytes());
        let reply = match self.failure {
            Some(failure) => Err(failure),
            None if base64url(&digest) != self.challenge => Err(CodeExchangeFailed::Rejected),
            None => Ok(ExchangedTokens::new(
                PresentedToken::new(self.id_token.clone()),
                self.access_token.clone(),
            )),
        };
        std::future::ready(reply)
    }
}

/// ID トークンの文字列のクレーム（`nonce`・`at_hash`）の形。
enum TestClaim {
    Str(SecretString),
    Int,
    Absent,
}

struct AcceptAll;

impl ThinJwsVerifyPort for AcceptAll {
    fn alg(&self) -> AllowedAlg {
        AllowedAlg::Es256
    }
    fn verify(
        &self,
        _: &JwkEntry,
        _: &SecretString,
        _: &SecretString,
    ) -> Result<(), SignatureRejected> {
        Ok(())
    }
}

/// 偽の検証部。署名と解析だけを偽り、段の鎖は本物を通して [`AcceptedClaims`] を作る。
/// クレームは固定の設定値、期待値は渡された引数にするので、結線の取り違えは拒否になる。
struct Verifier {
    nonce: TestClaim,
    at_hash: TestClaim,
    exp: i64,
    calls: AtomicUsize,
}

impl Verifier {
    fn with(nonce: TestClaim) -> Self {
        Self {
            nonce,
            at_hash: TestClaim::Str(SecretString::new(left_half(&runtime_value("access")))),
            exp: NOW + 10,
            calls: AtomicUsize::new(0),
        }
    }

    fn for_request(started: &StartedAuthorization) -> Self {
        Self::with(TestClaim::Str(SecretString::new(param(started, "nonce"))))
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn accept(
        &self,
        issuer: &ExpectedIssuer,
        client_id: &str,
    ) -> Result<AcceptedClaims, Rejection> {
        let text = |v: &str| ClaimValue::Str(SecretString::new(v));
        let mut claims = vec![
            ("iss".to_owned(), text(ISSUER)),
            ("sub".to_owned(), text("subject")),
            ("aud".to_owned(), text(CLIENT)),
            ("exp".to_owned(), ClaimValue::Int(self.exp)),
            ("iat".to_owned(), ClaimValue::Int(NOW - 10)),
            ("sid".to_owned(), text("session")),
        ];
        for (name, claim) in [("nonce", &self.nonce), ("at_hash", &self.at_hash)] {
            match claim {
                TestClaim::Str(v) => claims.push((name.to_owned(), text(v.expose()))),
                TestClaim::Int => claims.push((name.to_owned(), ClaimValue::Int(1))),
                TestClaim::Absent => {}
            }
        }
        let policy = VerifierPolicy::new(
            issuer.clone(),
            ExpectedAudience::new(client_id).unwrap(),
            PolicyKind::Id(IatFutureTolerance::new(Duration::from_secs(5)).unwrap()),
            vec![AllowedAlg::Es256],
            64,
        )
        .unwrap();
        let claims = ClaimSet::new(claims).unwrap();
        let jws = DecodedJws::for_test("ES256", Some("JWT"), Some("k1"), claims, "sig");
        let keys = [JwkEntry {
            kid: "k1".to_owned(),
            alg: Some(AllowedAlg::Es256),
            use_sig: true,
            kty_matches: true,
        }];
        let selected = select_key(check_header(&policy, jws)?, &keys)?;
        check_claims(verify_signature(selected, &AcceptAll)?, NOW)
    }
}

impl IdTokenVerifyPort for Verifier {
    fn verify_id_token(
        &self,
        _: PresentedToken,
        issuer: &ExpectedIssuer,
        client_id: &str,
    ) -> impl Future<Output = Result<AcceptedClaims, Rejection>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::future::ready(self.accept(issuer, client_id))
    }
}

/// 正しい `iss` を載せたコールバック。
fn params(state: Option<&str>, code: Option<&str>, binding: &str) -> CallbackParams {
    params_with_iss(state, Some(ISSUER), code, Some(binding))
}

fn params_with_iss(
    state: Option<&str>,
    iss: Option<&str>,
    code: Option<&str>,
    binding: Option<&str>,
) -> CallbackParams {
    CallbackParams::new(
        state.map(SecretString::new),
        iss.map(SecretString::new),
        code.map(SecretString::new),
        binding.map(SecretString::new),
    )
}

/// 発行された Cookie の値。開始したブラウザが送り返す値に当たる。
fn binding_of(cookie: StateSetCookieValue) -> String {
    let (_, rest) = split_cookie(cookie);
    rest.split_once(';').unwrap().0.to_owned()
}

fn complete(
    pending: PendingAuthorization,
    params: CallbackParams,
    exchange: &Exchange,
    verifier: &Verifier,
) -> Result<PartiallyMatched, CallbackRejected> {
    ready(pending.complete(params, &FakeSha, &CLOCK, exchange, verifier)).result
}

// OCL-47: 全て一致すれば通り、交換の要求は開始した要求の値を運ぶ。
#[test]
fn matching_callback_passes_and_calls_each_port_once() {
    let [started] = start();
    let (exchange, verifier) = (
        Exchange::for_request(&started),
        Verifier::for_request(&started),
    );
    let code = runtime_value("code");
    let state = param(&started, "state");
    let binding = binding_of(started.state_cookie);
    let matched = complete(
        started.pending,
        params(Some(&state), Some(&code), &binding),
        &exchange,
        &verifier,
    )
    .unwrap();
    assert_eq!(matched.access_token().expose(), runtime_value("access"));
    assert!(matched.claims().claims().get("sub").is_some());
    let calls = exchange.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, [TOKEN_ENDPOINT, CLIENT, REDIRECT]);
    assert!(calls[0].1.expose() == code, "code differs");
    assert_eq!(verifier.count(), 1);
}

// OCL-47: `state` が合わなければ、交換も検証も呼ばない。
#[test]
fn state_mismatch_stops_before_any_port() {
    for case in 0..5 {
        let [started, other] = start();
        let (exchange, verifier) = (
            Exchange::for_request(&started),
            Verifier::for_request(&started),
        );
        let state = param(&started, "state");
        let presented = match case {
            0 => Some(param(&other, "state")),
            // 同じ長さで末尾の 1 文字だけが違う。
            1 => {
                let (head, last) = state.split_at(state.len() - 1);
                Some(format!("{head}{}", if last == "0" { "1" } else { "0" }))
            }
            2 => Some(format!("{state}0")),
            3 => Some(String::new()),
            _ => None,
        };
        let binding = binding_of(started.state_cookie);
        let got = complete(
            started.pending,
            params(presented.as_deref(), Some("code"), &binding),
            &exchange,
            &verifier,
        );
        assert_eq!(got.unwrap_err(), CallbackRejected::StateMismatch, "{case}");
        assert_eq!((exchange.count(), verifier.count()), (0, 0), "{case}");
    }
}

/// 常に同じ値を返す壊れた SHA-256。
struct ConstantSha;

impl Sha256Port for ConstantSha {
    fn digest(&self, _: &[u8]) -> [u8; 32] {
        [0; 32]
    }
}

// OCL-59 の (a): 照合の結果は、呼び出し側が渡す SHA-256 の実装に頼らない（読み）。
#[test]
fn a_broken_sha256_port_does_not_make_values_match() {
    for swap_state in [true, false] {
        let [started, other] = start();
        let exchange = Exchange::for_request(&started);
        let verifier = Verifier::for_request(if swap_state { &started } else { &other });
        let state = param(if swap_state { &other } else { &started }, "state");
        let binding = binding_of(started.state_cookie);
        // 偽の Provider は `FakeSha` で challenge を比べるので、交換は通る。
        let got = ready(started.pending.complete(
            params(Some(&state), Some("code"), &binding),
            &ConstantSha,
            &CLOCK,
            &exchange,
            &verifier,
        ))
        .result;
        let expected = if swap_state {
            CallbackRejected::StateMismatch
        } else {
            CallbackRejected::NonceMismatch
        };
        assert_eq!(got.unwrap_err(), expected);
    }
}

#[test]
fn missing_code_stops_before_the_exchange() {
    for code in [None, Some("")] {
        let [started] = start();
        let (exchange, verifier) = (
            Exchange::for_request(&started),
            Verifier::for_request(&started),
        );
        let state = param(&started, "state");
        let binding = binding_of(started.state_cookie);
        let got = complete(
            started.pending,
            params(Some(&state), code, &binding),
            &exchange,
            &verifier,
        );
        assert_eq!(got.unwrap_err(), CallbackRejected::CodeMissing);
        assert_eq!(exchange.count(), 0);
    }
}

// OCL-47: 交換には自分の要求の `code_verifier` が載るので、別の要求の challenge には通らない。
#[test]
fn code_verifier_of_another_request_is_rejected_by_the_provider() {
    let [first, second] = start();
    let (exchange, verifier) = (
        Exchange::for_request(&second),
        Verifier::for_request(&first),
    );
    let state = param(&first, "state");
    let binding = binding_of(first.state_cookie);
    let got = complete(
        first.pending,
        params(Some(&state), Some("code"), &binding),
        &exchange,
        &verifier,
    );
    assert_eq!(got.unwrap_err(), CallbackRejected::CodeExchangeRejected);
    assert_eq!((exchange.count(), verifier.count()), (1, 0));
}

#[test]
fn unavailable_exchange_is_not_treated_as_success() {
    let [started] = start();
    let mut exchange = Exchange::for_request(&started);
    exchange.failure = Some(CodeExchangeFailed::Unavailable);
    let verifier = Verifier::for_request(&started);
    let state = param(&started, "state");
    let binding = binding_of(started.state_cookie);
    let got = complete(
        started.pending,
        params(Some(&state), Some("code"), &binding),
        &exchange,
        &verifier,
    );
    assert_eq!(got.unwrap_err(), CallbackRejected::CodeExchangeUnavailable);
    assert_eq!(verifier.count(), 0);
}

#[test]
fn id_token_rejection_keeps_its_reason() {
    let [started] = start();
    let exchange = Exchange::for_request(&started);
    let mut verifier = Verifier::for_request(&started);
    verifier.exp = NOW;
    let state = param(&started, "state");
    let binding = binding_of(started.state_cookie);
    let got = complete(
        started.pending,
        params(Some(&state), Some("code"), &binding),
        &exchange,
        &verifier,
    );
    assert_eq!(
        got.unwrap_err(),
        CallbackRejected::IdToken(Rejection::Expired)
    );
}

// OCL-47: `nonce` は検証を通ったクレームと比べる。
#[test]
fn nonce_mismatch_is_rejected() {
    for case in 0..5 {
        let [started, other] = start();
        let exchange = Exchange::for_request(&started);
        let claim = match case {
            0 => TestClaim::Str(SecretString::new(param(&other, "nonce"))),
            1 => TestClaim::Str(SecretString::new("")),
            2 => TestClaim::Str(SecretString::new(format!("{}0", param(&started, "nonce")))),
            3 => TestClaim::Int,
            _ => TestClaim::Absent,
        };
        let verifier = Verifier::with(claim);
        let state = param(&started, "state");
        let binding = binding_of(started.state_cookie);
        let got = complete(
            started.pending,
            params(Some(&state), Some("code"), &binding),
            &exchange,
            &verifier,
        );
        assert_eq!(got.unwrap_err(), CallbackRejected::NonceMismatch, "{case}");
        assert_eq!(verifier.count(), 1, "{case}");
    }
}

// OCL-48: `iss` の欠落と不一致は、コードを送る前に拒否する。比較は正規化しない。
#[test]
fn iss_parameter_missing_or_mismatch_stops_before_any_port() {
    let slash = format!("{ISSUER}/");
    let upper = ISSUER.to_uppercase();
    let longer = format!("{ISSUER}x");
    let cases = [
        None,
        Some("https://other.example"),
        Some(slash.as_str()),
        Some(upper.as_str()),
        Some(longer.as_str()),
        Some(""),
    ];
    for (case, iss) in cases.into_iter().enumerate() {
        // `code` の有無によらず、`iss` の拒否が先になる。
        for code in [Some("code"), None] {
            let [started] = start();
            let (exchange, verifier) = (
                Exchange::for_request(&started),
                Verifier::for_request(&started),
            );
            let state = param(&started, "state");
            let binding = binding_of(started.state_cookie);
            let got = complete(
                started.pending,
                params_with_iss(Some(&state), iss, code, Some(&binding)),
                &exchange,
                &verifier,
            );
            let expected = match iss {
                None => CallbackRejected::IssParamMissing,
                Some(_) => CallbackRejected::IssParamMismatch,
            };
            assert_eq!(got.unwrap_err(), expected, "{case}");
            assert_eq!((exchange.count(), verifier.count()), (0, 0), "{case}");
        }
    }
}

#[test]
fn state_is_checked_before_the_iss_parameter() {
    let [started] = start();
    let (exchange, verifier) = (
        Exchange::for_request(&started),
        Verifier::for_request(&started),
    );
    let binding = binding_of(started.state_cookie);
    let got = complete(
        started.pending,
        params_with_iss(Some("other"), None, Some("code"), Some(&binding)),
        &exchange,
        &verifier,
    );
    assert_eq!(got.unwrap_err(), CallbackRejected::StateMismatch);
}

// OCL-48: `at_hash` の欠落と不一致を拒否する。
#[test]
fn at_hash_missing_or_mismatch_is_rejected() {
    let access = runtime_value("access");
    let digest = FakeSha.digest(access.as_bytes());
    let good = left_half(&access);
    let (head, last) = good.split_at(good.len() - 1);
    let text = |v: String| TestClaim::Str(SecretString::new(v));
    let claims = [
        TestClaim::Absent,
        text(left_half(&runtime_value("other"))),
        text(base64url(&digest)),
        text(base64url(&digest[16..])),
        text(format!("{good}==")),
        text(format!("{head}{}", if last == "A" { "Q" } else { "A" })),
        text(String::new()),
        TestClaim::Int,
    ];
    for (case, claim) in claims.into_iter().enumerate() {
        let [started] = start();
        let exchange = Exchange::for_request(&started);
        let mut verifier = Verifier::for_request(&started);
        let expected = match claim {
            TestClaim::Absent => CallbackRejected::AtHashMissing,
            _ => CallbackRejected::AtHashMismatch,
        };
        verifier.at_hash = claim;
        let state = param(&started, "state");
        let binding = binding_of(started.state_cookie);
        let got = complete(
            started.pending,
            params(Some(&state), Some("code"), &binding),
            &exchange,
            &verifier,
        );
        assert_eq!(got.unwrap_err(), expected, "{case}");
        assert_eq!(verifier.count(), 1, "{case}");
    }
}

#[test]
fn at_hash_is_the_left_half_of_the_digest() {
    let access = runtime_value("access");
    let got = at_hash(&SecretString::new(access.as_str()), &FakeSha);
    assert_eq!(got.len(), 22);
    assert!(got == left_half(&access), "at_hash differs");
}

// OCL-59 の (a): 2 つの要求の値は入れ替えても通らない。
#[test]
fn values_cannot_be_swapped_between_requests() {
    for swapped in [false, true] {
        let [a, b] = start();
        let (mine, theirs) = if swapped { (b, a) } else { (a, b) };
        let exchange = Exchange::for_request(&theirs);
        let verifier = Verifier::for_request(&theirs);
        let state = param(&theirs, "state");
        let binding = binding_of(theirs.state_cookie);
        let got = complete(
            mine.pending,
            params(Some(&state), Some("code"), &binding),
            &exchange,
            &verifier,
        );
        assert_eq!(got.unwrap_err(), CallbackRejected::StateMismatch);
    }
}

#[test]
fn debug_output_shows_no_values() {
    let [started] = start();
    let (exchange, verifier) = (
        Exchange::for_request(&started),
        Verifier::for_request(&started),
    );
    let [state, nonce] = ["state", "nonce"].map(|p| param(&started, p));
    let (name, rest) = split_cookie(started.state_cookie);
    let binding = rest.split_once(';').unwrap().0.to_owned();
    let secrets = [
        state,
        nonce,
        started.pending.code_verifier.expose().to_owned(),
        runtime_value("code"),
        runtime_value("access"),
        left_half(&runtime_value("access")),
        runtime_value("iss"),
        binding.clone(),
    ];
    let callback = params(Some(&secrets[0]), Some(&secrets[3]), &binding);
    let unverified = params_with_iss(None, Some(&secrets[6]), None, None);
    let code = SecretString::new(secrets[3].as_str());
    let request = CodeExchangeRequest {
        token_endpoint: TOKEN_ENDPOINT,
        client_id: CLIENT,
        redirect_uri: REDIRECT,
        code: &code,
        code_verifier: &started.pending.code_verifier,
    };
    let tokens = ExchangedTokens::new(
        PresentedToken::new(SecretString::new(secrets[1].as_str())),
        SecretString::new(secrets[4].as_str()),
    );
    let mut shown =
        format!("{callback:?}{callback:#?}{request:?}{request:#?}{tokens:?}{tokens:#?}");
    shown.push_str(&format!("{unverified:?}{unverified:#?}"));
    let outcome = ready(
        started
            .pending
            .complete(callback, &FakeSha, &CLOCK, &exchange, &verifier),
    );
    assert!(outcome.clear_state_cookie.is_some());
    shown.push_str(&format!("{outcome:?}{outcome:#?}"));
    let matched = outcome.result.unwrap();
    shown.push_str(&format!("{matched:?}{matched:#?}"));
    assert!(!shown.contains(&name), "cookie name in Debug");
    for secret in &secrets {
        assert!(!shown.contains(secret.as_str()), "value in Debug");
    }
}

/// 発行値・消去値の Cookie の名前と残り。失敗の表示に値を出さない。
fn split_cookie(value: StateSetCookieValue) -> (String, String) {
    let secret = value.into_secret();
    let (name, rest) = secret.expose().split_once('=').unwrap();
    (name.to_owned(), rest.to_owned())
}

const CLEARED: &str = "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0";

// CSRF-49: `state` が一致したコールバックは、成否によらず同じ名前の消去値を返す（拒否でも消すのは読み）。
#[test]
fn csrf49_matched_state_returns_the_clear_value_for_its_own_cookie() {
    use CallbackRejected as R;
    let cases = [
        None,
        Some(R::RequestExpired),
        Some(R::IssParamMissing),
        Some(R::IssParamMismatch),
        Some(R::CodeMissing),
        Some(R::CodeExchangeRejected),
        Some(R::CodeExchangeUnavailable),
        Some(R::IdToken(Rejection::Expired)),
        Some(R::NonceMismatch),
        Some(R::AtHashMissing),
        Some(R::AtHashMismatch),
    ];
    for expected in cases {
        let [started, other] = start();
        let mut exchange = Exchange::for_request(&started);
        let mut verifier = Verifier::for_request(&started);
        let state = param(&started, "state");
        let (mut iss, mut code) = (Some(ISSUER), Some("code"));
        match expected {
            Some(R::IssParamMissing) => iss = None,
            Some(R::IssParamMismatch) => iss = Some("https://other.example"),
            Some(R::CodeMissing) => code = None,
            Some(R::CodeExchangeRejected) => exchange.failure = Some(CodeExchangeFailed::Rejected),
            Some(R::CodeExchangeUnavailable) => {
                exchange.failure = Some(CodeExchangeFailed::Unavailable);
            }
            Some(R::IdToken(_)) => verifier.exp = NOW,
            Some(R::NonceMismatch) => verifier.nonce = TestClaim::Absent,
            Some(R::AtHashMissing) => verifier.at_hash = TestClaim::Absent,
            Some(R::AtHashMismatch) => verifier.at_hash = TestClaim::Int,
            _ => {}
        }
        let (name, rest) = split_cookie(started.state_cookie);
        let binding = rest.split_once(';').unwrap().0.to_owned();
        let clock = match expected {
            Some(R::RequestExpired) => FixedClock(Some(NOW + 600)),
            _ => FixedClock(Some(NOW)),
        };
        let (other_name, _) = split_cookie(other.state_cookie);
        let outcome = ready(started.pending.complete(
            params_with_iss(Some(&state), iss, code, Some(&binding)),
            &FakeSha,
            &clock,
            &exchange,
            &verifier,
        ));
        assert_eq!(outcome.result.err(), expected);
        let (cleared, rest) = split_cookie(outcome.clear_state_cookie.unwrap());
        assert!(cleared == name, "{expected:?}: name differs");
        assert!(
            cleared != other_name,
            "{expected:?}: clears another request"
        );
        assert!(rest == CLEARED, "{expected:?}: not a clear value");
    }
}

// CSRF-49: 有効時間を設定で短くしても、消去値の `Max-Age` は 0 のまま。
#[test]
fn csrf49_clear_value_ignores_the_configured_max_age() {
    let settings = settings_for(CLIENT, REDIRECT)
        .with_state_cookie_max_age_secs(30)
        .unwrap();
    let started = starter_with(settings)
        .start(&CountingRandom::default(), &FakeSha, &CLOCK)
        .unwrap();
    let exchange = Exchange::for_request(&started);
    let verifier = Verifier::for_request(&started);
    let state = param(&started, "state");
    let binding = binding_of(started.state_cookie);
    let outcome = ready(started.pending.complete(
        params(Some(&state), Some("code"), &binding),
        &FakeSha,
        &CLOCK,
        &exchange,
        &verifier,
    ));
    let (_, rest) = split_cookie(outcome.clear_state_cookie.unwrap());
    assert!(rest == CLEARED, "not a clear value");
}

// CSRF-49: `state` か結び付けの値の欠落・不一致では消去値を返さない（他の要求の Cookie を消さない）。
#[test]
fn csrf49_unmatched_state_or_binding_returns_no_clear_value() {
    use CallbackRejected as R;
    // (期待する区分, `state` を落とすか)。欠落は `state` の場合だけ区別がある。
    let cases = [
        (R::StateMismatch, false),
        (R::StateMismatch, true),
        (R::BrowserBindingMissing, false),
        (R::BrowserBindingMismatch, false),
    ];
    for (expected, missing_state) in cases {
        let [started, other] = start();
        let exchange = Exchange::for_request(&started);
        let verifier = Verifier::for_request(&started);
        let mut state = Some(param(&started, "state"));
        let other_state = param(&other, "state");
        let mine = binding_of(started.state_cookie);
        let theirs = binding_of(other.state_cookie);
        let binding = match expected {
            R::StateMismatch => {
                state = (!missing_state).then_some(other_state);
                Some(mine.as_str())
            }
            R::BrowserBindingMissing => None,
            _ => Some(theirs.as_str()),
        };
        let outcome = ready(started.pending.complete(
            params_with_iss(state.as_deref(), Some(ISSUER), Some("code"), binding),
            &FakeSha,
            &CLOCK,
            &exchange,
            &verifier,
        ));
        assert_eq!(outcome.result.unwrap_err(), expected);
        assert!(outcome.clear_state_cookie.is_none(), "{expected:?}");
    }
}
