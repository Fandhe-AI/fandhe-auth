//! 認可の開始の試験（`OCL-47` の開始側・`OCL-59` の (a) の土台）。全て偽の口〔モック〕。
//! ID の無いコメントの「読み」は、行に明記が無い安全側の扱い。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。

use std::collections::HashSet;
use std::future::Future;
use std::hash::{DefaultHasher, Hasher};
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::pending_store::tests::{FakeSeal, MemoryPendingStore, seal};
use super::provider_metadata::{MetadataFetchFailed, ProviderMetadata};
use super::request_values::{RandomFailed, base64url};
use super::state_cookie::{MAX_CLEARED_STATE_COOKIES, MAX_STATE_COOKIES};
use super::*;
use crate::pending_port::{
    PendingConsume, PendingContext, PendingPeek, PendingPut, PendingSealFailed, PendingSealPort,
    PendingStartKey, PendingStartStore, PendingStoreFailed, SealedPending,
};
use crate::policy_values::{PolicyValues, RegisteredAlgs};
use crate::thin_verifier::id_token::VerificationClock;
use crate::thin_verifier::{AllowedAlg, ExpectedAudience};

const ISSUER: &str = "https://issuer.example";
const ENDPOINT: &str = "https://issuer.example/authorize";
const TOKEN_ENDPOINT: &str = "https://issuer.example/token";
const CALLBACK: &str = "https://rp.example/callback";

/// 待たない future だけを駆動する。
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("pending"),
    }
}

struct FakeSource {
    reply: Result<ProviderMetadata, MetadataFetchFailed>,
    asked: Mutex<Vec<String>>,
}

impl ProviderMetadataSource for FakeSource {
    fn fetch(
        &self,
        issuer: &ExpectedIssuer,
    ) -> impl Future<Output = Result<ProviderMetadata, MetadataFetchFailed>> + Send {
        self.asked.lock().unwrap().push(issuer.as_str().to_owned());
        std::future::ready(self.reply.clone())
    }
}

/// 固定の時刻（UNIX 秒）を返す偽の時計。`None` は時刻が分からない状態。
pub(super) struct FixedClock(pub(super) Option<i64>);

impl VerificationClock for FixedClock {
    fn instant(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    fn unix_seconds(&self) -> Option<i64> {
        self.0
    }
}

const CLOCK: FixedClock = FixedClock(Some(1_000));

/// 呼び出しごとに違う値を返す偽の乱数。`fail_at` 回目（1 始まり）で失敗する。
#[derive(Default)]
struct CountingRandom {
    calls: AtomicUsize,
    fail_at: usize,
}

impl RandomSource for CountingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomFailed> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if n == self.fail_at {
            return Err(RandomFailed);
        }
        // 0xfb は base64 と base64url、16 進の大文字と小文字の区別が付く値。
        buf.fill(0xfb);
        buf[..8].copy_from_slice(&(n as u64).to_be_bytes());
        Ok(())
    }
}

/// 偽の SHA-256。入力を復元できない値を返し、入力は保持しない。暗号の強さは持たない。
#[derive(Default)]
pub(super) struct FakeSha {
    calls: AtomicUsize,
}

impl Sha256Port for FakeSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // `code_verifier`（64 文字）と、Cookie の名前と保存の鍵に使う `state`（32 文字。鍵では用途の語が前に付く）。
        let value = input.strip_prefix(b"fandhe-auth/client/state-store-key/v1");
        assert!(match value {
            Some(state) => state.len() == 32,
            None => matches!(input.len(), 32 | 64),
        });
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

fn metadata() -> ProviderMetadata {
    ProviderMetadata {
        issuer: ISSUER.to_owned(),
        authorization_endpoint: ENDPOINT.to_owned(),
        token_endpoint: TOKEN_ENDPOINT.to_owned(),
        code_challenge_methods: vec!["plain".to_owned(), "S256".to_owned()],
    }
}

/// 欄を足すと下の分解がコンパイルできなくなる。署名方式の欄は足さない（`OCL-54`・`SIGN-6`）。
#[test]
fn ocl54_sign6_metadata_has_no_signing_alg_field() {
    let ProviderMetadata {
        issuer: _,
        authorization_endpoint: _,
        token_endpoint: _,
        code_challenge_methods: _,
    } = metadata();
}

fn scopes(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_owned()).collect()
}

fn tolerance() -> IatFutureTolerance {
    IatFutureTolerance::new(Duration::from_secs(5)).unwrap()
}

fn settings_with(
    client_id: &str,
    redirect_uri: &str,
    scope: &[&str],
) -> Result<AuthorizationSettings, SettingsRejected> {
    let issuer = ExpectedIssuer::new(ISSUER).unwrap();
    AuthorizationSettings::new(issuer, client_id, redirect_uri, scopes(scope), tolerance())
}

fn source(reply: Result<ProviderMetadata, MetadataFetchFailed>) -> FakeSource {
    FakeSource {
        reply,
        asked: Mutex::default(),
    }
}

fn starter_from(
    reply: Result<ProviderMetadata, MetadataFetchFailed>,
) -> Result<AuthorizationStarter, StartRejected> {
    let settings = settings_with("client-a", CALLBACK, &["openid", "profile"]).unwrap();
    ready(AuthorizationStarter::from_metadata_source(
        settings,
        &source(reply),
    ))
}

pub(super) fn starter() -> AuthorizationStarter {
    starter_from(Ok(metadata())).unwrap()
}

fn decode_percent(value: &str) -> String {
    let mut bytes = value.bytes();
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap());
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).unwrap()
}

fn query(url: &str) -> Vec<(String, String)> {
    let (_, query) = url.split_once('?').unwrap();
    query
        .split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap();
            (k.to_owned(), decode_percent(v))
        })
        .collect()
}

/// 発行した Cookie の値の部分。失敗の表示に値を出さない。
fn cookie_value(header: StateSetCookieValue) -> String {
    let secret = header.into_secret();
    let (_, rest) = secret.expose().split_once('=').unwrap();
    rest.split_once(';').unwrap().0.to_owned()
}

// CSRF-49: Cookie の名前は、認可要求の URL の `state` そのもののダイジェストから作る。
#[test]
fn csrf49_cookie_name_is_the_digest_of_the_state_in_the_url() {
    let started = starter()
        .start(&CountingRandom::default(), &FakeSha::default(), &CLOCK)
        .unwrap();
    let params = query(started.redirect.expose());
    let (_, state) = params.iter().find(|(k, _)| k == "state").unwrap();
    let tag = base64url(&FakeSha::default().digest(state.as_bytes())[..9]);
    let header = started.state_cookie.into_secret();
    let (name, _) = header.expose().split_once('=').unwrap();
    assert!(name == format!("__Host-fandhe-state-{tag}"), "name differs");
}

// CSRF-49・DPOL-32: 設定した有効時間が `Max-Age` に出る。既定は 600 で、範囲の外は拒む。
#[test]
fn csrf49_configured_max_age_reaches_the_issued_cookie() {
    let build = |secs: Option<u32>| {
        let settings = settings_with("client-a", CALLBACK, &["openid"]).unwrap();
        match secs {
            Some(secs) => settings.with_state_cookie_max_age_secs(secs),
            None => Ok(settings),
        }
    };
    for secs in [0, 601] {
        assert_eq!(
            build(Some(secs)).unwrap_err(),
            SettingsRejected::StateCookieMaxAge
        );
    }
    for (secs, want) in [
        (None, 600),
        (Some(1), 1),
        (Some(300), 300),
        (Some(600), 600),
    ] {
        let starter = ready(AuthorizationStarter::from_metadata_source(
            build(secs).unwrap(),
            &source(Ok(metadata())),
        ))
        .unwrap();
        let started = starter
            .start(&CountingRandom::default(), &FakeSha::default(), &CLOCK)
            .unwrap();
        let header = started.state_cookie.into_secret();
        let suffix = format!("; SameSite=Lax; Max-Age={want}");
        assert!(header.expose().ends_with(&suffix), "{secs:?}");
    }
}

// OCL-47: RP は discovery から始める。
#[test]
fn metadata_is_fetched_for_the_configured_issuer() {
    let source = source(Ok(metadata()));
    let settings = settings_with("client-a", CALLBACK, &["openid"]).unwrap();
    ready(AuthorizationStarter::from_metadata_source(
        settings, &source,
    ))
    .unwrap();
    assert_eq!(*source.asked.lock().unwrap(), [ISSUER]);
}

// SIGN-50・OCL-54: 照合を通った発行者から、ポリシーの値を組み立てる。
#[test]
fn sign50_policy_values_are_built_from_the_verified_issuer() {
    let starter = starter();
    let values = PolicyValues::from_registration(
        starter.metadata.issuer().clone(),
        ExpectedAudience::new("https://service.example").unwrap(),
        RegisteredAlgs::new(vec![AllowedAlg::Es256]),
    )
    .unwrap();
    assert_eq!(values.issuer(), &ExpectedIssuer::new(ISSUER).unwrap());
    assert_eq!(
        values.audience(),
        &ExpectedAudience::new("https://service.example").unwrap()
    );
    assert_eq!(values.typ(), "at+jwt");
    assert_eq!(values.allowed(), [AllowedAlg::Es256]);
}

// OCL-47: discovery が取れなければ開始しない（読み）。
#[test]
fn fetch_failure_makes_no_starter() {
    assert_eq!(
        starter_from(Err(MetadataFetchFailed)).unwrap_err(),
        StartRejected::MetadataUnavailable
    );
}

// 読み: discovery の発行者は設定とバイト列で一致させる（正規化しない）。
#[test]
fn issuer_must_match_byte_for_byte() {
    for issuer in [
        "https://issuer.example/",
        "https://Issuer.example",
        "https://other.example",
        "http://issuer.example",
        "",
    ] {
        let reply = ProviderMetadata {
            issuer: issuer.to_owned(),
            ..metadata()
        };
        assert_eq!(
            starter_from(Ok(reply)).unwrap_err(),
            StartRejected::IssuerMismatch,
            "{issuer}"
        );
    }
}

// 読み: endpoint は userinfo・query・fragment の無い `https` だけ。
#[test]
fn unsafe_authorization_endpoints_are_rejected() {
    for endpoint in [
        "http://issuer.example/authorize",
        "https://",
        "https:///authorize",
        "https://:443/authorize",
        "https://user@issuer.example/authorize",
        "https://issuer.example/authorize?a=b",
        "https://issuer.example/authorize#f",
        "https://issuer.example/a b",
        "https://issuer.example/a\r\nb",
        "https://issuer.example\\@other.example/authorize",
        "https://issuér.example/authorize",
        "/authorize",
        "https://issuer.example:99999/authorize",
        "https://issuer.example:0/authorize",
        "https://issuer.example:/authorize",
        "https://issuer.example:abc/authorize",
        "https://a\"b<c>/authorize",
        "https://[/authorize",
        "https://[::1]/authorize",
    ] {
        let reply = ProviderMetadata {
            authorization_endpoint: endpoint.to_owned(),
            ..metadata()
        };
        assert_eq!(
            starter_from(Ok(reply)).unwrap_err(),
            StartRejected::AuthorizationEndpointInvalid,
            "{endpoint:?}"
        );
    }
}

// 読み: コードと `code_verifier` の送り先も同じ基準で検査する。
#[test]
fn unsafe_token_endpoints_are_rejected() {
    for endpoint in [
        "",
        "http://issuer.example/token",
        "https://user@issuer.example/token",
        "https://issuer.example/token?a=b",
        "https://issuer.example/token#f",
        "https://issuer.example\\@other.example/token",
        "https://issuer.example:0/token",
    ] {
        let reply = ProviderMetadata {
            token_endpoint: endpoint.to_owned(),
            ..metadata()
        };
        assert_eq!(
            starter_from(Ok(reply)).unwrap_err(),
            StartRejected::TokenEndpointInvalid,
            "{endpoint:?}"
        );
    }
}

// 読み: port の付いた endpoint は受ける（拒否の陽性対照）。
#[test]
fn authorization_endpoint_with_a_port_is_accepted() {
    let reply = ProviderMetadata {
        authorization_endpoint: "https://issuer.example:8443/authorize".to_owned(),
        ..metadata()
    };
    assert!(starter_from(Ok(reply)).is_ok());
}

// OCL-47: PKCE を使う。`S256` の広告を必須にするのは読み。
#[test]
fn s256_must_be_advertised() {
    for methods in [&[][..], &["plain"][..], &["s256"][..]] {
        let reply = ProviderMetadata {
            code_challenge_methods: scopes(methods),
            ..metadata()
        };
        assert_eq!(
            starter_from(Ok(reply)).unwrap_err(),
            StartRejected::S256NotSupported,
            "{methods:?}"
        );
    }
}

// OCL-47・OCL-59 の (a): 認可要求ごとに crate が 3 つの値を新しく作る。
#[test]
fn every_request_gets_new_values() {
    const N: usize = 100;
    let starter = starter();
    let random = CountingRandom::default();
    let sha = FakeSha::default();
    let mut seen = HashSet::new();
    for _ in 0..N {
        let started = starter.start(&random, &sha, &CLOCK).unwrap();
        assert!(seen.insert(cookie_value(started.state_cookie)));
        let pending = started.pending;
        assert!(seen.insert(pending.state.expose().to_owned()));
        assert!(seen.insert(pending.nonce.expose().to_owned()));
        assert!(seen.insert(pending.code_verifier.expose().to_owned()));
        assert_eq!(pending.state.expose().len(), 32);
        assert_eq!(pending.nonce.expose().len(), 32);
        assert_eq!(pending.code_verifier.expose().len(), 64);
    }
    assert_eq!(seen.len(), 4 * N);
    assert_eq!(random.calls.load(Ordering::SeqCst), 4 * N);
}

// OCL-47: 新しい値を作れなければ認可要求を返さない（読み）。
#[test]
fn random_failure_at_any_value_returns_nothing() {
    for fail_at in 1..=4 {
        let random = CountingRandom {
            fail_at,
            ..CountingRandom::default()
        };
        let sha = FakeSha::default();
        assert_eq!(
            starter().start(&random, &sha, &CLOCK).unwrap_err(),
            StartRejected::RandomUnavailable,
            "{fail_at}"
        );
        assert_eq!(sha.calls.load(Ordering::SeqCst), 0);
    }
}

// 読み: 認可要求に載る値と、照合用に残す値が同じ。
#[test]
fn url_carries_each_parameter_once_and_matches_the_pending_values() {
    let sha = FakeSha::default();
    let started = starter()
        .start(&CountingRandom::default(), &sha, &CLOCK)
        .unwrap();
    let (url, pending) = (started.redirect.expose(), &started.pending);
    assert!(url.starts_with(&format!("{ENDPOINT}?")));
    assert!(url.contains("&scope=openid%20profile&"));
    // 3 回目の乱数が `code_verifier` になる。
    let mut third = [0xfb; 32];
    third[..8].copy_from_slice(&3u64.to_be_bytes());
    let third_hex: String = third.iter().map(|b| format!("{b:02x}")).collect();
    assert!(third_hex == pending.code_verifier.expose());
    // `code_challenge` と Cookie の名前の 2 回。
    assert_eq!(sha.calls.load(Ordering::SeqCst), 2);
    let digest = FakeSha::default().digest(pending.code_verifier.expose().as_bytes());
    let challenge = base64url(&digest);
    let expected = [
        ("response_type", "code"),
        ("client_id", "client-a"),
        ("redirect_uri", CALLBACK),
        ("scope", "openid profile"),
        ("state", pending.state.expose()),
        ("nonce", pending.nonce.expose()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()));
    assert_eq!(query(url), expected);
    assert_eq!(pending.issuer.as_str(), ISSUER);
    assert_eq!(pending.client_id, "client-a");
    assert_eq!(pending.redirect_uri, CALLBACK);
    assert_eq!(pending.token_endpoint, TOKEN_ENDPOINT);
    assert!(!url.contains(pending.code_verifier.expose()));
}

/// URL と復号した各引数の値に現れた `code_verifier` の形の名前。値は返さない。
fn leaked_forms(url: &str, verifier_hex: &str, raw: &[u8]) -> Vec<&'static str> {
    let standard = |s: &str| s.replace('-', "+").replace('_', "/");
    let raw_url = base64url(raw);
    let hex_url = base64url(verifier_hex.as_bytes());
    let forms = [
        ("hex-lower", verifier_hex.to_ascii_lowercase()),
        ("hex-upper", verifier_hex.to_ascii_uppercase()),
        ("raw-base64", standard(&raw_url)),
        ("raw-base64url", raw_url),
        ("hex-base64url", hex_url),
    ];
    let mut texts: Vec<String> = query(url).into_iter().map(|(_, v)| v).collect();
    texts.push(url.to_owned());
    forms
        .iter()
        .filter(|(_, form)| texts.iter().any(|t| t.contains(form.as_str())))
        .map(|(name, _)| *name)
        .collect()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// OCL-47・SECR-11: `code_verifier` を認可要求の URL に載せない（読み）。見るのは `leaked_forms` に列挙した形の部分一致だけ。
#[test]
fn code_verifier_is_not_in_the_url_in_listed_encodings() {
    let started = starter()
        .start(&CountingRandom::default(), &FakeSha::default(), &CLOCK)
        .unwrap();
    let hex = started.pending.code_verifier.expose();
    let found = leaked_forms(started.redirect.expose(), hex, &decode_hex(hex));
    assert_eq!(found, Vec::<&str>::new());
}

// 上の確認の陽性対照: 各形を載せた合成の URL を見つける。
#[test]
fn code_verifier_leak_check_positive_controls() {
    let started = starter()
        .start(&CountingRandom::default(), &FakeSha::default(), &CLOCK)
        .unwrap();
    let hex = started.pending.code_verifier.expose();
    let raw = decode_hex(hex);
    let standard = |s: String| s.replace('-', "+").replace('_', "/");
    for (name, form) in [
        ("hex-lower", hex.to_owned()),
        ("hex-upper", hex.to_ascii_uppercase()),
        ("raw-base64url", base64url(&raw)),
        ("raw-base64", standard(base64url(&raw))),
        ("hex-base64url", base64url(hex.as_bytes())),
    ] {
        let mut url = format!("{ENDPOINT}?x=");
        percent_encode_into(&mut url, &form);
        assert!(leaked_forms(&url, hex, &raw).contains(&name), "{name}");
    }
}

// 読み: 設定の値で認可要求の引数を増やせない。
#[test]
fn configured_values_cannot_add_parameters() {
    let client_id = "a&state=x %=#+é";
    let redirect = "https://rp.example/cb?next=1&state=x%20";
    let settings = settings_with(client_id, redirect, &["openid", "a&b=c"]).unwrap();
    let starter = ready(AuthorizationStarter::from_metadata_source(
        settings,
        &source(Ok(metadata())),
    ))
    .unwrap();
    let started = starter
        .start(&CountingRandom::default(), &FakeSha::default(), &CLOCK)
        .unwrap();
    let params = query(started.redirect.expose());
    assert_eq!(params.len(), 8);
    assert_eq!(params[1].1, client_id);
    assert_eq!(params[2].1, redirect);
    assert_eq!(params[3].1, "openid a&b=c");
    assert_eq!(params[4].1, started.pending.state.expose());
}

// PKCE の `code_challenge` の符号化（RFC 7636 の 4.2）。
#[test]
fn base64url_has_no_padding_and_uses_the_url_alphabet() {
    assert_eq!(base64url(&[0; 32]), "A".repeat(43));
    assert_eq!(base64url(&[0xff; 32]), format!("{}8", "_".repeat(42)));
    assert_eq!(base64url(&[0xfb]), "-w");
    assert_eq!(base64url(&[0, 0]), "AAA");
    assert_eq!(base64url(&[0, 0, 0]), "AAAA");
    // バイトの順と区切りを、値が混ざる入力で確かめる。
    assert_eq!(base64url(&[1, 2]), "AQI");
    assert_eq!(base64url(&[1, 2, 3, 4]), "AQIDBA");
    assert_eq!(base64url(&[1, 2, 3, 4, 5, 6]), "AQIDBAUG");
}

// core と同一の対照表（`base64url_cases.txt`）と突き合わせる。表の同一性は core の結合試験が確かめる。
#[test]
fn base64url_matches_the_shared_table() {
    let mut rows = 0;
    for line in include_str!("base64url_cases.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hex, want) = line
            .split_once(' ')
            .unwrap_or_else(|| panic!("bad row: {line}"));
        assert!(hex.len().is_multiple_of(2), "odd hex: {line}");
        let input: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect();
        assert_eq!(base64url(&input), want, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 9);
}

// 読み: 使えない・紛らわしい登録の設定は受けない。
#[test]
fn invalid_settings_are_rejected() {
    use SettingsRejected::{ClientId, RedirectUri, Scopes};
    let openid: &[&str] = &["openid"];
    for client_id in ["", "a\nb"] {
        assert_eq!(
            settings_with(client_id, CALLBACK, openid).unwrap_err(),
            ClientId
        );
    }
    for redirect in [
        "",
        "http://rp.example/callback",
        "https://",
        "https:///callback",
        "https://?a=b",
        "https://rp.example/callback#f",
        "https://rp.example/call back",
        "https://rp.example/callbáck",
        "https://rp.example\\callback",
        "https://user@rp.example/callback",
        "https://rp.example@other.example/callback",
        "https://rp.example:99999/callback",
        "https://rp.example:0/callback",
        "https://rp.example:/callback",
        "https://rp.example:abc/callback",
        "https://a\"b<c>/callback",
        "https://[/callback",
        "https://[::1]/callback",
    ] {
        assert_eq!(
            settings_with("a", redirect, openid).unwrap_err(),
            RedirectUri,
            "{redirect:?}"
        );
    }
    for scope in [
        &[][..],
        &["profile"][..],
        &["openid", "openid"][..],
        &["openid", ""][..],
        &["openid", "a b"][..],
        &["openid", "a\"b"][..],
        &["openid", "a\\b"][..],
    ] {
        assert_eq!(
            settings_with("a", CALLBACK, scope).unwrap_err(),
            Scopes,
            "{scope:?}"
        );
    }
    assert!(settings_with("a", CALLBACK, openid).is_ok());
    assert!(settings_with("a", "https://rp.example:8443/callback", openid).is_ok());
    // `@` は authority だけで見る。
    assert!(settings_with("a", "https://rp.example/cb@x?to=a@b", openid).is_ok());
}

// DPOL-32 の例外 (iii): 開発の入口で作った発行者でも、開始は `http` を受けない。
#[test]
fn development_issuer_cannot_start_authorization() {
    let issuer = ExpectedIssuer::new_development("http://localhost").unwrap();
    assert_eq!(
        AuthorizationSettings::new(issuer, "a", CALLBACK, scopes(&["openid"]), tolerance())
            .unwrap_err(),
        SettingsRejected::Issuer
    );
}

// 読み: 取得の宛先になる発行者は、設定の時点で使えない形を拒む。
#[test]
fn unusable_issuers_are_rejected() {
    let build = |value: &str| {
        let issuer = ExpectedIssuer::new(value).unwrap();
        AuthorizationSettings::new(issuer, "a", CALLBACK, scopes(&["openid"]), tolerance())
    };
    for issuer in [
        "https://user@issuer.example",
        "https://issuer.example?x=1",
        "https://issuer.example#f",
        "https://issuer.example/a b",
        "https://issuér.example",
        "https://issuer.example\\@other.example",
        "https://issuer.example:99999",
        "https://issuer.example:abc",
        "https://a\"b<c>",
        "https://[",
        "https:///path",
    ] {
        assert_eq!(
            build(issuer).unwrap_err(),
            SettingsRejected::Issuer,
            "{issuer:?}"
        );
    }
    for issuer in [ISSUER, "https://issuer.example:8443/tenant/a"] {
        assert!(build(issuer).is_ok(), "{issuer}");
    }
}

/// URL で使えない文字と、壊れた `%XX`。
const BAD_URL_PARTS: &[&str] = &[
    "\"", "<", ">", "^", "`", "{", "|", "}", "\\", "%", "%2", "%zz", "%2g", "%%20",
];

// 読み: path と query は URL で使える文字と正しい `%XX` だけ（RFC 3986 の 2.1）。host と port は正しい値にする。
#[test]
fn unsafe_characters_and_broken_percent_encoding_are_rejected() {
    for bad in BAD_URL_PARTS {
        let endpoint = format!("{ISSUER}/a{bad}");
        let reply = ProviderMetadata {
            authorization_endpoint: endpoint.clone(),
            ..metadata()
        };
        assert_eq!(
            starter_from(Ok(reply)).unwrap_err(),
            StartRejected::AuthorizationEndpointInvalid,
            "{endpoint:?}"
        );
        for redirect in [format!("{CALLBACK}/a{bad}"), format!("{CALLBACK}?a={bad}")] {
            assert_eq!(
                settings_with("a", &redirect, &["openid"]).unwrap_err(),
                SettingsRejected::RedirectUri,
                "{redirect:?}"
            );
        }
        // 発行者の query は、文字の検査によらず query の拒否でも落ちる。
        for issuer in [format!("{ISSUER}/a{bad}"), format!("{ISSUER}?a={bad}")] {
            let expected = ExpectedIssuer::new(issuer.clone()).unwrap();
            assert_eq!(
                AuthorizationSettings::new(
                    expected,
                    "a",
                    CALLBACK,
                    scopes(&["openid"]),
                    tolerance()
                )
                .unwrap_err(),
                SettingsRejected::Issuer,
                "{issuer:?}"
            );
        }
    }
}

// 読み: 正しい `%XX` と、URL で使える記号は受ける（拒否の陽性対照）。endpoint は書き換えずに載る。
#[test]
fn valid_percent_encoding_and_url_punctuation_are_accepted() {
    const PATH: &str = "/a%20%2F%e3%81%82-._~:@!$&'()*+,;=[]";
    let issuer = format!("{ISSUER}{PATH}");
    let endpoint = format!("{ENDPOINT}{PATH}");
    let redirect = format!("{CALLBACK}{PATH}?q=%2F%e3%81%82&r=/?");
    let settings = AuthorizationSettings::new(
        ExpectedIssuer::new(issuer.clone()).unwrap(),
        "a",
        redirect,
        scopes(&["openid"]),
        tolerance(),
    )
    .unwrap();
    let reply = ProviderMetadata {
        issuer,
        authorization_endpoint: endpoint.clone(),
        ..metadata()
    };
    let starter = ready(AuthorizationStarter::from_metadata_source(
        settings,
        &source(Ok(reply)),
    ))
    .unwrap();
    let started = starter
        .start(&CountingRandom::default(), &FakeSha::default(), &CLOCK)
        .unwrap();
    assert!(
        started
            .redirect
            .expose()
            .starts_with(&format!("{endpoint}?response_type=code&"))
    );
}

// SECR-11: 整形の出力に値を出さない。
#[test]
fn debug_output_has_no_values() {
    let started = starter()
        .start(&CountingRandom::default(), &FakeSha::default(), &CLOCK)
        .unwrap();
    let p = &started.pending;
    let shown = format!(
        "{started:?}{started:#?}{:?}{:?}{:?}{:?}{:?}",
        started.redirect, p, p.state, p.nonce, p.code_verifier
    );
    let shown = format!(
        "{shown}{:?}{:?}",
        started.state_cookie, p.guard.browser_binding
    );
    let binding = cookie_value(started.state_cookie);
    for value in [
        p.state.expose(),
        p.nonce.expose(),
        p.code_verifier.expose(),
        binding.as_str(),
    ] {
        assert!(!shown.contains(value), "value in Debug");
    }
    let name = p.state.cookie_name(&FakeSha::default());
    assert!(!shown.contains(name.as_str()), "name in Debug");
    assert!(!shown.contains("https://"));
}

// OCL-49・CSRF-49: 開始は、その要求の `state` から導いた名前と結び付けの値を持つ Cookie を返す。
#[test]
fn csrf49_each_start_issues_its_own_cookie() {
    let starter = starter();
    let random = CountingRandom::default();
    let mut names = HashSet::new();
    let mut values = HashSet::new();
    for _ in 0..100 {
        let started = starter.start(&random, &FakeSha::default(), &CLOCK).unwrap();
        let pending = &started.pending;
        let name = pending.state.cookie_name(&FakeSha::default());
        let header = started.state_cookie.into_secret();
        let expected = StateSetCookieValue::issue(
            &name,
            &pending.guard.browser_binding,
            StateCookieMaxAge::default(),
            SameSite::default(),
        )
        .into_secret();
        assert!(header.expose() == expected.expose(), "header differs");
        assert!(!header.expose().contains(pending.state.expose()));
        let value = cookie_value(StateSetCookieValue::issue(
            &name,
            &pending.guard.browser_binding,
            StateCookieMaxAge::default(),
            SameSite::default(),
        ));
        assert!(!started.redirect.expose().contains(&value));
        assert!(names.insert(name.as_str().to_owned()));
        assert!(values.insert(value));
    }
}

// OCL-49: 時刻が分からないか期限を表せなければ、認可要求を返さず、乱数も引かない。
#[test]
fn ocl49_unknown_clock_starts_nothing() {
    for now in [None, Some(i64::MAX)] {
        let random = CountingRandom::default();
        let got = starter().start(&random, &FakeSha::default(), &FixedClock(now));
        assert_eq!(got.unwrap_err(), StartRejected::ClockUnavailable, "{now:?}");
        assert_eq!(random.calls.load(Ordering::SeqCst), 0, "{now:?}");
    }
}

struct FailingPut;

impl PendingStartStore for FailingPut {
    fn put(
        &self,
        _: PendingStartKey,
        _: SealedPending,
        _: i64,
    ) -> impl Future<Output = Result<PendingPut, PendingStoreFailed>> + Send {
        std::future::ready(Err(PendingStoreFailed))
    }

    fn peek(
        &self,
        _: &PendingStartKey,
    ) -> impl Future<Output = Result<PendingPeek, PendingStoreFailed>> + Send {
        std::future::ready(Err(PendingStoreFailed))
    }

    fn consume_once(
        &self,
        _: &PendingStartKey,
        _: i64,
    ) -> impl Future<Output = Result<PendingConsume, PendingStoreFailed>> + Send {
        std::future::ready(Err(PendingStoreFailed))
    }

    fn purge_expired(
        &self,
        _: i64,
    ) -> impl Future<Output = Result<u64, PendingStoreFailed>> + Send {
        std::future::ready(Err(PendingStoreFailed))
    }
}

/// 値を共有の偽の暗号の口で置く先。
fn storage<S>(store: &S) -> PendingStorage<'_, S, FakeSeal> {
    PendingStorage {
        store,
        cipher: seal(),
    }
}

/// 常に失敗する暗号の口。
struct FailingSeal;

impl PendingSealPort for FailingSeal {
    fn seal(
        &self,
        _: &PendingContext,
        _: &SecretString,
    ) -> Result<SealedPending, PendingSealFailed> {
        Err(PendingSealFailed)
    }

    fn open(
        &self,
        _: &PendingContext,
        _: &SealedPending,
    ) -> Result<SecretString, PendingSealFailed> {
        Err(PendingSealFailed)
    }
}

// 暗号にできなければ、何も保存せず、URL も Cookie も返さない。
#[test]
fn begin_returns_nothing_and_stores_nothing_when_sealing_fails() {
    let store = MemoryPendingStore::default();
    let sha = FakeSha::default();
    let storage = PendingStorage {
        store: &store,
        cipher: &FailingSeal,
    };
    let got = ready(starter().begin(storage, &RepeatingRandom, &sha, &CLOCK, &[]));
    assert_eq!(got.unwrap_err(), StartRejected::StateSealFailed);
    assert!(store.values().is_empty());
}

// `D-2026-12-30-2` の (3)(a): 保存の口に渡る値に、平文の秘密値が入らない。期限は開始の有効時間のとおり。
#[test]
fn begin_hands_the_store_only_a_sealed_value_and_its_expiry() {
    let store = MemoryPendingStore::default();
    let sha = FakeSha::default();
    let random = CountingRandom::default();
    let mut begun = ready(starter().begin(storage(&store), &random, &sha, &CLOCK, &[])).unwrap();
    let [stored] = &store.values()[..] else {
        panic!("one row");
    };
    let shown = stored.as_secret().expose();
    let params: Vec<(String, SecretString)> = query(begun.redirect.expose())
        .into_iter()
        .map(|(name, value)| (name, SecretString::new(value)))
        .collect();
    for name in ["state", "nonce"] {
        let (_, value) = params.iter().find(|(k, _)| k == name).unwrap();
        assert!(
            !shown.contains(value.expose()),
            "{name} in the stored value"
        );
    }
    let binding = SecretString::new(cookie_value(begun.set_cookies.pop().unwrap()));
    assert!(
        !shown.contains(binding.expose()),
        "binding in the stored value"
    );
    // 3 回目の乱数が `code_verifier` になる。
    let mut third = [0xfb; 32];
    third[..8].copy_from_slice(&3u64.to_be_bytes());
    let verifier = SecretString::new(third.iter().map(|b| format!("{b:02x}")).collect::<String>());
    assert!(
        !shown.contains(verifier.expose()),
        "verifier in the stored value"
    );
    let purge = |now| ready(store.purge_expired(now)).unwrap();
    assert_eq!((purge(1_599), purge(1_600)), (0, 1));
}

/// 毎回同じバイトを返し、同じ `state` を作らせる。
struct RepeatingRandom;

impl RandomSource for RepeatingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomFailed> {
        buf.fill(7);
        Ok(())
    }
}

// OCL-49: 開始した値を保存できたときだけ、URL と Cookie を返す。
#[test]
fn ocl49_begin_returns_only_after_the_values_are_stored() {
    let store = MemoryPendingStore::default();
    let sha = FakeSha::default();
    let begun =
        ready(starter().begin(storage(&store), &RepeatingRandom, &sha, &CLOCK, &[])).unwrap();
    assert_eq!(begun.set_cookies.len(), 1);
    let params = query(begun.redirect.expose());
    let (_, state) = params.iter().find(|(k, _)| k == "state").unwrap();
    let key = PendingStartKey::derive(&SecretString::new(state.as_str()), &sha);
    let stored = ready(store.peek(&key)).unwrap();
    assert!(matches!(stored, PendingPeek::Pending(_)));
}

// SECR-11: 保存できた認可要求の表示に値を出さない。
#[test]
fn secr11_begun_authorization_debug_has_no_values() {
    let store = MemoryPendingStore::default();
    let sha = FakeSha::default();
    let mut begun = ready(starter().begin(
        storage(&store),
        &CountingRandom::default(),
        &sha,
        &CLOCK,
        &[],
    ))
    .unwrap();
    let shown = format!("{begun:?}");
    assert!(
        shown
            == "BegunAuthorization { redirect: AuthorizationRedirect(<redacted>), \
                set_cookies: [StateSetCookieValue(<redacted>)] }",
        "unexpected Debug"
    );
    let shown = format!("{shown}{begun:#?}");
    let params = query(begun.redirect.expose());
    for name in ["state", "nonce", "code_challenge"] {
        let (_, value) = params.iter().find(|(k, _)| k == name).unwrap();
        assert!(!shown.contains(value.as_str()), "{name} in Debug");
    }
    let binding = cookie_value(begun.set_cookies.pop().unwrap());
    assert!(!shown.contains(&binding), "binding in Debug");
}

// OCL-49: 鍵の重なりと保存の失敗では何も返さない。
#[test]
fn ocl49_begin_returns_nothing_when_the_values_cannot_be_stored() {
    let store = MemoryPendingStore::default();
    let sha = FakeSha::default();
    let begin = || ready(starter().begin(storage(&store), &RepeatingRandom, &sha, &CLOCK, &[]));
    assert!(begin().is_ok());
    assert_eq!(begin().unwrap_err(), StartRejected::StateStoreUnavailable);
    let failed = ready(starter().begin(storage(&FailingPut), &RepeatingRandom, &sha, &CLOCK, &[]));
    assert_eq!(failed.unwrap_err(), StartRejected::StateStoreUnavailable);
}

fn presented_cookie(i: usize) -> String {
    format!("__Host-fandhe-state-{i:012}=v")
}

/// `headers` を持つ要求で開始し、返った消去値の名前を整列して返す。
/// 列は消去が先で発行が最後であることと、消去値の形も確かめる。
fn cleared_by_begin(headers: &[&[u8]], random: &dyn RandomSource) -> Vec<String> {
    let store = MemoryPendingStore::default();
    let sha = FakeSha::default();
    let mut begun = ready(starter().begin(storage(&store), random, &sha, &CLOCK, headers)).unwrap();
    let issued = begun.set_cookies.pop().unwrap().into_secret();
    assert!(issued.expose().ends_with("; SameSite=Lax; Max-Age=600"));
    let mut names: Vec<String> = begun
        .set_cookies
        .into_iter()
        .map(|cookie| {
            let header = cookie.into_secret();
            let (name, rest) = header.expose().split_once('=').unwrap();
            assert!(rest == "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
            name.to_owned()
        })
        .collect();
    names.sort();
    names
}

// CSRF-49: 要求に 7 個以上あれば全部の消去値と 1 個の発行値を返し、6 個以下なら消さない。
#[test]
fn csrf49_begin_clears_every_state_cookie_from_seven() {
    let cap = MAX_CLEARED_STATE_COOKIES;
    let max = MAX_STATE_COOKIES;
    for count in [0, max - 1, max, cap.min(max + 1)] {
        let pairs: Vec<String> = (0..count).map(presented_cookie).collect();
        let (first, second) = pairs.split_at(count / 2);
        let (first, second) = (first.join("; "), second.join("; "));
        let headers = [first.as_bytes(), second.as_bytes()];
        let got = cleared_by_begin(&headers, &CountingRandom::default());
        let want: Vec<String> = if count >= max {
            (0..count)
                .map(|i| format!("__Host-fandhe-state-{i:012}"))
                .collect()
        } else {
            Vec::new()
        };
        assert_eq!(got, want, "count={count}");
    }
}

// CSRF-49: 発行する名前は消去の列に入れない（応答のヘッダの順で、新しい Cookie が消えないようにする）。
#[test]
fn csrf49_begin_never_clears_the_cookie_it_issues() {
    let sha = FakeSha::default();
    let started = starter().start(&RepeatingRandom, &sha, &CLOCK).unwrap();
    let issued = started.pending.state.cookie_name(&sha);
    let mut pairs: Vec<String> = (0..6).map(presented_cookie).collect();
    pairs.push(format!("{}=v", issued.as_str()));
    let header = pairs.join("; ");
    let got = cleared_by_begin(&[header.as_bytes()], &RepeatingRandom);
    assert_eq!(got.len(), 6);
    assert!(!got.iter().any(|name| name == issued.as_str()));
}

// SECR-11: 消去値があっても、表示に名前を出さない。
#[test]
fn secr11_begun_authorization_debug_hides_the_cleared_names() {
    let store = MemoryPendingStore::default();
    let header = (0..7).map(presented_cookie).collect::<Vec<_>>().join("; ");
    let begun = ready(starter().begin(
        storage(&store),
        &CountingRandom::default(),
        &FakeSha::default(),
        &CLOCK,
        &[header.as_bytes()],
    ))
    .unwrap();
    assert_eq!(begun.set_cookies.len(), 8);
    assert!(!format!("{begun:?}{begun:#?}").contains("__Host-"));
}

fn strict_starter(max_age: Option<u32>) -> AuthorizationStarter {
    let mut settings = settings_with("client-a", CALLBACK, &["openid"])
        .unwrap()
        .with_state_cookie_same_site(SameSite::Strict);
    if let Some(secs) = max_age {
        settings = settings.with_state_cookie_max_age_secs(secs).unwrap();
    }
    ready(AuthorizationStarter::from_metadata_source(
        settings,
        &source(Ok(metadata())),
    ))
    .unwrap()
}

// CSRF-49: 切り替えた `SameSite` が開始の発行値に出る。有効時間の設定と一緒でも両方が効く。
#[test]
fn csrf49_configured_same_site_reaches_the_issued_cookie() {
    for (max_age, want) in [(None, 600), (Some(30), 30)] {
        let started = strict_starter(max_age)
            .start(&CountingRandom::default(), &FakeSha::default(), &CLOCK)
            .unwrap();
        let header = started.state_cookie.into_secret();
        let suffix = format!("; SameSite=Strict; Max-Age={want}");
        assert!(header.expose().ends_with(&suffix), "{max_age:?}");
    }
}

// CSRF-49: Strict の開始では、消去値も発行値も Strict。Cookie の送られない要求では消去が出ず、
// 2 つの上限が効かない形になる。
#[test]
fn csrf49_strict_begin_emits_strict_for_every_value() {
    let pairs: Vec<String> = (0..MAX_STATE_COOKIES).map(presented_cookie).collect();
    let header = pairs.join("; ");
    let cases: [(&[&[u8]], usize); 2] = [(&[header.as_bytes()], MAX_STATE_COOKIES), (&[], 0)];
    for (headers, cleared) in cases {
        let store = MemoryPendingStore::default();
        let mut begun = ready(strict_starter(None).begin(
            storage(&store),
            &CountingRandom::default(),
            &FakeSha::default(),
            &CLOCK,
            headers,
        ))
        .unwrap();
        let issued = begun.set_cookies.pop().unwrap().into_secret();
        assert!(issued.expose().ends_with("; SameSite=Strict; Max-Age=600"));
        assert_eq!(begun.set_cookies.len(), cleared);
        for cookie in begun.set_cookies {
            let header = cookie.into_secret();
            let (_, rest) = header.expose().split_once('=').unwrap();
            assert!(rest == "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
        }
    }
}
