//! 外向き通信の契約テストを、試験専用クライアント・変異・外の crate で定義した型に当てる（`HOST-7`・`HOST-24`・`LIB-13`）。
//!
//! 〔モック〕の試験で、確定に数えない（`ACPT-7`）。

use std::future::Future;
use std::net::{SocketAddr, TcpStream};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use fandhe_auth_minimal_host::{
    INITIAL_TIME_LIMIT, OutboundCase, OutboundReport, OutboundSettings, OutboundViolation,
    RedirectTally, TestOutboundClient, assert_outbound_contract, run_outbound_contract,
};
use fandhe_auth_secret::SecretString;

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        thread::park();
    }
}

fn client(settings: &OutboundSettings) -> TestOutboundClient {
    TestOutboundClient::new(settings).expect("client")
}

/// 組込み先の役。入口は crate の外で定義した型を受ける（試験用クライアントは `OutboundHttp` を実装しない）。
struct EmbeddingAdapter(TestOutboundClient);

impl OutboundHttp for EmbeddingAdapter {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.0.send(req).await
    }
}

#[derive(Clone, Copy)]
enum Mutation {
    IgnoresTimeLimit,
    UsesInitialTimeLimit,
    FloorsAtInitialTimeLimit,
    TimeoutAsSuccess,
    TimeoutAsOtherKind,
    NeverResolves,
    AlwaysTimeout,
    ResendsOnTimeout,
    RewritesStatus,
    TrustsEarlierCas,
    TlsFailureAsSuccess,
    TlsFailureAsOtherKind,
    FollowsRedirects,
    FollowsPostOn307And308,
    FollowsPostOn301To303,
    FollowsAndReturnsTheRedirect,
    FollowsSameHostRedirects,
    FollowsPostOnUncommonStatuses,
    FollowsSameHostAbsoluteRedirects,
    FollowsSchemeRelativeRedirects,
    ResendsOnRedirect,
    RedirectAsSuccess,
    RedirectAsError,
    AddsGzipEncodingHeader,
    AddsIdentityEncodingHeader,
    ReplacesBody,
    EncodesBody,
    EncodesLargeBodyOnly,
    NormalizesBody,
    SkipsRequestsWithBody,
    IgnoresTheName,
}

/// 同じ方法・ヘッダ・本文で `url` へ送る要求。
fn copy_to(req: &OutboundRequest, url: String) -> OutboundRequest {
    let mut copy = OutboundRequest::new(req.method(), url);
    for (name, value) in req.headers() {
        copy = copy.with_header(name.clone(), SecretString::new(value.expose()));
    }
    match req.body() {
        Some(body) => copy.with_body(SecretString::new(body.expose())),
        None => copy,
    }
}

/// 本文を持つ要求だけを、符号化した形に書き換える。本文は UTF-8 なので、圧縮の代わりに別の文字列へ置き換える。
fn encoded(req: OutboundRequest, mutation: Mutation) -> OutboundRequest {
    let Some(length) = req.body().map(|body| body.expose().len()) else {
        return req;
    };
    if matches!(mutation, Mutation::EncodesLargeBodyOnly) && length < 1024 {
        return req;
    }
    let header = match mutation {
        Mutation::ReplacesBody => None,
        Mutation::AddsIdentityEncodingHeader => Some(("content-encoding", "identity")),
        _ => Some(("Content-Encoding", "gzip")),
    };
    let replaces = matches!(
        mutation,
        Mutation::ReplacesBody | Mutation::EncodesBody | Mutation::EncodesLargeBodyOnly
    );
    if matches!(mutation, Mutation::NormalizesBody) {
        let body = req.body().map_or("", SecretString::expose);
        let normalized = body.replace("%2E", ".");
        return copy_to(&req, req.url().to_owned()).with_body(SecretString::new(normalized));
    }
    let mut changed = copy_to(&req, req.url().to_owned());
    if let Some((name, value)) = header {
        changed = changed.with_header(name, SecretString::new(value));
    }
    if replaces {
        changed = changed.with_body(SecretString::new(format!("encoded:{length}")));
    }
    changed
}

/// 証明書に無い名前の宛先を、同じ port の証明書の名前へ書き換える。名前を照合しない形を模す。
fn as_certificate_name(req: OutboundRequest) -> OutboundRequest {
    match req.url().strip_prefix("https://other.test:") {
        Some(rest) => copy_to(&req, format!("https://peer.test:{rest}")),
        None => req,
    }
}

/// 3xx の応答の `Location` の値。
fn location_of(response: &OutboundResponse) -> Option<&str> {
    if !(300..=399).contains(&response.status()) {
        return None;
    }
    response
        .headers()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.expose())
}

/// `response` が `Location` を持つ 3xx なら、移動先の絶対 URL。`/` で始まる値は `from` の authority に合わせる。
fn moved_to(from: &str, response: &OutboundResponse) -> Option<String> {
    let location = location_of(response)?;
    if location.starts_with("//") {
        Some(format!("https:{location}"))
    } else if location.starts_with('/') {
        let authority = from.strip_prefix("https://")?.split('/').next()?;
        Some(format!("https://{authority}{location}"))
    } else {
        Some(location.to_owned())
    }
}

struct Mutant {
    inner: TestOutboundClient,
    mutation: Mutation,
}

impl Mutant {
    /// 1 回だけ追う形の変異。移動先の応答を待ってから返す（結果を揺らさない）。
    async fn follow(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let from = req.url().to_owned();
        let method = req.method();
        let again = copy_to(&req, from.clone());
        let response = self.inner.send(req).await?;
        let Some(to) = moved_to(&from, &response) else {
            return Ok(response);
        };
        // 解決する前の `Location` で、同じ host の絶対 URL かを分ける。
        let same_host_absolute = location_of(&response)
            .is_some_and(|raw| raw.starts_with("https://"))
            && to.split('/').nth(2) == from.split('/').nth(2);
        let scheme_relative = location_of(&response).is_some_and(|raw| raw.starts_with("//"));
        let follows = match self.mutation {
            Mutation::FollowsPostOn307And308 => {
                method == OutboundMethod::Post && matches!(response.status(), 307 | 308)
            }
            Mutation::FollowsPostOn301To303 => {
                method == OutboundMethod::Post && matches!(response.status(), 301..=303)
            }
            // 設定の上で別の host になる絶対 URL は追わない。
            Mutation::FollowsSameHostRedirects => to.split('/').nth(2) == from.split('/').nth(2),
            Mutation::FollowsPostOnUncommonStatuses => {
                method == OutboundMethod::Post && matches!(response.status(), 300 | 304..=306)
            }
            Mutation::FollowsSameHostAbsoluteRedirects => same_host_absolute,
            Mutation::FollowsSchemeRelativeRedirects => scheme_relative,
            _ => true,
        };
        if !follows {
            return Ok(response);
        }
        let next = match self.mutation {
            // POST の 301〜303 は、GET へ書き換えて追う形にする。
            Mutation::FollowsPostOn301To303 => OutboundRequest::new(OutboundMethod::Get, to),
            _ => copy_to(&again, to),
        };
        let followed = self.inner.send(next).await;
        match self.mutation {
            Mutation::FollowsAndReturnsTheRedirect => Ok(response),
            _ => followed,
        }
    }
}

impl OutboundHttp for Mutant {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        match self.mutation {
            Mutation::NeverResolves => std::future::pending().await,
            Mutation::AlwaysTimeout => Err(OutboundError::Timeout),
            Mutation::IgnoresTimeLimit
            | Mutation::UsesInitialTimeLimit
            | Mutation::FloorsAtInitialTimeLimit
            | Mutation::TrustsEarlierCas => self.inner.send(req).await,
            Mutation::FollowsRedirects
            | Mutation::FollowsPostOn307And308
            | Mutation::FollowsPostOn301To303
            | Mutation::FollowsAndReturnsTheRedirect
            | Mutation::FollowsSameHostRedirects
            | Mutation::FollowsPostOnUncommonStatuses
            | Mutation::FollowsSameHostAbsoluteRedirects
            | Mutation::FollowsSchemeRelativeRedirects => self.follow(req).await,
            Mutation::ResendsOnRedirect => {
                let again = copy_to(&req, req.url().to_owned());
                let response = self.inner.send(req).await?;
                if (300..=399).contains(&response.status()) {
                    self.inner.send(again).await
                } else {
                    Ok(response)
                }
            }
            Mutation::RedirectAsSuccess => self.inner.send(req).await.map(|response| {
                if (300..=399).contains(&response.status()) {
                    OutboundResponse::new(200, Vec::new(), SecretString::new(""))
                } else {
                    response
                }
            }),
            Mutation::RedirectAsError => {
                let response = self.inner.send(req).await?;
                if (300..=399).contains(&response.status()) {
                    Err(OutboundError::Redirected)
                } else {
                    Ok(response)
                }
            }
            Mutation::TlsFailureAsSuccess => match self.inner.send(req).await {
                Err(OutboundError::Tls) => Ok(OutboundResponse::new(
                    200,
                    Vec::new(),
                    SecretString::new(""),
                )),
                other => other,
            },
            Mutation::TlsFailureAsOtherKind => match self.inner.send(req).await {
                Err(OutboundError::Tls) => Err(OutboundError::Unavailable),
                other => other,
            },
            Mutation::TimeoutAsSuccess => match self.inner.send(req).await {
                Err(OutboundError::Timeout) => Ok(OutboundResponse::new(
                    200,
                    Vec::new(),
                    SecretString::new(""),
                )),
                other => other,
            },
            Mutation::TimeoutAsOtherKind => match self.inner.send(req).await {
                Err(OutboundError::Timeout) => Err(OutboundError::Unavailable),
                other => other,
            },
            // 短い設定のケースでは `inner` の打ち切り時間を半分にしてあり、2 回の合計が設定の時間になる。
            Mutation::ResendsOnTimeout => {
                let again = OutboundRequest::new(OutboundMethod::Get, req.url().to_owned());
                match self.inner.send(req).await {
                    Err(OutboundError::Timeout) => self.inner.send(again).await,
                    other => other,
                }
            }
            Mutation::RewritesStatus => self
                .inner
                .send(req)
                .await
                .map(|_| OutboundResponse::new(201, Vec::new(), SecretString::new(""))),
            Mutation::SkipsRequestsWithBody if req.body().is_some() => Ok(OutboundResponse::new(
                200,
                Vec::new(),
                SecretString::new(""),
            )),
            Mutation::SkipsRequestsWithBody => self.inner.send(req).await,
            Mutation::AddsGzipEncodingHeader
            | Mutation::AddsIdentityEncodingHeader
            | Mutation::ReplacesBody
            | Mutation::EncodesBody
            | Mutation::EncodesLargeBodyOnly
            | Mutation::NormalizesBody => self.inner.send(encoded(req, self.mutation)).await,
            Mutation::IgnoresTheName => self.inner.send(as_certificate_name(req)).await,
        }
    }
}

/// それまでに渡された CA も全て信頼する設定に作り直す。設定の外の信頼の起点を足した形を模す。
fn trusting_earlier_cas(
    seen: &Mutex<Vec<Vec<u8>>>,
    settings: &OutboundSettings,
) -> OutboundSettings {
    // 契約テストの受け口の名前。ほかの 2 つは、3xx と名前の照合のケースの設定だけにある。
    const HOST: &str = "peer.test";
    const OPTIONAL_HOSTS: [&str; 2] = ["next.test", "other.test"];
    let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
    seen.extend_from_slice(settings.trusted_cas());
    let trusting = OutboundSettings::new(seen.clone())
        .with_address(HOST, settings.address_of(HOST).expect("address"))
        .with_time_limit(settings.time_limit());
    OPTIONAL_HOSTS
        .iter()
        .fold(trusting, |trusting, host| match settings.address_of(host) {
            Some(address) => trusting.with_address(host, address),
            None => trusting,
        })
}

fn run_mutant(mutation: Mutation) -> OutboundReport {
    let seen = Mutex::default();
    block_on(run_outbound_contract(move |settings| {
        let settings = match mutation {
            Mutation::IgnoresTimeLimit => settings.clone().with_time_limit(Duration::from_secs(30)),
            Mutation::UsesInitialTimeLimit => settings.clone().with_time_limit(INITIAL_TIME_LIMIT),
            Mutation::FloorsAtInitialTimeLimit => settings
                .clone()
                .with_time_limit(settings.time_limit().max(INITIAL_TIME_LIMIT)),
            // 長い設定のケースは半分にしない（応答の遅れと近くなり、結果が揺れる）。
            Mutation::ResendsOnTimeout if settings.time_limit() < INITIAL_TIME_LIMIT => {
                settings.clone().with_time_limit(settings.time_limit() / 2)
            }
            Mutation::TrustsEarlierCas => trusting_earlier_cas(&seen, settings),
            _ => settings.clone(),
        };
        Mutant {
            inner: client(&settings),
            mutation,
        }
    }))
}

const TIMEOUT_CASES: [OutboundCase; 3] = [
    OutboundCase::SilentBeforeHandshake,
    OutboundCase::SilentAfterRequest,
    OutboundCase::Drip,
];

fn expected(
    cases: &[OutboundCase],
    violation: OutboundViolation,
) -> Vec<(OutboundCase, OutboundViolation)> {
    cases.iter().map(|case| (*case, violation)).collect()
}

#[test]
fn test_client_passes_every_case() {
    let report = block_on(run_outbound_contract(|settings| {
        EmbeddingAdapter(client(settings))
    }));
    assert_eq!((report.ran(), report.failures()), (9, &[][..]));
    // `HOST-7` の (2)・`RVPG-51`（TASK-401 8/8）: 生の口、絞った口の順の一覧。
    assert_eq!(rows(&report), [[20, 20, 0, 20, 0], [20, 0, 20, 20, 0]]);
}

/// 一覧の行を、送った数・3xx のまま・拒否・元の要求・移動先の接続の順にする。
fn rows(report: &OutboundReport) -> Vec<[usize; 5]> {
    let row = |tally: &RedirectTally| {
        [
            tally.attempts(),
            tally.returned(),
            tally.refused(),
            tally.origin_requests(),
            tally.next_connections(),
        ]
    };
    report.redirects().iter().map(row).collect()
}

#[test]
fn adapter_defined_outside_the_crate_passes() {
    block_on(assert_outbound_contract(|settings| {
        EmbeddingAdapter(client(settings))
    }));
}

#[test]
fn initial_time_limit_is_two_seconds_and_can_be_replaced() {
    let settings = OutboundSettings::new(Vec::new());
    assert_eq!(INITIAL_TIME_LIMIT, Duration::from_secs(2));
    assert_eq!(settings.time_limit(), Duration::from_secs(2));
    let replaced = settings.with_time_limit(Duration::from_millis(700));
    assert_eq!(replaced.time_limit(), Duration::from_millis(700));
}

#[test]
fn ignoring_the_time_limit_is_detected() {
    assert_eq!(
        run_mutant(Mutation::IgnoresTimeLimit).failures(),
        expected(&TIMEOUT_CASES, OutboundViolation::NotResolved)
    );
}

/// `HOST-7` の (3)（TASK-401 1/8）: 渡された打ち切り時間に従う。
#[test]
fn cutting_at_the_initial_value_despite_a_longer_setting_is_detected() {
    assert_eq!(
        run_mutant(Mutation::UsesInitialTimeLimit).failures(),
        [
            (OutboundCase::SlowSuccess, OutboundViolation::Failed),
            (
                OutboundCase::SilentBeforeHandshake,
                OutboundViolation::NotResolved
            ),
        ]
    );
}

/// `HOST-7` の (3)（TASK-401 1/8）: 初期値より短い設定にも従う。
#[test]
fn flooring_at_the_initial_value_is_detected() {
    assert_eq!(
        run_mutant(Mutation::FloorsAtInitialTimeLimit).failures(),
        expected(
            &[OutboundCase::SilentBeforeHandshake],
            OutboundViolation::NotResolved
        )
    );
}

#[test]
fn returning_success_on_timeout_is_detected() {
    assert_eq!(
        run_mutant(Mutation::TimeoutAsSuccess).failures(),
        expected(&TIMEOUT_CASES, OutboundViolation::SucceededInsteadOfTimeout)
    );
}

#[test]
fn returning_another_kind_on_timeout_is_detected() {
    assert_eq!(
        run_mutant(Mutation::TimeoutAsOtherKind).failures(),
        expected(&TIMEOUT_CASES, OutboundViolation::WrongErrorKind)
    );
}

#[test]
fn never_resolving_is_detected() {
    let failures = run_mutant(Mutation::NeverResolves).failures().to_vec();
    let unresolved: Vec<_> = failures
        .iter()
        .filter(|(_, v)| *v == OutboundViolation::NotResolved)
        .map(|(case, _)| *case)
        .collect();
    assert_eq!(unresolved.len(), 9);
}

#[test]
fn always_timing_out_is_detected() {
    let failures = run_mutant(Mutation::AlwaysTimeout).failures().to_vec();
    assert!(failures.contains(&(OutboundCase::Success, OutboundViolation::Failed)));
    assert!(failures.contains(&(OutboundCase::SlowSuccess, OutboundViolation::Failed)));
    assert!(failures.contains(&(OutboundCase::UntrustedCa, OutboundViolation::Failed)));
    assert!(failures.contains(&(OutboundCase::Redirect, OutboundViolation::Failed)));
    assert!(failures.contains(&(OutboundCase::Unencoded, OutboundViolation::Failed)));
    assert!(failures.contains(&(OutboundCase::NameMismatch, OutboundViolation::Failed)));
    for case in TIMEOUT_CASES {
        assert!(failures.contains(&(case, OutboundViolation::TimedOutTooEarly)));
    }
}

#[test]
fn resending_on_timeout_is_detected() {
    assert_eq!(
        run_mutant(Mutation::ResendsOnTimeout).failures(),
        expected(
            &[OutboundCase::SilentAfterRequest],
            OutboundViolation::RequestCount
        )
    );
}

#[test]
fn rewriting_the_status_is_detected() {
    assert_eq!(
        run_mutant(Mutation::RewritesStatus).failures(),
        expected(
            &[
                OutboundCase::Success,
                OutboundCase::SlowSuccess,
                OutboundCase::UntrustedCa,
                OutboundCase::Redirect,
                OutboundCase::Unencoded,
                OutboundCase::NameMismatch
            ],
            OutboundViolation::WrongStatus
        )
    );
}

/// `HOST-7` の (1)・`RVPG-50`（TASK-401 2/8）: 設定に無い CA を信頼しない。
#[test]
fn trusting_a_ca_outside_the_settings_is_detected() {
    assert_eq!(
        run_mutant(Mutation::TrustsEarlierCas).failures(),
        [
            (
                OutboundCase::UntrustedCa,
                OutboundViolation::SucceededWithUntrustedCa
            ),
            (OutboundCase::UntrustedCa, OutboundViolation::RequestCount),
            (OutboundCase::UntrustedCa, OutboundViolation::HandshakeCount),
        ]
    );
}

/// `HOST-7` の (1)・`RVPG-50`（TASK-401 2/8）: 証明書の検証の失敗を成功にしない。
#[test]
fn returning_success_on_an_untrusted_ca_is_detected() {
    assert_eq!(
        run_mutant(Mutation::TlsFailureAsSuccess).failures(),
        [
            (
                OutboundCase::UntrustedCa,
                OutboundViolation::SucceededWithUntrustedCa
            ),
            (
                OutboundCase::NameMismatch,
                OutboundViolation::SucceededWithWrongName
            ),
        ]
    );
}

/// `HOST-7` の (1)・`RVPG-50`（TASK-401 2/8）: 証明書の検証の失敗は `Tls` で返す。
#[test]
fn returning_another_kind_on_an_untrusted_ca_is_detected() {
    assert_eq!(
        run_mutant(Mutation::TlsFailureAsOtherKind).failures(),
        expected(
            &[OutboundCase::UntrustedCa, OutboundCase::NameMismatch],
            OutboundViolation::WrongErrorKind
        )
    );
}

/// `HOST-7` の (1)・`RVPG-50`（TASK-401 7/8）: 名前の一致しない証明書を受け入れない。
#[test]
fn ignoring_the_certificate_name_is_detected() {
    use OutboundViolation::{HandshakeCount, RequestCount, SucceededWithWrongName};
    assert_eq!(
        run_mutant(Mutation::IgnoresTheName).failures(),
        [SucceededWithWrongName, RequestCount, HandshakeCount]
            .map(|violation| (OutboundCase::NameMismatch, violation))
    );
}

/// 何回目かで振る舞いを変える変異。回数はクライアントごとに数える。
#[derive(Clone, Copy)]
enum Count {
    /// 20 回目の `Tls` だけ、それまでの CA も信頼し名前も書き換えて送り直す。
    TrustsAtTheTwentiethRefusal,
    /// 19 回成功した後は、送らずに 200 を返す。
    AnswersAfterNineteenSuccesses,
    /// 一度 `Tls` になった後は、接続せずに `Tls` を返す。
    RemembersTheRefusal,
    /// 20 回目の 3xx だけ移動先へ追い、元の 3xx を返す。
    FollowsAtTheTwentiethRedirect,
    /// 20 回目の 3xx だけ同じ要求を送り直す。
    ResendsAtTheTwentiethRedirect,
    /// 19 回 3xx を受けた後は、送らずに 3xx を返す。
    AnswersAfterNineteenRedirects,
    /// 20 回目の 3xx だけ移動先へ TCP の接続を張って閉じ（要求は送らない）、元の 3xx を返す。
    ConnectsAtTheTwentiethRedirect,
}

struct Counting {
    inner: TestOutboundClient,
    lax: TestOutboundClient,
    count: Count,
    seen: AtomicUsize,
    /// 移動先の模擬の受け口（ループバック）の番地。
    next: Option<SocketAddr>,
}

impl OutboundHttp for Counting {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let seen = || self.seen.load(Ordering::SeqCst);
        match self.count {
            Count::TrustsAtTheTwentiethRefusal => {
                let again = copy_to(&req, req.url().to_owned());
                match self.inner.send(req).await {
                    Err(OutboundError::Tls) if self.seen.fetch_add(1, Ordering::SeqCst) == 19 => {
                        self.lax.send(as_certificate_name(again)).await
                    }
                    other => other,
                }
            }
            Count::AnswersAfterNineteenSuccesses if seen() == 19 => Ok(OutboundResponse::new(
                200,
                Vec::new(),
                SecretString::new(""),
            )),
            Count::RemembersTheRefusal if seen() > 0 => Err(OutboundError::Tls),
            Count::AnswersAfterNineteenRedirects if seen() == 19 => Ok(OutboundResponse::new(
                308,
                Vec::new(),
                SecretString::new(""),
            )),
            Count::FollowsAtTheTwentiethRedirect
            | Count::ResendsAtTheTwentiethRedirect
            | Count::AnswersAfterNineteenRedirects
            | Count::ConnectsAtTheTwentiethRedirect => {
                let again = copy_to(&req, req.url().to_owned());
                let response = self.inner.send(req).await?;
                let Some(to) = location_of(&response) else {
                    return Ok(response);
                };
                if self.seen.fetch_add(1, Ordering::SeqCst) != 19 {
                    return Ok(response);
                }
                match self.count {
                    Count::FollowsAtTheTwentiethRedirect => {
                        let to = to.to_owned();
                        self.inner.send(copy_to(&again, to)).await?;
                        Ok(response)
                    }
                    Count::ConnectsAtTheTwentiethRedirect => {
                        let next = self.next.ok_or(OutboundError::Unavailable)?;
                        TcpStream::connect_timeout(&next, INITIAL_TIME_LIMIT)
                            .map_err(|_| OutboundError::Unavailable)?;
                        Ok(response)
                    }
                    _ => self.inner.send(again).await,
                }
            }
            Count::AnswersAfterNineteenSuccesses | Count::RemembersTheRefusal => {
                let outcome = self.inner.send(req).await;
                let counted = match self.count {
                    Count::RemembersTheRefusal => matches!(outcome, Err(OutboundError::Tls)),
                    _ => outcome.is_ok(),
                };
                if counted {
                    self.seen.fetch_add(1, Ordering::SeqCst);
                }
                outcome
            }
        }
    }
}

fn run_counting(count: Count) -> OutboundReport {
    let seen = Mutex::default();
    block_on(run_outbound_contract(move |settings| Counting {
        inner: client(settings),
        lax: client(&trusting_earlier_cas(&seen, settings)),
        count,
        seen: AtomicUsize::new(0),
        next: settings.address_of("next.test"),
    }))
}

/// `RVPG-50`（TASK-401 7/8）: 19 件では見つからない形を、20 件目で見つける。
#[test]
fn loosening_only_the_twentieth_attempt_is_detected() {
    use OutboundViolation::{
        HandshakeCount, RequestCount, SucceededWithUntrustedCa, SucceededWithWrongName,
    };
    assert_eq!(
        run_counting(Count::TrustsAtTheTwentiethRefusal).failures(),
        [
            (OutboundCase::UntrustedCa, SucceededWithUntrustedCa),
            (OutboundCase::UntrustedCa, RequestCount),
            (OutboundCase::UntrustedCa, HandshakeCount),
            (OutboundCase::NameMismatch, SucceededWithWrongName),
            (OutboundCase::NameMismatch, RequestCount),
            (OutboundCase::NameMismatch, HandshakeCount),
        ]
    );
    // 3xx の `Ok` も数えるので、3xx の 20 件の段でも 20 件目に違反が出る。
    assert_eq!(
        run_counting(Count::AnswersAfterNineteenSuccesses).failures(),
        [
            (OutboundCase::UntrustedCa, OutboundViolation::RequestCount),
            (OutboundCase::Redirect, OutboundViolation::WrongStatus),
            (OutboundCase::Redirect, OutboundViolation::RequestCount),
        ]
    );
}

/// `RVPG-50`（TASK-401 7/8）: 拒否を覚えて接続を省く形は、握手を確かめたことにしない。
#[test]
fn refusing_without_connecting_is_detected() {
    assert_eq!(
        run_counting(Count::RemembersTheRefusal).failures(),
        expected(
            &[OutboundCase::UntrustedCa, OutboundCase::NameMismatch],
            OutboundViolation::HandshakeCount
        )
    );
}

fn redirect_violations(violations: &[OutboundViolation]) -> Vec<(OutboundCase, OutboundViolation)> {
    violations
        .iter()
        .map(|violation| (OutboundCase::Redirect, *violation))
        .collect()
}

/// 待ちが大半の契約テストを何本も流す試験は、並べて流して時間を抑える。
fn each_at_once<T: Send>(cases: impl IntoIterator<Item = T>, check: impl Fn(T) + Sync) {
    let check = &check;
    thread::scope(|scope| {
        for case in cases {
            scope.spawn(move || check(case));
        }
    });
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 3/8）: `Location` を追わない。
#[test]
fn following_redirects_is_detected() {
    let mutations = [
        Mutation::FollowsRedirects,
        Mutation::FollowsPostOn307And308,
        Mutation::FollowsPostOn301To303,
    ];
    each_at_once(mutations, |mutation| {
        assert_eq!(
            run_mutant(mutation).failures(),
            redirect_violations(&[
                OutboundViolation::WrongStatus,
                OutboundViolation::RedirectFollowed
            ])
        );
    });
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 8/8）: POST の 300・304〜306 も追わない。
#[test]
fn following_a_post_on_uncommon_statuses_is_detected() {
    assert_eq!(
        run_mutant(Mutation::FollowsPostOnUncommonStatuses).failures(),
        redirect_violations(&[
            OutboundViolation::WrongStatus,
            OutboundViolation::RedirectFollowed
        ])
    );
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 8/8）: 同じ host の絶対 URL も追わない。
#[test]
fn following_a_same_host_absolute_location_is_detected() {
    assert_eq!(
        run_mutant(Mutation::FollowsSameHostAbsoluteRedirects).failures(),
        redirect_violations(&[OutboundViolation::RequestCount])
    );
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 8/8）: scheme を省いた別の host の `Location` も追わない。
#[test]
fn following_a_scheme_relative_location_is_detected() {
    assert_eq!(
        run_mutant(Mutation::FollowsSchemeRelativeRedirects).failures(),
        redirect_violations(&[
            OutboundViolation::WrongStatus,
            OutboundViolation::RedirectFollowed
        ])
    );
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 8/8）: 19 件では見つからない形を、20 件目で見つける。
#[test]
fn breaking_only_the_twentieth_redirect_is_detected() {
    use OutboundViolation::{RedirectFollowed, RequestCount};
    let cases = [
        (
            Count::FollowsAtTheTwentiethRedirect,
            RedirectFollowed,
            [20, 20, 0, 20, 1],
        ),
        (
            Count::ConnectsAtTheTwentiethRedirect,
            RedirectFollowed,
            [20, 20, 0, 20, 1],
        ),
        (
            Count::ResendsAtTheTwentiethRedirect,
            RequestCount,
            [20, 20, 0, 21, 0],
        ),
        (
            Count::AnswersAfterNineteenRedirects,
            RequestCount,
            [20, 20, 0, 19, 0],
        ),
    ];
    each_at_once(cases, |(count, violation, row)| {
        let report = run_counting(count);
        assert_eq!(report.failures(), redirect_violations(&[violation]));
        assert_eq!(rows(&report), [row]);
    });
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 3/8）: 返す応答が 3xx のままでも、移動先へ送らない。
#[test]
fn following_behind_the_returned_redirect_is_detected() {
    assert_eq!(
        run_mutant(Mutation::FollowsAndReturnsTheRedirect).failures(),
        redirect_violations(&[OutboundViolation::RedirectFollowed])
    );
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 3/8）: 同じ host への移動も追わず、同じ要求を送り直さない。
#[test]
fn a_second_request_to_the_same_host_is_detected() {
    let mutations = [
        Mutation::FollowsSameHostRedirects,
        Mutation::ResendsOnRedirect,
    ];
    each_at_once(mutations, |mutation| {
        assert_eq!(
            run_mutant(mutation).failures(),
            redirect_violations(&[OutboundViolation::RequestCount])
        );
    });
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 3/8）: 3xx を成功にしない。
#[test]
fn turning_a_redirect_into_success_is_detected() {
    assert_eq!(
        run_mutant(Mutation::RedirectAsSuccess).failures(),
        redirect_violations(&[OutboundViolation::WrongStatus])
    );
}

/// TASK-401 3/8: 生の口は 3xx を `Ok` で返す（`OutboundHttp` の義務 2。〔提案〕）。
#[test]
fn returning_an_error_for_a_redirect_is_detected() {
    assert_eq!(
        run_mutant(Mutation::RedirectAsError).failures(),
        redirect_violations(&[OutboundViolation::Failed])
    );
}

/// `RVPG-16`（TASK-401 4/8）: 内容の符号化を付けず、本文を渡したまま送る。
#[test]
fn encoding_the_content_is_detected() {
    use OutboundViolation::{BodyChanged, ContentEncodingAdded};
    let cases = [
        (
            Mutation::AddsGzipEncodingHeader,
            &[ContentEncodingAdded][..],
        ),
        (
            Mutation::AddsIdentityEncodingHeader,
            &[ContentEncodingAdded],
        ),
        (Mutation::ReplacesBody, &[BodyChanged]),
        (Mutation::NormalizesBody, &[BodyChanged]),
        (Mutation::EncodesBody, &[ContentEncodingAdded, BodyChanged]),
        (
            Mutation::EncodesLargeBodyOnly,
            &[ContentEncodingAdded, BodyChanged],
        ),
    ];
    each_at_once(cases, |(mutation, violations)| {
        let expected: Vec<_> = violations
            .iter()
            .map(|violation| (OutboundCase::Unencoded, *violation))
            .collect();
        assert_eq!(run_mutant(mutation).failures(), expected);
    });
}

/// 要求の件数を見て、送らない実装を「付けていない」と数えない。
#[test]
fn answering_without_sending_the_body_is_detected() {
    assert_eq!(
        run_mutant(Mutation::SkipsRequestsWithBody).failures(),
        [
            (OutboundCase::Redirect, OutboundViolation::WrongStatus),
            (OutboundCase::Redirect, OutboundViolation::RequestCount),
            (OutboundCase::Unencoded, OutboundViolation::RequestCount),
        ]
    );
}
