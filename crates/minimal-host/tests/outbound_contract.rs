//! 外向き通信の契約テストを、試験専用クライアント・変異・外の crate で定義した型に当てる（`HOST-7`・`HOST-24`・`LIB-13`）。
//!
//! 〔モック〕の試験で、確定に数えない（`ACPT-7`）。

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use fandhe_auth_minimal_host::{
    INITIAL_TIME_LIMIT, OutboundCase, OutboundReport, OutboundSettings, OutboundViolation,
    TestOutboundClient, assert_outbound_contract, run_outbound_contract,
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

/// 組込み先の役。入口は crate の外で定義した型を受ける。
struct EmbeddingAdapter(TestOutboundClient);

impl OutboundHttp for EmbeddingAdapter {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.0.send(req).await
    }
}

#[derive(Clone, Copy)]
enum Mutation {
    IgnoresTimeLimit,
    TimeoutAsSuccess,
    TimeoutAsOtherKind,
    NeverResolves,
    AlwaysTimeout,
    ResendsOnTimeout,
    RewritesStatus,
}

struct Mutant {
    inner: TestOutboundClient,
    mutation: Mutation,
}

impl OutboundHttp for Mutant {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        match self.mutation {
            Mutation::NeverResolves => std::future::pending().await,
            Mutation::AlwaysTimeout => Err(OutboundError::Timeout),
            Mutation::IgnoresTimeLimit => self.inner.send(req).await,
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
            // `inner` の打ち切り時間は半分にしてあり、2 回の合計が設定の時間になる。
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
        }
    }
}

fn run_mutant(mutation: Mutation) -> OutboundReport {
    block_on(run_outbound_contract(move |settings| {
        let settings = match mutation {
            Mutation::IgnoresTimeLimit => settings.clone().with_time_limit(Duration::from_secs(30)),
            Mutation::ResendsOnTimeout => {
                settings.clone().with_time_limit(settings.time_limit() / 2)
            }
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
    let report = block_on(run_outbound_contract(client));
    assert_eq!((report.ran(), report.failures()), (4, &[][..]));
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
    assert_eq!(unresolved.len(), 4);
}

#[test]
fn always_timing_out_is_detected() {
    let failures = run_mutant(Mutation::AlwaysTimeout).failures().to_vec();
    assert!(failures.contains(&(OutboundCase::Success, OutboundViolation::Failed)));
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
        expected(&[OutboundCase::Success], OutboundViolation::WrongStatus)
    );
}
