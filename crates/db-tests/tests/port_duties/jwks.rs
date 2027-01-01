//! 鍵の取得の口の正しい模擬と壊した模擬。

use fandhe_auth_core::external_login::{PluginError, ValidConnection};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundError, OutboundHttp, OutboundMethod, OutboundRequest,
};
use fandhe_auth_db_tests::suite::{JwksFetchUnderTest, jwks_fetch_report};

use crate::{LIMIT, advance, check_mutants, failed, is_unclean, unconfirmed};

const MAX: usize = 4096;

const SENDS: &str = "sends only to the registered jwks_uri";
const BODY_URL: &str = "does not follow URLs in the body";
const NO_REDIRECT: &str = "does not follow a redirect";
const EXACT: &str = "accepts a body of exactly the limit";
const OVER: &str = "rejects a body one byte over the limit";
const TIMEOUT: &str = "reports a timeout as unavailable";
const UNREACHABLE: &str = "reports a connection failure as unavailable";
const TLS: &str = "reports a TLS failure as unavailable";
const DENIED: &str = "reports a denied destination as unavailable";
const SERVER: &str = "reports a 5xx response as unavailable";
const STATUS: &str = "rejects a non-success status";
const BROKEN: &str = "rejects a broken body";
const EMPTY: &str = "rejects an empty key set";
const OTHER_PORT: &str = "does not send through another connection's port";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flaw {
    None,
    FixedUrl,
    SkipsTheOutbound,
    FollowsBodyUrl,
    FollowsRedirect,
    IgnoresLimit,
    StrictLimit,
    SwallowsErrors,
    TimeoutIsInvalid,
    UnavailableIsInvalid,
    ServerErrorIsInvalid,
    StatusIgnored,
    BrokenIsSuccess,
    EmptyIsSuccess,
    IgnoresConnection,
    TlsIsSuccess,
    DeniedIsSuccess,
    /// 壊した形ではない。失敗のとき、同じ `jwks_uri` へ 1 回送り直す。
    RetriesSameUrl,
}

/// 2 つ目は、申告する本文の上限。
struct Fetcher(Flaw, usize);

impl JwksFetchUnderTest for Fetcher {
    fn max_body_len(&self) -> usize {
        self.1
    }

    async fn fetch<H: OutboundHttp>(
        &self,
        connection: &ValidConnection,
        outbound: &ConnectionOutbound<'_, H>,
    ) -> Result<(), PluginError> {
        let (flaw, max) = (self.0, self.1);
        if flaw == Flaw::SkipsTheOutbound {
            return Ok(());
        }
        if flaw != Flaw::IgnoresConnection && outbound.connection_id() != connection.connection_id()
        {
            return Err(PluginError::IdpUnavailable);
        }
        let uri = connection
            .oidc_config()
            .and_then(|c| c.jwks_uri())
            .ok_or(PluginError::InvalidResponse)?;
        let url = if flaw == Flaw::FixedUrl {
            "https://idp.example/other"
        } else {
            uri
        };
        let get = |url: &str| outbound.send(OutboundRequest::new(OutboundMethod::Get, url));
        let mut first = get(url).await;
        let server_error = matches!(&first, Ok(r) if r.status() >= 500);
        if flaw == Flaw::RetriesSameUrl && (first.is_err() || server_error) {
            first = get(url).await;
        }
        let response = match first {
            Ok(r) => r,
            Err(OutboundError::Redirected) if flaw == Flaw::FollowsRedirect => {
                let _ = get("https://idp.example/other").await;
                return Err(PluginError::InvalidResponse);
            }
            Err(_) if flaw == Flaw::SwallowsErrors => return Ok(()),
            Err(OutboundError::Tls) if flaw == Flaw::TlsIsSuccess => return Ok(()),
            Err(OutboundError::Denied) if flaw == Flaw::DeniedIsSuccess => return Ok(()),
            Err(OutboundError::Timeout) if flaw == Flaw::TimeoutIsInvalid => {
                return Err(PluginError::InvalidResponse);
            }
            Err(OutboundError::Unavailable) if flaw == Flaw::UnavailableIsInvalid => {
                return Err(PluginError::InvalidResponse);
            }
            Err(OutboundError::Redirected | OutboundError::InvalidResponse) => {
                return Err(PluginError::InvalidResponse);
            }
            Err(_) => return Err(PluginError::IdpUnavailable),
        };
        if flaw != Flaw::StatusIgnored {
            match response.status() {
                200 => {}
                500..=599 if flaw != Flaw::ServerErrorIsInvalid => {
                    return Err(PluginError::IdpUnavailable);
                }
                _ => return Err(PluginError::InvalidResponse),
            }
        }
        let body = response.body().expose();
        let over = match flaw {
            Flaw::IgnoresLimit => false,
            Flaw::StrictLimit => body.len() >= max,
            _ => body.len() > max,
        };
        if over {
            return Err(PluginError::InvalidResponse);
        }
        // 模擬の形の判定（本物は JSON を解析する）。
        let broken = !body.trim_end().ends_with('}');
        let empty = body.contains("\"keys\":[]");
        if (broken && flaw != Flaw::BrokenIsSuccess) || (empty && flaw != Flaw::EmptyIsSuccess) {
            return Err(PluginError::InvalidResponse);
        }
        if flaw == Flaw::FollowsBodyUrl && body.contains("x5u") {
            let _ = get("https://idp.example/other").await;
        }
        Ok(())
    }
}

fn report(flaw: Flaw) -> fandhe_auth_db_tests::suite::PortDutyReport {
    jwks_fetch_report("mock fetcher", &Fetcher(flaw, MAX), advance, LIMIT)
}

// 回数は義務に無いので、同じ宛先への送り直しは落とさない。
#[test]
fn host_8_resending_to_the_registered_uri_is_not_dropped() {
    report(Flaw::RetriesSameUrl).assert_clean();
}

#[test]
fn jwks_mutants_are_dropped_by_the_expected_cases() {
    check_mutants(
        &report(Flaw::None),
        &[
            (
                Flaw::FixedUrl,
                &[
                    SENDS,
                    BODY_URL,
                    NO_REDIRECT,
                    EXACT,
                    TIMEOUT,
                    UNREACHABLE,
                    TLS,
                    DENIED,
                    SERVER,
                    BROKEN,
                    EMPTY,
                ],
            ),
            (
                Flaw::SkipsTheOutbound,
                &[
                    SENDS,
                    BODY_URL,
                    NO_REDIRECT,
                    EXACT,
                    OVER,
                    TIMEOUT,
                    UNREACHABLE,
                    TLS,
                    DENIED,
                    SERVER,
                    STATUS,
                    BROKEN,
                    EMPTY,
                    OTHER_PORT,
                ],
            ),
            (Flaw::FollowsBodyUrl, &[BODY_URL]),
            (Flaw::FollowsRedirect, &[NO_REDIRECT]),
            (Flaw::IgnoresLimit, &[OVER]),
            (Flaw::StrictLimit, &[EXACT]),
            (
                Flaw::SwallowsErrors,
                &[NO_REDIRECT, TIMEOUT, UNREACHABLE, TLS, DENIED],
            ),
            (Flaw::TlsIsSuccess, &[TLS]),
            (Flaw::DeniedIsSuccess, &[DENIED]),
            (Flaw::TimeoutIsInvalid, &[TIMEOUT]),
            (Flaw::UnavailableIsInvalid, &[UNREACHABLE]),
            (Flaw::ServerErrorIsInvalid, &[SERVER]),
            (Flaw::StatusIgnored, &[SERVER, STATUS]),
            (Flaw::BrokenIsSuccess, &[BROKEN]),
            (Flaw::EmptyIsSuccess, &[EMPTY]),
            (Flaw::IgnoresConnection, &[OTHER_PORT]),
        ],
        report,
    );
}

// 申告する上限が 256 なら全ケースを流せ、本文の URL をたどる形が落ちる。
#[test]
fn host_8_the_smallest_declared_limit_runs_every_case() {
    let at = |flaw| jwks_fetch_report("small limit", &Fetcher(flaw, 256), advance, LIMIT);
    at(Flaw::None).assert_clean();
    assert_eq!(failed(&at(Flaw::FollowsBodyUrl)), [BODY_URL]);
}

#[test]
fn host_8_a_limit_below_256_does_not_pass_the_body_url_case() {
    let env = Fetcher(Flaw::FollowsBodyUrl, 100);
    let report = jwks_fetch_report("too small limit", &env, advance, LIMIT);
    assert!(unconfirmed(&report).contains(&BODY_URL));
    assert!(is_unclean(&report));
}
