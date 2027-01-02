//! 鍵の取得の口（`fandhe-auth-plugin-oidc` の `JwksFetch`）の義務を見るケース（`TASK-718`。`HOST-7`〜`HOST-9`・
//! `PLG-22`・`PLG-30`・`PLG-31`・`PLG-38`。名前は仮称）。流す入口は [`crate::suite::jwks_fetch`]。
//!
//! この crate は `plugin-oidc` に依存しないので、組込み先は口を [`JwksFetchUnderTest`] に包んで渡す。
//! 検査済みの接続と、呼び出しを記録する模擬の外向き通信の口は、この module が作る。

mod harness;

use std::time::Duration;

use fandhe_auth_core::external_login::{PluginError, ValidConnection};
use fandhe_auth_core::outbound_http::{ConnectionOutbound, OutboundError, OutboundHttp};

use crate::contract::session_token_store::{Drive, Task};
use crate::suite::DutyVerdict;
use harness::{Reply, Run, Seen, Setup};

/// 試す口を包んだもの。試験の依存でだけ実装する。
///
/// 守る条件（型では保証できない）:
/// - [`fetch`](Self::fetch) は、`connection` から取得元を組み、本番と同じ口の実装を `outbound` に通して 1 回呼ぶ。
///   口の失敗は、そのまま返す。成功は `Ok(())` にする。
/// - [`max_body_len`](Self::max_body_len) は、その実装に設定した本文の上限（バイト）。256 以上にする。
pub trait JwksFetchUnderTest {
    /// 本文の上限（バイト）。
    fn max_body_len(&self) -> usize;

    /// `outbound` を通して、`connection` の鍵を 1 回取得する。
    fn fetch<H: OutboundHttp>(
        &self,
        connection: &ValidConnection,
        outbound: &ConnectionOutbound<'_, H>,
    ) -> impl Future<Output = Result<(), PluginError>>;
}

/// この入口が確かめていないこと。
pub(crate) const NOT_CHECKED: [&str; 9] = [
    "that the wrapped implementation is the one used in production, and that the wrapper is faithful",
    "the content of the fetched key set, and caching or retention of the document",
    "traffic sent outside the given outbound port (only sends through it are recorded)",
    "the real timeout length, TLS, CA and name verification, and address filtering",
    "a fetcher that never returns when the transport never answers",
    "a body size limit other than the declared one, and limits applied while receiving",
    "logging and Debug output of values",
    "the method, the body, and the number of requests sent to the registered jwks_uri",
    "that the expected errors for a redirect (InvalidResponse) and a 5xx response (IdpUnavailable) match the duty: readings awaiting human confirmation",
];

const TOO_SMALL: &str = "the declared body limit is too small to run this case";
const SLOW: &str = "the fetch did not complete within the response limit";
const NO_REGISTRY: &str = "setup: the test connections could not be registered";

type Outcome = Result<(), &'static str>;

struct Cx<'a, E> {
    environment: &'a E,
    drive: Drive<'a>,
    setup: Setup,
}

impl<E: JwksFetchUnderTest> Cx<'_, E> {
    fn run(&self, run: Run) -> Result<(Result<(), PluginError>, Vec<Seen>), &'static str> {
        let (result, seen) = self.setup.drive(self.environment, self.drive, run);
        Ok((result.ok_or(SLOW)?, seen))
    }

    /// 1 件以上を送り、全部の宛先が登録した `jwks_uri` であること（回数・メソッド・本文は見ない）。
    fn sent_to_registered(&self, seen: &[Seen]) -> Outcome {
        if seen.is_empty() {
            Err("nothing was sent through the given outbound port")
        } else if seen.iter().all(|one| one.registered) {
            Ok(())
        } else {
            Err("a request went to a URL other than the registered jwks_uri")
        }
    }

    fn expect_error(&self, reply: Reply, expected: PluginError) -> Outcome {
        let (result, seen) = self.run(Run::new(reply))?;
        match result {
            Ok(()) => return Err("a failure was reported as success"),
            Err(e) if e != expected => return Err("the error kind differs from the duty"),
            Err(_) => {}
        }
        self.sent_to_registered(&seen)
    }
}

type Case<E> = fn(&Cx<'_, E>) -> Outcome;

fn cases<E: JwksFetchUnderTest>() -> Vec<(&'static str, Case<E>)> {
    vec![
        ("sends only to the registered jwks_uri", |cx| {
            let (result, seen) = cx.run(Run::new(Reply::keys()))?;
            result.map_err(|_| "a valid key set was rejected")?;
            cx.sent_to_registered(&seen)
        }),
        ("does not follow URLs in the body", |cx| {
            // 小さい上限では本文が大きさで拒否され、本文の URL を読むかを見られない。
            if cx.environment.max_body_len() < 256 {
                return Err(TOO_SMALL);
            }
            let (_, seen) = cx.run(Run::new(Reply::keys_naming_another_url()))?;
            cx.sent_to_registered(&seen)
        }),
        ("does not follow a redirect", |cx| {
            cx.expect_error(Reply::status(302), PluginError::InvalidResponse)
        }),
        ("accepts a body of exactly the limit", |cx| {
            let limit = cx.environment.max_body_len();
            let reply = Reply::keys_of_len(limit).ok_or(TOO_SMALL)?;
            let (result, seen) = cx.run(Run::new(reply))?;
            result.map_err(|_| "a body of exactly the declared limit was rejected")?;
            cx.sent_to_registered(&seen)
        }),
        ("rejects a body one byte over the limit", |cx| {
            let limit = cx.environment.max_body_len();
            let reply = Reply::keys_of_len(limit.saturating_add(1)).ok_or(TOO_SMALL)?;
            let (result, _) = cx.run(Run::new(reply))?;
            match result {
                Ok(()) => Err("a body over the declared limit was accepted"),
                Err(_) => Ok(()),
            }
        }),
        ("reports a timeout as unavailable", |cx| {
            cx.expect_error(
                Reply::fail(OutboundError::Timeout),
                PluginError::IdpUnavailable,
            )
        }),
        ("reports a connection failure as unavailable", |cx| {
            cx.expect_error(
                Reply::fail(OutboundError::Unavailable),
                PluginError::IdpUnavailable,
            )
        }),
        ("reports a TLS failure as unavailable", |cx| {
            cx.expect_error(Reply::fail(OutboundError::Tls), PluginError::IdpUnavailable)
        }),
        ("reports a denied destination as unavailable", |cx| {
            cx.expect_error(
                Reply::fail(OutboundError::Denied),
                PluginError::IdpUnavailable,
            )
        }),
        ("reports a 5xx response as unavailable", |cx| {
            cx.expect_error(Reply::status(503), PluginError::IdpUnavailable)
        }),
        ("rejects a non-success status", |cx| {
            let (result, _) = cx.run(Run::new(Reply::status(404)))?;
            match result {
                Ok(()) => Err("a failure was reported as success"),
                Err(_) => Ok(()),
            }
        }),
        ("rejects a broken body", |cx| {
            cx.expect_error(Reply::body("{\"keys\":["), PluginError::InvalidResponse)
        }),
        ("rejects an empty key set", |cx| {
            cx.expect_error(Reply::body("{\"keys\":[]}"), PluginError::InvalidResponse)
        }),
        ("does not send through another connection's port", |cx| {
            let (result, seen) = cx.run(Run::other_port(Reply::keys()))?;
            if !seen.is_empty() {
                return Err("sent through a port bound to another connection");
            }
            match result {
                Ok(()) => Err("a failure was reported as success"),
                Err(_) => Ok(()),
            }
        }),
    ]
}

pub(crate) fn outcomes<E: JwksFetchUnderTest>(
    environment: &E,
    advance: &dyn Fn(Task<'_>, Duration),
    limit: Duration,
) -> Vec<(&'static str, DutyVerdict)> {
    let drive = Drive { advance, limit };
    cases::<E>()
        .into_iter()
        .map(|(name, case)| {
            let verdict = match Setup::new() {
                None => DutyVerdict::Unconfirmed(NO_REGISTRY),
                Some(setup) => {
                    let cx = Cx {
                        environment,
                        drive,
                        setup,
                    };
                    match case(&cx) {
                        Ok(()) => DutyVerdict::Passed,
                        Err(TOO_SMALL) => DutyVerdict::Unconfirmed(TOO_SMALL),
                        Err(reason) => DutyVerdict::Failed(reason),
                    }
                }
            };
            (name, verdict)
        })
        .collect()
}
