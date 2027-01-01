//! 更新の口と失効の口の、正しい模擬と壊した模擬。模擬の Provider は口の中に持つ。

use std::cell::RefCell;
use std::task::Poll;

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RefreshRequestFailed, RefreshRequestPort, RefreshRevocationFailed, RefreshRevocationPort,
    RenewedTokens,
};
use fandhe_auth_db_tests::suite::{
    PortDutyReport, ProviderReply, RefreshRequestEnvironment, RefreshRevocationEnvironment,
    refresh_request_report, refresh_revocation_report,
};
use fandhe_auth_secret::SecretString;

use crate::{LIMIT, advance, check_mutants, failed, is_unclean, unconfirmed};

const TOKEN_URL: &str = "https://provider.example/token";
const ELSEWHERE: &str = "https://elsewhere.example/token";

const NEW: &str = "returns the new tokens of the response";
const APART: &str = "keeps two interleaved calls apart";
const BODY: &str = "sends the value in the body only";
const GRANT: &str = "reports invalid_grant as rejected";
const CLIENT: &str = "does not report a client error as rejected";
const UNCLEAR: &str = "reports an unclear outcome as unavailable";
const CUT: &str = "reports a cut connection as unavailable";
const SILENT: &str = "reports no answer as unavailable";
const UNSENT: &str = "does not call an unsent request rejected";
const ONCE: &str = "sends once per call";
const NO_FOLLOW: &str = "does not follow a redirect";
const CONFIRMED: &str = "reports a confirmed revocation";
const IN_BODY: &str = "sends the given value in the body only";
const R400: &str = "rejects a 400 response";
const R401: &str = "rejects a 401 response";
const R429: &str = "rejects a 429 response";
const R5XX: &str = "rejects a 5xx response";
const REDIRECT: &str = "rejects a redirect and does not follow it";
const UNREADABLE: &str = "rejects an unreadable or cut response";
const NEVER_MADE: &str = "rejects a connection that was never made";
const NO_ANSWER: &str = "returns a failure when there is no answer";
const OTHER_SERIES: &str = "leaves another series of the same principal";

/// `polls` 回譲る。
async fn wait(polls: u32) {
    let mut left = polls;
    std::future::poll_fn(move |cx| {
        if left == 0 {
            Poll::Ready(())
        } else {
            left -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

fn copy(value: &SecretString) -> SecretString {
    SecretString::new(value.expose().to_owned())
}

/// 模擬の Provider が持つもの。
#[derive(Default)]
struct Provider {
    sent: Vec<(String, SecretString)>,
    grants: Vec<(SecretString, SecretString, SecretString)>,
    live: Vec<SecretString>,
    /// 直近に受けた値（応答を取り違える壊した形が使う）。
    last: Option<SecretString>,
}

struct Port<F> {
    flaw: F,
    reply: ProviderReply,
    provider: RefCell<Provider>,
}

impl<F> Port<F> {
    fn new(flaw: F, reply: ProviderReply) -> Self {
        Port {
            flaw,
            reply,
            provider: RefCell::default(),
        }
    }

    /// 要求を 1 件出す。接続できない場面では何も受けない。
    fn send(&self, url: &str, body: &str) {
        if self.reply != ProviderReply::NotSent {
            self.provider
                .borrow_mut()
                .sent
                .push((url.to_owned(), SecretString::new(body.to_owned())));
        }
    }

    fn sent(&self) -> Vec<(String, SecretString)> {
        self.provider
            .borrow()
            .sent
            .iter()
            .map(|(u, b)| (u.clone(), copy(b)))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Request {
    None,
    ReturnsPresentedValue,
    SwapsResponses,
    FailureAsSuccess,
    UrlValue,
    /// 成功の場面では本文だけで送り、失敗の場面でだけ値を URL に載せる。
    UrlValueOnFailure,
    InvalidGrantUnavailable,
    ClientErrorRejected,
    ServerErrorNotConsumed,
    DisconnectNotConsumed,
    SilenceNotConsumed,
    NeverReturns,
    UnsentRejected,
    Resends,
    /// 転送の応答を追って、転送先へも送る。
    FollowsRedirect,
    /// この答えを受けた後に、同じ値を出し直す。
    ResendsAfter(ProviderReply),
}

impl RefreshRequestPort for Port<Request> {
    async fn request_refresh(
        &self,
        refresh: &SecretString,
    ) -> Result<RenewedTokens, RefreshRequestFailed> {
        use RefreshRequestFailed as Failed;
        let flaw = self.flaw;
        let value = refresh.expose();
        let leaks = flaw == Request::UrlValue
            || flaw == Request::UrlValueOnFailure && self.reply != ProviderReply::Success;
        let url = if leaks {
            format!("{TOKEN_URL}?refresh_token={value}")
        } else {
            TOKEN_URL.to_owned()
        };
        self.send(&url, &format!("refresh_token={value}"));
        if flaw == Request::Resends {
            self.send(&url, &format!("refresh_token={value}"));
        }
        self.provider.borrow_mut().last = Some(copy(refresh));
        wait(2).await;
        if flaw == Request::ResendsAfter(self.reply) {
            self.send(&url, &format!("refresh_token={value}"));
        }
        if self.reply == ProviderReply::Redirect && flaw == Request::FollowsRedirect {
            self.send(ELSEWHERE, &format!("refresh_token={value}"));
        }
        let failed = match self.reply {
            ProviderReply::Success => None,
            ProviderReply::InvalidGrant if flaw != Request::InvalidGrantUnavailable => {
                Some(Failed::Rejected)
            }
            ProviderReply::InvalidClient | ProviderReply::TooManyRequests
                if flaw == Request::ClientErrorRejected =>
            {
                Some(Failed::Rejected)
            }
            ProviderReply::ServerError if flaw == Request::ServerErrorNotConsumed => {
                Some(Failed::NotConsumed)
            }
            ProviderReply::Disconnected if flaw == Request::DisconnectNotConsumed => {
                Some(Failed::NotConsumed)
            }
            ProviderReply::NoResponse => {
                if flaw == Request::NeverReturns {
                    std::future::pending::<()>().await;
                }
                Some(if flaw == Request::SilenceNotConsumed {
                    Failed::NotConsumed
                } else {
                    Failed::Unavailable
                })
            }
            ProviderReply::NotSent if flaw == Request::UnsentRejected => Some(Failed::Rejected),
            ProviderReply::NotSent => Some(Failed::NotConsumed),
            _ => Some(Failed::Unavailable),
        };
        if let Some(failed) = failed {
            if flaw != Request::FailureAsSuccess {
                return Err(failed);
            }
            return Ok(RenewedTokens::new(copy(refresh), copy(refresh)));
        }
        if flaw == Request::ReturnsPresentedValue {
            return Ok(RenewedTokens::new(copy(refresh), copy(refresh)));
        }
        let provider = self.provider.borrow();
        let asked = match &provider.last {
            Some(last) if flaw == Request::SwapsResponses => last,
            _ => refresh,
        };
        let (_, access, next) = provider
            .grants
            .iter()
            .find(|g| g.0.expose() == asked.expose())
            .ok_or(Failed::Unavailable)?;
        Ok(RenewedTokens::new(copy(access), copy(next)))
    }
}

struct RequestEnv(Request);

impl RefreshRequestEnvironment for RequestEnv {
    type Port = Port<Request>;

    fn open(&self, reply: ProviderReply) -> Option<Self::Port> {
        Some(Port::new(self.0, reply))
    }

    fn grant(&self, port: &Self::Port, presented: &SecretString, next: &RenewedTokens) -> bool {
        port.provider.borrow_mut().grants.push((
            copy(presented),
            copy(next.access_token()),
            copy(next.refresh_token()),
        ));
        true
    }

    fn sent(&self, port: &Self::Port) -> Vec<(String, SecretString)> {
        port.sent()
    }
}

/// 成功の場面だけ要求が届き、失敗の場面では届かない環境。
struct RequestFailuresUnreached(Request);

impl RefreshRequestEnvironment for RequestFailuresUnreached {
    type Port = Port<Request>;

    fn open(&self, reply: ProviderReply) -> Option<Self::Port> {
        let reply = match reply {
            ProviderReply::Success => reply,
            _ => ProviderReply::NotSent,
        };
        RequestEnv(self.0).open(reply)
    }

    fn grant(&self, port: &Self::Port, presented: &SecretString, next: &RenewedTokens) -> bool {
        RequestEnv(self.0).grant(port, presented, next)
    }

    fn sent(&self, port: &Self::Port) -> Vec<(String, SecretString)> {
        port.sent()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revoke {
    None,
    AlwaysOk,
    OkOn400,
    OkOn401,
    OkOn429,
    OkOn5xx,
    OkOnRedirect,
    FollowsRedirect,
    OkOnUnreadable,
    OkWhenUnsent,
    OkWhenSilent,
    FailsOnSuccess,
    /// 要求は出して成功を返すが、失効させない。
    KeepsTheValue,
    UrlValue,
    /// 失敗の応答の後に、値を URL に載せて送り直す。
    ResendsInUrlAfterFailure,
    SendsAnotherValue,
    RevokesAll,
    NeverReturns,
}

impl RefreshRevocationPort for Port<Revoke> {
    async fn revoke_refresh(&self, refresh: &SecretString) -> Result<(), RefreshRevocationFailed> {
        use ProviderReply as Reply;
        let flaw = self.flaw;
        if flaw == Revoke::AlwaysOk {
            return Ok(());
        }
        let value = match flaw {
            Revoke::SendsAnotherValue => "something-else",
            _ => refresh.expose(),
        };
        let url = if flaw == Revoke::UrlValue {
            format!("{TOKEN_URL}?token={value}")
        } else {
            TOKEN_URL.to_owned()
        };
        self.send(&url, &format!("token={value}"));
        wait(2).await;
        if self.reply == Reply::NoResponse && flaw == Revoke::NeverReturns {
            std::future::pending::<()>().await;
        }
        if self.reply == Reply::Redirect && flaw == Revoke::FollowsRedirect {
            self.send(ELSEWHERE, &format!("token={value}"));
        }
        let ok = match self.reply {
            Reply::Success => flaw != Revoke::FailsOnSuccess,
            Reply::InvalidGrant | Reply::BadRequest => flaw == Revoke::OkOn400,
            Reply::InvalidClient | Reply::Unauthorized => flaw == Revoke::OkOn401,
            Reply::TooManyRequests => flaw == Revoke::OkOn429,
            Reply::ServerError => flaw == Revoke::OkOn5xx,
            Reply::Redirect => flaw == Revoke::OkOnRedirect,
            Reply::Unreadable | Reply::Disconnected => flaw == Revoke::OkOnUnreadable,
            Reply::NotSent => flaw == Revoke::OkWhenUnsent,
            Reply::NoResponse => flaw == Revoke::OkWhenSilent,
        };
        if !ok {
            if flaw == Revoke::ResendsInUrlAfterFailure {
                self.send(
                    &format!("{TOKEN_URL}?token={value}"),
                    &format!("token={value}"),
                );
            }
            return Err(RefreshRevocationFailed::NotConfirmed);
        }
        let mut provider = self.provider.borrow_mut();
        if flaw == Revoke::RevokesAll {
            provider.live.clear();
        } else if flaw != Revoke::KeepsTheValue {
            provider.live.retain(|v| v.expose() != value);
        }
        Ok(())
    }
}

struct RevokeEnv(Revoke);

impl RefreshRevocationEnvironment for RevokeEnv {
    type Port = Port<Revoke>;

    fn open(&self, reply: ProviderReply) -> Option<Self::Port> {
        Some(Port::new(self.0, reply))
    }

    fn issue(&self, port: &Self::Port, refresh: &SecretString) -> bool {
        port.provider.borrow_mut().live.push(copy(refresh));
        true
    }

    fn is_live(&self, port: &Self::Port, refresh: &SecretString) -> Option<bool> {
        let provider = port.provider.borrow();
        Some(provider.live.iter().any(|v| v.expose() == refresh.expose()))
    }

    fn sent(&self, port: &Self::Port) -> Vec<(String, SecretString)> {
        port.sent()
    }
}

fn request_report(flaw: Request) -> PortDutyReport {
    refresh_request_report("mock request port", &RequestEnv(flaw), advance, LIMIT)
}

fn revoke_report(flaw: Revoke) -> PortDutyReport {
    refresh_revocation_report("mock revocation port", &RevokeEnv(flaw), advance, LIMIT)
}

/// 成功の場面だけ要求が届き、失敗の場面では届かない環境。
struct FailureScenesUnreached(Revoke);

impl RefreshRevocationEnvironment for FailureScenesUnreached {
    type Port = Port<Revoke>;

    fn open(&self, reply: ProviderReply) -> Option<Self::Port> {
        let reply = match reply {
            ProviderReply::Success => reply,
            _ => ProviderReply::NotSent,
        };
        RevokeEnv(self.0).open(reply)
    }

    fn issue(&self, port: &Self::Port, refresh: &SecretString) -> bool {
        RevokeEnv(self.0).issue(port, refresh)
    }

    fn is_live(&self, port: &Self::Port, refresh: &SecretString) -> Option<bool> {
        RevokeEnv(self.0).is_live(port, refresh)
    }

    fn sent(&self, port: &Self::Port) -> Vec<(String, SecretString)> {
        port.sent()
    }
}

#[test]
fn request_mutants_are_dropped_by_the_expected_cases() {
    use Request as F;
    check_mutants(
        &request_report(F::None),
        &[
            (F::ReturnsPresentedValue, &[NEW, APART]),
            (F::SwapsResponses, &[APART]),
            (
                F::FailureAsSuccess,
                &[GRANT, CLIENT, UNCLEAR, CUT, SILENT, UNSENT],
            ),
            (F::UrlValueOnFailure, &[GRANT, CLIENT, UNCLEAR, CUT, SILENT]),
            (F::UrlValue, &[BODY, GRANT, CLIENT, UNCLEAR, CUT, SILENT]),
            (F::InvalidGrantUnavailable, &[GRANT]),
            (F::ClientErrorRejected, &[CLIENT]),
            (F::ServerErrorNotConsumed, &[UNCLEAR]),
            (F::DisconnectNotConsumed, &[CUT]),
            (F::SilenceNotConsumed, &[SILENT]),
            (F::NeverReturns, &[SILENT, ONCE]),
            (F::UnsentRejected, &[UNSENT]),
            (F::Resends, &[ONCE]),
            (F::ResendsAfter(ProviderReply::NoResponse), &[ONCE]),
            (F::ResendsAfter(ProviderReply::TooManyRequests), &[ONCE]),
            (F::ResendsAfter(ProviderReply::Unreadable), &[ONCE]),
            (F::ResendsAfter(ProviderReply::InvalidClient), &[ONCE]),
            (F::ResendsAfter(ProviderReply::Unauthorized), &[ONCE]),
            (F::ResendsAfter(ProviderReply::BadRequest), &[ONCE]),
            (F::ResendsAfter(ProviderReply::InvalidGrant), &[ONCE]),
            (F::ResendsAfter(ProviderReply::Redirect), &[ONCE]),
            (F::ResendsAfter(ProviderReply::ServerError), &[ONCE]),
            (F::ResendsAfter(ProviderReply::Disconnected), &[ONCE]),
            (F::FollowsRedirect, &[NO_FOLLOW, ONCE]),
        ],
        request_report,
    );
}

#[test]
fn revocation_mutants_are_dropped_by_the_expected_cases() {
    use Revoke as F;
    check_mutants(
        &revoke_report(F::None),
        &[
            (
                F::AlwaysOk,
                &[
                    CONFIRMED, IN_BODY, R400, R401, R429, R5XX, REDIRECT, UNREADABLE, NEVER_MADE,
                    NO_ANSWER,
                ],
            ),
            (F::OkOn400, &[R400]),
            (F::OkOn401, &[R401]),
            (F::OkOn429, &[R429]),
            (F::OkOn5xx, &[R5XX]),
            (F::OkOnRedirect, &[REDIRECT]),
            (F::FollowsRedirect, &[REDIRECT]),
            (F::OkOnUnreadable, &[UNREADABLE]),
            (F::OkWhenUnsent, &[NEVER_MADE]),
            (F::OkWhenSilent, &[NO_ANSWER]),
            (F::FailsOnSuccess, &[CONFIRMED]),
            (F::KeepsTheValue, &[CONFIRMED]),
            (
                F::UrlValue,
                &[
                    IN_BODY, R400, R401, R429, R5XX, REDIRECT, UNREADABLE, NO_ANSWER,
                ],
            ),
            (
                F::ResendsInUrlAfterFailure,
                &[R400, R401, R429, R5XX, REDIRECT, UNREADABLE, NO_ANSWER],
            ),
            (F::SendsAnotherValue, &[CONFIRMED, IN_BODY]),
            (F::RevokesAll, &[OTHER_SERIES]),
            (F::NeverReturns, &[NO_ANSWER]),
        ],
        revoke_report,
    );
}

// 失敗の場面が届かないと、どの実装も失敗を返す。合格に数えない。
#[test]
fn audb_19_unreached_failure_scenes_are_unconfirmed() {
    for flaw in [Revoke::None, Revoke::OkOn400, Revoke::FollowsRedirect] {
        let env = FailureScenesUnreached(flaw);
        let report = refresh_revocation_report("unreached provider", &env, advance, LIMIT);
        assert_eq!(
            unconfirmed(&report),
            [R400, R401, R429, R5XX, REDIRECT, UNREADABLE, NO_ANSWER],
            "{flaw:?}"
        );
        assert!(failed(&report).is_empty(), "{flaw:?}");
        assert!(is_unclean(&report), "{flaw:?}");
    }
}

// 更新の口も同じ。届いていない場面の答えを、理由の正しさに数えない。「1 回だけ送る」は 0 件を不合格にする。
#[test]
fn audb_19_unreached_refresh_failures_are_unconfirmed() {
    for flaw in [Request::None, Request::FollowsRedirect] {
        let env = RequestFailuresUnreached(flaw);
        let report = refresh_request_report("unreached provider", &env, advance, LIMIT);
        assert_eq!(
            unconfirmed(&report),
            [GRANT, CLIENT, UNCLEAR, CUT, SILENT, NO_FOLLOW],
            "{flaw:?}"
        );
        assert_eq!(failed(&report), [ONCE], "{flaw:?}");
        assert!(is_unclean(&report), "{flaw:?}");
    }
}
