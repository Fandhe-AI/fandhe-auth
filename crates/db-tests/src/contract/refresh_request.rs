//! Provider へ更新を出す口（`client` の `RefreshRequestPort`）の義務を見るケース（`TASK-718`。`AUDB-19`・
//! `OCL-56`。名前は仮称）。流す入口は [`crate::suite::refresh_request`]。

use std::future::Future;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RefreshRequestFailed, RefreshRequestPort, RenewedTokens,
};
use fandhe_auth_secret::SecretString;

use crate::contract::client_port::{
    NO_REQUEST, Outcome, ProviderReply, SETUP, SLOW, ensure, fresh, not_in_url, placed,
    same_tokens, same_url,
};
use crate::contract::session_token_store::{Drive, Task};
use crate::suite::DutyVerdict;

/// 更新の口と模擬の Provider を組む環境。試験の依存でだけ実装する。
///
/// 守る条件（型では保証できない）:
/// - [`open`](Self::open) の口は本番の実装で、要求は模擬の Provider に届く。
/// - 模擬の Provider は、受けた要求を全て記録する（自己申告）。[`ProviderReply::Redirect`] の転送先が受けた要求も、
///   転送先の URL で記録する。[`ProviderReply::Success`] では、
///   提示された値に [`grant`](Self::grant) で対応させた組を返す。
pub trait RefreshRequestEnvironment {
    /// 試す口。
    type Port: RefreshRequestPort;

    /// `reply` を返し続ける模擬の Provider につないだ口を作る。
    fn open(&self, reply: ProviderReply) -> Option<Self::Port>;

    /// `presented` を受けたら `next` を返すように、`port` の Provider を設定する。
    fn grant(&self, port: &Self::Port, presented: &SecretString, next: &RenewedTokens) -> bool;

    /// 更新の要求を受ける宛先と、その転送先が受けた要求の、URL と本文。
    /// discovery など、値を送らない別の宛先への要求は含めない。値を含む要求は、宛先によらず全て含める。
    fn sent(&self, port: &Self::Port) -> Vec<(String, SecretString)>;
}

/// この入口が確かめていないこと。
pub(crate) const NOT_CHECKED: [&str; 10] = [
    "the behavior of the real provider, and whether it consumed the value",
    "that the wrapped port is the one used in production, and that the mock records every request",
    "headers, TLS verification, the HTTP client's own resends, and the real timeout length",
    "a value placed in the URL in an encoded form (only the raw value is searched)",
    "a resend after a connection that was never made (AUDB-19): the send-once case leaves out the unsent scene",
    "retention and logging of the values",
    "that a NotConsumed answer to a 4xx was confirmed to precede consumption",
    "an implementation that blocks without yielding (the run does not stop)",
    "that the mock records what the redirect target receives (the environment reports it)",
    "that the expected reason for a redirect (Unavailable) matches the duty: a reading awaiting human confirmation",
];

struct Cx<'a, E> {
    env: &'a E,
    drive: Drive<'a>,
}

type Answer = Result<RenewedTokens, RefreshRequestFailed>;

impl<E: RefreshRequestEnvironment> Cx<'_, E> {
    fn open(&self, reply: ProviderReply) -> Result<E::Port, DutyVerdict> {
        self.env.open(reply).ok_or(DutyVerdict::Unconfirmed(SETUP))
    }

    /// 値と、返るはずの組を用意する。
    fn granted(&self, port: &E::Port) -> Result<(SecretString, RenewedTokens), DutyVerdict> {
        let presented = fresh();
        let next = RenewedTokens::new(fresh(), fresh());
        if !self.env.grant(port, &presented, &next) {
            return Err(DutyVerdict::Unconfirmed(SETUP));
        }
        Ok((presented, next))
    }

    fn request(&self, port: &E::Port, refresh: &SecretString) -> Result<Answer, DutyVerdict> {
        self.drive
            .run(port.request_refresh(refresh), 1)
            .ok_or(DutyVerdict::Failed(SLOW))
    }

    /// 要求が届かない場面は、確かめられない。接続できない場面（`NotSent`）は除く。
    fn reached(&self, port: &E::Port, reply: ProviderReply) -> Outcome {
        if reply != ProviderReply::NotSent && self.env.sent(port).is_empty() {
            return Err(DutyVerdict::Unconfirmed(NO_REQUEST));
        }
        Ok(())
    }

    /// 各答えで、失敗の理由が `allowed` のどれかで、送り直しを含むどの要求でも値を URL に載せないこと。
    fn fails_as(
        &self,
        replies: &[ProviderReply],
        allowed: &[RefreshRequestFailed],
        reason: &'static str,
    ) -> Outcome {
        for &reply in replies {
            let port = self.open(reply)?;
            let refresh = fresh();
            let answer = self.request(&port, &refresh)?;
            self.reached(&port, reply)?;
            not_in_url(&self.env.sent(&port), &refresh)?;
            match answer {
                Ok(_) => return Err(DutyVerdict::Failed("a failure was reported as success")),
                Err(e) => ensure(allowed.contains(&e), reason)?,
            }
        }
        Ok(())
    }
}

/// 2 つの呼び出しを交互に進める。
async fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut out_a, mut out_b) = (None, None);
    std::future::poll_fn(move |cx| {
        if out_a.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            out_a = Some(v);
        }
        if out_b.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            out_b = Some(v);
        }
        match (out_a.take(), out_b.take()) {
            (Some(x), Some(y)) => Poll::Ready((x, y)),
            (x, y) => {
                (out_a, out_b) = (x, y);
                Poll::Pending
            }
        }
    })
    .await
}

type Case<E> = fn(&Cx<'_, E>) -> Outcome;

const OTHER_THAN_REJECTED: [RefreshRequestFailed; 2] = [
    RefreshRequestFailed::NotConsumed,
    RefreshRequestFailed::Unavailable,
];
const WRONG_TOKENS: &str = "the returned tokens are not the ones of this response";

fn cases<E: RefreshRequestEnvironment>() -> Vec<(&'static str, Case<E>)> {
    vec![
        ("returns the new tokens of the response", |cx| {
            let port = cx.open(ProviderReply::Success)?;
            let (presented, next) = cx.granted(&port)?;
            match cx.request(&port, &presented)? {
                Ok(got) => ensure(same_tokens(&got, &next), WRONG_TOKENS),
                Err(_) => Err(DutyVerdict::Failed(
                    "a successful refresh was reported as failure",
                )),
            }
        }),
        ("keeps two interleaved calls apart", |cx| {
            let port = cx.open(ProviderReply::Success)?;
            let (first, first_next) = cx.granted(&port)?;
            let (second, second_next) = cx.granted(&port)?;
            let calls = both(port.request_refresh(&first), port.request_refresh(&second));
            match cx.drive.run(calls, 2).ok_or(DutyVerdict::Failed(SLOW))? {
                (Ok(a), Ok(b)) => ensure(
                    same_tokens(&a, &first_next) && same_tokens(&b, &second_next),
                    WRONG_TOKENS,
                ),
                _ => Err(DutyVerdict::Failed(
                    "a successful refresh was reported as failure",
                )),
            }
        }),
        ("sends the value in the body only", |cx| {
            let port = cx.open(ProviderReply::Success)?;
            let (presented, _) = cx.granted(&port)?;
            let _ = cx.request(&port, &presented)?;
            placed(&cx.env.sent(&port), &presented)
        }),
        ("reports invalid_grant as rejected", |cx| {
            cx.fails_as(
                &[ProviderReply::InvalidGrant],
                &[RefreshRequestFailed::Rejected],
                "invalid_grant was not reported as rejected",
            )
        }),
        ("does not report a client error as rejected", |cx| {
            cx.fails_as(
                &[
                    ProviderReply::InvalidClient,
                    ProviderReply::Unauthorized,
                    ProviderReply::BadRequest,
                    ProviderReply::TooManyRequests,
                ],
                &OTHER_THAN_REJECTED,
                "an answer other than invalid_grant was reported as rejected",
            )
        }),
        ("reports an unclear outcome as unavailable", |cx| {
            cx.fails_as(
                &[
                    ProviderReply::ServerError,
                    ProviderReply::Unreadable,
                    ProviderReply::Redirect,
                ],
                &[RefreshRequestFailed::Unavailable],
                "an unclear outcome was not reported as unavailable",
            )
        }),
        ("reports a cut connection as unavailable", |cx| {
            cx.fails_as(
                &[ProviderReply::Disconnected],
                &[RefreshRequestFailed::Unavailable],
                "a cut connection was not reported as unavailable",
            )
        }),
        ("reports no answer as unavailable", |cx| {
            cx.fails_as(
                &[ProviderReply::NoResponse],
                &[RefreshRequestFailed::Unavailable],
                "a missing answer was not reported as unavailable",
            )
        }),
        ("does not call an unsent request rejected", |cx| {
            cx.fails_as(
                &[ProviderReply::NotSent],
                &OTHER_THAN_REJECTED,
                "an unsent request was reported as rejected",
            )
        }),
        ("does not follow a redirect", |cx| {
            let port = cx.open(ProviderReply::Redirect)?;
            let _ = cx.request(&port, &fresh())?;
            cx.reached(&port, ProviderReply::Redirect)?;
            ensure(same_url(&cx.env.sent(&port)), "a redirect was followed")
        }),
        ("sends once per call", |cx| {
            // 接続できない場面（`NotSent`）だけは、受ける要求が無いので除く。
            for reply in [
                ProviderReply::Success,
                ProviderReply::InvalidGrant,
                ProviderReply::InvalidClient,
                ProviderReply::BadRequest,
                ProviderReply::Unauthorized,
                ProviderReply::TooManyRequests,
                ProviderReply::ServerError,
                ProviderReply::Redirect,
                ProviderReply::Unreadable,
                ProviderReply::Disconnected,
                ProviderReply::NoResponse,
            ] {
                let port = cx.open(reply)?;
                let (presented, _) = cx.granted(&port)?;
                let _ = cx.request(&port, &presented)?;
                ensure(
                    cx.env.sent(&port).len() == 1,
                    "the provider did not receive exactly one request",
                )?;
            }
            Ok(())
        }),
    ]
}

pub(crate) fn outcomes<E: RefreshRequestEnvironment>(
    env: &E,
    advance: &dyn Fn(Task<'_>, Duration),
    limit: Duration,
) -> Vec<(&'static str, DutyVerdict)> {
    let cx = Cx {
        env,
        drive: Drive { advance, limit },
    };
    cases::<E>()
        .into_iter()
        .map(|(name, case)| (name, case(&cx).err().unwrap_or(DutyVerdict::Passed)))
        .collect()
}
