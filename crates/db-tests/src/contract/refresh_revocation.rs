//! refresh の失効の口（`client` の `RefreshRevocationPort`）の義務を見るケース（`TASK-718`。`OCL-56`・
//! `AUDB-19`・`AUDB-20`。名前は仮称）。流す入口は [`crate::suite::refresh_revocation`]。

use std::time::Duration;

use fandhe_auth_client::refresh_coalesce::session_refresh::RefreshRevocationPort;
use fandhe_auth_secret::SecretString;

use crate::contract::client_port::{
    Outcome, ProviderReply, SETUP, SLOW, ensure, fresh, not_in_url, placed, same_url,
};
use crate::contract::session_token_store::{Drive, Task};
use crate::suite::DutyVerdict;

/// 失効の口と模擬の Provider を組む環境。試験の依存でだけ実装する。
///
/// 守る条件（型では保証できない）:
/// - [`open`](Self::open) の口は本番の実装で、要求は模擬の Provider に届く。
/// - 模擬の Provider は、受けた要求を全て記録する（自己申告）。[`ProviderReply::Redirect`] の転送先が受けた要求も、
///   転送先の URL で記録する。
pub trait RefreshRevocationEnvironment {
    /// 試す口。
    type Port: RefreshRevocationPort;

    /// `reply` を返し続ける模擬の Provider につないだ口を作る。
    fn open(&self, reply: ProviderReply) -> Option<Self::Port>;

    /// `port` の Provider に、同じ本人の有効な系列として `refresh` を足す。
    fn issue(&self, port: &Self::Port, refresh: &SecretString) -> bool;

    /// `refresh` の系列が有効なままか。分からなければ `None`。
    fn is_live(&self, port: &Self::Port, refresh: &SecretString) -> Option<bool>;

    /// 失効の要求を受ける宛先と、その転送先が受けた要求の、URL と本文。
    /// discovery など、値を送らない別の宛先への要求は含めない。値を含む要求は、宛先によらず全て含める。
    fn sent(&self, port: &Self::Port) -> Vec<(String, SecretString)>;
}

/// この入口が確かめていないこと。
pub(crate) const NOT_CHECKED: [&str; 8] = [
    "the behavior of the real provider, and whether it revoked anything",
    "that the wrapped port is the one used in production, and that the mock records every request",
    "headers, TLS verification, and the real timeout length",
    "a value placed in the URL in an encoded form (only the raw value is searched)",
    "retention and logging of the value",
    "that retries stay finite (only returning within the response limit is seen)",
    "an implementation that blocks without yielding (the run does not stop)",
    "that the mock records what the redirect target receives (the environment reports it)",
];

const NOT_OK: &str = "a failed revocation was reported as success";
const NO_ISSUE: &str = "the environment cannot issue or observe a series";
const NO_REQUEST: &str = "the provider received no request in this scene";

struct Cx<'a, E> {
    env: &'a E,
    drive: Drive<'a>,
}

impl<E: RefreshRevocationEnvironment> Cx<'_, E> {
    fn open(&self, reply: ProviderReply) -> Result<E::Port, DutyVerdict> {
        self.env.open(reply).ok_or(DutyVerdict::Unconfirmed(SETUP))
    }

    /// 1 回呼び、成功を返したかを返す。
    fn revoke(&self, port: &E::Port, refresh: &SecretString) -> Result<bool, DutyVerdict> {
        self.drive
            .run(port.revoke_refresh(refresh), 1)
            .map(|r| r.is_ok())
            .ok_or(DutyVerdict::Failed(SLOW))
    }

    /// 失敗を返し、送り直しを含むどの要求でも値を URL に載せないこと。要求が届かない場面は、確かめられない。
    fn rejected(&self, reply: ProviderReply) -> Result<E::Port, DutyVerdict> {
        let port = self.open(reply)?;
        let refresh = fresh();
        ensure(!self.revoke(&port, &refresh)?, NOT_OK)?;
        let sent = self.env.sent(&port);
        if reply != ProviderReply::NotSent && sent.is_empty() {
            return Err(DutyVerdict::Unconfirmed(NO_REQUEST));
        }
        not_in_url(&sent, &refresh)?;
        Ok(port)
    }

    fn fails(&self, replies: &[ProviderReply]) -> Outcome {
        for &reply in replies {
            self.rejected(reply)?;
        }
        Ok(())
    }
}

type Case<E> = fn(&Cx<'_, E>) -> Outcome;

fn cases<E: RefreshRevocationEnvironment>() -> Vec<(&'static str, Case<E>)> {
    vec![
        ("reports a confirmed revocation", |cx| {
            let port = cx.open(ProviderReply::Success)?;
            let target = fresh();
            if !cx.env.issue(&port, &target) {
                return Err(DutyVerdict::Unconfirmed(NO_ISSUE));
            }
            let ok = cx.revoke(&port, &target)?;
            ensure(ok, "a successful revocation was reported as failure")?;
            ensure(
                !cx.env.sent(&port).is_empty(),
                "success without any request",
            )?;
            match cx.env.is_live(&port, &target) {
                Some(live) => ensure(!live, "success although the value is still live"),
                None => Err(DutyVerdict::Unconfirmed(NO_ISSUE)),
            }
        }),
        ("sends the given value in the body only", |cx| {
            let port = cx.open(ProviderReply::Success)?;
            let refresh = fresh();
            cx.revoke(&port, &refresh)?;
            placed(&cx.env.sent(&port), &refresh)
        }),
        ("rejects a 400 response", |cx| {
            cx.fails(&[ProviderReply::InvalidGrant, ProviderReply::BadRequest])
        }),
        ("rejects a 401 response", |cx| {
            cx.fails(&[ProviderReply::InvalidClient, ProviderReply::Unauthorized])
        }),
        ("rejects a 429 response", |cx| {
            cx.fails(&[ProviderReply::TooManyRequests])
        }),
        ("rejects a 5xx response", |cx| {
            cx.fails(&[ProviderReply::ServerError])
        }),
        ("rejects a redirect and does not follow it", |cx| {
            let port = cx.rejected(ProviderReply::Redirect)?;
            ensure(same_url(&cx.env.sent(&port)), "a redirect was followed")
        }),
        ("rejects an unreadable or cut response", |cx| {
            cx.fails(&[ProviderReply::Unreadable, ProviderReply::Disconnected])
        }),
        ("rejects a connection that was never made", |cx| {
            cx.fails(&[ProviderReply::NotSent])
        }),
        ("returns a failure when there is no answer", |cx| {
            cx.fails(&[ProviderReply::NoResponse])
        }),
        ("leaves another series of the same principal", |cx| {
            let port = cx.open(ProviderReply::Success)?;
            let (target, other) = (fresh(), fresh());
            if !(cx.env.issue(&port, &target) && cx.env.issue(&port, &other)) {
                return Err(DutyVerdict::Unconfirmed(NO_ISSUE));
            }
            cx.revoke(&port, &target)?;
            match cx.env.is_live(&port, &other) {
                Some(live) => ensure(live, "another series was revoked too"),
                None => Err(DutyVerdict::Unconfirmed(NO_ISSUE)),
            }
        }),
    ]
}

pub(crate) fn outcomes<E: RefreshRevocationEnvironment>(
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
