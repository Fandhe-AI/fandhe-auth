//! `client` の Provider へ出す 2 つの口の契約ケースが共有する部品（`TASK-718`。名前は仮称）。
//!
//! 値は実行ごとに作る合成値で、実の資格情報を使わない（`SECR-23`〜`SECR-27`）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fandhe_auth_client::refresh_coalesce::session_refresh::RenewedTokens;
use fandhe_auth_secret::SecretString;

use crate::contract::plugin::inspect::{contains, same};
use crate::suite::DutyVerdict;

/// 模擬の Provider が、次の要求に返す答え。
/// non_exhaustive を付けない理由: 組込み先の模擬が全ての答えを作る（増えたら対応が要る）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderReply {
    /// 成功（更新は新しい組、失効は 200）。
    Success,
    /// 400 `invalid_grant`。
    InvalidGrant,
    /// 401 `invalid_client`。
    InvalidClient,
    /// ほかの 400。
    BadRequest,
    /// 本文の無い 401。
    Unauthorized,
    /// 429。
    TooManyRequests,
    /// 500。
    ServerError,
    /// 別の URL への 307。
    Redirect,
    /// 状態も本文も読めない応答。
    Unreadable,
    /// 要求を受けた後、応答の途中で切る。
    Disconnected,
    /// 接続できず、1 バイトも受けない。
    NotSent,
    /// 要求を受けて、答えない。
    NoResponse,
}

pub(crate) type Outcome = Result<(), DutyVerdict>;

pub(crate) const SLOW: &str = "the call did not complete within the response limit";
pub(crate) const NO_REQUEST: &str = "the provider received no request in this scene";
pub(crate) const SETUP: &str = "setup: the environment could not open the port";
const NOT_SENT: &str = "the provider did not receive the value in the request body";
const IN_URL: &str = "the value was put in the URL";

pub(crate) fn ensure(ok: bool, reason: &'static str) -> Outcome {
    if ok {
        Ok(())
    } else {
        Err(DutyVerdict::Failed(reason))
    }
}

/// 呼び出しごとに違う合成値。
pub(crate) fn fresh() -> SecretString {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    SecretString::new(format!("contract{seconds}x{serial}end"))
}

/// Provider が受けた全ての要求で、値が URL に無いこと。要求が無ければ通る。
pub(crate) fn not_in_url(sent: &[(String, SecretString)], value: &SecretString) -> Outcome {
    let in_url = |url: &str| contains(&SecretString::new(url), value);
    ensure(!sent.iter().any(|(url, _)| in_url(url)), IN_URL)
}

/// Provider が受けた全ての要求で、値が URL に無く、少なくとも 1 件の本文にあること。
pub(crate) fn placed(sent: &[(String, SecretString)], value: &SecretString) -> Outcome {
    not_in_url(sent, value)?;
    ensure(sent.iter().any(|(_, body)| contains(body, value)), NOT_SENT)
}

/// 受けた要求が全部同じ URL か（転送先は別の URL で記録される）。
pub(crate) fn same_url(sent: &[(String, SecretString)]) -> bool {
    sent.windows(2).all(|w| w[0].0 == w[1].0)
}

/// 2 つの組が同じ値か。
pub(crate) fn same_tokens(a: &RenewedTokens, b: &RenewedTokens) -> bool {
    same(a.access_token(), b.access_token()) && same(a.refresh_token(), b.refresh_token())
}
