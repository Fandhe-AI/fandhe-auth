//! `state` をブラウザに結び付ける Cookie の名前と値の規則（`OCL-49`・`CSRF-49`）。
//!
//! 名前は `state` ごとに分け、`state` そのものは名前にも値にも入れない。
//! 属性と発行・消去の値は `set_cookie`。受けた値の比較と期限の計算はここ、照合の順は `callback`。接頭辞と長さは仮の値。

use std::fmt;

use fandhe_auth_secret::SecretString;

use super::request_values::{
    RandomFailed, RandomSource, Sha256Port, digest_eq, random_hex, state_cookie_suffix,
};

mod set_cookie;
#[cfg(test)]
mod tests;

pub(crate) use set_cookie::StateSetCookieValue;

const NAME_PREFIX: &str = "__Host-fandhe-state-";
const BROWSER_BINDING_BYTES: usize = 16;

const _: () = assert!(BROWSER_BINDING_BYTES >= 16);

/// Cookie の有効時間。1 秒以上 [`Self::MAX_SECS`] 以下の値だけを持つ（`CSRF-49`・`OCL-49`・`DPOL-32`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StateCookieMaxAge(u32);

impl StateCookieMaxAge {
    /// 上限。10 分は初期値で、短く保つ。上限にもするのは厳しい側の読み。
    pub(super) const MAX_SECS: u32 = 600;

    /// 範囲の外は作らない。
    pub(super) fn new(secs: u32) -> Option<Self> {
        (1..=Self::MAX_SECS).contains(&secs).then_some(Self(secs))
    }

    fn secs(self) -> u32 {
        self.0
    }

    /// 開始の時刻 `now`（UNIX 秒）から見た期限。この時刻ちょうどからは無効。表せなければ `None`。
    pub(super) fn expires_at(self, now: i64) -> Option<i64> {
        now.checked_add(i64::from(self.0))
    }
}

/// 既定値は 10 分（`CSRF-49` の初期値）。
impl Default for StateCookieMaxAge {
    fn default() -> Self {
        Self(Self::MAX_SECS)
    }
}

/// Cookie の名前。接頭辞と base64url の文字だけでできる。`state` のダイジェストを含むので表示しない。
pub(crate) struct StateCookieName(String);

impl StateCookieName {
    /// 同じ `state` からは同じ名前になる。未検証の提示値を渡してもよく、形と長さは入力によらない。
    pub(super) fn derive(state: &SecretString, sha256: &dyn Sha256Port) -> Self {
        Self(format!(
            "{NAME_PREFIX}{}",
            state_cookie_suffix(state, sha256)
        ))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for StateCookieName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateCookieName(<redacted>)")
    }
}

/// Cookie の値。ブラウザへの結び付けの乱数（小文字の 16 進）で、`state` から導かない。
#[derive(Clone)]
pub(crate) struct BrowserBindingValue(SecretString);

impl BrowserBindingValue {
    /// 乱数が失敗したら値を作らない。
    pub(super) fn generate(random: &dyn RandomSource) -> Result<Self, RandomFailed> {
        random_hex::<BROWSER_BINDING_BYTES>(random).map(Self)
    }

    /// 提示された Cookie の値がこの要求の値と同じか。
    pub(super) fn matches(&self, presented: &SecretString, sha256: &dyn Sha256Port) -> bool {
        digest_eq(&self.0, presented, sha256)
    }
}

impl fmt::Debug for BrowserBindingValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserBindingValue(<redacted>)")
    }
}
