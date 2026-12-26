//! `state` をブラウザに結び付ける Cookie の名前と値の規則（`OCL-49`・`CSRF-49`）。
//!
//! 名前は `state` ごとに分け、`state` そのものは名前にも値にも入れない。
//! 属性と発行・消去の値は `set_cookie`。照合はここに持たない。接頭辞と長さは仮の値。
// TODO(TASK-321): コールバックで受けた値の照合と、期限の検査。

use std::fmt;

use fandhe_auth_secret::SecretString;

use super::request_values::{RandomFailed, RandomSource, Sha256Port, random_hex, state_tag};

mod set_cookie;
#[cfg(test)]
mod tests;

pub(crate) use set_cookie::StateSetCookieValue;

/// Cookie の有効時間の秒数（10 分の初期値。`CSRF-49`）。
pub(super) const STATE_COOKIE_MAX_AGE_SECS: u32 = 600;

const NAME_PREFIX: &str = "__Host-fandhe-state-";
const BROWSER_BINDING_BYTES: usize = 16;

const _: () = assert!(BROWSER_BINDING_BYTES >= 16);

/// Cookie の名前。接頭辞と base64url の文字だけでできる。`state` のダイジェストを含むので表示しない。
pub(crate) struct StateCookieName(String);

impl StateCookieName {
    /// 同じ `state` からは同じ名前になる。未検証の提示値を渡してもよく、形と長さは入力によらない。
    pub(super) fn derive(state: &SecretString, sha256: &dyn Sha256Port) -> Self {
        Self(format!("{NAME_PREFIX}{}", state_tag(state, sha256)))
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
pub(crate) struct BrowserBindingValue(SecretString);

impl BrowserBindingValue {
    /// 乱数が失敗したら値を作らない。
    pub(super) fn generate(random: &dyn RandomSource) -> Result<Self, RandomFailed> {
        random_hex::<BROWSER_BINDING_BYTES>(random).map(Self)
    }
}

#[cfg(test)]
impl BrowserBindingValue {
    /// 開始の試験が、同じ module の外から値を照らすためだけの口。
    pub(super) fn expose_for_test(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for BrowserBindingValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserBindingValue(<redacted>)")
    }
}
