//! `state` をブラウザに結び付ける Cookie の名前と値の規則（`OCL-49`・`CSRF-49`）。
//!
//! 名前は `state` ごとに分け、`state` そのものは名前にも値にも入れない。
//! 属性・発行・消去・照合はここに持たない。接頭辞と長さは仮の値。
// TODO(TASK-321): 属性（`CSRF-49`）・有効時間・開始の処理への結線と、コールバックでの照合。

use std::fmt;

use fandhe_auth_secret::SecretString;

use super::request_values::{RandomFailed, RandomSource, Sha256Port, random_hex, state_tag};

#[cfg(test)]
mod tests;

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

impl fmt::Debug for BrowserBindingValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserBindingValue(<redacted>)")
    }
}
