//! `state` をブラウザに結び付ける Cookie の名前と値の規則（`OCL-49`・`CSRF-49`）。
//!
//! 名前は `state` ごとに分け、`state` そのものは名前にも値にも入れない。
//! 属性と発行・消去の値は `set_cookie`。受けた値の比較と期限の計算はここ、照合の順は `callback`。接頭辞と長さは仮の値。

use std::collections::BTreeSet;
use std::fmt;

use fandhe_auth_secret::SecretString;

use super::request_values::{
    RandomFailed, RandomSource, STATE_TAG_CHARS, Sha256Port, digest_eq, opened_hex, random_hex,
    state_tag,
};

mod set_cookie;
#[cfg(test)]
mod tests;

pub(crate) use set_cookie::StateSetCookieValue;

const NAME_PREFIX: &str = "__Host-fandhe-state-";
const BROWSER_BINDING_BYTES: usize = 16;

const _: () = assert!(BROWSER_BINDING_BYTES >= 16);

/// 同時に持つ `state` の Cookie の上限（`CSRF-49`・`D-2026-12-30-2` の (3)(c)）。固定で、設定は置かない。
pub(super) const MAX_STATE_COOKIES: usize = 7;
/// 1 回の開始で消す名前の上限（`D-2026-12-30-5` の (3)(a)）。要求ヘッダが大きくても、記憶域と応答の
/// ヘッダを有限にする。超える数があるときは、数回の開始に分けて消す。
pub(super) const MAX_CLEARED_STATE_COOKIES: usize = 20;

const _: () = assert!(MAX_CLEARED_STATE_COOKIES >= MAX_STATE_COOKIES);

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

/// `state` の Cookie の `SameSite`（`CSRF-49`）。`None` は置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SameSite {
    #[default]
    Lax,
    Strict,
}

impl SameSite {
    fn as_str(self) -> &'static str {
        match self {
            SameSite::Lax => "Lax",
            SameSite::Strict => "Strict",
        }
    }
}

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

    /// 要求の Cookie の名前が、[`Self::derive`] の作る形と完全に一致するときだけ作る。
    /// 名前は未検証の提示値で `Set-Cookie` に戻るので、区切り・空白・改行を通さない。
    fn from_presented(name: &[u8]) -> Option<Self> {
        let tag = name.strip_prefix(NAME_PREFIX.as_bytes())?;
        let well_formed = tag.len() == STATE_TAG_CHARS
            && tag
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_');
        if !well_formed {
            return None;
        }
        String::from_utf8(name.to_vec()).ok().map(Self)
    }
}

/// 新しい開始の前に消す Cookie の名前（`CSRF-49`）。
///
/// `cookie_headers` は要求の `Cookie` ヘッダの値の全部（1 本ずつ）。形の合う名前を、値を見ずに重複を除いて
/// 数え、[`MAX_STATE_COOKIES`] 個以上ならその全部を返す（多くて [`MAX_CLEARED_STATE_COOKIES`] 個）。
/// それより少なければ何も返さない。`=` の無い組と、形の違う名前は数えない。
pub(super) fn state_cookies_to_clear(cookie_headers: &[&[u8]]) -> Vec<StateCookieName> {
    let mut names = BTreeSet::new();
    let pairs = cookie_headers
        .iter()
        .flat_map(|header| header.split(|b| *b == b';'));
    for pair in pairs {
        // 消す数の上限に届けば、残りは読まない。
        if names.len() >= MAX_CLEARED_STATE_COOKIES {
            break;
        }
        let pair = pair.trim_ascii();
        let Some(end) = pair.iter().position(|b| *b == b'=') else {
            continue;
        };
        if let Some(name) = StateCookieName::from_presented(&pair[..end]) {
            names.insert(name.0);
        }
    }
    if names.len() < MAX_STATE_COOKIES {
        return Vec::new();
    }
    names.into_iter().map(StateCookieName).collect()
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

    /// 復号した値から作る。形が違えば作らない。
    pub(super) fn from_opened(value: &str) -> Option<Self> {
        opened_hex::<BROWSER_BINDING_BYTES>(value).map(Self)
    }

    /// 開始した値を暗号の口に渡す平文を作るときだけ呼ぶ。
    pub(super) fn expose(&self) -> &str {
        self.0.expose()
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
