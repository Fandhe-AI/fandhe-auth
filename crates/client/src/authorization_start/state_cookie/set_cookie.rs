//! `state` の Cookie の発行と消去の `Set-Cookie` の値（`CSRF-49`）。
//!
//! ヘッダ名は持たない。HTTP の応答に付ける実行は利用側が行う。`SameSite=Lax` は仮の値。
//! 名前は base64url、値は 16 進だけでできる型からしか受けないので、文字の検査は置かない。

use std::fmt;

use fandhe_auth_secret::SecretString;

use super::{BrowserBindingValue, StateCookieMaxAge, StateCookieName};

/// 発行と消去で共通の属性。末尾に `Max-Age` の秒数が続く。`Domain` は付けない。
const ATTRIBUTES: &str = "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=";

/// `Set-Cookie` ヘッダの値。Cookie の値を含むので秘密値の型で持つ。
pub(crate) struct StateSetCookieValue(SecretString);

impl StateSetCookieValue {
    /// 認可要求の開始で付ける値。
    pub(in super::super) fn issue(
        name: &StateCookieName,
        value: &BrowserBindingValue,
        max_age: StateCookieMaxAge,
    ) -> Self {
        Self::assemble(name, value.0.expose(), max_age.secs())
    }

    /// `state` を使い終えた応答と、開始で古い Cookie を消す応答で付ける消去の値。
    pub(crate) fn clear(name: &StateCookieName) -> Self {
        Self::assemble(name, "", 0)
    }

    /// 応答のヘッダに付ける直前に取り出し、ログ・記録に渡さない。
    pub(crate) fn into_secret(self) -> SecretString {
        self.0
    }

    fn assemble(name: &StateCookieName, value: &str, max_age_secs: u32) -> Self {
        let max_age = max_age_secs.to_string();
        // スライスの連結は長さを先に取るので、再確保で途中の写しを残さない。
        let header = [name.as_str(), "=", value, ATTRIBUTES, &max_age].concat();
        Self(SecretString::new(header))
    }
}

impl fmt::Debug for StateSetCookieValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateSetCookieValue(<redacted>)")
    }
}
