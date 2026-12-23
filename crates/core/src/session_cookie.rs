//! 認証 Cookie の属性を、安全な組でしか作れない形で持つ（`SESS-1`。`HttpOnly` は `SESS-3` にも掛かる）。
//!
//! `Set-Cookie` の値は子の `set_cookie_value` が発行と消去の 2 つだけで作る。応答に付ける実行は組込み先。
//! 要求の Cookie からの値の読み取りは子の `presented_value`（同名の重複は拒否）。
//! 置き場は未決（`LIB-15`）で、名前は仮称。
//! この型を置いただけで `SESS-1` を満たしたことにはならない（`ACPT-7`）。
//!
//! `fandhe-backend` の `SetCookie` との差し替え点。どちらで組み立てても結果は次を満たす。
//! - 発行: 名前は `__Host-` で始まり、値は空でなく、属性は `ATTRIBUTES` と過不足なく一致する（順不同）。
//! - 消去: 発行と同じ名前と属性に `Max-Age=0` だけを足し、値は空（`SESS-5`）。
//! - 入力: 名前の `__Host-` の後ろは空でない tchar、値は cookie-octet だけを受け、ほかは組み立てを拒む。
//! - 相手側の部品が強制しない条件は、使う側（組込み先）が確かめる。
//! - 2 つを feature・環境変数・設定で切り替える経路は作らない（`DPOL-30`〜`DPOL-32`）。

const NAME_PREFIX: &str = "__Host-";
/// 発行と消去で共有する唯一の並び。`Domain` は持たない（`__Host-` の条件で host-only）。
const ATTRIBUTES: &str = "Path=/; Secure; HttpOnly; SameSite=Lax";

/// 呼び出し側が指定する `SameSite`。受け入れるのは `Lax` だけ。
/// `None` を型に持つのは、拒否することを実行時の試験で確かめるため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SameSite {
    Strict,
    Lax,
    None,
}

/// 構築を拒んだ理由。入力の名前は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionCookieError {
    /// 名前が `__Host-`（大文字小文字まで一致）で始まらない。
    NamePrefix,
    /// 接頭辞の後ろが空か、RFC 9110 の tchar でない文字がある。
    NameSyntax,
    /// `SameSite` が `Lax` でない。
    SameSiteNotLax,
}

/// 検査を通った認証 Cookie の名前と固定の属性。`new` 以外では作れない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionCookieAttributes {
    name: String,
}

impl SessionCookieAttributes {
    /// 名前と `SameSite` を検査して作る。既定の値への置き換えはしない。
    pub(crate) fn new(name: &str, same_site: SameSite) -> Result<Self, SessionCookieError> {
        let rest = name
            .strip_prefix(NAME_PREFIX)
            .ok_or(SessionCookieError::NamePrefix)?;
        // CR・LF・`;`・`=` などを通すと `Set-Cookie` への注入になる。
        if rest.is_empty() || !rest.bytes().all(is_tchar) {
            return Err(SessionCookieError::NameSyntax);
        }
        if same_site != SameSite::Lax {
            return Err(SessionCookieError::SameSiteNotLax);
        }
        Ok(Self {
            name: name.to_owned(),
        })
    }

    /// 検査を通った Cookie の名前。
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// `Set-Cookie` の名前と値の後ろに `; ` で続ける属性の並び。
    fn attributes(&self) -> &'static str {
        ATTRIBUTES
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// RFC 6265 の cookie-octet。発行と読み取りで同じ集合を使う。
fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

mod presented_value;
mod set_cookie_value;

#[cfg(test)]
mod cookie_receiver;
#[cfg(test)]
mod presented_value_tests;
#[cfg(test)]
mod response_tests;
#[cfg(test)]
mod tests;
