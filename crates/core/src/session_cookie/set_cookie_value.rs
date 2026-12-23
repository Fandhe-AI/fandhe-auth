//! `Set-Cookie` ヘッダの値を作る経路。発行と消去の 2 つだけ（`SESS-1`・`SESS-5`）。
//!
//! 子 module に分け、値の型の欄を `build`・`clear` の外から作れないようにする。
//! ヘッダ名は持たず、応答に付ける実行は組込み先。
//! 呼び出し側の契約: 1 応答に付ける認証 Cookie は、`build` か `clear` の結果のどちらか 1 つだけ。
//! 名前は仮称。これを置いただけで `SESS-1`・`SESS-5` を満たしたことにはならない（`ACPT-7`）。

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::SessionCookieAttributes;

/// 消去が発行の属性に足すもの。
const CLEAR_SUFFIX: &str = "; Max-Age=0";

/// `Set-Cookie` ヘッダの値。セッション値を含みうるので `SecretString` で持つ（`SECR-10`）。
/// `Clone`・`PartialEq`・`Display` を持たず、`Debug` は固定の文字列（`SECR-11`）。
pub(crate) struct SetCookieValue(SecretString);

impl fmt::Debug for SetCookieValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SetCookieValue(..)")
    }
}

impl SetCookieValue {
    /// 応答に付ける直前に 1 回だけ move で渡す。
    pub(crate) fn into_secret(self) -> SecretString {
        self.0
    }
}

/// 発行を拒んだ理由。値も長さも持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetCookieValueError {
    /// 値が空。消去の形と紛れるので発行しない。
    Empty,
    /// RFC 6265 の cookie-octet でない文字がある（引用符で囲む形も受けない）。
    Syntax,
}

impl SessionCookieAttributes {
    /// 発行の値を作る。寿命の属性は付けない。
    ///
    /// # Errors
    ///
    /// 値が空、または cookie-octet でない文字を含む。
    pub(crate) fn build(
        &self,
        session_value: SecretString,
    ) -> Result<SetCookieValue, SetCookieValueError> {
        let value = session_value.expose();
        if value.is_empty() {
            return Err(SetCookieValueError::Empty);
        }
        // CR・LF・`;` を通すとヘッダの分割や属性の注入になる。
        if !value.bytes().all(is_cookie_octet) {
            return Err(SetCookieValueError::Syntax);
        }
        Ok(self.assemble(value, ""))
    }

    /// 消去の値を作る。値は空で、属性は発行と同じものに `Max-Age=0` を足す。
    pub(crate) fn clear(&self) -> SetCookieValue {
        self.assemble("", CLEAR_SUFFIX)
    }

    fn assemble(&self, value: &str, suffix: &str) -> SetCookieValue {
        let parts = [self.name(), "=", value, "; ", self.attributes(), suffix];
        // 先に容量を取り、再確保で平文の写しを残さないようにする（最善努力。`SECR-22`）。
        let mut header = String::with_capacity(parts.iter().map(|p| p.len()).sum());
        parts.iter().for_each(|p| header.push_str(p));
        SetCookieValue(SecretString::new(header))
    }
}

fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}
