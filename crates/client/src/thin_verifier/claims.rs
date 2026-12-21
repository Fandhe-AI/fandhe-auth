//! 型付きのクレームの集合。ペイロードは個人情報を含みうるので、`Debug` は値を出さず `Clone` も持たない。

use std::fmt;

use fandhe_auth_secret::SecretString;

/// クレームの値。文字列は個人情報を含みうるので `SecretString` で持つ（`SECR-10`・`SECR-30`）。
/// object はキーの名前だけを持つ（Logout の `events` の照合に足りる）。
pub(crate) enum ClaimValue {
    Str(SecretString),
    StrArray(Vec<SecretString>),
    Int(i64),
    Object(Vec<SecretString>),
    Other,
}

/// 名前の重複を作れないクレームの並び。
pub(crate) struct ClaimSet(Vec<(String, ClaimValue)>);

impl ClaimSet {
    /// 名前が重複すれば `None`（重複したクレームは拒否する）。
    pub(crate) fn new(entries: Vec<(String, ClaimValue)>) -> Option<Self> {
        for (i, (name, _)) in entries.iter().enumerate() {
            if entries[..i].iter().any(|(n, _)| n == name) {
                return None;
            }
        }
        Some(Self(entries))
    }

    pub(crate) fn get(&self, name: &str) -> Option<&ClaimValue> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }
}

impl fmt::Debug for ClaimSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaimSet(<redacted>)")
    }
}
