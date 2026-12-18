//! 本人トークン（アクセストークン）の 9 クレームを組み立てる型（CLM-1・SIGN-11）。
//!
//! 9 つ全てを必須で持ち、空の `sub` を受け付けない（CLM-1）。`sub` 以外の空の文字列（`jti` を含む）と空の `aud` の拒否は安全側の追加。
//! `iss` は呼び出し側から受け、固定値を置かない（DPOL-48）。時刻は引数で受け、時計を読まない（DPOL-3）。
//! 範囲外: 欠けた入力の拒否（#449）、`auth_time` 等の追加（#447）、禁止クレーム（#448）、`jti` の形（#450）、直列化と署名への接続。
//! TODO(#449): 欠けを持つ下書きからこの型への変換と拒否を足す。
//! TODO(#451): 直列化を足すときは、文字列のエスケープの規則と試験を同時に足す。`aud` を文字列か配列のどちらで出すかも決める。
//! この型があっても CLM-1 を満たしたことにはならない（ACPT-7）。置き場と名前は仮称で、人の確認待ち（LIB-15）。

use core::fmt;

/// 本人トークンの 9 クレームの名前。`CLM-1` の並び。
pub(crate) const ACCESS_TOKEN_CLAIM_NAMES: [&str; 9] = [
    "iss",
    "sub",
    "aud",
    "iat",
    "exp",
    "jti",
    "sid",
    "client_id",
    "scope",
];

/// 組み立てに失敗した。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClaimsBuildError;

impl fmt::Debug for ClaimsBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaimsBuildError")
    }
}

/// `AccessTokenClaims::new` に渡す 9 つの値。位置引数の取り違えを避けるため名前付きにする。
pub(crate) struct AccessTokenClaimParts<'a> {
    pub(crate) iss: &'a str,
    pub(crate) sub: &'a str,
    pub(crate) aud: &'a [&'a str],
    pub(crate) iat: u64,
    pub(crate) exp: u64,
    pub(crate) jti: &'a str,
    pub(crate) sid: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) scope: &'a str,
}

impl fmt::Debug for AccessTokenClaimParts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenClaimParts(..)")
    }
}

/// クレームの値の借用。値は `Debug` に出さない（SECR-11・SECR-23。`members()` 経由でも出ない）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimValue<'a> {
    Str(&'a str),
    Int(u64),
    StrList(&'a [String]),
}

impl fmt::Debug for ClaimValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaimValue(..)")
    }
}

/// 9 クレームが全て揃った本人トークンの内容。値は `Debug` に出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AccessTokenClaims {
    iss: String,
    sub: String,
    aud: Vec<String>,
    iat: u64,
    exp: u64,
    jti: String,
    sid: String,
    client_id: String,
    scope: String,
}

impl fmt::Debug for AccessTokenClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenClaims(..)")
    }
}

impl AccessTokenClaims {
    /// 9 つを検めて組み立てる。文字列が空、`aud` が空または空の要素を含むときは拒否する。
    /// 長さ・文字種・形は検めない（別の TASK の担当）。
    pub(crate) fn new(parts: AccessTokenClaimParts<'_>) -> Result<Self, ClaimsBuildError> {
        let strings = [
            parts.iss,
            parts.sub,
            parts.jti,
            parts.sid,
            parts.client_id,
            parts.scope,
        ];
        if strings.iter().any(|s| s.is_empty())
            || parts.aud.is_empty()
            || parts.aud.iter().any(|a| a.is_empty())
        {
            return Err(ClaimsBuildError);
        }
        Ok(Self {
            iss: parts.iss.to_owned(),
            sub: parts.sub.to_owned(),
            aud: parts.aud.iter().map(|a| (*a).to_owned()).collect(),
            iat: parts.iat,
            exp: parts.exp,
            jti: parts.jti.to_owned(),
            sid: parts.sid.to_owned(),
            client_id: parts.client_id.to_owned(),
            scope: parts.scope.to_owned(),
        })
    }

    pub(crate) fn iss(&self) -> &str {
        &self.iss
    }

    pub(crate) fn sub(&self) -> &str {
        &self.sub
    }

    pub(crate) fn aud(&self) -> &[String] {
        &self.aud
    }

    pub(crate) fn iat(&self) -> u64 {
        self.iat
    }

    pub(crate) fn exp(&self) -> u64 {
        self.exp
    }

    pub(crate) fn jti(&self) -> &str {
        &self.jti
    }

    pub(crate) fn sid(&self) -> &str {
        &self.sid
    }

    pub(crate) fn client_id(&self) -> &str {
        &self.client_id
    }

    pub(crate) fn scope(&self) -> &str {
        &self.scope
    }

    /// `ACCESS_TOKEN_CLAIM_NAMES` と同じ順序の（名前, 値）。
    pub(crate) fn members(&self) -> [(&'static str, ClaimValue<'_>); 9] {
        [
            ("iss", ClaimValue::Str(&self.iss)),
            ("sub", ClaimValue::Str(&self.sub)),
            ("aud", ClaimValue::StrList(&self.aud)),
            ("iat", ClaimValue::Int(self.iat)),
            ("exp", ClaimValue::Int(self.exp)),
            ("jti", ClaimValue::Str(&self.jti)),
            ("sid", ClaimValue::Str(&self.sid)),
            ("client_id", ClaimValue::Str(&self.client_id)),
            ("scope", ClaimValue::Str(&self.scope)),
        ]
    }
}

#[cfg(test)]
mod tests;
