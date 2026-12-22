//! Logout Token のクレームの組み立てと署名への接続（TASK-379 の 1/8。`RVPG-7`・`SIGN-1`・`SIGN-9`・`D-2026-12-19-4`）。
//!
//! 7 つのクレーム（`iss`・`sub`・`aud`・`iat`・`exp`・`jti`・`sid`）と固定の `events` だけを持つ閉じた型で、禁止クレームを載せる口は無い。
//! 発行と検証をつなぐ試験は `jws_verify/logout_token_issue_tests.rs`、250 人 × 4 クライアントの照合は `logout_token_revocation_tests.rs`。
//! `jti` の重複の集計も後者の試験にある。
//! 範囲外: `jti` の本番の採番・事象への固定・`OutboxJti` からの写し（TASK-380・#1260）、
//! 再送の取り直し（#1255）、期限の長さの検査（#1256）、配送の形（#1257）。時計と乱数は読まない（DPOL-3）。
//! この部品があっても `RVPG-7` を満たしたことにはならない（ACPT-7）。置き場と名前は提案で、人の確認待ち（`LIB-15`）。

use std::fmt;

use fandhe_auth_secret::SecretString;

use crate::access_claims::payload::write_json_string;
use crate::jws_issue::{IssueKeys, JwsIssueError, TokenKind, issue_for_client};
use crate::signing_alg::SigningAlg;

/// `events` のメンバー名（OpenID Connect Back-Channel Logout 1.0 の 2.4）。検証側の定数とは共有しない。
pub(crate) const BACKCHANNEL_LOGOUT_EVENT: &str =
    "http://schemas.openid.net/event/backchannel-logout";

/// Logout Token の値の入力。`aud` は宛先のクライアント 1 つ。
pub(crate) struct LogoutTokenClaimParts<'a> {
    pub(crate) iss: &'a str,
    pub(crate) sub: &'a str,
    pub(crate) aud: &'a str,
    pub(crate) iat: u64,
    pub(crate) exp: u64,
    pub(crate) jti: &'a str,
    pub(crate) sid: &'a str,
}

/// 組み立てできなかった。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogoutTokenBuildError;

impl fmt::Debug for LogoutTokenBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutTokenBuildError")
    }
}

/// 発行できなかった。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogoutTokenIssueError;

impl fmt::Debug for LogoutTokenIssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutTokenIssueError")
    }
}

/// 7 つのクレームが揃った Logout Token の中身。`sid` と `sub` は両方とも必須（RVPG-7）。
pub(crate) struct LogoutTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
    jti: String,
    sid: String,
}

impl LogoutTokenClaims {
    /// 文字列の欄のどれかが空、または `exp <= iat` なら拒否する。長さ・形・期限の長さは検めない。
    pub(crate) fn new(parts: LogoutTokenClaimParts<'_>) -> Result<Self, LogoutTokenBuildError> {
        let strs = [parts.iss, parts.sub, parts.aud, parts.jti, parts.sid];
        if strs.iter().any(|s| s.is_empty()) || parts.exp <= parts.iat {
            return Err(LogoutTokenBuildError);
        }
        Ok(Self {
            iss: parts.iss.to_owned(),
            sub: parts.sub.to_owned(),
            aud: parts.aud.to_owned(),
            iat: parts.iat,
            exp: parts.exp,
            jti: parts.jti.to_owned(),
            sid: parts.sid.to_owned(),
        })
    }

    /// JSON のペイロードにする。空白は入れない。戻り値はトークンの中身なので `SecretString`（SECR-23）。
    /// `aud` は 1 つの文字列で出す。形は〔提案〕で、アクセストークンの `aud` の未決（#445）と一緒に人が確かめる。
    pub(crate) fn to_json_payload(&self) -> SecretString {
        let mut out = String::from("{");
        let strs = [("iss", &self.iss), ("sub", &self.sub), ("aud", &self.aud)];
        for (name, value) in strs {
            write_json_string(&mut out, name);
            out.push(':');
            write_json_string(&mut out, value);
            out.push(',');
        }
        out.push_str(&format!("\"iat\":{},\"exp\":{},", self.iat, self.exp));
        for (name, value) in [("jti", &self.jti), ("sid", &self.sid)] {
            write_json_string(&mut out, name);
            out.push(':');
            write_json_string(&mut out, value);
            out.push(',');
        }
        out.push_str("\"events\":{");
        write_json_string(&mut out, BACKCHANNEL_LOGOUT_EVENT);
        out.push_str(":{}}}");
        SecretString::new(out)
    }
}

impl fmt::Debug for LogoutTokenClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutTokenClaims(..)")
    }
}

/// 登録の方式で署名した Logout Token を返す。指定が無ければ ES256（SIGN-1）。方式は文字列から導かない（SIGN-6）。
pub(crate) fn issue_logout_token(
    claims: &LogoutTokenClaims,
    registered: Option<SigningAlg>,
    keys: &IssueKeys<'_>,
) -> Result<SecretString, LogoutTokenIssueError> {
    let payload = claims.to_json_payload();
    issue_for_client(
        TokenKind::Logout,
        registered,
        keys,
        payload.expose().as_bytes(),
    )
    .map_err(|_: JwsIssueError| LogoutTokenIssueError)
}

#[cfg(test)]
mod tests;
