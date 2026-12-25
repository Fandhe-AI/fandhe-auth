//! Logout Token のクレームの組み立てと署名への接続（TASK-379 の 1/8・5/8・6/8。`RVPG-7`・`SIGN-1`・`SIGN-9`・`D-2026-12-19-4`）。
//!
//! 固定の 5 つ（`iss`・`sub`・`aud`・`jti`・`sid`）と `events`（標準のメンバーと定数から作る独自の 1 つ）の閉じた型で、禁止クレームの口は無い。
//! `iat`・`exp` は送出ごとに現在時刻から作る（`RVPG-9`）。
//! 発行と検証をつなぐ試験は `jws_verify/logout_token_issue_tests.rs`、250 人 × 4 クライアントの照合は `logout_token_revocation_tests.rs`。
//! `jti` の重複の集計も後者の試験にある。
//! 初回・再送・pull の送出ごとの `iat`・`exp` の試験は `jws_verify/logout_token_resend_tests.rs`。
//! 期限の長さは [`LogoutTokenLifetime::from_config`] の検査を通した値だけを使う（`RVPG-9`・`CLM-20`）。
//! 送出の要求の形と成功の応答は [`delivery`]（`RVPG-10`）。
//! 独自の名前の定数は [`notice_names`]（`RVPG-13`）。`sid` の通知に `session-revoked` を載せるのは `RVPG-11`・`RVPG-13` の読みで人の確認待ち。事由の載せ方は未定（`TASK-381`）。
//! `jti` は [`OutboxJti`] からだけ作る（`RVPG-8`）。採番は失効を記録するストアの実装の義務（仮置き）で、base64url の形は提案。
//! 時計と乱数は読まない（DPOL-3）。
//! この部品があっても `RVPG-7`・`RVPG-8`・`RVPG-9`・`RVPG-11`・`RVPG-13` を満たしたことにはならない（ACPT-7）。
//! 置き場と名前は提案で、人の確認待ち（`LIB-15`）。

use std::fmt;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use crate::access_claims::payload::write_json_string;
use crate::auth_config::{AuthConfig, DEFAULT_LOGOUT_TOKEN_LIFETIME};
use crate::clock_offset::TSkew;
use crate::db_contract::OutboxJti;
use crate::dpop::base64url;
use crate::jws_issue::{IssueKeys, JwsIssueError, TokenKind, issue_for_client};
use crate::signing_alg::SigningAlg;
use notice_names::SESSION_REVOKED_EVENT;

pub(crate) mod delivery;
pub(crate) mod notice_names;

/// `events` のメンバー名（OpenID Connect Back-Channel Logout 1.0 の 2.4）。検証側の定数とは共有しない。
pub(crate) const BACKCHANNEL_LOGOUT_EVENT: &str =
    "http://schemas.openid.net/event/backchannel-logout";

/// Logout Token の値の入力。`aud` は宛先のクライアント 1 つ。
/// `jti` は失効の記録が持つ値を渡し、送り直しで作り直さない（型では防げない、呼び出し元の義務）。
pub(crate) struct LogoutTokenClaimParts<'a> {
    pub(crate) iss: &'a str,
    pub(crate) sub: &'a str,
    pub(crate) aud: &'a str,
    pub(crate) jti: &'a OutboxJti,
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

/// 検査を通した Logout Token の期限の長さ（秒）。欄は非公開で、`from_config` でしか作れない。
#[derive(Clone, Copy)]
pub(crate) struct LogoutTokenLifetime(u64);

/// 期限の長さの設定の拒否の理由。設定値は持たない（SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogoutTokenLifetimeError {
    /// 受け手の許容幅が T_skew の初期値より短い。
    ReceiverSkewTooShort,
    /// 期限が 120 秒を超える。
    TooLong,
    /// 期限に秒未満の端数がある。
    NotWholeSeconds,
    /// 期限が受け手の許容幅の 2 倍に満たない。
    TooShort,
}

impl LogoutTokenLifetime {
    /// 設定から検査して作る。範囲の外は丸めず、既定値で埋めずに拒否する（`RVPG-9`・`CLM-20`・`DPOL-32`）。
    ///
    /// - 許容幅の下限は常に T_skew の初期値で、締めた T_skew とは比べない（期限の下限が下がるため）。
    /// - `exp`・`iat` は整数の秒なので、秒未満の端数は受けない。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, LogoutTokenLifetimeError> {
        let lifetime = config.logout_token_lifetime();
        let skew = config.logout_receiver_clock_skew();
        if skew < Duration::from_millis(TSkew::INITIAL.as_millis()) {
            return Err(LogoutTokenLifetimeError::ReceiverSkewTooShort);
        }
        if lifetime > DEFAULT_LOGOUT_TOKEN_LIFETIME {
            return Err(LogoutTokenLifetimeError::TooLong);
        }
        if lifetime.subsec_nanos() != 0 {
            return Err(LogoutTokenLifetimeError::NotWholeSeconds);
        }
        if skew.checked_mul(2).is_none_or(|min| lifetime < min) {
            return Err(LogoutTokenLifetimeError::TooShort);
        }
        Ok(Self(lifetime.as_secs()))
    }
}

impl fmt::Display for LogoutTokenLifetimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (field, kind) = match self {
            Self::ReceiverSkewTooShort => ("logout_receiver_clock_skew", "too short"),
            Self::TooLong => ("logout_token_lifetime", "too long"),
            Self::NotWholeSeconds => ("logout_token_lifetime", "not whole seconds"),
            Self::TooShort => ("logout_token_lifetime", "too short"),
        };
        write!(f, "invalid {field}: {kind}")
    }
}

impl std::error::Error for LogoutTokenLifetimeError {}

/// 送出によらず変わらない Logout Token の中身。`sid` と `sub` は両方とも必須（RVPG-7）。
pub(crate) struct LogoutTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    jti: String,
    sid: String,
    own_event_name: String,
}

impl LogoutTokenClaims {
    /// 文字列の欄のどれかが空、`iss` の末尾が `/`、`iss` のパスに `//` がある、のどれかなら拒否する。
    /// ほかの長さ・形は検めない。`jti` はパディングなしの base64url にする。
    pub(crate) fn new(parts: LogoutTokenClaimParts<'_>) -> Result<Self, LogoutTokenBuildError> {
        let strs = [parts.iss, parts.sub, parts.aud, parts.sid];
        if strs.iter().any(|s| s.is_empty()) {
            return Err(LogoutTokenBuildError);
        }
        let own_event_name = SESSION_REVOKED_EVENT.under(parts.iss)?;
        Ok(Self {
            iss: parts.iss.to_owned(),
            sub: parts.sub.to_owned(),
            aud: parts.aud.to_owned(),
            jti: base64url::encode(parts.jti.as_bytes()),
            sid: parts.sid.to_owned(),
            own_event_name,
        })
    }

    /// 送出 1 回分の JSON のペイロードにする。`iat` は `now_ms` の秒（切り捨て）、`exp` は `iat` + `lifetime`。
    /// 負の時刻とあふれは拒否する。戻り値はトークンの中身なので `SecretString`（SECR-23）。
    /// `aud` は 1 つの文字列で出す。形は〔提案〕で、アクセストークンの `aud` の未決（#445）と一緒に人が確かめる。
    pub(crate) fn to_json_payload(
        &self,
        now_ms: i64,
        lifetime: LogoutTokenLifetime,
    ) -> Result<SecretString, LogoutTokenBuildError> {
        let iat = u64::try_from(now_ms).map_err(|_| LogoutTokenBuildError)? / 1000;
        let exp = iat.checked_add(lifetime.0).ok_or(LogoutTokenBuildError)?;
        let mut out = String::from("{");
        let strs = [("iss", &self.iss), ("sub", &self.sub), ("aud", &self.aud)];
        for (name, value) in strs {
            write_json_string(&mut out, name);
            out.push(':');
            write_json_string(&mut out, value);
            out.push(',');
        }
        out.push_str(&format!("\"iat\":{iat},\"exp\":{exp},"));
        for (name, value) in [("jti", &self.jti), ("sid", &self.sid)] {
            write_json_string(&mut out, name);
            out.push(':');
            write_json_string(&mut out, value);
            out.push(',');
        }
        out.push_str("\"events\":{");
        write_json_string(&mut out, BACKCHANNEL_LOGOUT_EVENT);
        out.push_str(":{},");
        write_json_string(&mut out, &self.own_event_name);
        out.push_str(":{}}}");
        Ok(SecretString::new(out))
    }
}

impl fmt::Debug for LogoutTokenClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutTokenClaims(..)")
    }
}

/// 登録の方式で署名した Logout Token を返す。指定が無ければ ES256（SIGN-1）。方式は文字列から導かない（SIGN-6）。
/// - 前提: 初回・再送・pull の送出ごとに、直前の時刻 `now_ms` を渡して呼ぶ（`RVPG-9`）。
/// - 戻り値は保存して次の送出に使い回さない（型では防げない、呼び出し元の義務）。
pub(crate) fn issue_logout_token(
    claims: &LogoutTokenClaims,
    now_ms: i64,
    lifetime: LogoutTokenLifetime,
    registered: Option<SigningAlg>,
    keys: &IssueKeys<'_>,
) -> Result<SecretString, LogoutTokenIssueError> {
    let payload = claims
        .to_json_payload(now_ms, lifetime)
        .map_err(|_| LogoutTokenIssueError)?;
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
