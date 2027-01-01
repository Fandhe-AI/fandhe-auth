//! `backchannel_logout_uri` の登録時の検査（`OCL-13`。TASK-302 の 1/4）。
//!
//! 本番では https だけを受け付ける allow-list で、http・その他の scheme・解釈できない URL は拒否する
//! （`A-2026-10-16-16` の (3)・`D-2026-10-17-29` の (1)）。項目が省略されていれば検査しない。
//! 開発プロファイルでだけ、localhost の名前（`OPRV-73`）の http も受け付ける。IP リテラルは開発でも拒否し、
//! userinfo・port・percent の検査は https と同じ（`D-2026-12-12-17` の (3)(c)・`DPOL-32`）。
//! 名前解決も接続もしない（`HOST-7`）。検査を外す引数・設定は置かない（`DPOL-32`）。
//! 理由は値（scheme・host・userinfo を含む）を持たない（`SECR-11`・`SECR-23`）。
//! userinfo つきは host・port の解析より前に専用の理由で拒否する（`D-2026-10-17-65` の (2)）。
//! フラグメント（`#` 以降。空でも）つきは本番・開発とも拒否する（OpenID Connect Back-Channel Logout 1.0 の 2.2。#8340）。
//! `%23` はフラグメントではないので、この理由では拒否しない。
//! 自前の最小限の解析で、人の確認（`TASK-83`）は未了。`load::load_registrations` が必ず呼ぶ。
//! 1 クライアント 1 件は `load` が保つ（同じ項目の 2 回目は `RepeatedItem`、一覧の形は `InvalidItem`。TASK-302 4/4）。
//! sector の受け口（`OCL-42`）とは別の欄で、重ね書きの拒否は TASK-316（#2155）が持つ。
//! 許すネットワークの CIDR と送出時の宛先の検査は `TASK-389`・`TASK-401`。

use std::fmt;

use super::ClientRegistration;
use crate::provider_profile::{ProviderProfile, is_localhost_host};
use crate::url_syntax::{self, char_ok};

pub(super) const ITEM: &str = "backchannel_logout_uri";

/// 拒否の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackchannelLogoutReason {
    /// https 以外の scheme。
    NotHttps,
    /// 解釈できない URL。
    Malformed,
    /// 宛先にユーザー情報（`user:pass@` の形）を含む（`D-2026-10-17-65` の (2)）。
    UserInfo,
    /// フラグメント（`#…`。空の `#` も）を含む（#8340）。
    Fragment,
}

/// 項目名つきの拒否。入力の値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BackchannelLogoutRejected {
    item: &'static str,
    reason: BackchannelLogoutReason,
}

impl BackchannelLogoutRejected {
    /// 拒否した項目名。
    pub(crate) fn item(&self) -> &'static str {
        self.item
    }
    /// 拒否の理由。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn reason(&self) -> BackchannelLogoutReason {
        self.reason
    }
}

impl fmt::Display for BackchannelLogoutRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.reason {
            BackchannelLogoutReason::NotHttps => "must be an https URL",
            BackchannelLogoutReason::Malformed => "is not a valid URL",
            BackchannelLogoutReason::UserInfo => "must not contain user information",
            BackchannelLogoutReason::Fragment => "must not contain a fragment",
        };
        write!(f, "{}: {why}", self.item)
    }
}

impl std::error::Error for BackchannelLogoutRejected {}

/// host。末尾のドット 1 つ（絶対形の FQDN）は有効な表記として認める。
fn host_ok(host: &str) -> bool {
    url_syntax::host_ok(host.strip_suffix('.').unwrap_or(host))
}

fn authority_ok(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(inner) = authority.strip_prefix('[') {
        let Some(close) = inner.find(']') else {
            return false;
        };
        if inner[..close].parse::<core::net::Ipv6Addr>().is_err() {
            return false;
        }
        return match inner[close + 1..].strip_prefix(':') {
            Some(p) => url_syntax::port_ok(p),
            None => close + 1 == inner.len(),
        };
    }
    let Some((host, port)) = url_syntax::split_host_port(authority) else {
        return false;
    };
    host_ok(host) && port.is_none_or(url_syntax::port_ok)
}

/// 開発プロファイルの http。userinfo を host の判定より前に拒否し、localhost 以外は `NotHttps`。
fn judge_dev_http(rest: &str) -> Result<(), BackchannelLogoutReason> {
    use BackchannelLogoutReason::{Malformed, NotHttps, UserInfo};
    let rest = rest.strip_prefix("//").ok_or(Malformed)?;
    let (authority, tail) = url_syntax::split_authority(rest);
    if url_syntax::has_userinfo(authority) {
        return Err(UserInfo);
    }
    if !url_syntax::split_host_port(authority).is_some_and(|(h, _)| is_localhost_host(h)) {
        return Err(NotHttps);
    }
    if authority_ok(authority) && url_syntax::percent_encoding_ok(tail) {
        Ok(())
    } else {
        Err(Malformed)
    }
}

/// scheme・host などの判定を通った URL だけを、フラグメントの有無で拒否する。
/// scheme と authority は `#` を含めないので、残る最初の `#` は必ずフラグメントの始まりになる。
fn judge(raw: &str, profile: ProviderProfile) -> Result<(), BackchannelLogoutReason> {
    judge_url(raw, profile)?;
    if raw.contains('#') {
        return Err(BackchannelLogoutReason::Fragment);
    }
    Ok(())
}

fn judge_url(raw: &str, profile: ProviderProfile) -> Result<(), BackchannelLogoutReason> {
    use BackchannelLogoutReason::{Malformed, NotHttps, UserInfo};
    if raw.is_empty() || !raw.bytes().all(char_ok) {
        return Err(Malformed);
    }
    let (scheme, rest) = raw.split_once(':').ok_or(Malformed)?;
    let mut sb = scheme.bytes();
    let first_ok = sb.next().is_some_and(|b| b.is_ascii_alphabetic());
    if !first_ok || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return Err(Malformed);
    }
    if scheme.eq_ignore_ascii_case("http") && profile.is_development() {
        return judge_dev_http(rest);
    }
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(NotHttps);
    }
    let rest = rest.strip_prefix("//").ok_or(Malformed)?;
    let (authority, tail) = url_syntax::split_authority(rest);
    if url_syntax::has_userinfo(authority) {
        return Err(UserInfo);
    }
    if authority_ok(authority) && url_syntax::percent_encoding_ok(tail) {
        Ok(())
    } else {
        Err(Malformed)
    }
}

/// `backchannel_logout_uri` を検査する。省略（`None`）は受け付ける。
pub(crate) fn check_backchannel_logout_uri(
    registration: &ClientRegistration,
    profile: ProviderProfile,
) -> Result<(), BackchannelLogoutRejected> {
    match registration.backchannel_logout_uri() {
        None => Ok(()),
        Some(raw) => {
            judge(raw, profile).map_err(|reason| BackchannelLogoutRejected { item: ITEM, reason })
        }
    }
}

#[cfg(test)]
mod tests;
