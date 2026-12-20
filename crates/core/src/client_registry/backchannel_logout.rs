//! `backchannel_logout_uri` の登録時の検査（`OCL-13`。TASK-302 の 1/4）。
//!
//! 本番では https だけを受け付ける allow-list で、http・その他の scheme・解釈できない URL は拒否する
//! （`A-2026-10-16-16` の (3)・`D-2026-10-17-29` の (1)）。項目が省略されていれば検査しない。
//! 名前解決も接続もしない（`HOST-7`）。検査を外す引数・設定は置かない（`DPOL-32`）。
//! 理由は値（scheme・host・userinfo を含む）を持たない（`SECR-11`・`SECR-23`）。
//! 自前の最小限の解析で、人の確認（`TASK-83`）は未了。`load::load_registrations` が必ず呼ぶ。
//! TODO(#433): userinfo の専用の理由。TODO(#434): 開発構成の例外。TODO(#435): 1 クライアント 1 件の制約。
//! 許すネットワークの CIDR と送出時の宛先の検査は `TASK-389`・`TASK-401`。

use std::fmt;

use super::ClientRegistration;

pub(super) const ITEM: &str = "backchannel_logout_uri";

/// 拒否の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackchannelLogoutReason {
    /// https 以外の scheme。
    NotHttps,
    /// 解釈できない URL（userinfo つきを含む。#433 までの fail-closed）。
    Malformed,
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
    pub(crate) fn reason(&self) -> BackchannelLogoutReason {
        self.reason
    }
}

impl fmt::Display for BackchannelLogoutRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.reason {
            BackchannelLogoutReason::NotHttps => "must be an https URL",
            BackchannelLogoutReason::Malformed => "is not a valid URL",
        };
        write!(f, "{}: {why}", self.item)
    }
}

impl std::error::Error for BackchannelLogoutRejected {}

fn char_ok(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'\\' | b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

fn host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn port_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('0')
        && s.len() <= 5
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u16>().is_ok()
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
            Some(p) => port_ok(p),
            None => close + 1 == inner.len(),
        };
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    host_ok(host) && port.is_none_or(port_ok)
}

fn judge(raw: &str) -> Result<(), BackchannelLogoutReason> {
    use BackchannelLogoutReason::{Malformed, NotHttps};
    if raw.is_empty() || !raw.bytes().all(char_ok) {
        return Err(Malformed);
    }
    let (scheme, rest) = raw.split_once(':').ok_or(Malformed)?;
    let mut sb = scheme.bytes();
    let first_ok = sb.next().is_some_and(|b| b.is_ascii_alphabetic());
    if !first_ok || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return Err(Malformed);
    }
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(NotHttps);
    }
    let rest = rest.strip_prefix("//").ok_or(Malformed)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if authority_ok(&rest[..end]) {
        Ok(())
    } else {
        Err(Malformed)
    }
}

/// `backchannel_logout_uri` を検査する。省略（`None`）は受け付ける。
pub(crate) fn check_backchannel_logout_uri(
    registration: &ClientRegistration,
) -> Result<(), BackchannelLogoutRejected> {
    match registration.backchannel_logout_uri() {
        None => Ok(()),
        Some(raw) => judge(raw).map_err(|reason| BackchannelLogoutRejected { item: ITEM, reason }),
    }
}

#[cfg(test)]
mod tests;
