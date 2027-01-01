//! `redirect_uris` の登録時の検査（`OPRV-73` の (b)・`OPRV-8`。どちらも検討中）。
//!
//! どのプロファイルでも https だけを受け付け、loopback を含む http・その他の scheme・解釈できない値は拒否する。
//! 開発プロファイルの localhost の http は #3571 で扱う。検査を外す引数・設定は置かない（`DPOL-32`）。
//! 値は正規化しない（完全一致の比較は `OPRV-7`）。名前解決も接続もしない（`HOST-7`）。
//! 理由は値を持たない（`SECR-11`・`SECR-23`）。`load::load_registrations` が必ず呼ぶ。

use std::fmt;

use super::ClientRegistration;
use crate::url_syntax;

const ITEM: &str = "redirect_uris";

/// 拒否の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedirectUriReason {
    /// https 以外の scheme。
    NotHttps,
    /// 解釈できない URL。
    Malformed,
}

/// 項目名つきの拒否。入力の値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RedirectUriRejected {
    reason: RedirectUriReason,
}

impl RedirectUriRejected {
    /// 拒否した項目名。
    pub(crate) fn item(&self) -> &'static str {
        ITEM
    }
    /// 拒否の理由。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn reason(&self) -> RedirectUriReason {
        self.reason
    }
}

impl fmt::Display for RedirectUriRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.reason {
            RedirectUriReason::NotHttps => "must be an https URL",
            RedirectUriReason::Malformed => "is not a valid URL",
        };
        write!(f, "{ITEM}: {why}")
    }
}

impl std::error::Error for RedirectUriRejected {}

fn judge(raw: &str) -> Result<(), RedirectUriReason> {
    use RedirectUriReason::{Malformed, NotHttps};
    let (scheme, rest) = url_syntax::split_scheme(raw).ok_or(Malformed)?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(NotHttps);
    }
    let rest = rest.strip_prefix("//").ok_or(Malformed)?;
    let (authority, tail) = url_syntax::split_authority(rest);
    // TODO(#3571): ユーザー情報つき・フラグメントつきの拒否と、開発プロファイルの localhost の http。
    // 2 つ目の `@` は `authority_ok` が拒否する。
    let host_port = match authority.split_once('@') {
        None => authority,
        Some((info, h)) if url_syntax::percent_encoding_ok(info) => h,
        Some(_) => return Err(Malformed),
    };
    if url_syntax::authority_ok(host_port) && url_syntax::percent_encoding_ok(tail) {
        Ok(())
    } else {
        Err(Malformed)
    }
}

/// 全ての `redirect_uris` を検査し、1 件でも不合格なら拒否する。空の一覧は受け付ける。
pub(crate) fn check_redirect_uris(
    registration: &ClientRegistration,
) -> Result<(), RedirectUriRejected> {
    registration
        .redirect_uris()
        .iter()
        .try_for_each(|uri| judge(uri.as_str()).map_err(|reason| RedirectUriRejected { reason }))
}

#[cfg(test)]
mod tests;
