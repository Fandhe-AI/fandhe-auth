//! `verification_uri` を発行者から組み立てる（`DGRT-1`・`DGRT-2`。TASK-411 7/8）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。発行者は組込み先の設定
//! （discovery の `issuer` と同じ値。`OPRV-57`・`CLM-21`）からだけ受け、要求の Host や
//! 転送ヘッダからは作らない（`CSRF-40`・`CSRF-48`）。本番のホスト名はここに置かない（`DPOL-48`）。
//! 名前解決も接続もしない（`HOST-7`）。

use crate::url_syntax::{char_ok, host_ok, percent_encoding_ok};

/// `verification_uri` のパス（`DGRT-1`）。
pub(crate) const DEVICE_PATH: &str = "/device";

/// 検査済みの発行者。正規化はせず、満たさない値は `None`（fail-closed）。
///
/// `https://` の完全一致の許可リスト・末尾 `/` なし（`D-2026-10-23-7`。`access_claims` の `iss` と同じ規則）・
/// `?` `#` なし（コードを載せうる部分を持たない。`SECR-25`・`DGRT-2`）・userinfo なし。
/// 規則の細部は〔提案〕で、人の確認待ち。
#[derive(Debug)]
pub(crate) struct DeviceIssuer(String);

impl DeviceIssuer {
    #[must_use]
    pub(crate) fn new(raw: &str) -> Option<Self> {
        let rest = raw.strip_prefix("https://")?;
        if rest.is_empty()
            || rest.ends_with('/')
            || !raw.bytes().all(char_ok)
            || raw.contains(['?', '#'])
            || !percent_encoding_ok(raw)
        {
            return None;
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return None;
        }
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if !host_ok(host) {
            return None;
        }
        if let Some(p) = port
            && !port_ok(p)
        {
            return None;
        }
        if !path.is_empty() && path.split('/').any(|s| matches!(s, "" | "." | "..")) {
            return None;
        }
        Some(Self(raw.to_owned()))
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// ポートは 1..=65535 の 10 進（先頭 0 なし）。`dpop::htu` の検査と同じ水準で fail-closed。
fn port_ok(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('0')
        && p.len() <= 5
        && p.bytes().all(|b| b.is_ascii_digit())
        && p.parse::<u16>().is_ok()
}

/// `<issuer>/device`（`DGRT-1`）。検査済みの型と固定の定数だけから作り、要求の値を混ぜる引数は持たない。
#[must_use]
pub(crate) fn verification_uri(issuer: &DeviceIssuer) -> String {
    format!("{}{DEVICE_PATH}", issuer.as_str())
}

#[cfg(test)]
mod tests;
