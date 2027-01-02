//! 自社の Provider の発行者の識別子 `iss`（`DPOL-48`。TASK-780 1/6）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。値は組込み先の設定からだけ受け、要求の Host や
//! 転送ヘッダからは作らない（`CSRF-40`・`CSRF-48`）。本体に固定値を置かず、名前解決も接続もしない（`HOST-7`）。

use crate::auth_config::AuthConfig;
use crate::url_syntax::{char_ok, host_ok, is_dot_segment, percent_encoding_ok};

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until the discovery response is implemented"
    )
)]
mod discovery;

/// 検査済みの発行者。受けた文字列を正規化せずに持つ。
///
/// `https://` の完全一致・末尾 `/` なし（`OPRV-4`・`OPRV-73`・`CLM-17`・`D-2026-10-23-7`）・`?` `#` `@` なし。
/// 規則の細部は〔提案〕で、人の確認待ち。
/// `http://localhost` も拒否する。開発プロファイルで緩める結線（`OPRV-73`）は #3570・TASK-273 の残り。
///
/// 発行・検証の本番の経路は、生の文字列でなくこの型から値を取る。今は `&str` を受ける口が残り、機械では止めていない。
/// TODO(#5316): `&str` を受ける口を、発行の結線の段でこの型に置き換える。
#[derive(Debug)]
pub(crate) struct Issuer(String);

/// 検査前の設定値。誤って userinfo を入れた値が出ないように、`Debug` は固定の文字列だけを出す（`SECR-23`）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct IssuerSetting(String);

impl IssuerSetting {
    pub(crate) fn new(raw: String) -> Self {
        Self(raw)
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for IssuerSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IssuerSetting(..)")
    }
}

/// 拒否の理由。値を運ばない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IssuerError {
    /// 未設定。
    Unset,
    /// 形が規則を満たさない。
    Invalid,
}

impl Issuer {
    /// 形を検査する。満たさない値は直さずに拒否する（fail-closed）。
    pub(crate) fn parse(raw: &str) -> Result<Self, IssuerError> {
        if shape_ok(raw) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(IssuerError::Invalid)
        }
    }

    /// 設定の `provider_issuer` を検査して取り出す。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, IssuerError> {
        Self::parse(config.provider_issuer().ok_or(IssuerError::Unset)?)
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

fn shape_ok(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest.ends_with('/')
        || !raw.bytes().all(char_ok)
        || raw.contains(['?', '#', '@'])
        || !percent_encoding_ok(raw)
    {
        return false;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    host_ok(host)
        && port.is_none_or(port_ok)
        && (path.is_empty() || !path.split('/').any(|s| s.is_empty() || is_dot_segment(s)))
}

/// ポートは 1..=65535 の 10 進（先頭 0 なし）。`dpop::htu` の検査と同じ水準で fail-closed。
fn port_ok(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('0')
        && p.len() <= 5
        && p.bytes().all(|b| b.is_ascii_digit())
        && p.parse::<u16>().is_ok()
}

#[cfg(test)]
mod tests;
