//! D3: 必須のクレーム（`jti`・`htm`・`htu`・`iat`）の有無と型、`jti` の長さ（AGCR-13）。
//!
//! 入力は D2 を通った [`CompactProof`] だけ。取り出した値は署名を検証していない（D7 は後の段）。
//! クレームの意味の検査（D8・D9・D11・D12）は署名の検証の後に TASK-427 が行う。
//! 取り出しは D2 と同じ `json_shape` の走査で行い、受理の範囲をずらさない。

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::DpopError;
use super::compact::CompactProof;
use super::json_shape::{decode_string, top_level_members};

/// D3 を通ったクレーム。署名は未検証で、意味も見ていない。
pub(crate) struct ProofClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    ath: Option<String>,
    nonce: Option<SecretString>,
}

impl ProofClaims {
    pub(crate) fn jti(&self) -> &str {
        &self.jti
    }
    pub(crate) fn htm(&self) -> &str {
        &self.htm
    }
    pub(crate) fn htu(&self) -> &str {
        &self.htu
    }
    pub(crate) fn iat(&self) -> i64 {
        self.iat
    }
    /// `ath`。無い・文字列でない・復号できない値は `None`（D12 が拒否する。D3 は拒否しない）。
    pub(crate) fn ath(&self) -> Option<&str> {
        self.ath.as_deref()
    }
    /// 提示された `nonce`。無い・文字列でない・復号できない値は `None`（D10 が拒否する。D3 は拒否しない）。
    pub(crate) fn nonce(&self) -> Option<&SecretString> {
        self.nonce.as_ref()
    }
}

// AGCR-27: 値を出さない固定の文字列。
impl fmt::Debug for ProofClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProofClaims(..)")
    }
}

/// D3: 4 つのクレームが最上位にあり、型が正しく、`jti` が `max_jti_len` 以内かを見る（AGCR-13）。
///
/// `max_jti_len` の宣言は TASK-428（AGCR-26）。長さは復号した `jti` の UTF-8 のバイト数で数える。
/// 空の `jti`・整数でない `iat`（小数・指数・`i64` の範囲外）の拒否は安全側の追加（人の確認待ち）。
/// 拒否は全て [`DpopError::RequiredClaims`]。
pub(crate) fn check_required_claims(
    proof: &CompactProof<'_>,
    max_jti_len: usize,
) -> Result<ProofClaims, DpopError> {
    let bad = DpopError::RequiredClaims;
    let members = top_level_members(proof.payload_json()).ok_or(bad)?;
    let find = |name: &str| members.iter().find(|m| m.key == name).map(|m| m.raw);
    let jti = decode_string(find("jti").ok_or(bad)?).ok_or(bad)?;
    if jti.is_empty() || jti.len() > max_jti_len {
        return Err(bad);
    }
    let htm = decode_string(find("htm").ok_or(bad)?).ok_or(bad)?;
    let htu = decode_string(find("htu").ok_or(bad)?).ok_or(bad)?;
    let iat = parse_integer(find("iat").ok_or(bad)?).ok_or(bad)?;
    // `/token` の proof に `ath` は要らないため、D3 は `ath` の有無・型で拒否しない（D12 が見る）。
    let ath = find("ath").and_then(decode_string);
    let nonce = find("nonce").and_then(decode_string).map(SecretString::new);
    Ok(ProofClaims {
        jti,
        htm,
        htu,
        iat,
        ath,
        nonce,
    })
}

// jws_verify のクレームの段（`exp`）と整数の受理の範囲を揃えるため crate 内へ広げた。
/// JSON の整数の字句 `-?(0|[1-9][0-9]*)` だけを `i64` として読む。
pub(crate) fn parse_integer(raw: &str) -> Option<i64> {
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    let ok = match digits.as_bytes() {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if ok { raw.parse().ok() } else { None }
}
