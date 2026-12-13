//! D1（ヘッダの個数）と D2（単一の整形式の JWT）の検査（AGCR-11・AGCR-12）。
//!
//! 通った値 [`CompactProof`] は「D1・D2 を通った」ことだけを表し、proof の受理ではない（ACPT-7）。
//! 署名の検証（D7）とクレームの検査は後の段（TASK-427）が行う。拒否は入力を運ばない [`DpopError`] で返す（AGCR-27）。

use core::fmt;

use super::{DpopError, base64url, json_shape};

/// D1: 同名ヘッダの値の全部から、ちょうど 1 個の値を取り出す（AGCR-11）。
///
/// 0 個・2 個以上は、値が同じでも拒否する。ヘッダの値を全て集めて渡すのは組込み先である。
pub(crate) fn check_header_count<'a>(values: &[&'a [u8]]) -> Result<&'a [u8], DpopError> {
    match values {
        [one] => Ok(one),
        _ => Err(DpopError::HeaderCount),
    }
}

/// D1・D2 を通った proof の中間の値。署名は未検証で、クレームの意味も見ていない。
pub(crate) struct CompactProof<'a> {
    signing_input: &'a [u8],
    header: String,
    payload: String,
    signature: Vec<u8>,
}

impl CompactProof<'_> {
    /// 署名の入力（`header.payload` の生のバイト列）。
    pub(crate) fn signing_input(&self) -> &[u8] {
        self.signing_input
    }

    /// 復号したヘッダの JSON テキスト（単一の object）。
    pub(crate) fn header_json(&self) -> &str {
        &self.header
    }

    /// 復号したペイロードの JSON テキスト（単一の object）。
    pub(crate) fn payload_json(&self) -> &str {
        &self.payload
    }

    /// 復号した署名のバイト列（空でない）。
    pub(crate) fn signature(&self) -> &[u8] {
        &self.signature
    }
}

// AGCR-27: 値の一部も出さない固定の文字列。
impl fmt::Debug for CompactProof<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompactProof(..)")
    }
}

/// D2: 単一の整形式の JWT か（AGCR-12）。安いものから順に、長さ・token68・3 部・base64url・JSON の形を見る。
///
/// `max_len` はバイト長の上限で、値の宣言は TASK-428（AGCR-26）が持つ。空の署名の部と最上位の重複キーの拒否は
/// 安全側の追加である。拒否は全て [`DpopError::MalformedJwt`]。
pub(crate) fn check_compact_jwt(
    value: &[u8],
    max_len: usize,
) -> Result<CompactProof<'_>, DpopError> {
    let bad = DpopError::MalformedJwt;
    if value.len() > max_len || !is_token68(value) {
        return Err(bad);
    }
    let mut parts = value.split(|b| *b == b'.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad);
    };
    if h.is_empty() || p.is_empty() || s.is_empty() {
        return Err(bad);
    }
    let header = json_object(h).ok_or(bad)?;
    let payload = json_object(p).ok_or(bad)?;
    let signature = base64url::decode(s).ok_or(bad)?;
    let signing_input = &value[..h.len() + 1 + p.len()];
    Ok(CompactProof {
        signing_input,
        header,
        payload,
        signature,
    })
}

fn json_object(part: &[u8]) -> Option<String> {
    let text = String::from_utf8(base64url::decode(part)?).ok()?;
    json_shape::is_single_object(&text).then_some(text)
}

/// RFC 9449 の `token68` の形: 英数字と `-._~+/` の 1 文字以上の後に `=` が 0 個以上。
fn is_token68(value: &[u8]) -> bool {
    let body = value.iter().take_while(|b| **b != b'=').count();
    body > 0
        && value[..body]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(b))
        && value[body..].iter().all(|b| *b == b'=')
}
