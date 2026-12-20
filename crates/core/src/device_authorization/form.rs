//! `application/x-www-form-urlencoded` の厳しい解析（DGRT-30）。
//!
//! 曖昧な入力は全て拒否する（fail-closed）。誤りは値を運ばない。

use std::collections::BTreeMap;

use fandhe_auth_secret::SecretString;

/// 解析の誤り。入力の値を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FormDefect {
    /// `%` の後が 16 進 2 桁でない、decode 後が UTF-8 でない、または名前が空。
    Malformed,
    /// decode 後の名前が重複している。
    Duplicate,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode(raw: &[u8]) -> Result<SecretString, FormDefect> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hi = raw.get(i + 1).copied().and_then(hex_val);
                let lo = raw.get(i + 2).copied().and_then(hex_val);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push(h * 16 + l);
                        i += 2;
                    }
                    _ => return Err(FormDefect::Malformed),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    // decode 直後に秘密値の型で包み、生の String を外へ出さない（SECR-10）。
    String::from_utf8(out)
        .map(SecretString::new)
        .map_err(|_| FormDefect::Malformed)
}

/// 本文を名前と値の対に解析する。空の区切りは飛ばし、名前の重複は拒否する。
pub(super) fn parse_form(body: &[u8]) -> Result<BTreeMap<String, SecretString>, FormDefect> {
    let mut map = BTreeMap::new();
    for pair in body.split(|b| *b == b'&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = match pair.iter().position(|b| *b == b'=') {
            Some(p) => (&pair[..p], &pair[p + 1..]),
            None => (pair, &pair[pair.len()..]),
        };
        // 空の名前は曖昧な入力として拒否する。
        if name.is_empty() {
            return Err(FormDefect::Malformed);
        }
        // 名前は秘密ではないが decode の戻りは秘密値の型で、名前の String へは expose で取り出す。
        let name = decode(name)?.expose().to_owned();
        let value = decode(value)?;
        if map.insert(name, value).is_some() {
            return Err(FormDefect::Duplicate);
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests;
