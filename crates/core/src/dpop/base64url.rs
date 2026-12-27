//! パディングなしで正準な base64url の符号化と厳格な復号（AGCR-12）。
//!
//! 使える文字は `A-Z a-z 0-9 - _` だけ。`+`・`/`・`=`・空白は拒否する。
//! 末尾の余りのビットが 0 でない符号化（正準でない形）も拒否する。暗号の処理ではなく符号化の検査である。

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// パディングなし・URL safe で符号化する。出力は `decode` が受け入れる正準の形だけ。
pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() / 3 * 4 + 3);
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for k in 0..=chunk.len() {
            let idx = usize::try_from((n >> (18 - 6 * k)) & 63).unwrap_or(0);
            out.push(char::from(ALPHABET[idx]));
        }
    }
    out
}

/// 厳格に復号する。空の入力は空のバイト列になる。拒否は `None`（入力を運ばない）。
pub(crate) fn decode(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 2);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        acc = (acc << 6) | u32::from(sextet(b)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    // 余りのビットは 0 でなければならない（正準な符号化だけを通す）。
    if acc != 0 {
        return None;
    }
    Some(out)
}

/// [`decode`] が受け入れる入力かを、出力を作らずに確かめる（秘密値の形の検査用）。
pub(crate) fn is_canonical(input: &[u8]) -> bool {
    // 末尾の文字のうち、バイトにならない余りのビット。
    let unused = match input.len() % 4 {
        0 => 0,
        2 => 0x0f,
        3 => 0x03,
        _ => return false,
    };
    input.iter().all(|&b| sextet(b).is_some())
        && input
            .last()
            .and_then(|&b| sextet(b))
            .is_none_or(|v| v & unused == 0)
}

fn sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod shared_cases_tests;

#[cfg(test)]
mod tests {
    use super::{decode, encode, is_canonical};
    use crate::dpop::test_support::enc;

    #[test]
    fn agcr_12_decodes_canonical_input() {
        assert_eq!(decode(b""), Some(vec![]));
        assert_eq!(decode(b"QQ"), Some(b"A".to_vec()));
        assert_eq!(decode(b"QUI"), Some(b"AB".to_vec()));
        assert_eq!(decode(b"QUJD"), Some(b"ABC".to_vec()));
        assert_eq!(decode(b"-_8"), Some(vec![0xfb, 0xff]));
    }

    #[test]
    fn agcr_12_rejects_non_url_safe_padding_and_bad_length() {
        for bad in [
            &b"QQ=="[..],
            b"+/8",
            b"Q Q",
            b"Q",
            b"QUJDR",
            b"QQ\n",
            b"\xc3\xa9\xc3\xa9",
        ] {
            assert_eq!(decode(bad), None);
        }
    }

    #[test]
    fn agcr_12_rejects_non_canonical_trailing_bits() {
        assert_eq!(decode(b"QR"), None);
        assert_eq!(decode(b"QUJ"), None);
    }

    #[test]
    fn agcr_12_is_canonical_agrees_with_decode() {
        let mut inputs: Vec<Vec<u8>> = vec![Vec::new(), b"Q".to_vec(), b"QUJDR".to_vec()];
        for last in 0..=u8::MAX {
            for head in [&b"Q"[..], b"QU", b"QUJ", b"Q Q", b"+Q"] {
                inputs.push([head, &[last]].concat());
            }
        }
        for input in inputs {
            assert_eq!(is_canonical(&input), decode(&input).is_some(), "{input:?}");
        }
    }

    #[test]
    fn agcr_12_encodes_known_values_without_padding() {
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"A"), "QQ");
        assert_eq!(encode(b"AB"), "QUI");
        assert_eq!(encode(b"ABC"), "QUJD");
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn agcr_12_encode_round_trips_and_matches_independent_encoder() {
        for len in 0..68usize {
            let v: Vec<u8> = (0..len)
                .map(|k| ((k * 37 + len * 11) % 256) as u8)
                .collect();
            let s = encode(&v);
            assert_eq!(s, enc(&v));
            assert!(!s.contains('='));
            assert_eq!(decode(s.as_bytes()), Some(v));
        }
        assert_eq!(encode(&[0u8; 32]).len(), 43);
    }
}
