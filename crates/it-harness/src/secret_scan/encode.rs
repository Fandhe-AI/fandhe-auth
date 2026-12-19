//! 針の符号化（TASK-500 3/6。AAUD-30）。base64・base64url・16 進・10 進の並びを作る。
//!
//! 暗号ではなく表現の変換だけ（DPOL-4・DPOL-47）。復号は正準な形（再符号化して一致）だけ受ける。

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn alphabet(url: bool) -> &'static [u8; 64] {
    if url { URL } else { STD }
}

/// パディングなしの base64（`url` なら base64url）。
pub(super) fn b64(bytes: &[u8], url: bool) -> Vec<u8> {
    let a = alphabet(url);
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        let chars = c.len() + 1;
        for i in 0..chars {
            out.push(a[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    out
}

/// 正準な base64（パディングは付いていても可）として読めるときだけ復号する。
pub(super) fn b64_decode(s: &[u8], url: bool) -> Option<Vec<u8>> {
    let a = alphabet(url);
    let mut end = s.len();
    while end > 0 && s[end - 1] == b'=' {
        end -= 1;
    }
    let body = &s[..end];
    if body.is_empty() || body.len() % 4 == 1 || s.len() - end > 2 {
        return None;
    }
    let pad = s.len() - end;
    if pad != 0 && pad != (4 - body.len() % 4) % 4 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    for c in body.chunks(4) {
        let mut n = 0u32;
        for (i, &ch) in c.iter().enumerate() {
            let v = a.iter().position(|&x| x == ch)?;
            n |= (v as u32) << (18 - 6 * i);
        }
        for i in 0..(c.len() - 1) {
            out.push(((n >> (16 - 8 * i)) & 0xff) as u8);
        }
    }
    (b64(&out, url) == body).then_some(out)
}

/// 16 進（小文字・大文字）。
pub(super) fn hex(bytes: &[u8], upper: bool) -> Vec<u8> {
    let d: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    bytes
        .iter()
        .flat_map(|&b| [d[usize::from(b >> 4)], d[usize::from(b & 15)]])
        .collect()
}

/// 偶数長の 16 進（大小どちらか一方だけ）として読めるときだけ復号する。
pub(super) fn hex_decode(s: &[u8]) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    let out: Option<Vec<u8>> = s
        .chunks(2)
        .map(|p| {
            let h = char::from(p[0]).to_digit(16)?;
            let l = char::from(p[1]).to_digit(16)?;
            u8::try_from(h * 16 + l).ok()
        })
        .collect();
    let out = out?;
    (hex(&out, false) == s || hex(&out, true) == s).then_some(out)
}

/// 10 進の並び（`Vec<u8>` の `Debug` の形）。`sep` は区切り。
pub(super) fn decimal(bytes: &[u8], sep: &str) -> Vec<u8> {
    let parts: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
    parts.join(sep).into_bytes()
}

/// 先頭に `shift`（1・2）バイトの未知の値が付いた並びの base64 のうち、値だけで決まる部分。
pub(super) fn b64_shifted(bytes: &[u8], url: bool, shift: usize) -> Vec<u8> {
    let mut padded = vec![0u8; shift];
    padded.extend_from_slice(bytes);
    let mut e = b64(&padded, url);
    e.drain(..shift + 1);
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};

    #[test]
    fn rfc4648_vectors_and_alphabet_edges() {
        let cases: [(&[u8], &str); 6] = [
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, enc) in cases {
            assert!(b64(raw, false) == enc.as_bytes(), "rfc vector differs");
            assert!(b64_decode(enc.as_bytes(), false).as_deref() == Some(raw));
        }
        // 62・63 番目の文字（0xfb 0xff 0xbf）。
        assert!(b64(&[0xfb, 0xff, 0xbf], false) == b"+/+/");
        assert!(b64(&[0xfb, 0xff, 0xbf], true) == b"-_-_");
    }

    #[test]
    fn matches_reference_crate_for_lengths_1_to_64() {
        for n in 1..=64usize {
            let v: Vec<u8> = (0..n)
                .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
                .collect();
            assert!(b64(&v, false) == STANDARD_NO_PAD.encode(&v).into_bytes());
            assert!(b64(&v, true) == URL_SAFE_NO_PAD.encode(&v).into_bytes());
            assert!(b64_decode(&b64(&v, true), true).as_deref() == Some(&v[..]));
            assert!(hex_decode(&hex(&v, false)).as_deref() == Some(&v[..]));
            assert!(hex_decode(&hex(&v, true)).as_deref() == Some(&v[..]));
        }
    }

    #[test]
    fn non_canonical_input_is_rejected() {
        assert!(b64_decode(b"Zh", false).is_none(), "non-zero trailing bits");
        assert!(b64_decode(b"Z", false).is_none());
        assert!(b64_decode(b"Zm9v+", false).is_none());
        assert!(b64_decode(b"-_-_", true).is_some() && b64_decode(b"-_-_", false).is_none());
        assert!(hex_decode(b"abc").is_none() && hex_decode(b"zz").is_none());
        assert!(hex_decode(b"aB").is_none(), "mixed case");
        assert!(hex_decode(b"").is_none());
    }
}
