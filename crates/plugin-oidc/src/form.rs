//! トークンの要求に使う percent-encode と標準 Base64。符号化だけで、暗号の処理は含めない。
//!
//! 出力は呼び出し側が確保した `String` に足す。秘密値を組むときに再確保で写しを残さないため。

/// `value` の unreserved（RFC 3986 の 2.3）以外の全バイトを `%XX` にして `out` に足す。
/// 足す長さは `value.len() * 3` 以下。空白は `%20`（form の解読でもそのまま読める）。
pub(crate) fn percent_encode_into(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
}

/// `input` の標準 Base64（RFC 4648 の 4。パディングあり）を `out` に足す。
pub(crate) fn base64_encode_into(out: &mut String, input: &[u8]) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in input.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        // 入力 n バイトは n + 1 文字になり、残りは `=`。
        for i in 0..4 {
            if i <= chunk.len() {
                let index = (bits >> (18 - 6 * i)) & 0x3f;
                out.push(char::from(ALPHABET[index as usize]));
            } else {
                out.push('=');
            }
        }
    }
}

/// [`base64_encode_into`] の出力の長さ。
pub(crate) const fn base64_len(input_len: usize) -> usize {
    input_len.div_ceil(3) * 4
}

#[cfg(test)]
mod tests {
    use super::{base64_encode_into, base64_len, percent_encode_into};

    #[test]
    fn rfc_4648_test_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, want) in cases {
            let mut out = String::new();
            base64_encode_into(&mut out, input.as_bytes());
            assert_eq!(out, want, "{input}");
            assert_eq!(out.len(), base64_len(input.len()), "{input}");
        }
        let mut high = String::new();
        base64_encode_into(&mut high, &[0xfb, 0xff, 0xfe]);
        assert_eq!(high, "+//+");
    }

    #[test]
    fn percent_encoding_keeps_only_unreserved() {
        let mut out = String::new();
        percent_encode_into(&mut out, "aZ09-._~ &=+:%/?#\r\n\u{e9}");
        assert_eq!(out, "aZ09-._~%20%26%3D%2B%3A%25%2F%3F%23%0D%0A%C3%A9");
    }
}
