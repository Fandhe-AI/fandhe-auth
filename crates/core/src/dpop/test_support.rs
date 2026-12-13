//! DPoP 試験の共有の補助（base64url の符号化と JWT の組み立て）。生成は決定的で、依存を足さない。

pub(super) const ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(super) fn enc(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for k in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize]));
        }
    }
    out
}

pub(super) fn jwt(h: &[u8], p: &[u8], s: &[u8]) -> String {
    format!("{}.{}.{}", enc(h), enc(p), enc(s))
}
