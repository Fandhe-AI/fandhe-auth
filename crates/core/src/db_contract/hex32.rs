//! 32 バイトと 16 進の `SecretString` の相互変換（db_contract 内の共有ヘルパー）。
//!
//! `SessionValueHash`・`UserCodeHmac` が同じ形で使う。平文の値は持ち出さず、戻り値の扱いは呼び出し側の型が決める。

use fandhe_auth_secret::SecretString;

/// 32 バイトを小文字の 16 進（64 文字）の `SecretString` にする。
pub(super) fn encode(bytes: [u8; 32]) -> SecretString {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push(char::from(HEX[usize::from(b >> 4)]));
        hex.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    SecretString::new(hex)
}

/// [`encode`] の逆。`encode` が作った値だけを受ける。
pub(super) fn decode(s: &SecretString) -> [u8; 32] {
    let h = s.expose().as_bytes();
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nibble(h[2 * i]) << 4) | nibble(h[2 * i + 1]);
    }
    out
}

fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}
