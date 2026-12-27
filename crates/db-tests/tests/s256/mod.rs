//! 試験専用の S256（`ring` の SHA-256。パディングなしの base64url。暗号は自作しない。`DPOL-47`）。

pub fn s256(verifier: &str) -> String {
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
    let mut out = String::new();
    for chunk in digest.as_ref().chunks(3) {
        let mut block = [0; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        for i in 0..=chunk.len() {
            out.push(char::from(URL[(bits >> (18 - 6 * i)) as usize & 63]));
        }
    }
    out
}
