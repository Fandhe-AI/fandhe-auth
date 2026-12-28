//! 試験専用の S256（`ring` の SHA-256。パディングなしの base64url。暗号は自作しない。`DPOL-47`）。

use std::cell::RefCell;
use std::collections::HashMap;

/// 同じ `verifier` の結果は覚えて返す。契約テストは同じ流れを何度も作り直し、デバッグビルドの
/// SHA-256 が試験の時間の大きな部分を占めるため。覚えた値はスレッドの終わりまで残るので、
/// 合成の試験値と公開の例だけを渡す（実の値を渡さない）。
pub fn s256(verifier: &str) -> String {
    thread_local! {
        static SEEN: RefCell<HashMap<String, String>> = RefCell::default();
    }
    SEEN.with_borrow_mut(|seen| {
        seen.entry(verifier.to_string())
            .or_insert_with(|| compute(verifier))
            .clone()
    })
}

fn compute(verifier: &str) -> String {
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
