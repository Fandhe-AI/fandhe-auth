//! 試験専用の S256（`ring` の SHA-256。パディングなしの base64url。暗号は自作しない。`DPOL-47`）。

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};

/// 同じ `verifier` の結果は覚えて返す。契約テストは同じ流れを何度も作り直し、デバッグビルドの
/// SHA-256 が試験の時間の大きな部分を占めるため。`verifier` の平文は残さず、実行ごとに変わる鍵の
/// ハッシュ 2 つ（128 ビット）で引く（`SECR-10`）。覚えるのは公開の値の `code_challenge` だけ。
pub fn s256(verifier: &str) -> String {
    thread_local! {
        static KEYS: [RandomState; 2] = [RandomState::new(), RandomState::new()];
        static SEEN: RefCell<HashMap<[u64; 2], String>> = RefCell::default();
    }
    let key = KEYS.with(|keys| keys.each_ref().map(|k| k.hash_one(verifier)));
    SEEN.with_borrow_mut(|seen| seen.entry(key).or_insert_with(|| compute(verifier)).clone())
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
