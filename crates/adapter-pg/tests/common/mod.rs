//! 参照実装の統合試験が共有する補助（試験専用）。

#![allow(dead_code)] // 統合試験ごとに使う補助が違う。

pub mod deadlock_absorb;
pub mod issuance_double;
#[cfg(unix)]
pub mod issuance_resend_run;
pub mod issuance_same_tx;
#[cfg(unix)]
pub mod issuance_stop;
#[cfg(unix)]
pub mod issuance_stop_run;
#[cfg(unix)]
pub mod outbox_proc;
pub mod refresh;
pub mod serializable;
pub mod storage_dump;
pub mod storage_dump_recovery;
pub mod transfer_source;

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

/// 試験用のランダムな秘密値（固定の値を試験に書かない。SECR-23）。
pub fn rand_secret() -> String {
    (0..4)
        .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
        .collect()
}

/// 期待値を DB でなく Rust 側で計算する（平文を DB へ送らない）。
pub fn sha256(value: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, value.as_bytes())
        .as_ref()
        .to_vec()
}
