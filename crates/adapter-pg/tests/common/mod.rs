//! 参照実装の統合試験が共有する補助（試験専用）。

#![allow(dead_code)] // 統合試験ごとに使う補助が違う。

pub mod acting_change;
pub mod audit_rows;
#[cfg(unix)]
pub mod backup_values;
pub mod db_outputs;
pub mod deadlock_absorb;
pub mod dump_catalog;
pub mod dump_lines;
pub mod idle;
pub mod issuance_double;
pub mod issuance_record_fault;
#[cfg(unix)]
pub mod issuance_resend_run;
pub mod issuance_same_tx;
pub mod issuance_sink;
#[cfg(unix)]
pub mod issuance_stop;
#[cfg(unix)]
pub mod issuance_stop_run;
#[cfg(unix)]
pub mod key_separation;
#[cfg(unix)]
pub mod ledger_proc;
pub mod minimal_host;
#[cfg(unix)]
pub mod minimal_host_db;
#[cfg(unix)]
pub mod minimal_host_proc;
#[cfg(unix)]
pub mod minimal_host_wire;
pub mod ops_registry;
#[cfg(unix)]
pub mod ops_run;
#[cfg(unix)]
pub mod outbox_proc;
pub mod own_session;
pub mod pairwise_mutant;
pub mod recovery_acting;
pub mod recovery_observe;
pub mod recovery_scope;
pub mod refresh;
pub mod serializable;
pub mod statement_log;
pub mod storage_dump;
pub mod storage_dump_recovery;
pub mod storage_dump_session;
#[cfg(unix)]
pub mod synthetic_passkey;
pub mod transfer_source;
#[cfg(unix)]
pub mod transfer_stop_run;
pub mod transfer_store;
pub mod two_instances;

use fandhe_auth_core::db_contract::AuthCodeClientId;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

/// 試験の系列の発行先の ID。
pub const CLIENT_ID: &[u8] = b"pg-test-client";

/// 試験の系列の発行先。
pub fn client() -> AuthCodeClientId {
    AuthCodeClientId::new(CLIENT_ID.to_vec()).expect("client id")
}

/// 試験用のランダムな秘密値（固定の値を試験に書かない。SECR-23）。
pub fn rand_secret() -> String {
    (0..4)
        .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
        .collect()
}

/// 再招待の値の形（43 文字の base64url の字種）のランダムな値（#8333）。
pub fn rand_reinvitation() -> String {
    rand_secret()[..43].to_owned()
}

/// 期待値を DB でなく Rust 側で計算する（平文を DB へ送らない）。
pub fn sha256(value: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, value.as_bytes())
        .as_ref()
        .to_vec()
}

/// 依存を足さないための最小の base64url（パディングなし）。
pub fn base64url(input: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let n = chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}
