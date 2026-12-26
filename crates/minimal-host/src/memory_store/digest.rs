//! 秘密値の保存の形（鍵なしの SHA-256。`SECR-34`）。秘密値の取り出しはここに集める（`SECR-16`）。

use std::fmt;

use fandhe_auth_core::db_contract::{SessionHandle, SessionId, SessionValueHash, StoreError};
use fandhe_auth_secret::SecretString;

/// SHA-256 の出力。`Debug` は固定の文字列（`SECR-11`）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Digest([u8; 32]);

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Digest(..)")
    }
}

/// 秘密値のハッシュ。
pub(super) fn sha256(secret: &SecretString) -> Digest {
    of(secret.expose())
}

/// 個別失効の識別子のハッシュ。
pub(super) fn sha256_handle(handle: &SessionHandle) -> Digest {
    of(handle.as_str())
}

/// セッション ID のハッシュ。
pub(super) fn sha256_session(id: &SessionId) -> Digest {
    of(id.expose())
}

/// `Digest` の小文字 16 進を識別子にする（仮置き。未定は `TASK-213`・`TASK-504`）。
pub(super) fn session_id_of(digest: Digest) -> Option<SessionId> {
    SessionId::new(hex(&digest.0))
}

/// 値のハッシュしか持たないセッションの行の鍵。提示値から作る鍵と同じになる。
pub(super) fn sha256_value_hash(hash: &SessionValueHash) -> Result<Digest, StoreError> {
    let id = SessionId::new(hex(&hash.expose())).ok_or(StoreError::Unknown)?;
    Ok(sha256_session(&id))
}

/// 試験用: 値のハッシュの型にする（`sha256_value_hash` に通すと提示値の行の鍵と同じになる）。
#[cfg(test)]
pub(super) fn value_hash_of(digest: Digest) -> SessionValueHash {
    SessionValueHash::new(digest.0)
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn of(plain: &str) -> Digest {
    let mut out = [0; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, plain.as_bytes()).as_ref());
    Digest(out)
}
