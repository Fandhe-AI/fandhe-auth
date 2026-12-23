//! 秘密値の保存の形（鍵なしの SHA-256。`SECR-34`）。秘密値の取り出しはここに集める（`SECR-16`）。

use std::fmt;

use fandhe_auth_core::db_contract::SessionId;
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

/// セッション ID のハッシュ。
pub(super) fn sha256_session(id: &SessionId) -> Digest {
    of(id.expose())
}

fn of(plain: &str) -> Digest {
    let mut out = [0; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, plain.as_bytes()).as_ref());
    Digest(out)
}
