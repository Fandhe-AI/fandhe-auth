//! 高エントロピーの値（128 ビット以上）を鍵なしの SHA-256 で保存する形（`SECR-1`・`SECR-34`）。
//!
//! 対象は認証セッションの値（#1）・refresh・認可コード・招待トークンと復旧コードの秘密部（`docs/records/task-504-storage-forms.md` の #1・#2・#3・#5・#6。
//! #6 は秘密部だけで識別部を含まない。`SECR-2`・`SECR-4`・`TASK-505`）。
//! 低エントロピーの値の種類は置かない（HMAC は別の型。TASK-504 3/8）。
//! 値の全体を 1 回だけ SHA-256 にかけた 32 バイトで、参照実装の列（`bytea` 32 バイト）と同じ（`D-2026-10-17-80`）。
//! SHA-256 は口で受け、暗号を自作しない（`DPOL-47`・`LIB-21`）。SQL・通信は持たない。
//! 値の長さの下限の検査は置かない（値の決定で、決める人は利用者）。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`。core の crate 内）。公開の形と `db_contract` への結線は未決（TODO(#686)）。
//! 型を置いただけで `SECR-1`・`SECR-34` を満たしたことにはならない（ダンプの走査は #692・#693、変異は #694）。

use core::fmt;

use fandhe_auth_secret::SecretString;
use subtle::ConstantTimeEq;

use crate::dpop::thumbprint::Sha256Port;

/// 鍵なしの SHA-256 で保存してよい高エントロピーの値の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HighEntropyKind {
    /// 認証セッションの値（`docs/records/task-504-storage-forms.md` の #1。`SECR-1`・`SECR-34`・`TASK-213`）。名前は仮称で人の確認待ち（`LIB-15`）。
    Session,
    Refresh,
    Authorization,
    Invitation,
    /// 復旧コードの秘密部（128 ビット。`D-2026-12-19-5` の (3)(a)）。名前は仮称で人の確認待ち（`LIB-15`）。
    RecoveryCodeSecret,
}

/// 値の全体の SHA-256（32 バイト）。生のバイト列からは作れない。
/// `PartialEq`・`Clone`・`Display` を持たない。比較は `matches_stored`・`same_as`（定数時間。時間差は測っていない）。
pub(crate) struct KeylessSha256Hash {
    kind: HighEntropyKind,
    digest: [u8; 32],
}

impl KeylessSha256Hash {
    /// 空の値は `None`。`expose` はハッシュ化の直前の 1 回だけ（`SECR-16`）。
    pub(crate) fn of(
        kind: HighEntropyKind,
        value: &SecretString,
        sha: &dyn Sha256Port,
    ) -> Option<Self> {
        let bytes = value.expose().as_bytes();
        if bytes.is_empty() {
            return None;
        }
        Some(Self {
            kind,
            digest: sha.digest(bytes),
        })
    }

    pub(crate) fn kind(&self) -> HighEntropyKind {
        self.kind
    }

    /// 保存の鍵に使う 32 バイト。
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.digest
    }

    /// 保存済みのダイジェストと全バイトを定数時間で比べる。
    pub(crate) fn matches_stored(&self, stored: &[u8; 32]) -> bool {
        ct_eq(&self.digest, stored)
    }

    /// 種類が同じで、ダイジェストが等しいか。
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        let kind_ok = self.kind == other.kind;
        let digest_ok = ct_eq(&self.digest, &other.digest);
        kind_ok & digest_ok
    }
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.as_slice().ct_eq(b.as_slice()))
}

// SECR-11: 値もハッシュも出さない固定の文字列。
impl fmt::Debug for KeylessSha256Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeylessSha256Hash(..)")
    }
}

#[cfg(test)]
mod tests;
