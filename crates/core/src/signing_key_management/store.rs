//! 署名鍵の保存と読み戻しの口（`SIGN-41`・`SIGN-21`）。I/O は持たず、実装が持つ。
//!
//! 別の保存の契約ではなく、`TASK-349` で [`crate::db_contract::SigningKeyStore`] の操作につなぐための形。
//! 時刻は状態遷移で決まった `since_ms` を値として往復させ、この層は時計も乱数も読まない（`DPOL-1`・`DPOL-3`）。
//! 秘密の材料は受け渡さない（`SECR-5`）。名前は仮称。

use core::fmt;
use std::future::Future;

use crate::db_contract::SigningKeyId;
use crate::dpop::thumbprint::Sha256Port;

use super::generate::SigningKeyRef;
use super::lifecycle::{SigningKeyPhase, SigningKeyRing};
use super::public_key::SigningPublicKey;

/// 1 本の鍵の保存値。方式の欄は無く、公開鍵の型で決まる（`SIGN-4`・`SIGN-6`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningKeyRecord {
    pub(crate) kid: SigningKeyId,
    pub(crate) public_key: SigningPublicKey,
    pub(crate) key_ref: SigningKeyRef,
    pub(crate) phase: SigningKeyPhase,
    pub(crate) since_ms: i64,
}

/// 読み出しの口が応じられなかった。理由の細目を運ばない（`AGCR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SigningKeyRingPortFailed;

impl fmt::Debug for SigningKeyRingPortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKeyRingPortFailed")
    }
}

/// 保存できなかった。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigningKeySaveError {
    /// 今の保存値が前の値と違い、何も変えていない。読み直した集まりから `after` も作り直す
    /// （前に作った `after` を使い回すと、先に成功した切替が消える）。
    Conflict,
    /// 成否が分からない場合を含む。成功と読まず、読み直して確かめる。
    Failed,
    /// 次の値が前の値の行を落とすか、状態を戻すか、鍵を差し替える。口は呼んでいない。
    Rejected,
}

/// 読み戻せなかった。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigningKeyLoadError {
    /// 口の失敗。
    Unavailable,
    /// 保存値が検査を通らない（再試行では直らない）。
    Rejected,
}

/// 署名鍵の集まりの保存の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装の契約（型では縛れない）:
/// - `load` は退役を含む全件を返す。一部しか読めない・状態の値が分からない・公開鍵の形が壊れているときは
///   `Err`。空や一部を `Ok` で返さない。
/// - `load` は確定済みの最新の値を 1 つの時点で読む。遅れうる複製や控えから返さない（`SIGN-23`）。
/// - `save` は、今の保存値が `before` と同じときだけ `after` にする。比較と書き込みは 1 つの原子的な操作（`AUDB-24`）。
/// - `save` の比較は `before` が空でも効かせる。`kid` の一意と方式ごとの `Active` が 1 本以下であることは、
///   保存先の条件でも守る（`AUDB-24`）。
/// - `save` は `Rejected` を返さない（[`save_ring`] だけが返す）。成否が分からないときは `Failed` を返す。
/// - 並びに意味は無い。行を物理削除しない（`SIGN-23`）。
/// - 接続・SQL・DB の誤りの詳細を出さない。秘密の材料を受け渡さない。時計を読まない。
pub(crate) trait SigningKeyRingPort: Send + Sync {
    fn load(
        &self,
    ) -> impl Future<Output = Result<Vec<SigningKeyRecord>, SigningKeyRingPortFailed>> + Send;

    fn save(
        &self,
        before: &[SigningKeyRecord],
        after: &[SigningKeyRecord],
    ) -> impl Future<Output = Result<(), SigningKeySaveError>> + Send;
}

/// 保存値を読み、検めてから集まりにする。
pub(crate) async fn load_ring<P: SigningKeyRingPort>(
    port: &P,
    sha: &(dyn Sha256Port + Sync),
) -> Result<SigningKeyRing, SigningKeyLoadError> {
    let records = port
        .load()
        .await
        .map_err(|_| SigningKeyLoadError::Unavailable)?;
    SigningKeyRing::restore(records, sha).ok_or(SigningKeyLoadError::Rejected)
}

/// `before` から作った `after` を保存する。保存値が `before` から変わっていれば `Conflict`。
///
/// `after` は `before` の行を全て持ち、各行は同じままか、公開鍵と鍵の参照が同じで状態が先へ進んだ行で
/// なければ `Rejected`（`SIGN-23`・`SIGN-29`）。飛び越しと時刻の前後は検めない。
pub(crate) async fn save_ring<P: SigningKeyRingPort>(
    port: &P,
    before: &SigningKeyRing,
    after: &SigningKeyRing,
) -> Result<(), SigningKeySaveError> {
    let kept = before.entries().iter().all(|old| {
        after.entry(old.key().kid()).is_some_and(|new| {
            new == old
                || (new.public_key() == old.public_key()
                    && new.key_ref() == old.key_ref()
                    && new.phase().order() > old.phase().order())
        })
    });
    if !kept {
        return Err(SigningKeySaveError::Rejected);
    }
    port.save(&before.records(), &after.records()).await
}
