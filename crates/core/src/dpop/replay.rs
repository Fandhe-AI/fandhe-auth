//! 使用済み `jti` の保管の口（AGCR-56・AGCR-23。名前は仮称・提案で、人の確認待ち）。
//!
//! 役割: 組込み先が実装する「一度だけ記録する」口の契約と、鍵の型を置く。時刻の口は既存の `crate::ports::Clock` を使い、
//! 検証の入口（4/6）が 1 回読んで値で渡す（この module は時計を読まない。AUDB-16・DPOL-1）。
//! 境界: SQL・通信を書かない。SHA-256 は `Sha256Port` で受ける（DPOL-47・LIB-21）。既定の実装は置かない（HOST-23）。
//! 作らないもの: 保持の値の宣言（#541。「保持 >= 窓」の検査は `limits`）、期限後の掃除、検査の順序の接続、口の接続。この型があることは
//! AGCR-23・AGCR-56 を満たしたことを意味しない（ACPT-7）。
//! 書き込みの段（`record_proof_jti`）も置く。呼び出し側は他の検査を全て通した後にだけ呼ぶ（順序は後の段）。
//! TODO(TASK-428): 保持の値の宣言（#541）。TODO(TASK-777): 検査の順序の接続。TODO(TASK-613): 期限後の掃除の置き場。

use core::fmt;
use std::future::Future;

use super::DpopError;
use super::signature::SignedProof;
use super::thumbprint::{Sha256Port, key_thumbprint};

/// 使用済み記録の鍵 `(鍵の thumbprint, jti の SHA-256)`（AGCR-23・AUDB-71）。
///
/// 作れるのは署名の検証を通った [`SignedProof`] からだけで、未検証の proof の `jti` を使用済みにできない。
/// `PartialEq`・`Hash`・`Display`・`Default` は付けない（一意性は保存の実装の制約で守る）。
pub(crate) struct ReplayKey {
    thumbprint: [u8; 32],
    jti_sha256: [u8; 32],
}

impl ReplayKey {
    /// `jti` は受信した文字列のバイト列そのままをハッシュする（正規化しない）。
    pub(crate) fn from_signed(signed: &SignedProof, sha: &dyn Sha256Port) -> Self {
        Self {
            thumbprint: *key_thumbprint(signed.key(), sha).as_bytes(),
            jti_sha256: sha.digest(signed.claims().jti().as_bytes()),
        }
    }

    /// 鍵の thumbprint（32 バイト）。保存の実装が読む。
    pub(crate) fn thumbprint_bytes(&self) -> &[u8; 32] {
        &self.thumbprint
    }

    /// `jti` の SHA-256（32 バイト）。保存の実装が読む。
    pub(crate) fn jti_sha256(&self) -> &[u8; 32] {
        &self.jti_sha256
    }
}

// SECR-11・AGCR-27: 値を出さない固定の文字列。
impl fmt::Debug for ReplayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplayKey(..)")
    }
}

/// `record_once` の結果。
pub(crate) enum RecordOutcome {
    /// この呼び出しが初めて記録した。
    Recorded,
    /// 同じ組が既にある（上書きしない）。
    AlreadyUsed,
}

impl fmt::Debug for RecordOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordOutcome(..)")
    }
}

/// 保存の失敗の種別。原因・値は運ばない（SECR-23）。
pub(crate) enum ReplayStoreError {
    /// 接続できない・期限内に終わらない（HOST-24）。
    Unavailable,
    /// 成否が不明。成功と読まない（AUDB-28）。
    Unknown,
}

impl fmt::Debug for ReplayStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplayStoreError(..)")
    }
}

/// 使用済み `jti` の保管の口。組込み先が実装する（HOST-21・HOST-25）。
///
/// - 前提: 重複なら何もしない「一度だけ」の 1 文の書き込みで、複数のインスタンスで共有する（AGCR-23・AUDB-2・AUDB-71）。
///   「読んでから書く」2 呼び出しの形にしない。
/// - 時刻: 引数の `now_ms`（UTC ミリ秒）だけを使い、時計を読まない（AUDB-16・AUDB-36）。
/// - 戻り値: 初回だけ `Recorded`、2 回目以降は `AlreadyUsed`。
/// - エラー: 失敗は `Err` で表し panic にしない。呼び出し側は `AlreadyUsed` も `Err` も拒否に倒し、再試行しない（AUDB-30）。
/// - 共有: 記録は全てのインスタンスで 1 つを共有する。インスタンスごとの記録を持たない（AGCR-23・AGCR-26）。
/// - 保持: `record_once` に渡した `now_ms` から、宣言した `JtiRetention` の間（境界を含む）は `AlreadyUsed` を返し続ける。
///   消してよいのは保持を超えた記録だけ（AUDB-71）。本体が検査するのは宣言と窓の関係だけで、実際の保持は組込み先の契約テストが確かめる。
///   鍵・値をログに出さない。
pub(crate) trait ReplayStore: Send + Sync {
    /// `key` を一度だけ記録する。
    fn record_once(
        &self,
        key: &ReplayKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<RecordOutcome, ReplayStoreError>> + Send;
}

/// 書き込みの段の結果（AGCR-23）。値を運ばない。
#[must_use]
pub(crate) enum JtiUse {
    /// この呼び出しが初めて記録した。
    Fresh,
    /// 使用済み・保存の失敗・成否不明のどれか。受理に進めない。
    Refused,
}

// SECR-11・AGCR-27: 値を出さない固定の文字列。
impl fmt::Debug for JtiUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JtiUse(..)")
    }
}

/// 検証済みの proof の `jti` を `record_once` でちょうど 1 回記録し、初回だけ `Fresh` にする。
///
/// - 前提: 呼び出し側は他の検査を全て通した後にだけ呼ぶ（他の検査で落ちる proof の `jti` を消費しない）。
/// - 安全側: `AlreadyUsed`・`Err` は全て `Refused`。再試行しない（AUDB-30・AUDB-28・HOST-24）。
/// - 時刻: `now_ms` をそのまま渡し、時計を読まない（AUDB-16）。読み取りの口は無い（AUDB-2）。
pub(crate) fn record_proof_jti<'a, S: ReplayStore>(
    signed: &SignedProof,
    sha: &dyn Sha256Port,
    store: &'a S,
    now_ms: i64,
) -> impl Future<Output = JtiUse> + Send + use<'a, S> + 'a {
    let key = ReplayKey::from_signed(signed, sha);
    async move {
        match store.record_once(&key, now_ms).await {
            Ok(RecordOutcome::Recorded) => JtiUse::Fresh,
            Ok(RecordOutcome::AlreadyUsed) | Err(_) => JtiUse::Refused,
        }
    }
}

/// D14: `jti` を一度だけ使えるようにする判定（AGCR-23）。
///
/// - 前提: 他の検査（D7〜D13）を全て通した後にだけ呼ぶ。`SignedProof` を受け、D7 の前には呼べない（AGCR-17）。
/// - 戻り値: 初回だけ `Ok`。使用済み・保存の失敗・成否不明は全て `Err(DpopError::Jti)`（AUDB-28・AUDB-30・HOST-24）。
/// - 未決: 保存の障害を別の対外の種類に分けるかは人の判定待ちで、ここでは新しい種類を作らない。
pub(crate) fn check_jti_once<'a, S: ReplayStore>(
    signed: &SignedProof,
    sha: &dyn Sha256Port,
    store: &'a S,
    now_ms: i64,
) -> impl Future<Output = Result<(), DpopError>> + Send + use<'a, S> + 'a {
    let used = record_proof_jti(signed, sha, store, now_ms);
    async move {
        match used.await {
            JtiUse::Fresh => Ok(()),
            JtiUse::Refused => Err(DpopError::Jti),
        }
    }
}
