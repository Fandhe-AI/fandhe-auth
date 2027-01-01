//! 追記専用の保存先への転送の差し替え口（TASK-482 2/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 転送元（[`TransferSource`]）と追記専用の保存先（[`AppendOnlySink`]）の 2 つの口を std だけで定める。
//! 記録の中身は不透明なバイト列で、本体の型には依存しない。転送の本体は [`pump`]（3/8）、応答の前に待つ方式 (i) は [`await_response`]・[`mode`]（4/8）、遅れを許す方式 (ii) は [`bounded_lag`]・[`mode`]（5/8）、2 方式の切り替えの入口は [`respond`]、遅れの計測点は [`lag`]（6/8）、復元の前の転送で失う件数の計測点は [`restore_loss`]（7/8）、2 方式の試行の入口と結合した記録は [`trial`]（8/8）、繰り返しの測定の材料は [`timing`]・[`measure`]（`TASK-29` 2/8）、復元点を動かす窓の測定は [`window`]（`TASK-29` 3/8）。
//!
//! 安全: 保存先の型に更新・削除・切り詰めの口を置かない。誤り・`Debug` に中身を載せない（SECR-11・SECR-23・AAUD-30）。
//! 環境変数・設定ファイル・feature で切り替える経路を作らない（DPOL-30〜32）。
//! 名前・形は仮称で、人が確認する。方式の選びは `TASK-29`（AAUD-11 は検討中のまま）。測定専用で、発行の経路は使わない。

use std::fmt;
use std::num::NonZeroUsize;

pub mod await_response;
pub mod bounded_lag;
pub mod lag;
pub mod measure;
pub mod memory;
pub mod mode;
pub mod pump;
pub mod respond;
pub mod restore_loss;
pub mod timing;
pub mod trial;
pub mod window;

/// 転送元での位置を表す連番。比較だけに使う（jti・本人 ID ではない）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransferSeq(pub u64);

/// 転送する 1 件。中身は不透明なバイト列。
#[derive(Clone, PartialEq, Eq)]
pub struct TransferRecord {
    seq: TransferSeq,
    payload: Box<[u8]>,
}

impl TransferRecord {
    /// 位置と中身から作る。
    pub fn new(seq: TransferSeq, payload: impl Into<Box<[u8]>>) -> Self {
        Self {
            seq,
            payload: payload.into(),
        }
    }

    /// 転送元での位置。
    pub fn seq(&self) -> TransferSeq {
        self.seq
    }

    /// 中身。ログ・誤りに出さない。
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl fmt::Debug for TransferRecord {
    /// 位置だけを出す（中身も長さも出さない）（SECR-23・AAUD-30）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferRecord")
            .field("seq", &self.seq)
            .finish()
    }
}

/// 転送元の誤り。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferSourceError {
    /// 転送元に届かない。
    Unavailable,
    /// 内部の誤り（`push` の順序違反を含む）。
    Internal,
}

impl fmt::Display for TransferSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "transfer source unavailable",
            Self::Internal => "transfer source internal error",
        })
    }
}

impl std::error::Error for TransferSourceError {}

/// 追記専用の保存先の誤り。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendOnlySinkError {
    /// 保存先に届かない。
    Unavailable,
    /// バッチの形が不正（位置が狭義の昇順でない）。何も書かない。
    InvalidBatch,
    /// 保存済みの位置と同じで中身が違う。上書きせず、何も書かない。
    Conflict,
    /// 内部の誤り。
    Internal,
}

impl fmt::Display for AppendOnlySinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "append-only sink unavailable",
            Self::InvalidBatch => "append-only sink rejected an invalid batch",
            Self::Conflict => "append-only sink rejected a conflicting record",
            Self::Internal => "append-only sink internal error",
        })
    }
}

impl std::error::Error for AppendOnlySinkError {}

/// `append` の結果の件数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppendOutcome {
    /// 新しく書いた件数。
    pub appended: u64,
    /// 保存済みと同じ位置・同じ中身で、書かなかった件数。
    pub duplicates: u64,
}

/// 読むだけの転送元の口。転送元の記録は消さず、印も付けない（AAUD-9）。
pub trait TransferSource: Send {
    /// `after` より大きい位置のものを、位置の昇順で最大 `limit` 件返す。
    ///
    /// 返した最大の位置以下の記録を後から返さない（安定した前置き）。転送の本体はこれに頼り、保存先の最大の位置から再開する。
    fn read_after(
        &mut self,
        after: Option<TransferSeq>,
        limit: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError>;
}

/// 追記専用の保存先の口。更新・削除・切り詰めの口は置かない（AAUD-11）。
pub trait AppendOnlySink: Send {
    /// バッチを全部か無しで追記する。
    ///
    /// - バッチ内の位置が狭義の昇順でなければ `InvalidBatch`。
    /// - 保存済みの位置と同じで中身も同じものは重複として数え、書かない。
    /// - 保存済みの位置と同じで中身が違えば `Conflict`。上書きしない。
    fn append(&mut self, batch: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError>;

    /// 保存済みで最大の位置。再開の位置に使う。
    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError>;

    /// 保存済みの件数。転送元との件数の突き合わせに使う。
    fn count(&self) -> Result<u64, AppendOnlySinkError>;
}
