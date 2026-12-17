//! 照合の拒否の外向きの形（`AMTH-18`・`THRT-25`）。内部の分類は残し、外向きには 1 種類にしか見せない。
//!
//! 外向きの値を作る道は [`ApiKeyVerifyError::fold`] だけ。`Display`・`Debug` は分類によらず固定で、
//! 等値・ハッシュ・変換・`source` を持たない（持つと分類で 2 つの拒否を見分けられる）。
//! 提示された値・接頭辞・ハッシュ・内部 ID は載せない（`SECR-11`・`SECR-23`）。
//! ストアの誤りも拒否と同じ形に畳み、受理はしない（`AUDB-28`）。畳むかは Claude の案で人の確認待ち。
//! 状態コード・本文は組込み先の担当で、ここには置かない。応答時間の差は測っていない（未検証。追跡先 `TASK-766`）。

use core::fmt;

use super::ApiKeyFormatError;
use super::verify::ApiKeyVerifyError;

/// 外向きの拒否。種類によらず同じ表示で、分類は [`Self::reason`] でだけ取り出す（crate 内）。
#[derive(Clone, Copy)]
pub(crate) struct ApiKeyRejected {
    reason: ApiKeyVerifyError,
}

impl ApiKeyRejected {
    /// 内部の分類。監査にだけ使い、外向きの応答には使わない。
    // TODO(TASK-768): 監査の記録へ列挙子で渡す。
    pub(crate) fn reason(&self) -> ApiKeyVerifyError {
        self.reason
    }
}

impl fmt::Display for ApiKeyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("api key rejected")
    }
}

impl fmt::Debug for ApiKeyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyRejected")
    }
}

impl std::error::Error for ApiKeyRejected {}

impl ApiKeyVerifyError {
    /// 外向きの値へ畳む唯一の道。wildcard を使わず、列挙子を足すとここがコンパイルで落ちる。
    // TODO(TASK-767): scope 不足（AMTH-19）の拒否ができたら同じ形に畳む（AMTH-18）。
    pub(crate) fn fold(self) -> ApiKeyRejected {
        match self {
            Self::Format(ApiKeyFormatError::Shape | ApiKeyFormatError::Checksum)
            | Self::NotAccepted
            | Self::Store(_) => ApiKeyRejected { reason: self },
        }
    }
}
