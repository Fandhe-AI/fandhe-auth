//! 低エントロピーの値（ユーザーコード・招待の確認コード）を HMAC-SHA-256 で保存する形（`SECR-34`・`SECR-7`）。
//!
//! 対象は `docs/records/task-504-storage-forms.md` の #7・#8。高エントロピーの値は `keyless_hash` で、型も種類の列挙も別。
//! 用途の語と値を、それぞれ u32 BE の長さを前に付けて連結し、口で HMAC-SHA-256 にかけた 32 バイトで、決定的である
//! （値ごとの salt を入れない。ユーザーコードの HMAC の列の一意性〔`DGRT-23`〕は #690）。
//! 鍵は `SECR-9` の保管先に置き、この型にも返り値にも入らない。鍵を返す口は作らず、処理だけを頼む（`D-2026-12-19-6` の (3)(a)）。
//! 暗号は自作せず口で受ける（`DPOL-47`・`LIB-21`）。SQL・通信は持たない。
//! 名前・置き場・口の引数・用途の語は仮称で人の確認待ち（`LIB-15`・`D-2026-12-19-6` の (5)(a)）。公開の形と `db_contract` への結線は未決（TODO(#686)）。
//! ユーザーコードの正規化は `UserCode::normalize`（`DGRT-18`）、鍵の保管・回転は `TASK-509`、確認コードの保存と照会の試験は `tests/confirmation_store.rs`。
//! TASK-764 2/10 で、メール・SMS のコードの 2 用途（`DeliveredLoginCode`・`RecoveryConfirmationCode`）を足した。storage-forms の分母（8）の外で、名前・用途の語は仮称。
//! 型を置いただけで `SECR-34`・`SECR-9` を満たしたことにはならない（`ACPT-7`）。

use core::fmt;

use fandhe_auth_secret::SecretString;
use subtle::ConstantTimeEq;

const USER_CODE_PURPOSE: &[u8] = b"fandhe-auth/low-entropy/user-code/v1";
const CONFIRMATION_PURPOSE: &[u8] = b"fandhe-auth/low-entropy/confirmation/v1";
const DELIVERED_LOGIN_CODE_PURPOSE: &[u8] = b"fandhe-auth/low-entropy/delivered-login-code/v1";
const RECOVERY_CONFIRMATION_CODE_PURPOSE: &[u8] =
    b"fandhe-auth/low-entropy/recovery-confirmation-code/v1";

/// HMAC で保存してよい低エントロピーの値の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LowEntropyKind {
    UserCode,
    Confirmation,
    /// メール・SMS のログイン用のコード（`AMTH-8`・`AMTH-9`。TASK-764 2/10）。
    DeliveredLoginCode,
    /// 復旧の確認コード（`LIFE-63`。TASK-764 2/10）。
    RecoveryConfirmationCode,
}

impl LowEntropyKind {
    fn purpose(self) -> &'static [u8] {
        match self {
            Self::UserCode => USER_CODE_PURPOSE,
            Self::Confirmation => CONFIRMATION_PURPOSE,
            Self::DeliveredLoginCode => DELIVERED_LOGIN_CODE_PURPOSE,
            Self::RecoveryConfirmationCode => RECOVERY_CONFIRMATION_CODE_PURPOSE,
        }
    }
}

/// MAC の口の失敗。理由を運ばない（`AGCR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct LowEntropyMacPortFailed;

impl fmt::Debug for LowEntropyMacPortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LowEntropyMacPortFailed")
    }
}

/// 低エントロピーの値の HMAC-SHA-256 の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装が守ること: HMAC-SHA-256 であること。鍵は `SECR-9` の保管先から得て、認証 DB と同じ保存面に置かず（KEK で包んだ形も置かないのは仮の読み）、全インスタンスで共有すること。
/// 鍵が無いときは `Err` を返し、乱数・仮の鍵・鍵なしのハッシュで `Ok` を返さないこと。
/// 入力・鍵・出力をログに出さないこと（`SECR-23`）。
pub(crate) trait LowEntropyMacPort: Send + Sync {
    /// `parts` を順に連結した入力の MAC（32 バイト）を返す。
    ///
    /// 値の平文を core が複製・連結しないよう、部品のまま渡す（`SECR-15`・`SECR-30`）。
    /// 実装は連結せず、HMAC の逐次の更新で順に与えること。
    fn mac_sha256(&self, parts: &[&[u8]]) -> Result<[u8; 32], LowEntropyMacPortFailed>;
}

/// 保存の失敗。値も原因も運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LowEntropyHmacError {
    /// 入力が不正（空・長すぎる）。口は呼ばない。
    InvalidInput,
    /// 口が失敗した。鍵なしのハッシュ・平文では代替しない。
    Unavailable,
}

impl fmt::Debug for LowEntropyHmacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("LowEntropyHmacError::InvalidInput"),
            Self::Unavailable => f.write_str("LowEntropyHmacError::Unavailable"),
        }
    }
}

/// 値の HMAC-SHA-256（32 バイト）。生のバイト列からは作れず、鍵の欄は持たない。
/// `PartialEq`・`Clone`・`Display` を持たない。比較は `matches_stored`・`same_as`（定数時間。時間差は測っていない）。
pub(crate) struct LowEntropyHmac {
    kind: LowEntropyKind,
    digest: [u8; 32],
}

impl LowEntropyHmac {
    /// 空の値・長すぎる値は `InvalidInput`（口は呼ばない）。`expose` は口へ渡す直前の 1 回だけ（`SECR-16`）。
    pub(crate) fn of(
        kind: LowEntropyKind,
        value: &SecretString,
        port: &dyn LowEntropyMacPort,
    ) -> Result<Self, LowEntropyHmacError> {
        let bytes = value.expose().as_bytes();
        if bytes.is_empty() {
            return Err(LowEntropyHmacError::InvalidInput);
        }
        // 用途の語と値を、u32 BE の長さを前に付けた順で渡す。値は複製せず、長さだけを先に検査する。
        let purpose = kind.purpose();
        let plen = u32::try_from(purpose.len()).map_err(|_| LowEntropyHmacError::InvalidInput)?;
        let vlen = u32::try_from(bytes.len()).map_err(|_| LowEntropyHmacError::InvalidInput)?;
        let (plen, vlen) = (plen.to_be_bytes(), vlen.to_be_bytes());
        let digest = port
            .mac_sha256(&[&plen, purpose, &vlen, bytes])
            .map_err(|_| LowEntropyHmacError::Unavailable)?;
        Ok(Self { kind, digest })
    }

    pub(crate) fn kind(&self) -> LowEntropyKind {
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

// SECR-11: 値もダイジェストも出さない固定の文字列。
impl fmt::Debug for LowEntropyHmac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LowEntropyHmac(..)")
    }
}

#[cfg(test)]
mod tests;
