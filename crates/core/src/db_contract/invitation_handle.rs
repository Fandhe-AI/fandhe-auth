//! 未使用の招待の一覧の 1 行と、取り消しの対象を指す不透明な識別子。
//!
//! 招待の値とは別の乱数から作り、値やそのハッシュから導かない。対象を指すだけで権限の証明にならず、消費・照会では受けない。
//! 名前・置き場・形は仮称で人の確認待ち（`ACPT-7`）。

use std::fmt;

use crate::dpop::base64url;
use crate::ports::{Rng, RngError};

/// 生成する乱数のバイト数（128 ビット）。
const RANDOM_BYTES: usize = 16;

/// 符号化した文字数（パディングなし）。
const ENCODED_LEN: usize = (RANDOM_BYTES * 4).div_ceil(3);

/// 招待を指す識別子。
///
/// - 値: 本体が作った値だけで、保存の形はそのまま（招待の値ではない）。
/// - 出力: `Debug` は固定の文字列で、`Display`・`Serialize` は無い。ログ・誤りの文に出さない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::InvitationHandle;
/// let h = InvitationHandle::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
/// let _ = format!("{h}");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct InvitationHandle(String);

impl InvitationHandle {
    /// 保存先や要求から受けた値で作る。
    ///
    /// 受けるのは生成の形（16 バイトの正準な base64url、22 文字）だけで、それ以外は `None`。
    /// 要求の値が `None` になったときは、未知の識別子と同じ拒否にする（`THRT-25`）。
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        // 長さを先に見て、長い入力を復号しない。
        if value.len() != ENCODED_LEN {
            return None;
        }
        let decoded = base64url::decode(value.as_bytes())?;
        (decoded.len() == RANDOM_BYTES).then_some(Self(value))
    }

    /// 値。保存と、管理者の一覧の出力に使う。
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 新しい識別子を作る。`Rng` の失敗では値を作らない（`HOST-2`）。
    pub(crate) fn generate(rng: &dyn Rng) -> Result<Self, RngError> {
        let mut buf = [0u8; RANDOM_BYTES];
        rng.fill(&mut buf)?;
        // 到達しない `None` は失敗に畳む（fail-closed）。
        Self::new(base64url::encode(&buf)).ok_or(RngError::Unavailable)
    }
}

impl fmt::Debug for InvitationHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitationHandle(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 生成の形（16 バイトの正準な base64url）だけを受ける。
    #[test]
    fn only_the_generated_form_is_accepted() {
        let valid = "A".repeat(ENCODED_LEN);
        assert!(InvitationHandle::new(valid.clone()).is_some());
        let head = "A".repeat(ENCODED_LEN - 1);
        let refused = [
            String::new(),
            head.clone(),
            "A".repeat(ENCODED_LEN + 1),
            // 余りのビットが 0 でない最後の文字。
            format!("{head}B"),
            format!("{head}="),
            format!("{head}+"),
            format!("{head}/"),
            format!("{head} "),
            // 22 バイトだが字の外を含む。
            format!("{}é", "A".repeat(ENCODED_LEN - 2)),
        ];
        for value in refused {
            assert!(InvitationHandle::new(value.clone()).is_none(), "{value:?}");
        }
    }
}
