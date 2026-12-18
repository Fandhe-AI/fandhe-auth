//! 本人トークンの `jti` の生成器（CLM-1・CLM-35。#450）。
//!
//! 発行ごとの `jti` を、組込み先の暗号論的な乱数の口 `Rng` だけから作る（HOST-2）。
//! 一意性は 128 ビットの乱数に頼り、本体は重複を記録して検めない。
//! 範囲外: 形の規則・再利用の経路を持たないこと（#3707）、上限（#3708）、
//! 再認証と refresh をまたぐ一意性（#3709・#3710）、`db_contract::AccessTokenJti` との対応（#451 以降。3 つ目の表現は作らない）。
//! この module があっても CLM-1・CLM-35 を満たしたことにはならない（ACPT-7）。置き場と名前は仮称で、人の確認待ち（LIB-15）。

use core::fmt;

use crate::dpop::base64url;
use crate::ports::{Rng, RngError};

/// 乱数のバイト数（128 ビット。`D-2026-10-21-5` の (1)）。
// TODO(#3707): 形の規則の本体は TASK-328 が持つ。それまでは仮の値。
pub(crate) const ACCESS_JTI_RANDOM_BYTES: usize = 16;

/// パディングなしの base64url にした文字数。
pub(crate) const ACCESS_JTI_CHARS: usize = 22;

/// 本人トークンの `jti` の値。秘密値ではないが、値をログに流さない。
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct AccessTokenJtiClaim(String);

impl AccessTokenJtiClaim {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccessTokenJtiClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenJtiClaim(..)")
    }
}

/// 発行ごとの `jti` を作る。乱数が失敗したら誤りをそのまま返し、部分的な値では続けない（HOST-2）。
pub(crate) fn new_access_jti(rng: &dyn Rng) -> Result<AccessTokenJtiClaim, RngError> {
    let mut buf = [0u8; ACCESS_JTI_RANDOM_BYTES];
    rng.fill(&mut buf)?;
    Ok(AccessTokenJtiClaim(base64url::encode(&buf)))
}

#[cfg(test)]
mod tests;
