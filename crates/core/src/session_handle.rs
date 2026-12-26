//! セッションの一覧と個別失効で対象を指す識別子の生成（`SESS-29`・`SESS-37`）。型は [`SessionHandle`]。
//!
//! 乱数の口 `Rng` だけから作り、セッション値・そのハッシュから導出しない。
//! `SessionId`・系譜 ID・行の鍵はセッション値やクレームとつながるため、代わりに使わない。
//! 新しい行では新しく作り、引き継ぐ再認証（値の入れ替え）では作り直さない。
//! 長さ・符号化は未決で人の確認待ち（`LIB-15`）。置いただけで `SESS-29`・`SESS-37` を満たしたことにはならない（`ACPT-7`）。

#[cfg(test)]
mod tests;

use fandhe_auth_secret::SecretString;

use crate::db_contract::SessionHandle;
use crate::dpop::base64url;
use crate::ports::{Rng, RngError};

/// 乱数のバイト数（仮の値。128 ビット）。
// TODO(TASK-231): 長さは仮の値。人の決定待ち。
const SESSION_HANDLE_RANDOM_BYTES: usize = 16;
const _: () = assert!(SESSION_HANDLE_RANDOM_BYTES * 8 >= 128);

impl SessionHandle {
    /// 新しい識別子を作る。`Rng` の失敗はそのまま返し、途中まで埋まった値は使わない（`HOST-2`）。
    ///
    /// # Errors
    ///
    /// `rng` の失敗。
    pub(crate) fn generate(rng: &dyn Rng) -> Result<Self, RngError> {
        let mut buf = [0u8; SESSION_HANDLE_RANDOM_BYTES];
        rng.fill(&mut buf)?;
        // 到達しない `None` は失敗に畳む（fail-closed）。
        Self::new(SecretString::new(base64url::encode(&buf))).ok_or(RngError::Unavailable)
    }
}
