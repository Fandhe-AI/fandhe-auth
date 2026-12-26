//! セッションの一覧と個別失効で対象を指す識別子の生成（`SESS-29`・`SESS-37`）。型は [`SessionHandle`]。
//!
//! 乱数の口 `Rng` だけから作り、セッション値・そのハッシュから導出しない。
//! `SessionId`・系譜 ID・行の鍵はセッション値やクレームとつながるため、代わりに使わない。
//! 新しい行では新しく作り、引き継ぐ再認証（値の入れ替え）では作り直さない。
//! 長さ・符号化は型の側が持つ（16 バイトの正準な base64url、22 文字。2026-12-26 の利用者の答え。`D-2026-12-26-4` の (3)(d)）。置いただけで `SESS-29`・`SESS-37` を満たしたことにはならない（`ACPT-7`）。

#[cfg(test)]
mod tests;

use crate::db_contract::SessionHandle;
use crate::db_contract::session_handle::SESSION_HANDLE_RANDOM_BYTES;
use crate::dpop::base64url;
use crate::ports::{Rng, RngError};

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
        Self::new(base64url::encode(&buf)).ok_or(RngError::Unavailable)
    }
}
