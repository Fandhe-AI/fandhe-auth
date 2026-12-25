//! セッションの一覧と個別失効で対象を指す、不透明な識別子の生成（`SESS-29`・`SESS-37`）。
//!
//! 乱数の口 `Rng` だけから作り、セッション値・そのハッシュから導出しない。
//! `SessionId`・系譜 ID・行の鍵はセッション値やクレームとつながるため、代わりに使わない。
//! 識別子は対象を指すだけで権限の証明にならない。本人の一致は失効の側が確かめる。
//! 結線する段への契約: 引き継ぐ再認証（値の入れ替え）では作り直さず、新しい行では新しく作る。
//! 名前・長さ・符号化・置き場・公開は未決で人の確認待ち（`LIB-15`）。
//! 秘密値に含めるかは未決（決める人は利用者）。決まるまで安全側で `SecretString` に包む（`SECR-10`・`SECR-30`）。
//! この module を置いただけでは `SESS-29`・`SESS-37` を満たしたことにならない（`ACPT-7`）。

#[cfg(test)]
mod tests;

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::dpop::base64url;
use crate::ports::{Rng, RngError};

/// 乱数のバイト数（仮の値。128 ビット）。
// TODO(TASK-231): 長さは仮の値。人の決定待ち。
const SESSION_HANDLE_RANDOM_BYTES: usize = 16;
const _: () = assert!(SESSION_HANDLE_RANDOM_BYTES * 8 >= 128);

/// 一覧の 1 行を指す不透明な識別子。一覧に載せる値で認証には使わないが、ログには流さない。
/// 値の取り出しは `expose` だけで、`Display`・`PartialEq` は実装しない（`SECR-16`）。
#[derive(Clone)]
pub(crate) struct SessionHandle(SecretString);

impl SessionHandle {
    /// 新しい識別子を作る。`Rng` の失敗はそのまま返し、途中まで埋まった値は使わない（`HOST-2`）。
    ///
    /// # Errors
    ///
    /// `rng` の失敗。
    pub(crate) fn generate(rng: &dyn Rng) -> Result<Self, RngError> {
        let mut buf = [0u8; SESSION_HANDLE_RANDOM_BYTES];
        rng.fill(&mut buf)?;
        Ok(Self(SecretString::new(base64url::encode(&buf))))
    }

    pub(crate) fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHandle(..)")
    }
}
