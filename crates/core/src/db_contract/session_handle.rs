//! 一覧の 1 行と個別失効の対象を指す不透明な識別子の型（`SESS-29`・`SESS-37`）。生成は本体の crate 内だけが持つ。
//!
//! 秘密値ではない（`D-2026-12-26-1` の (3)(n)）が、ログ・`Debug`・誤りの文には出さない。
//! 識別子は対象を指すだけで権限の証明にならない。本人の一致は失効の操作の中で確かめる。
//! 名前・置き場・公開は暫定で人の確認待ち（`LIB-15`）。

use std::fmt;

use crate::dpop::base64url;

/// 生成する乱数のバイト数（128 ビット）。受ける長さもこれに合わせる（16 バイト＝22 文字。2026-12-26 の利用者の答え。`D-2026-12-26-4` の (3)(d)）。
pub(crate) const SESSION_HANDLE_RANDOM_BYTES: usize = 16;
const _: () = assert!(SESSION_HANDLE_RANDOM_BYTES * 8 >= 128);

/// 符号化した文字数（パディングなし）。
const ENCODED_LEN: usize = (SESSION_HANDLE_RANDOM_BYTES * 4).div_ceil(3);

/// 一覧の 1 行を指す不透明な識別子。認証には使わないが、ログには流さない。
///
/// - 値: 保存するのは本体が作った値だけ。保存の形は、ハッシュにせずそのまま保存する（緩める向き。2026-12-26 の利用者の答え。`D-2026-12-26-4` の (3)(d)）。
/// - URL: 載せない。POST の本文で送る（同じ答え）。
/// - 出力: `Debug` は固定の文字列で、`Display`・`Serialize` は無い。`Serialize` は足さない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SessionHandle;
/// let h = SessionHandle::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
/// let _ = format!("{h}");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SessionHandle(String);

impl SessionHandle {
    /// 保存先や要求から受けた値で作る。
    ///
    /// 受けるのは生成の形（16 バイトの正準な base64url、22 文字）だけ。
    /// それ以外は `None` で、理由も入力も運ばない。
    /// 要求の値がここで `None` になったときは、未知の識別子と同じ拒否にする（`THRT-25`）。
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        // 長さを先に見て、長い入力を復号しない。
        if value.len() != ENCODED_LEN {
            return None;
        }
        let decoded = base64url::decode(value.as_bytes())?;
        (decoded.len() == SESSION_HANDLE_RANDOM_BYTES).then_some(Self(value))
    }

    /// 値。一覧の画面への出力に使う。ログ・誤りの文には出さない。
    ///
    /// 同梱の参照実装は、今はハッシュの入力にだけ使う。そのまま保存する形への変更は次の PR（区分 B）。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHandle(..)")
    }
}
