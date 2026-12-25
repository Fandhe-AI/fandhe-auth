//! 一覧の 1 行と個別失効の対象を指す不透明な識別子の型（`SESS-29`・`SESS-37`）。生成は本体の crate 内だけが持つ。
//!
//! 識別子は対象を指すだけで権限の証明にならない。本人の一致は失効の操作の中で確かめる。
//! 名前・置き場・公開は未決で人の確認待ち（`LIB-15`）。
//! 秘密値に含めるかは未決（決める人は利用者）。決まるまで安全側で `SecretString` に包む（`SECR-10`・`SECR-30`）。

use std::fmt;

use fandhe_auth_secret::SecretString;

/// 一覧の 1 行を指す不透明な識別子。認証には使わないが、ログには流さない。
///
/// `Debug` は固定の文字列で、`Clone`・`Display`・`PartialEq` は無い（`SECR-11`・`SECR-16`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SessionHandle;
/// let a = SessionHandle::new(fandhe_auth_secret::SecretString::new("a".into())).unwrap();
/// let b = SessionHandle::new(fandhe_auth_secret::SecretString::new("a".into())).unwrap();
/// let _ = a == b;
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::SessionHandle;
/// let h = SessionHandle::new(fandhe_auth_secret::SecretString::new("a".into())).unwrap();
/// let _ = format!("{h}");
/// ```
pub struct SessionHandle(SecretString);

impl SessionHandle {
    /// 保存先や要求から受けた値で作る。空なら `None`。
    pub fn new(secret: SecretString) -> Option<Self> {
        if secret.expose().is_empty() {
            None
        } else {
            Some(Self(secret))
        }
    }

    /// 値を持つ秘密値（取り出しは `expose` だけ。`SECR-16`）。
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHandle(..)")
    }
}
