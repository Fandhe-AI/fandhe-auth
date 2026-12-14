//! nonce の鍵の取得口（AGCR-56・AGCR-25。名前は仮称・提案で、人の確認待ち）。
//!
//! 役割: DPoP の nonce の HMAC の鍵を組込み先から受ける口の契約と、鍵の入れ物を置く。用途は DPoP の nonce だけで、
//! 他の用途の鍵を返さない（HOST-3）。`SecretProvider`・`HostDeps` には足さず、鍵の材料の口の範囲（G6。TASK-722）を決めたことにならない。
//! 境界: 鍵は SECR-9 の保管先にあり、保管・配布・回転は組込み先が持つ。既定の実装は置かない（HOST-23）。
//! 作らないもの: nonce の生成・検証・HMAC（TASK-429）、口の接続。この型があることは AGCR-25・AGCR-56 を満たしたことを意味しない（ACPT-7）。
//! TODO(TASK-429): 文字列で受けた鍵のバイト列への符号化。

use core::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

/// nonce の鍵。空の値は作れない。`Debug` は固定の文字列で、`Display`・`Clone`・`PartialEq`・`Default` は付けない（SECR-11）。
pub(crate) struct NonceKey {
    key: SecretString,
}

impl NonceKey {
    /// 空の値は `None`（空の鍵で処理を進めない）。
    pub(crate) fn new(key: SecretString) -> Option<Self> {
        if key.expose().is_empty() {
            None
        } else {
            Some(Self { key })
        }
    }

    /// 値の取り出しは [`SecretString::expose`] だけ（SECR-16）。
    pub(crate) fn secret(&self) -> &SecretString {
        &self.key
    }
}

// SECR-11・AGCR-27: 値を出さない固定の文字列。
impl fmt::Debug for NonceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceKey(..)")
    }
}

/// 鍵の取得の失敗の種別。原因・値は運ばない（HOST-5・SECR-23）。
pub(crate) enum NonceKeyError {
    /// 鍵が設定されていない。
    Missing,
    /// 保管先に届かない・期限内に終わらない（HOST-24）。
    Unavailable,
}

impl fmt::Debug for NonceKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceKeyError(..)")
    }
}

/// nonce の鍵の取得口。組込み先が実装する。
///
/// - 実装する側: 全インスタンスで同じ鍵を返す（AGCR-25）。鍵が無いときは `Err` を返し、空の値や仮の鍵で `Ok` を返さない。
///   panic しない。鍵をログに出さない。
/// - 呼ぶ側: `Err` は拒否に倒し、nonce なしで受理しない。
pub(crate) trait NonceKeyProvider: Send + Sync {
    /// 今の鍵を返す。
    fn current_key(&self) -> impl Future<Output = Result<NonceKey, NonceKeyError>> + Send;
}
