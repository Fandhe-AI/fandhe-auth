//! 信頼する公開 URL の解決の口（AGCR-56・AGCR-19。名前は仮称・提案で、人の確認待ち）。
//!
//! 役割: D9 の比較の基準になる公開 URL を、組込み先の設定から受ける口の契約を置く。入力は要求の path だけで、
//! authority（scheme・host・port）は組込み先の設定だけから作る。要求の Host・転送ヘッダから導かない
//! （CSRF-40・CSRF-48。移管済みで、実行は組込み先）。外向きの通信をしない。既定の実装は置かない（HOST-23）。
//! 作らないもの: `check_htu` への接続（4/6）。この型があることは AGCR-19・AGCR-56 を満たしたことを意味しない（ACPT-7）。

use core::fmt;

use super::htu::normalize;
use crate::url_syntax::char_ok;

/// 解決の口への入力。要求の path だけを運び、scheme・authority・query・fragment を持てない。
pub(crate) struct RequestPath(String);

impl RequestPath {
    /// 空・`/` で始まらない値・`//` で始まる値・`?`/`#` を含む値・文字集合の外の値は `None`。
    pub(crate) fn new(raw: &str) -> Option<Self> {
        let ok = raw.starts_with('/')
            && !raw.starts_with("//")
            && raw.bytes().all(|b| char_ok(b) && b != b'?' && b != b'#');
        ok.then(|| Self(raw.to_string()))
    }

    /// path を借りる。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RequestPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RequestPath(..)")
    }
}

/// 正規化できた信頼する公開 URL。userinfo つき・解釈できない値・query・fragment つきは作れない。
pub(crate) struct TrustedPublicUrl {
    raw: String,
}

impl TrustedPublicUrl {
    /// `htu::normalize` が `None` を返す値と、`?`/`#` を含む値は `Err(Invalid)`。
    pub(crate) fn new(raw: &str) -> Result<Self, PublicUrlError> {
        if raw.contains(['?', '#']) || normalize(raw).is_none() {
            return Err(PublicUrlError::Invalid);
        }
        Ok(Self {
            raw: raw.to_string(),
        })
    }

    /// `check_htu` に渡す値（4/6 が使う）。
    pub(super) fn as_str(&self) -> &str {
        &self.raw
    }
}

impl fmt::Debug for TrustedPublicUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustedPublicUrl(..)")
    }
}

/// 解決の失敗の種別。値は運ばない（SECR-23）。
pub(crate) enum PublicUrlError {
    /// その path の公開 URL を組込み先が持たない。
    Unresolvable,
    /// 返そうとした値が信頼する公開 URL の形を満たさない。
    Invalid,
}

impl fmt::Debug for PublicUrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicUrlError(..)")
    }
}

/// 信頼する公開 URL の解決の口。組込み先が実装する。
///
/// - 実装する側: authority は組込み先の設定の公開 URL だけから作る。解決できなければ `Err` を返す。
///   外向きの通信をしない。panic しない。
/// - 呼ぶ側: `Err` は D9 の拒否に倒す（`DpopError::Htu`。結線は 4/6）。
pub(crate) trait PublicUrlResolver: Send + Sync {
    /// `path` に対応する信頼する公開 URL を返す。
    fn resolve(&self, path: &RequestPath) -> Result<TrustedPublicUrl, PublicUrlError>;
}
