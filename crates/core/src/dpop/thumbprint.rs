//! RFC 7638 の JWK thumbprint（EC・P-256）。AGCR-16・AGCR-22 の土台。
//!
//! 正準の入力は、D6 を通った [`ProofKey`] の 32 バイトの座標から符号化し直して作る。受信した文字列は使わないので、
//! 表記の揺れ（メンバーの順序・空白・余分なメンバー・エスケープ）は同じ入力に畳まれる。
//! SHA-256 は自作せず口で受ける（DPOL-47・LIB-21）。既定の実装は置かず、本番の結線は TASK-427 で人が crate を選ぶ。
//! 曲線上の点かを見ていない鍵の値である（D7・AGCR-17）。署名の検証を通る前の値を、鍵の確認済みの証拠に使わない。

use core::fmt;

use super::base64url;
use super::jwk::{KEY_CURVE, KEY_TYPE, ProofKey};

/// SHA-256 の計算だけを受ける口。実装が正しい SHA-256 かは型では縛れない。
pub(crate) trait Sha256Port {
    /// `input` の SHA-256（32 バイト）。
    fn digest(&self, input: &[u8]) -> [u8; 32];
}

/// RFC 7638 の thumbprint（SHA-256 の 32 バイト）。比較の規則は AGCR-22 の段で決めるため `PartialEq` は付けない。
pub(crate) struct KeyThumbprint([u8; 32]);

impl KeyThumbprint {
    /// `cnf.jkt` と同じ、パディングなしの base64url（43 文字）。
    pub(crate) fn to_base64url(&self) -> String {
        base64url::encode(&self.0)
    }
}

// AGCR-27: 値を出さない固定の文字列。
impl fmt::Debug for KeyThumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyThumbprint(..)")
    }
}

/// RFC 7638 の必須メンバーだけを辞書順（`crv`・`kty`・`x`・`y`）に、空白なしで並べた正準の入力。
pub(super) fn canonical_input(key: &ProofKey) -> String {
    format!(
        r#"{{"crv":"{KEY_CURVE}","kty":"{KEY_TYPE}","x":"{}","y":"{}"}}"#,
        base64url::encode(key.x()),
        base64url::encode(key.y()),
    )
}

/// 鍵の thumbprint を口の SHA-256 で計算する。
pub(crate) fn key_thumbprint(key: &ProofKey, port: &dyn Sha256Port) -> KeyThumbprint {
    KeyThumbprint(port.digest(canonical_input(key).as_bytes()))
}
