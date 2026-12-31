//! 公開鍵から `kid` を導く規則の唯一の置き場（`SIGN-24`・`SIGN-27`・`D-2026-10-17-22` の (2)）。
//!
//! 形は `es256-`・`rs256-` に、RFC 7638 の thumbprint（base64url）の先頭 16 文字を続けたもの。
//! `kid` の順序に意味は無い（`SIGN-26`）。一意性・重複の拒否はここでは見ない（TODO(TASK-358)）。

use crate::db_contract::SigningKeyId;
use crate::dpop::base64url;
use crate::dpop::thumbprint::{Sha256Port, ec_canonical_input};
use crate::signing_alg::SigningAlg;

use super::public_key::{PublicKeyView, SigningPublicKey};

/// thumbprint のうち `kid` に使う文字数。
const KID_THUMBPRINT_CHARS: usize = 16;

/// RSA の公開鍵の正準の入力。RFC 7638 の必須メンバー（`e`・`kty`・`n`）を辞書順・空白なしで並べる。
pub(super) fn rsa_canonical_input(modulus: &[u8], exponent: &[u8]) -> String {
    format!(
        r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
        base64url::encode(exponent),
        base64url::encode(modulus),
    )
}

fn canonical_input(key: &SigningPublicKey) -> Option<String> {
    match key.view() {
        PublicKeyView::Es256 { point } => {
            let x = point.get(1..33)?.try_into().ok()?;
            let y = point.get(33..65)?.try_into().ok()?;
            Some(ec_canonical_input(x, y))
        }
        PublicKeyView::Rs256 { modulus, exponent } => Some(rsa_canonical_input(modulus, exponent)),
    }
}

/// 公開鍵の `kid`。同じ鍵には同じ値を返す。導けないときは `None`。
pub(crate) fn derive_kid(key: &SigningPublicKey, sha: &dyn Sha256Port) -> Option<SigningKeyId> {
    let digest = sha.digest(canonical_input(key)?.as_bytes());
    let encoded = base64url::encode(&digest);
    // 方式が増えたらビルドが壊れる（SIGN-8）。
    let prefix = match key.alg() {
        SigningAlg::Es256 => "es256-",
        SigningAlg::Rs256 => "rs256-",
    };
    let head = encoded.get(..KID_THUMBPRINT_CHARS)?;
    SigningKeyId::new(format!("{prefix}{head}"))
}
