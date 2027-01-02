//! RS256（RSASSA-PKCS1-v1_5 + SHA-256）の署名を口で受け、公開鍵の受け入れの範囲を 1 か所で持つ
//! （SIGN-2・SIGN-3・SIGN-8・`D-2026-12-08-5`・`D-2026-12-08-6`）。
//!
//! 暗号は自作せず（DPOL-4・DPOL-47・LIB-21）、署名は口 [`Rs256SignPort`] で受ける。ここはビット長と偶奇を見るだけ。
//! modulus は 3072 bit ちょうど、公開指数 `e` は 65537 以上 2^256 未満で固定する（[`rs256_public_key_defect`]）。
//! 緩める口は置かない。既定の実装・feature は作らない（HOST-23）。
//! 拒否した鍵からは [`Rs256SigningKey`] が作られず、署名も JWKS の `n` もこの型からしか取れない。
//! 範囲外: 本番の口の実装と置き場（DPOL-1・`LIB-15`・`D-2026-12-17-5` の (5)(c) が未決）、JWKS、
//! `NewSigningKey` との結び付け（`jws_issue` の `IssueKey::rs256`）。
//! TODO(#1192): 本番の口の実装。
//! この型があっても SIGN-2・SIGN-3 を満たしたことにはならない（ACPT-7）。置き場と名前は提案で、人の確認待ち。

use core::fmt;
use core::ops::RangeInclusive;

/// 受け入れる RSA modulus のビット長（SIGN-3）。ちょうどこの長さだけ。
pub(crate) const RS256_MODULUS_BITS: usize = 3072;

/// 公開指数のビット長。奇数と合わせて 65537 以上 2^256 未満になる（FIPS 186-5）。
const RS256_EXPONENT_BITS: RangeInclusive<usize> = 17..=256;

/// 口が応じられなかった。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rs256SignPortFailed;

impl fmt::Debug for Rs256SignPortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rs256SignPortFailed")
    }
}

/// RS256 の署名だけを受ける口。既定の実装は置かない（HOST-23）。
///
/// 実装の契約（型では縛れない）:
/// - 鍵の材料は実装が持ち、core には渡さない（SECR-5・SECR-16）。
/// - `public_modulus` は `sign_rs256` が使う鍵のもので、big-endian・先頭の 0 なし。
/// - パディングは PKCS#1 v1.5、ハッシュは SHA-256 で、`signing_input` に内部で 1 回だけ掛ける。PSS は使わない。
/// - 署名は modulus と同じ長さのバイト列。
/// - 受理後に鍵を替えない（ローテーションしない）。[`Rs256SigningKey`] は受理時の modulus を保持し、JWKS の `n` も署名の長さの検査も
///   それを基準にする。鍵を替えるときは新しい口で [`accept_rs256_key`] からやり直す。
pub(crate) trait Rs256SignPort {
    /// 公開の modulus `n`。取れなければ [`Rs256SignPortFailed`]。
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed>;

    /// 署名できたときだけ `Ok`。それ以外は理由によらず [`Rs256SignPortFailed`]。
    fn sign_rs256(&self, signing_input: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed>;
}

/// 鍵の登録の拒否。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rs256KeyRejected;

impl fmt::Debug for Rs256KeyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rs256KeyRejected")
    }
}

/// 署名の誤り。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rs256SignError {
    /// 署名を得られなかった、または口の出力が形として壊れていた。
    Unavailable,
}

impl fmt::Debug for Rs256SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rs256SignError")
    }
}

/// modulus の条件を確かめた鍵。欄は非公開で、作れるのは [`accept_rs256_key`] の成功だけ。
pub(crate) struct Rs256SigningKey<'p> {
    port: &'p dyn Rs256SignPort,
    modulus: Vec<u8>,
}

impl Rs256SigningKey<'_> {
    /// 公開の modulus（big-endian・先頭の 0 なし）。JWKS の `n` の唯一の出どころにする。
    pub(crate) fn public_modulus(&self) -> &[u8] {
        &self.modulus
    }
}

// SECR-23: 鍵の値を出さない固定の文字列。
impl fmt::Debug for Rs256SigningKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rs256SigningKey(..)")
    }
}

/// 署名のバイト列。欄は非公開で、作れるのは [`sign_rs256`] の成功だけ。
pub(crate) struct Rs256Signature(Vec<u8>);

impl Rs256Signature {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

// SECR-23: 署名の値を出さない固定の文字列。
impl fmt::Debug for Rs256Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rs256Signature(..)")
    }
}

/// big-endian の値のビット長。
fn bit_len(value: &[u8]) -> usize {
    match value.first() {
        Some(first) => (value.len() - 1) * 8 + (8 - first.leading_zeros() as usize),
        None => 0,
    }
}

/// 空でなく、先頭が 0 でなく（最小の符号化）、奇数。
fn is_minimal_odd(value: &[u8]) -> bool {
    value.first().is_some_and(|b| *b != 0) && value.last().is_some_and(|b| b & 1 == 1)
}

/// バイト長ではなくビット長で数える（3065〜3071 bit の鍵も 384 バイトになるため）。
fn modulus_is_acceptable(modulus: &[u8]) -> bool {
    is_minimal_odd(modulus) && bit_len(modulus) == RS256_MODULUS_BITS
}

/// RS256 の公開鍵の、受け入れられない部分。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rs256PublicKeyDefect {
    Modulus,
    Exponent,
}

/// 作る側と検証側が共有する受け入れの条件。両方が悪いときは modulus を返す。
///
/// 素数性と因数は見ない（鍵を作る口の実装の責務）。
pub(crate) fn rs256_public_key_defect(
    modulus: &[u8],
    exponent: &[u8],
) -> Option<Rs256PublicKeyDefect> {
    if !modulus_is_acceptable(modulus) {
        return Some(Rs256PublicKeyDefect::Modulus);
    }
    if !(is_minimal_odd(exponent) && RS256_EXPONENT_BITS.contains(&bit_len(exponent))) {
        return Some(Rs256PublicKeyDefect::Exponent);
    }
    None
}

/// 口の modulus を検め、条件を満たすときだけ [`Rs256SigningKey`] にする（SIGN-3）。
///
/// 取得の失敗と、3072 bit の奇数でない値は拒否する。口は `e` を返さないので、`e` は見ない。
pub(crate) fn accept_rs256_key(
    port: &dyn Rs256SignPort,
) -> Result<Rs256SigningKey<'_>, Rs256KeyRejected> {
    let modulus = port.public_modulus().map_err(|_| Rs256KeyRejected)?;
    if !modulus_is_acceptable(&modulus) {
        return Err(Rs256KeyRejected);
    }
    Ok(Rs256SigningKey { port, modulus })
}

/// 受理済みの鍵で署名する。口が失敗、または出力の長さが modulus と違うとき [`Rs256SignError::Unavailable`]。
///
/// 長さの検査は形の確認で、検証の代わりではない（RFC 8017 の 8.2.1）。
pub(crate) fn sign_rs256(
    key: &Rs256SigningKey<'_>,
    signing_input: &[u8],
) -> Result<Rs256Signature, Rs256SignError> {
    let sig = key
        .port
        .sign_rs256(signing_input)
        .map_err(|_| Rs256SignError::Unavailable)?;
    if sig.len() != key.modulus.len() {
        return Err(Rs256SignError::Unavailable);
    }
    Ok(Rs256Signature(sig))
}

#[cfg(test)]
mod tests;
