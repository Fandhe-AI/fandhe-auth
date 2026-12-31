//! RS256（RSASSA-PKCS1-v1_5 + SHA-256）の署名を口で受け、3072 bit 未満の RSA 鍵を登録で拒否する
//! （SIGN-2・SIGN-3・SIGN-8・`D-2026-12-08-5`・`D-2026-12-08-6`）。
//!
//! 暗号は自作せず（DPOL-4・DPOL-47・LIB-21）、署名は口 [`Rs256SignPort`] で受ける。ここは modulus のビット長を数えるだけ。
//! 下限は 3072 bit で固定し、緩める口も長くする口も置かない。既定の実装・feature は作らない（HOST-23）。
//! 拒否した鍵からは [`Rs256SigningKey`] が作られず、署名も JWKS の `n` もこの型からしか取れない。
//! 範囲外: 本番の口の実装と置き場（DPOL-1・`LIB-15`・`D-2026-12-17-5` の (5)(c) が未決）、JWKS、`NewSigningKey` との結び付け（`jws_issue` の `IssueKey::rs256`）、
//! 3072 bit を超える鍵の上限（未決）、公開指数の検査。
//! TODO(#436): 本番の口の実装（TASK-347 の親）。modulus のビット長の上限と公開指数 `e` の検査（口から `e` を受けて検める方針は未決）も
//! TASK-347 の親（#436）で追う。
//! この型があっても SIGN-2・SIGN-3 を満たしたことにはならない（ACPT-7）。置き場と名前は提案で、人の確認待ち。

use core::fmt;

/// 受け入れる RSA modulus のビット長の下限（SIGN-3）。
pub(crate) const RS256_MIN_MODULUS_BITS: usize = 3072;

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

/// 3072 bit 以上と確かめた鍵。欄は非公開で、作れるのは [`accept_rs256_key`] の成功だけ。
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

/// modulus のビット長。空と先頭 0 は呼び出し側が先に弾く。
pub(crate) fn bit_len(modulus: &[u8]) -> usize {
    match modulus.first() {
        Some(first) => (modulus.len() - 1) * 8 + (8 - first.leading_zeros() as usize),
        None => 0,
    }
}

/// 受け入れる modulus の条件（SIGN-3）: 空でなく、先頭が 0 でなく（最小の符号化）、3072 bit 以上。
///
/// バイト長ではなくビット長で数える（3065〜3071 bit の鍵も 384 バイトになるため）。
pub(crate) fn modulus_is_acceptable(modulus: &[u8]) -> bool {
    modulus.first().is_some_and(|b| *b != 0) && bit_len(modulus) >= RS256_MIN_MODULUS_BITS
}

/// 口の modulus を検め、3072 bit 以上のときだけ [`Rs256SigningKey`] にする（SIGN-3）。
///
/// 取得の失敗と、[`modulus_is_acceptable`] を満たさない値は拒否する。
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
