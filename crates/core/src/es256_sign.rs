//! ES256 の署名を口で受け、64 バイト（`r‖s`）だけを返す（SIGN-1・SIGN-8・`D-2026-10-15-27`）。
//!
//! 呼び出し元は後続の発行（TASK-347 の 4/8 以降）。暗号は自作せず（DPOL-4・DPOL-47・LIB-21）、署名は口 [`Es256SignPort`] で受ける。
//! 署名を省く道・既定の実装・feature は作らない（DPOL-30〜DPOL-32・HOST-23）。
//! 範囲外: 本番の口の実装と置き場。置き場は DPOL-1 と `LIB-15` の判定が未決で、版の確かめ手順の置き場も未決（`D-2026-12-17-5` の (5)(c)）。
//! TODO(#436): 本番の口の実装（TASK-347 の親）。
//! この型があっても SIGN-1 を満たしたことにはならない（ACPT-7）。置き場と名前は提案で、人の確認待ち。

use core::fmt;

/// ES256 の署名の長さ（`r‖s`）。
pub(crate) const ES256_SIGNATURE_LEN: usize = 64;
/// `r`・`s` それぞれの長さ（32 バイトの big-endian）。
pub(crate) const ES256_SCALAR_LEN: usize = 32;

/// 口が署名できなかった。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Es256SignPortFailed;

impl fmt::Debug for Es256SignPortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Es256SignPortFailed")
    }
}

/// ES256（P-256・SHA-256・`r‖s` 64 バイト）の署名だけを受ける口。既定の実装は置かない（HOST-23）。
///
/// 実装の契約（型では縛れない）:
/// - 鍵は P-256 だけ。鍵の材料は実装が持ち、core には渡さない（SECR-5・SECR-16）。
/// - `signing_input` は SHA-256 を掛ける前の値で、内部で 1 回だけ掛ける。
/// - 出力は `r`・`s` を各 32 バイトの big-endian（左を 0 で詰める）で連結した形。DER は返さない。
/// - nonce は乱数で作ってよい（RFC 6979 でなくてよい。`D-2026-11-21-3`）。運用の条件は `D-2026-12-17-5` の (3)(c)(ii)。
pub(crate) trait Es256SignPort {
    /// 署名できたときだけ `Ok`。それ以外は理由によらず [`Es256SignPortFailed`]。
    fn sign_es256(
        &self,
        signing_input: &[u8],
    ) -> Result<[u8; ES256_SIGNATURE_LEN], Es256SignPortFailed>;
}

/// 署名の誤り。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Es256SignError {
    /// 署名を得られなかった、または口の出力が形として壊れていた。
    Unavailable,
}

impl fmt::Debug for Es256SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Es256SignError")
    }
}

/// 64 バイトの署名。欄は非公開で、作れるのは [`sign_es256`] の成功だけ。
pub(crate) struct Es256Signature([u8; ES256_SIGNATURE_LEN]);

impl Es256Signature {
    /// `r‖s` の 64 バイト。
    pub(crate) fn as_bytes(&self) -> &[u8; ES256_SIGNATURE_LEN] {
        &self.0
    }

    /// `r`（先頭 32 バイト）。
    pub(crate) fn r(&self) -> &[u8] {
        &self.0[..ES256_SCALAR_LEN]
    }

    /// `s`（後ろ 32 バイト）。
    pub(crate) fn s(&self) -> &[u8] {
        &self.0[ES256_SCALAR_LEN..]
    }
}

// SECR-23: 署名の値を出さない固定の文字列。
impl fmt::Debug for Es256Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Es256Signature(..)")
    }
}

/// 口を呼び、出力の形を検めて [`Es256Signature`] にする。
///
/// - 口が失敗したとき: [`Es256SignError::Unavailable`]。
/// - 口が成功しても `r` か `s` が全て 0 のとき: [`Es256SignError::Unavailable`]。
///
/// 位数との比較はしない（検証は口の実装と検証側の仕事）。
pub(crate) fn sign_es256(
    port: &dyn Es256SignPort,
    signing_input: &[u8],
) -> Result<Es256Signature, Es256SignError> {
    let raw = port
        .sign_es256(signing_input)
        .map_err(|_| Es256SignError::Unavailable)?;
    let sig = Es256Signature(raw);
    if sig.r().iter().all(|b| *b == 0) || sig.s().iter().all(|b| *b == 0) {
        return Err(Es256SignError::Unavailable);
    }
    Ok(sig)
}

#[cfg(test)]
mod tests;
