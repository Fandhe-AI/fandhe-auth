//! D4・D5: JOSE ヘッダの `typ` の完全一致（AGCR-14）と、`alg` が ES256 だけであること（AGCR-15）。
//!
//! 入力は D2 を通った [`CompactProof`] だけ。署名は未検証。D2・D3 と同じ `json_shape` の走査で読み、
//! 受理の範囲をずらさない。JSON のエスケープは解いてから比べる（採否は人の確認待ち。TASK-431・AGCR-29）。
//! 拒否は D4 が [`DpopError::Typ`]、D5 が [`DpopError::Alg`]。

use super::DpopError;
use super::compact::CompactProof;
use super::json_shape::{decode_string, top_level_members};

// AGCR-14: 比べる前に大文字小文字・空白を正規化しない。
const DPOP_TYP: &str = "dpop+jwt";

/// 最上位のメンバー `name` が JSON の文字列なら、エスケープを解いた値を返す。入れ子は見ない。
fn header_string(proof: &CompactProof<'_>, name: &str) -> Option<String> {
    let members = top_level_members(proof.header_json())?;
    let raw = members.iter().find(|m| m.key == name).map(|m| m.raw)?;
    decode_string(raw)
}

/// D4: 最上位の `typ` が JSON の文字列で、`dpop+jwt` とバイト列で完全一致するときだけ通す（AGCR-14）。
///
/// 欠落・文字列でない値・別の値・大文字小文字違いは [`DpopError::Typ`]。入れ子の `typ` は見ない。
pub(crate) fn check_typ(proof: &CompactProof<'_>) -> Result<(), DpopError> {
    match header_string(proof, "typ") {
        Some(typ) if typ == DPOP_TYP => Ok(()),
        _ => Err(DpopError::Typ),
    }
}

// AGCR-15: 許す方式は固定の 1 つ。設定・引数・feature で広げない（DPOL-30〜DPOL-32）。
const PROOF_ALG: &str = "ES256";
/// ES256 の署名の固定長（`r‖s` の各 32 バイト。AGCR-15）。
pub(crate) const ES256_SIGNATURE_LEN: usize = 64;

/// D5: 最上位の `alg` が `ES256` と完全一致し、署名が 64 バイトのときだけ通す（AGCR-15）。
///
/// 欠落・文字列でない値・別の値・大文字小文字違い・長さの誤りは [`DpopError::Alg`]。
/// 返す署名は検証していない値である（検証は D7。AGCR-17）。
pub(crate) fn check_alg<'p>(
    proof: &'p CompactProof<'_>,
) -> Result<&'p [u8; ES256_SIGNATURE_LEN], DpopError> {
    match header_string(proof, "alg") {
        Some(alg) if alg == PROOF_ALG => {}
        _ => return Err(DpopError::Alg),
    }
    <&[u8; ES256_SIGNATURE_LEN]>::try_from(proof.signature()).map_err(|_| DpopError::Alg)
}
