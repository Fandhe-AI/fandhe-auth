//! D4: JOSE ヘッダの `typ` が `dpop+jwt` と完全一致するか（AGCR-14）。
//!
//! 入力は D2 を通った [`CompactProof`] だけ。署名は未検証。D2・D3 と同じ `json_shape` の走査で読み、
//! 受理の範囲をずらさない。JSON のエスケープは解いてから比べる（採否は人の確認待ち。TASK-431・AGCR-29）。
//! 拒否は全て [`DpopError::Typ`]。

use super::DpopError;
use super::compact::CompactProof;
use super::json_shape::{decode_string, top_level_members};

// AGCR-14: 比べる前に大文字小文字・空白を正規化しない。
const DPOP_TYP: &str = "dpop+jwt";

/// D4: 最上位の `typ` が JSON の文字列で、`dpop+jwt` とバイト列で完全一致するときだけ通す（AGCR-14）。
///
/// 欠落・文字列でない値・別の値・大文字小文字違いは [`DpopError::Typ`]。入れ子の `typ` は見ない。
pub(crate) fn check_typ(proof: &CompactProof<'_>) -> Result<(), DpopError> {
    let bad = DpopError::Typ;
    let members = top_level_members(proof.header_json()).ok_or(bad)?;
    let raw = members.iter().find(|m| m.key == "typ").map(|m| m.raw);
    let typ = decode_string(raw.ok_or(bad)?).ok_or(bad)?;
    if typ == DPOP_TYP { Ok(()) } else { Err(bad) }
}
