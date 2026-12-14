//! D6: `jwk` は EC・P-256 の公開鍵だけ（AGCR-16 の鍵の形の部分）。
//!
//! 入力は D2 を通った [`CompactProof`] だけ。署名は未検証で、曲線上の点かは見ない（D7・AGCR-17）。
//! 外から鍵を取る参照ヘッダ（`jku`・`x5u`・`x5c`）は最上位にあれば拒否する（SIGN-16）。
//! 拒否は全て [`DpopError::Jwk`]。thumbprint は `thumbprint`。
//! `jwk` の中の重複メンバーと参照メンバーも拒否する（安全側の追加。採否は人の確認待ち。TASK-431・AGCR-29）。

use core::fmt;

use super::DpopError;
use super::base64url;
use super::compact::CompactProof;
use super::json_shape::{decode_string, top_level_members};

// AGCR-16: 許す鍵の種類は固定。設定・引数・feature で広げない（DPOL-30〜DPOL-32）。
pub(super) const KEY_TYPE: &str = "EC";
pub(super) const KEY_CURVE: &str = "P-256";
/// 座標 `x`・`y` の固定長（バイト）。
pub(crate) const EC_COORD_LEN: usize = 32;
/// 外から鍵を取る・鍵を別の形で運ぶヘッダのメンバー名。あれば拒否する（SIGN-16）。
const KEY_REF_MEMBERS: [&str; 3] = ["jku", "x5u", "x5c"];
/// 秘密成分のメンバー名。値の型・中身によらず、あれば拒否する。
const SECRET_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// D6 の形の検査を通った公開鍵の座標。曲線上の点かは見ていない（検証済みの鍵ではない）。
pub(crate) struct ProofKey {
    x: [u8; EC_COORD_LEN],
    y: [u8; EC_COORD_LEN],
}

impl ProofKey {
    pub(crate) fn x(&self) -> &[u8; EC_COORD_LEN] {
        &self.x
    }

    pub(crate) fn y(&self) -> &[u8; EC_COORD_LEN] {
        &self.y
    }
}

// AGCR-27: 座標の値を出さない固定の文字列。
impl fmt::Debug for ProofKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProofKey(..)")
    }
}

fn coordinate(raw: &str) -> Option<[u8; EC_COORD_LEN]> {
    let text = decode_string(raw)?;
    let bytes = base64url::decode(text.as_bytes())?;
    <[u8; EC_COORD_LEN]>::try_from(bytes).ok()
}

/// D6: 最上位の `jwk` が EC・P-256 の公開鍵の形のときだけ座標を返す（AGCR-16）。
///
/// 欠落・object でない値・秘密成分・`kty`/`crv` の不一致・`x`/`y` の欠落や 32 バイト以外・
/// 符号化の誤りは [`DpopError::Jwk`]。
pub(crate) fn check_jwk(proof: &CompactProof<'_>) -> Result<ProofKey, DpopError> {
    let top = top_level_members(proof.header_json()).ok_or(DpopError::Jwk)?;
    if top
        .iter()
        .any(|m| KEY_REF_MEMBERS.contains(&m.key.as_str()))
    {
        return Err(DpopError::Jwk);
    }
    let raw = top
        .iter()
        .find(|m| m.key == "jwk")
        .map(|m| m.raw)
        .ok_or(DpopError::Jwk)?;
    let members = top_level_members(raw).ok_or(DpopError::Jwk)?;
    if members
        .iter()
        .any(|m| KEY_REF_MEMBERS.contains(&m.key.as_str()))
    {
        return Err(DpopError::Jwk);
    }
    if members
        .iter()
        .any(|m| SECRET_MEMBERS.contains(&m.key.as_str()))
    {
        return Err(DpopError::Jwk);
    }
    let string_of = |name: &str| {
        members
            .iter()
            .find(|m| m.key == name)
            .and_then(|m| decode_string(m.raw))
    };
    if string_of("kty").as_deref() != Some(KEY_TYPE)
        || string_of("crv").as_deref() != Some(KEY_CURVE)
    {
        return Err(DpopError::Jwk);
    }
    let coord = |name: &str| {
        members
            .iter()
            .find(|m| m.key == name)
            .and_then(|m| coordinate(m.raw))
            .ok_or(DpopError::Jwk)
    };
    Ok(ProofKey {
        x: coord("x")?,
        y: coord("y")?,
    })
}
