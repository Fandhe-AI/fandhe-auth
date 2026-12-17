//! API Key の平文の 7 形の走査の部品（TASK-766 9/10。試験専用）。
//! 根拠: AMTH-16・AMTH-17・AUDB-77・SECR-11・SECR-23・AUDB-6・DPOL-47。
//!
//! 7 形は PoC の走査（AGCR-46・DGRT-6）にそろえる。値の 4 形（生・base64・base64url・16 進）と、
//! 乱数部を復号したバイトの 3 形（16 進・base64・base64url）。復号の起点を乱数部とするのは Claude の読み。
//! 限界: 大文字の 16 進・10 進・圧縮・値の一部・長さ・ハッシュは拾わず、メモリは走査しない。
//! 監査の面とハッシュは `audit_secrecy_tests` が見る。
//! 合格は AMTH-16・AMTH-17 を確定にしない（ACPT-7・CG-2）。

use std::fmt;

use fandhe_auth_secret::SecretString;

use super::{RANDOM_BYTES, RANDOM_CHARS};
use crate::dpop::base64url;

/// 針の最小のバイト数。短い針は偶然の一致を招くので、満たさなければ走査を成立させない。
pub(super) const MIN_NEEDLE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Form {
    Raw,
    Base64,
    Base64Url,
    Hex,
    BytesHex,
    BytesBase64,
    BytesBase64Url,
}

pub(super) const ALL: [Form; 7] = [
    Form::Raw,
    Form::Base64,
    Form::Base64Url,
    Form::Hex,
    Form::BytesHex,
    Form::BytesBase64,
    Form::BytesBase64Url,
];

/// 走査を成立させられない（針が作れない）。針・値を持たない（fail-closed。AUDB-6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ScanBlind;

/// 針。`Debug` は形だけを出す（SECR-23）。
pub(super) struct Needle {
    pub(super) form: Form,
    pub(super) text: SecretString,
}

impl fmt::Debug for Needle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Needle({:?})", self.form)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Surface {
    StoreDump,
    Debug,
    Display,
    ListFields,
    Synthetic,
}

/// 検知。値・本文・位置を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Finding {
    pub(super) surface: Surface,
    pub(super) form: Form,
}

pub(super) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 標準の base64（パディングなし）。符号器は書かず、base64url の出力の 2 文字を置き換える。
/// パディング付きの出力はこの針を前方に含むので、パディングなしの針で両方を拾う。
pub(super) fn std_b64(data: &[u8]) -> String {
    base64url::encode(data).replace('-', "+").replace('_', "/")
}

/// 乱数部を復号した生のバイト。取れなければ `Err`。
pub(super) fn random_bytes(plain: &SecretString) -> Result<Vec<u8>, ScanBlind> {
    // 接頭辞は `_` を含まないが、乱数部の base64url は `_` を含みうるので、最初の `_` の後ろの固定長を取る。
    let (_, rest) = plain.expose().split_once('_').ok_or(ScanBlind)?;
    let random = rest.get(..RANDOM_CHARS).ok_or(ScanBlind)?;
    let bytes = base64url::decode(random.as_bytes()).ok_or(ScanBlind)?;
    if bytes.len() < RANDOM_BYTES {
        return Err(ScanBlind);
    }
    Ok(bytes)
}

/// 平文から 7 形の針を作る。作れない形があれば黙って減らさず `Err`。
pub(super) fn needles(plain: &SecretString) -> Result<Vec<Needle>, ScanBlind> {
    let whole = plain.expose().as_bytes();
    let bytes = random_bytes(plain)?;
    let out: Vec<Needle> = ALL
        .iter()
        .map(|&form| {
            let text = match form {
                Form::Raw => plain.expose().to_owned(),
                Form::Base64 => std_b64(whole),
                Form::Base64Url => base64url::encode(whole),
                Form::Hex => hex(whole),
                Form::BytesHex => hex(&bytes),
                Form::BytesBase64 => std_b64(&bytes),
                Form::BytesBase64Url => base64url::encode(&bytes),
            };
            Needle {
                form,
                text: SecretString::new(text),
            }
        })
        .collect();
    let complete = out.len() == ALL.len()
        && out
            .iter()
            .zip(ALL)
            .all(|(n, f)| n.form == f && n.text.expose().len() >= MIN_NEEDLE);
    if complete { Ok(out) } else { Err(ScanBlind) }
}

pub(super) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// 面の全ての断片に対して全ての針を探す。
pub(super) fn scan(surface: Surface, hay: &[Vec<u8>], needles: &[Needle]) -> Vec<Finding> {
    needles
        .iter()
        .filter(|n| hay.iter().any(|h| contains(h, n.text.expose().as_bytes())))
        .map(|n| Finding {
            surface,
            form: n.form,
        })
        .collect()
}
