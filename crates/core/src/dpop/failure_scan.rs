//! 記録した失敗応答の面を、発行した秘密値の 4 形式で走査する試験専用の部品（TASK-430 3/4・AGCR-27）。
//!
//! 形: 値・base64（あり・なし）・base64url・16 進（小・大）。加えて、base64url で正準に復号できる値は
//! 復号したバイトの形も探し、proof の中に入った値を拾うため先頭を 1・2 バイトずらした部分の符号化も探す。
//! 限界: 試験専用の応答の模型だけが対象で、圧縮・別の符号化・値の一部・長さ・ハッシュは拾わない。
//! 出力（`Finding`・`Needle` の `Debug`・失敗の文言）に値・針・面の本文を出さない（SECR-11）。
//! 暗号ではなく符号化と部分文字列の照合である。合格は AGCR-27 を満たした証拠ではない（ACPT-7）。

use std::fmt;

use fandhe_auth_secret::SecretString;

use super::base64url;
use super::failure_record::{FailureLog, IssuedKind, IssuedSecrets};

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 針がこれより短いと偶然の一致が出うるので、作れないときは試験を失敗にする。
pub(super) const MIN_NEEDLE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    Raw,
    B64Pad,
    B64NoPad,
    B64Url,
    HexLower,
    HexUpper,
}

impl Form {
    pub(super) const VALUE_FORMS: [Form; 6] = [
        Form::Raw,
        Form::B64Pad,
        Form::B64NoPad,
        Form::B64Url,
        Form::HexLower,
        Form::HexUpper,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Basis {
    ValueBytes,
    DecodedBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Surface {
    Response,
    Internal,
}

pub(super) struct Needle {
    pub(super) kind: IssuedKind,
    pub(super) form: Form,
    pub(super) basis: Basis,
    pub(super) shift: u8,
    /// 前後のバイトの影響を受けない部分だけの針。
    pub(super) partial: bool,
    text: SecretString,
}

impl Needle {
    pub(super) fn text(&self) -> &str {
        self.text.expose()
    }
}

impl fmt::Debug for Needle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Needle")
            .field("kind", &self.kind)
            .field("form", &self.form)
            .field("basis", &self.basis)
            .field("shift", &self.shift)
            .field("partial", &self.partial)
            .finish()
    }
}

/// 一致の記録。値も面の本文も持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Finding {
    pub(super) surface: usize,
    pub(super) class: Surface,
    pub(super) kind: IssuedKind,
    pub(super) form: Form,
    pub(super) basis: Basis,
    pub(super) shift: u8,
    pub(super) partial: bool,
    pub(super) count: usize,
}

pub(super) fn hex(data: &[u8], upper: bool) -> String {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    data.iter()
        .flat_map(|b| [digits[usize::from(b >> 4)], digits[usize::from(b & 15)]])
        .map(char::from)
        .collect()
}

pub(super) fn b64(alphabet: &[u8; 64], data: &[u8], pad: bool) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for k in 0..=chunk.len() {
            out.push(char::from(
                alphabet[usize::try_from((n >> (18 - 6 * k)) & 63).unwrap_or(0)],
            ));
        }
        if pad {
            out.extend(std::iter::repeat_n('=', 3 - chunk.len()));
        }
    }
    out
}

pub(super) fn std_b64(data: &[u8], pad: bool) -> String {
    b64(STD, data, pad)
}

/// 値のバイトの前に `s` バイトが付いた符号化のうち、前後のバイトの影響を受けない文字だけ。
pub(super) fn shifted(alphabet: &[u8; 64], data: &[u8], s: usize) -> String {
    let mut padded = vec![0u8; s];
    padded.extend_from_slice(data);
    let full = b64(alphabet, &padded, false);
    let (start, end) = ((8 * s).div_ceil(6), 8 * (s + data.len()) / 6);
    full[start..end].to_string()
}

fn push(v: &mut Vec<Needle>, kind: IssuedKind, form: Form, basis: Basis, shift: u8, text: String) {
    push_p(v, (kind, form, basis, shift, false), text);
}

fn push_p(v: &mut Vec<Needle>, key: (IssuedKind, Form, Basis, u8, bool), text: String) {
    let (kind, form, basis, shift, partial) = key;
    assert!(text.len() >= MIN_NEEDLE, "scan: needle too short");
    v.push(Needle {
        kind,
        form,
        basis,
        shift,
        partial,
        text: SecretString::new(text),
    });
}

/// 登録簿の全ての値から針を作る。空の登録簿・空の値・短すぎる針は panic。
pub(super) fn needles(reg: &IssuedSecrets) -> Vec<Needle> {
    assert!(!reg.is_empty(), "scan: empty registry or empty value");
    let mut v = vec![];
    for (kind, secret) in reg {
        let value = secret.expose();
        assert!(!value.is_empty(), "scan: empty registry or empty value");
        let k = *kind;
        let vb = value.as_bytes();
        let vbasis = Basis::ValueBytes;
        push(&mut v, k, Form::Raw, vbasis, 0, value.to_string());
        push(&mut v, k, Form::B64Pad, vbasis, 0, b64(STD, vb, true));
        push(&mut v, k, Form::B64NoPad, vbasis, 0, b64(STD, vb, false));
        push(&mut v, k, Form::B64Url, vbasis, 0, b64(URL, vb, false));
        push(&mut v, k, Form::HexLower, vbasis, 0, hex(vb, false));
        push(&mut v, k, Form::HexUpper, vbasis, 0, hex(vb, true));
        if let Some(raw) = base64url::decode(vb) {
            let d = Basis::DecodedBytes;
            push(&mut v, k, Form::B64Pad, d, 0, b64(STD, &raw, true));
            push(&mut v, k, Form::B64NoPad, d, 0, b64(STD, &raw, false));
            push(&mut v, k, Form::HexLower, d, 0, hex(&raw, false));
            push(&mut v, k, Form::HexUpper, d, 0, hex(&raw, true));
        }
        for s in 0..=2u8 {
            let n = usize::from(s);
            let u = (k, Form::B64Url, vbasis, s, true);
            push_p(&mut v, u, shifted(URL, vb, n));
            let p = (k, Form::B64NoPad, vbasis, s, true);
            push_p(&mut v, p, shifted(STD, vb, n));
        }
    }
    v
}

/// 応答の面と内部の面に分類して並べる（`RecordedFailure::surfaces` と同じ集合）。
pub(super) fn record_surfaces(log: &FailureLog) -> Vec<(Surface, String)> {
    let mut v = vec![];
    for r in &log.records {
        v.extend(
            r.response_texts()
                .into_iter()
                .map(|t| (Surface::Response, t)),
        );
        v.extend(r.internal.iter().cloned().map(|t| (Surface::Internal, t)));
    }
    v
}

fn count(hay: &str, needle: &str) -> usize {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    h.windows(n.len()).filter(|w| *w == n).count()
}

/// 面ごと・針ごとの一致を返す。面が 0 件なら panic。
pub(super) fn scan(surfaces: &[(Surface, String)], reg: &IssuedSecrets) -> Vec<Finding> {
    assert!(!surfaces.is_empty(), "scan: no surfaces");
    let ns = needles(reg);
    let mut out = vec![];
    for (i, (class, text)) in surfaces.iter().enumerate() {
        for n in &ns {
            let c = count(text, n.text());
            if c > 0 {
                out.push(Finding {
                    surface: i,
                    class: *class,
                    kind: n.kind,
                    form: n.form,
                    basis: n.basis,
                    shift: n.shift,
                    partial: n.partial,
                    count: c,
                });
            }
        }
    }
    out
}

/// 一致が 0 件であること。失敗の文言は件数と `Finding` の `Debug` だけ。
pub(super) fn assert_clean(label: &str, surfaces: &[(Surface, String)], reg: &IssuedSecrets) {
    let f = scan(surfaces, reg);
    assert!(f.is_empty(), "{label}: {} finding(s): {f:?}", f.len());
}
