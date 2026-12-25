//! 秘密値の走査の部品（TASK-741 5/6。試験専用）。
//!
//! 根拠: `PLG-38`・`SECR-11`・`SECR-23`・`AAUD-30`・`AAUD-31`。
//! 登録簿の値を、生・base64・base64url・16 進・10 進のバイト列（`Vec<u8>` の派生 `Debug`）と
//! JWT の形で出力から探す。`Finding` は面の番号・種類・形・件数だけを持ち、値も出力本文も持たない。
//! 先頭の数文字・長さ・ハッシュのような形で拾えない漏れは `assert_value_independent` が補う。
//! 走査の合格を `PLG-32`・`PLG-38` を満たしたことと読まない（CG-2・ACPT-7）。

use fandhe_auth_secret::SecretString;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};

pub(super) const B64: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub(super) const B64URL: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 実行ごとに違う `n` バイト。`RandomState` の種は実行ごとに変わる。
pub(super) fn random_bytes(n: usize) -> Vec<u8> {
    let state = RandomState::new();
    let mut out = Vec::with_capacity(n + 8);
    let mut i = 0u64;
    while out.len() < n {
        let mut h = state.build_hasher();
        h.write_u64(i);
        out.extend_from_slice(&h.finish().to_be_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

pub(super) fn hex(v: &[u8], upper: bool) -> String {
    v.iter()
        .map(|b| {
            if upper {
                format!("{b:02X}")
            } else {
                format!("{b:02x}")
            }
        })
        .collect()
}

pub(super) fn base64_with(v: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for c in v.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i < c.len() + 1 {
                out.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

/// 秘密値の種類。登録簿を位置でなく種類で引く。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    ClientSecret,
    Code,
    Nonce,
    Verifier,
    Refresh,
    AccessToken,
    IdToken,
    Binding,
    Probe,
    State,
}

/// 照合の形。`JwtLike` は値に依らない形の照合。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    Raw,
    B64Pad,
    B64NoPad,
    B64Url,
    HexLower,
    HexUpper,
    Decimal,
    JwtLike,
}

/// 値ごとに照合する形（`JwtLike` を除く）。
pub(super) const VALUE_FORMS: [Form; 7] = [
    Form::Raw,
    Form::B64Pad,
    Form::B64NoPad,
    Form::B64Url,
    Form::HexLower,
    Form::HexUpper,
    Form::Decimal,
];

pub(crate) type Registry = Vec<(Kind, SecretString)>;

/// 検出 1 件。値も出力本文も持たない。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) surface: usize,
    pub(crate) kind: Option<Kind>,
    pub(crate) form: Form,
    pub(crate) count: usize,
}

/// `v` を `form` で表した文字列。
pub(super) fn render_form(form: Form, v: &[u8]) -> String {
    match form {
        Form::Raw => String::from_utf8_lossy(v).into_owned(),
        Form::B64Pad => base64_with(v, B64, true),
        Form::B64NoPad => base64_with(v, B64, false),
        Form::B64Url => base64_with(v, B64URL, false),
        Form::HexLower => hex(v, false),
        Form::HexUpper => hex(v, true),
        Form::Decimal => v.iter().map(u8::to_string).collect::<Vec<_>>().join(","),
        Form::JwtLike => String::new(),
    }
}

fn count_sub(h: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    h.windows(needle.len()).filter(|w| *w == needle).count()
}

/// `eyJ….eyJ….` の形（JWT の header と payload の始まり）の件数。
fn count_jwt_like(h: &[u8]) -> usize {
    let seg = |from: usize| {
        let mut i = from;
        while i < h.len() && (h[i].is_ascii_alphanumeric() || matches!(h[i], b'-' | b'_')) {
            i += 1;
        }
        i
    };
    (0..h.len())
        .filter(|&p| h[p..].starts_with(b"eyJ"))
        .filter(|&p| {
            let e1 = seg(p + 3);
            h[e1..].starts_with(b".eyJ") && h.get(seg(e1 + 4)) == Some(&b'.')
        })
        .count()
}

/// 実行時に組み立てた JWT の形の文字列（署名部は乱数。`extra` は署名部の追加バイト数）。
pub(super) fn jwt_like(extra: usize) -> String {
    let head = base64_with(br#"{"alg":"ES256","typ":"JWT"}"#, B64URL, false);
    let body = base64_with(
        format!(r#"{{"sub":"{}"}}"#, hex(&random_bytes(8), false)).as_bytes(),
        B64URL,
        false,
    );
    format!(
        "{head}.{body}.{}",
        base64_with(&random_bytes(16 + extra), B64URL, false)
    )
}

/// 秘密値の登録簿。値は実行時に作る。`extra` は長さを変えるための追加バイト数。
pub(super) fn registry_sized(extra: usize) -> Registry {
    let enc = |n: usize| SecretString::new(base64_with(&random_bytes(n + extra), B64URL, false));
    let hx = |n: usize| SecretString::new(hex(&random_bytes(n + extra), false));
    vec![
        (Kind::ClientSecret, enc(32)),
        (Kind::Code, enc(24)),
        (Kind::Nonce, enc(16)),
        (Kind::Verifier, enc(32)),
        (Kind::Refresh, hx(24)),
        (Kind::AccessToken, SecretString::new(jwt_like(extra))),
        (Kind::IdToken, SecretString::new(jwt_like(extra))),
        (Kind::Binding, hx(24)),
        (Kind::Probe, hx(8)),
        (Kind::State, hx(16)),
    ]
}

pub(crate) fn registry() -> Registry {
    registry_sized(0)
}

pub(crate) fn get(reg: &Registry, kind: Kind) -> &SecretString {
    &reg.iter()
        .find(|(k, _)| *k == kind)
        .expect("kind in registry")
        .1
}

/// 登録簿の全ての値を全ての形で、全ての面から探す。空の登録簿・空の値・出力 0 件は失敗にする。
pub(crate) fn scan(outputs: &[String], reg: &Registry) -> Vec<Finding> {
    assert!(
        !reg.is_empty() && reg.iter().all(|(_, s)| !s.expose().is_empty()),
        "scan: empty registry or empty value"
    );
    assert!(!outputs.is_empty(), "scan: no output surface");
    let mut out = Vec::new();
    for (i, o) in outputs.iter().enumerate() {
        let h = o.as_bytes();
        let squeezed: Vec<u8> = h
            .iter()
            .filter(|b| !b.is_ascii_whitespace())
            .copied()
            .collect();
        for (kind, s) in reg {
            for form in VALUE_FORMS {
                let needle = render_form(form, s.expose().as_bytes()).into_bytes();
                // 10 進の並びは `{:#?}` の改行・空白を除いて照合する。
                let hay = if form == Form::Decimal { &squeezed } else { h };
                let count = count_sub(hay, &needle);
                if count > 0 {
                    out.push(Finding {
                        surface: i,
                        kind: Some(*kind),
                        form,
                        count,
                    });
                }
            }
        }
        let count = count_jwt_like(h);
        if count > 0 {
            out.push(Finding {
                surface: i,
                kind: None,
                form: Form::JwtLike,
                count,
            });
        }
    }
    out
}

/// 検出 0 件を確かめる。失敗の文言には面の番号・種類・形・件数だけを出す。
pub(crate) fn assert_clean(label: &str, outputs: &[String], reg: &Registry) {
    let findings = scan(outputs, reg);
    assert!(
        findings.is_empty(),
        "{label}: {} finding(s): {findings:?}",
        findings.len()
    );
}

pub(crate) fn dumps<T: std::fmt::Debug>(v: &T) -> [String; 2] {
    [format!("{v:?}"), format!("{v:#?}")]
}

/// 誤りの `Display`・`Debug`・`{:#?}` と `source()` の連なり。
pub(crate) fn error_surface<E: std::error::Error>(e: &E) -> Vec<String> {
    let mut out = vec![e.to_string(), format!("{e:?}"), format!("{e:#?}")];
    let mut src = e.source();
    while let Some(s) = src {
        out.push(s.to_string());
        out.push(format!("{s:?}"));
        src = s.source();
    }
    out
}

/// 値と長さが違う 2 つの登録簿で同じ面を出し、出力が一致するか。
pub(crate) fn value_independent(render: impl Fn(&Registry) -> Vec<String>) -> bool {
    let a = render(&registry_sized(0));
    let b = render(&registry_sized(7));
    assert!(!a.is_empty(), "value_independent: no output surface");
    a == b
}

/// 出力が登録簿の値・長さに依らないことを確かめる。失敗の文言に出力本文を出さない。
pub(crate) fn assert_value_independent(label: &str, render: impl Fn(&Registry) -> Vec<String>) {
    assert!(
        value_independent(render),
        "{label}: output depends on a registered value or its length"
    );
}
