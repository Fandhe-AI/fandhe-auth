//! 秘密値の走査の検出力と、型を差し替えた変異の検知の試験（TASK-741 5/6）。
//!
//! 根拠: `AAUD-30`・`AAUD-31`・`SECR-11`・`PLG-38`。漏れる型は試験 module の中だけに置く（`DPOL-30`〜`DPOL-32`）。
//! 同じ形の型を、秘密値の型では 0 件・生の型では該当の種類と形が出ることで確かめる。
//! 走査は `secrecy_scan::scan` の 1 つだけを使い、別の判定器を作らない。値は実行時に作る（`SECR-23`）。

use super::secrecy_scan::{
    B64, B64URL, Finding, Form, Kind, VALUE_FORMS, assert_clean, base64_with, dumps, error_surface,
    get, hex, jwt_like, registry, render_form, scan, value_independent,
};
/// 型だけ差し替える入れ物（試験専用）。欄は `Debug` の出力のためだけにある。
#[allow(dead_code)]
#[derive(Debug)]
struct Swapped<T> {
    label: &'static str,
    value: Option<T>,
}

fn has(findings: &[Finding], kind: Kind, form: Form) -> bool {
    findings
        .iter()
        .any(|f| f.kind == Some(kind) && f.form == form)
}

// AAUD-30: 符号化の誤りで「0 件」が空振りしないよう、既知の対で確かめる（RFC 4648 の 10 節と 16 進）。
#[test]
fn aaud_30_encoders_match_rfc4648_vectors() {
    let b64 = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];
    for (raw, enc) in b64 {
        assert_eq!(base64_with(raw.as_bytes(), B64, true), enc);
    }
    assert_eq!(base64_with(&[0xfb, 0xff, 0xbf], B64, true), "+/+/");
    assert_eq!(base64_with(&[0xfb, 0xff, 0xbf], B64URL, false), "-_-_");
    assert_eq!(hex(&[0x0a, 0xff], false), "0aff");
    assert_eq!(hex(&[0x0a, 0xff], true), "0AFF");
    assert_eq!(render_form(Form::Decimal, &[1, 20, 255]), "1,20,255");
}

// AAUD-31: 最小の陽性対照。全ての値・形・JWT の形を実際に数え、既知の出力では 0 件になる。
#[test]
fn aaud_31_scanner_detects_every_form_and_jwt_shape() {
    let reg = registry();
    for (kind, s) in &reg {
        for form in VALUE_FORMS {
            let hay = format!("x{}y", render_form(form, s.expose().as_bytes()));
            assert!(has(&scan(&[hay], &reg), *kind, form), "{kind:?} {form:?}");
        }
    }
    let hay = format!("a {} b", jwt_like(0));
    assert!(scan(&[hay], &reg).iter().any(|f| f.form == Form::JwtLike));
    assert_clean("clean", &[String::from("BeginError")], &reg);
}

// AAUD-31: 空の登録簿・空の出力は失敗にする（空振りの「0 件」を防ぐ）。
#[test]
#[should_panic(expected = "empty registry")]
fn aaud_31_empty_registry_fails() {
    let _ = scan(&[String::from("x")], &Vec::new());
}

#[test]
#[should_panic(expected = "no output surface")]
fn aaud_31_empty_outputs_fail() {
    let _ = scan(&[], &registry());
}

// AAUD-31: 秘密値の型を `String` に差し替えると、全ての種類が生の形で検知される。
#[test]
fn aaud_31_string_swap_is_detected() {
    let reg = registry();
    for (kind, s) in &reg {
        let safe = Swapped {
            label: "v",
            value: Some(s.clone()),
        };
        assert_clean("secret-typed", &dumps(&safe), &reg);
        let raw = Swapped {
            label: "v",
            value: Some(s.expose().to_owned()),
        };
        for (i, out) in dumps(&raw).iter().enumerate() {
            let f = scan(std::slice::from_ref(out), &reg);
            assert!(has(&f, *kind, Form::Raw), "{kind:?} surface {i}");
        }
    }
}

// AAUD-31: `Vec<u8>` の派生 `Debug`（10 進の並び）は `{:?}`・`{:#?}` の両方で検知される。
#[test]
fn aaud_31_bytes_swap_is_detected() {
    let reg = registry();
    for (kind, s) in &reg {
        let swapped = Swapped {
            label: "v",
            value: Some(s.expose().as_bytes().to_vec()),
        };
        for (i, out) in dumps(&swapped).iter().enumerate() {
            let f = scan(std::slice::from_ref(out), &reg);
            assert!(has(&f, *kind, Form::Decimal), "{kind:?} surface {i}");
        }
    }
}

// AAUD-31: 符号化した値（base64・base64url・16 進）も形ごとに検知される。
#[test]
fn aaud_31_encoded_swap_is_detected() {
    let reg = registry();
    for (kind, s) in &reg {
        for form in [
            Form::B64Pad,
            Form::B64NoPad,
            Form::B64Url,
            Form::HexLower,
            Form::HexUpper,
        ] {
            let swapped = Swapped {
                label: "v",
                value: Some(render_form(form, s.expose().as_bytes())),
            };
            let f = scan(&dumps(&swapped), &reg);
            assert!(has(&f, *kind, form), "{kind:?} {form:?}");
        }
    }
}

// PLG-38: 誤りの表示に外部の応答の本文が入る形は、`Display`・`Debug` の両方で検知される。
#[test]
fn plg_38_leaky_error_display_is_detected() {
    let reg = registry();
    let body = format!("{{\"id_token\":\"{}\"}}", get(&reg, Kind::IdToken).expose());
    let leaky = std::io::Error::other(body);
    let surface = error_surface(&leaky);
    let f = scan(&surface, &reg);
    assert!(has(&f, Kind::IdToken, Form::Raw));
    assert!(f.iter().any(|f| f.form == Form::JwtLike));
    for (i, out) in surface.iter().take(2).enumerate() {
        assert!(
            !scan(std::slice::from_ref(out), &reg).is_empty(),
            "surface {i}"
        );
    }
}

/// 表示は固定で、`source()` だけが本文を運ぶ誤り。
struct LeakySource(std::io::Error);

impl std::fmt::Debug for LeakySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LeakySource")
    }
}

impl std::fmt::Display for LeakySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request failed")
    }
}

impl std::error::Error for LeakySource {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

// PLG-38: `source()` の連なりだけが漏らす形も検知される。
#[test]
fn plg_38_leaky_error_source_is_detected() {
    let reg = registry();
    let e = LeakySource(std::io::Error::other(
        get(&reg, Kind::Refresh).expose().to_owned(),
    ));
    let surface = error_surface(&e);
    assert!(surface.len() > 3);
    assert_clean("outer", &surface[..3], &reg);
    assert!(has(&scan(&surface, &reg), Kind::Refresh, Form::Raw));
}

// SECR-11: 先頭の数文字・長さだけを出す漏れは形の照合では拾えず、値を替えた比較が検知する。
#[test]
fn secr_11_partial_and_length_leaks_are_detected() {
    let partial = |reg: &super::secrecy_scan::Registry| {
        vec![format!("v={}", &get(reg, Kind::Code).expose()[..6])]
    };
    let length = |reg: &super::secrecy_scan::Registry| {
        vec![format!("len={}", get(reg, Kind::Code).expose().len())]
    };
    let constant = |_: &super::secrecy_scan::Registry| vec![String::from("fixed")];
    let reg = registry();
    assert!(scan(&partial(&reg), &reg).is_empty());
    assert!(scan(&length(&reg), &reg).is_empty());
    assert!(!value_independent(partial));
    assert!(!value_independent(length));
    assert!(value_independent(constant));
}

// AAUD-31: 検知結果は値も出力本文も持たない。
#[test]
fn aaud_31_findings_carry_no_value() {
    let reg = registry();
    let raw = Swapped {
        label: "v",
        value: Some(get(&reg, Kind::Nonce).expose().to_owned()),
    };
    let findings = scan(&dumps(&raw), &reg);
    assert!(!findings.is_empty());
    assert_clean("findings", &[format!("{findings:?}")], &reg);
}
