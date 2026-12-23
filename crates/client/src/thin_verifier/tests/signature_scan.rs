//! 署名の検証を自前で実装していないことの走査（`TASK-324` 5/6。`OCL-54`・`DPOL-4`・`DPOL-47`・`LIB-21`）。
//! client crate の本番の行に、口の実装・成功の印の別の構築・検証の演算が無いことを数える。
//! 暗号の基本処理の自作は `make crypto-scan`（C1〜C5）が受け持つ。
//! 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならず、通っても `OCL-54` を満たしたことにならない
//! （`ACPT-7`・`CG-2`）。失敗の表示は規則 ID・語・パス・件数だけにする。

use super::derivation_scan::{counts, numbered, scan_all, without_spaces};

/// 成功の印の型。
const ACCEPTED_TYPES: [&str; 2] = ["SignatureAccepted", "AcceptedClaims"];

/// D17 の語。小文字にした行に当てる。既存の暗号 crate に委ねる側の名前に当たる語は入れない。
const ARITHMETIC_WORDS: [&str; 20] = [
    "modpow",
    "mod_pow",
    "mod_exp",
    "powmod",
    "mod_inv",
    "modinv",
    "bigint",
    "biguint",
    "montgomery",
    "barrett",
    "emsa",
    "digestinfo",
    "digest_info",
    "point_add",
    "point_mul",
    "scalar_mul",
    "jacobian",
    "affine",
    "hazmat",
    "elliptic_curve",
];

/// 空白と改行を除いた本番の文字列に `word` が出る数。
fn occurrences(lines: &[(usize, String)], word: &str) -> usize {
    without_spaces(lines).matches(word).count()
}

/// D14: 署名の検証の口の実装と、口の別名の取り込み。
fn d14(lines: &[(usize, String)]) -> usize {
    occurrences(lines, "ThinJwsVerifyPortfor") + occurrences(lines, "ThinJwsVerifyPortas")
}

/// D15: `ty` の構築の式。型の定義・impl の頭・参照を返す関数の本体の開きは除く。
fn d15_constructions(lines: &[(usize, String)], ty: &str) -> usize {
    let text = without_spaces(lines);
    text.match_indices(&format!("{ty}{{"))
        .filter(|(at, _)| {
            let before = &text[..*at];
            !["struct", "for", "impl", "->&"]
                .iter()
                .any(|p| before.ends_with(p))
        })
        .count()
}

/// D15: trait を持たない `impl`（`Self` で構築できる）と、別名の取り込みの数。
fn d15_side_doors(lines: &[(usize, String)], ty: &str) -> [usize; 2] {
    [
        occurrences(lines, &format!("impl{ty}{{")),
        occurrences(lines, &format!("{ty}as")),
    ]
}

/// D16: 口の呼び出し、署名の値の取り出し、署名の対象の取り出し。
fn d16(lines: &[(usize, String)]) -> [usize; 3] {
    ["port.verify(", "signature.expose", "signing_input.expose"].map(|w| occurrences(lines, w))
}

/// D17: 検証を組み立てる演算の語が出る行の数。
fn d17(lines: &[(usize, String)], word: &str) -> usize {
    lines
        .iter()
        .filter(|(_, l)| l.to_lowercase().contains(word))
        .count()
}

fn only_thin_verifier() -> Vec<(String, usize)> {
    vec![("thin_verifier.rs".to_string(), 1)]
}

/// 錨: 走査の対象の名前が変わって何も見なくなった状態を合格にしない。
#[test]
fn ocl54_signature_scan_anchors_are_present() {
    let all = scan_all();
    for anchor in [
        "traitThinJwsVerifyPort{",
        "fnverify_signature(",
        "structSignatureAccepted{",
        "structAcceptedClaims{",
    ] {
        let found = counts(&all, |l| occurrences(l, anchor));
        assert_eq!(found, only_thin_verifier(), "anchor {anchor}");
    }
}

/// 期待は 0 件。既存の crate に委ねる実装を足すとき（`TASK-672`）は、計算を任せていることを人が
/// 確かめてから、期待の表をファイル名と件数で直す。
#[test]
fn ocl54_d14_signature_port_has_no_production_impl() {
    let found = counts(&scan_all(), d14);
    assert!(found.is_empty(), "D14 {found:?}");
}

/// 期待の表: 各型の構築は `thin_verifier.rs` の 1 件。`SignatureAccepted` の inherent impl と
/// 別名は 0 件（`AcceptedClaims` は読み取りの impl を持つので、impl は数えない）。
/// 増えたら、検証を通らずに作れないことを人のレビューで確かめて直すまで失敗する。
#[test]
fn ocl54_d15_accepted_marks_are_built_in_one_place() {
    let all = scan_all();
    for ty in ACCEPTED_TYPES {
        let built = counts(&all, |l| d15_constructions(l, ty));
        assert_eq!(built, only_thin_verifier(), "D15 {ty}");
        let alias = counts(&all, |l| d15_side_doors(l, ty)[1]);
        assert!(alias.is_empty(), "D15 {ty} alias {alias:?}");
    }
    let inherent = counts(&all, |l| d15_side_doors(l, "SignatureAccepted")[0]);
    assert!(inherent.is_empty(), "D15 impl {inherent:?}");
}

/// 期待の表: 口の呼び出しと署名の値の取り出し（空の判定）は `thin_verifier.rs` の各 1 件。
#[test]
fn ocl54_d16_signature_value_stays_behind_the_port() {
    let all = scan_all();
    let calls = counts(&all, |l| d16(l)[0]);
    assert_eq!(calls, only_thin_verifier(), "D16 port call");
    let signature = counts(&all, |l| d16(l)[1]);
    assert_eq!(signature, only_thin_verifier(), "D16 signature");
    let input = counts(&all, |l| d16(l)[2]);
    assert!(input.is_empty(), "D16 signing input {input:?}");
}

#[test]
fn dpol4_d17_no_verification_arithmetic_in_production() {
    let all = scan_all();
    for word in ARITHMETIC_WORDS {
        let found = counts(&all, |l| d17(l, word));
        assert!(found.is_empty(), "D17 {word} {found:?}");
    }
}

#[test]
fn ocl54_d14_controls() {
    let flagged = [
        "impl ThinJwsVerifyPort for Own {}",
        "impl ThinJwsVerifyPort\n    for Own\n{\n}",
        "impl<T: Key> ThinJwsVerifyPort for Own<T> {}",
        "use crate::thin_verifier::ThinJwsVerifyPort as Port;",
    ];
    for src in flagged {
        assert_eq!(d14(&numbered(src)), 1, "D14 positive");
    }
    let allowed = [
        "// impl ThinJwsVerifyPort for Own {}",
        "#[cfg(test)]\nimpl ThinJwsVerifyPort for Fake {\n}\n",
        "fn f(port: &dyn ThinJwsVerifyPort) {}",
        "pub(crate) trait ThinJwsVerifyPort {}",
    ];
    for src in allowed {
        assert_eq!(d14(&numbered(src)), 0, "D14 negative");
    }
}

#[test]
fn ocl54_d15_controls() {
    for ty in ACCEPTED_TYPES {
        let flagged = [
            format!("Ok({ty} {{ claims }})"),
            format!("let a = &{ty}\n{{ claims }};"),
            // 値を返す関数の本体の開きも数える（止める側に倒す）。
            format!("fn f() -> {ty} {{ g() }}"),
        ];
        for src in &flagged {
            assert_eq!(d15_constructions(&numbered(src), ty), 1, "D15 {ty}");
        }
        let allowed = [
            format!("pub(crate) struct {ty} {{}}"),
            format!("impl {ty} {{}}"),
            format!("impl fmt::Debug for {ty} {{}}"),
            format!("fn claims(&self) -> &{ty} {{ &self.0 }}"),
            format!("// {ty} {{ claims }}"),
            format!("#[cfg(test)]\nfn t() {{\n    {ty} {{ claims }};\n}}\n"),
        ];
        for src in &allowed {
            assert_eq!(d15_constructions(&numbered(src), ty), 0, "D15 {ty}");
        }
        let impl_block = numbered(&format!("impl\n{ty} {{}}"));
        assert_eq!(d15_side_doors(&impl_block, ty), [1, 0], "D15 {ty}");
        let alias = numbered(&format!("use super::{ty} as Mark;"));
        assert_eq!(d15_side_doors(&alias, ty), [0, 1], "D15 {ty}");
        let debug = numbered(&format!("impl fmt::Debug for {ty} {{}}"));
        assert_eq!(d15_side_doors(&debug, ty), [0, 0], "D15 {ty}");
    }
}

#[test]
fn ocl54_d16_controls() {
    let split = numbered("port\n    .verify(k, i, s);\nsignature\n    .expose();");
    assert_eq!(d16(&split), [1, 1, 0]);
    assert_eq!(d16(&numbered("jws.signing_input.expose();")), [0, 0, 1]);
    assert_eq!(
        d16(&numbered(
            "// port.verify(\n#[cfg(test)]\nfn t() {\n    signature.expose();\n}\n"
        )),
        [0, 0, 0]
    );
}

#[test]
fn dpol4_d17_controls() {
    for word in ARITHMETIC_WORDS {
        let call = format!("let v = x.{}(y);", word.to_uppercase());
        assert_eq!(d17(&numbered(&call), word), 1, "D17 {word}");
        assert_eq!(d17(&numbered(&format!("// {call}")), word), 0);
        let gated = format!("#[cfg(test)]\nfn t() {{\n    {call}\n}}\n");
        assert_eq!(d17(&numbered(&gated), word), 0, "D17 {word}");
    }
    // 既存の crate の検証に委ねるだけの行は、どの語にも当たらない。
    let delegated = numbered(concat!(
        "UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key).verify(input, sig)\n",
        "RsaPublicKeyComponents { n, e }.verify(&RSA_PKCS1_2048_8192_SHA256, input, sig)",
    ));
    for word in ARITHMETIC_WORDS {
        assert_eq!(d17(&delegated, word), 0, "D17 {word}");
    }
}
