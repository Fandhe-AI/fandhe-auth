//! 外部 IdP の `iss` の JWT を拒む経路から、ログと秘密が漏れないことの試験（TASK-792 の 5/6）。
//! 根拠: SIGN-63 の (a)・SECR-11・SECR-23・AAUD-30・AAUD-31。
//! core はログも応答も持たないので、組込み先が戻り値をそのまま書くログを代役で模す〔モック〕。
//! 失敗の表示は case id・種別・方式・件数・`Finding` だけで、トークンや面の本文を出さない。
//! 限界: `tracing`・`log` の実経路と実環境のログは見ない。署名は base64url の文字列として照合する。
//! ソースの走査は字句だけで、`panic!`・`expect` の文言と、一覧のファイルが `use` する先は対象外。
//! 合格しても SIGN-63・SECR-23 を確定にしない（ACPT-7）。

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::external_iss_tests::{
    CASES, NOW_MS, OWN_AUD, OWN_ISS, PER_CELL, config, inputs, known_rs256,
};
use super::signature_stage::VerifyPorts;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::external_login::secrecy_scan::{
    Finding, Form, Kind, Registry, assert_clean, dumps, scan,
};

// 走査の部品の種類を借りる。出れば検出されるので、値ごとに別の種類を使う。
const TOKEN: Kind = Kind::AccessToken;
const HEADER: Kind = Kind::ClientSecret;
const PAYLOAD: Kind = Kind::Code;
const SIGNATURE: Kind = Kind::Refresh;
const EXTERNAL_ISS: Kind = Kind::Nonce;
const CONFIG_ISS: Kind = Kind::Verifier;
const CONFIG_AUD: Kind = Kind::Binding;
const KID: Kind = Kind::State;

/// 拒否 1 件が外へ返すもの。秘密値は持たない。
struct Surface {
    id: &'static str,
    /// 組込み先へ返せる応答の材料。
    response: &'static str,
    rejection_debug: [String; 2],
    checked_debug: [String; 2],
}

impl Surface {
    /// 組込み先が戻り値をそのまま書くログの代役の行。
    fn log_lines(&self) -> Vec<String> {
        std::iter::once(self.response.to_owned())
            .chain(self.rejection_debug.iter().cloned())
            .chain(self.checked_debug.iter().cloned())
            .collect()
    }
}

/// ヘッダとペイロードは復号した JSON で登録する（base64url の形が部そのものになる）。
fn registry_of(token: &str, external_iss: &str, kid: &str) -> Registry {
    let parts: Vec<&str> = token.split('.').collect();
    assert!(parts.len() == 3, "token parts {}", parts.len());
    let text = |part: &str| {
        String::from_utf8(base64url::decode(part.as_bytes()).expect("b64")).expect("utf8")
    };
    [
        (TOKEN, token.to_owned()),
        (HEADER, text(parts[0])),
        (PAYLOAD, text(parts[1])),
        (SIGNATURE, parts[2].to_owned()),
        (EXTERNAL_ISS, external_iss.to_owned()),
        (CONFIG_ISS, OWN_ISS.to_owned()),
        (CONFIG_AUD, OWN_AUD.to_owned()),
        (KID, kid.to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k, SecretString::new(v)))
    .collect()
}

/// 外部の入力を全件拒否させ、件ごとの面と登録簿を集める。
fn rejected_surfaces() -> Vec<(Surface, Registry)> {
    let (jwks, _, sets) = inputs(PER_CELL);
    let keys = key_set_from(&jwks);
    let known = known_rs256(sets.iter().flatten());
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };
    let mut out = Vec::new();
    for ((id, iss), set) in CASES.iter().zip(&sets) {
        for r in set {
            let (kind, alg) = (r.kind, r.alg);
            let cfg = config(kind, alg);
            let Ok(checked) = cfg
                .allowlist()
                .verify_compact(r.token.expose(), &keys, &ports)
            else {
                panic!("case {id} {kind:?} {alg:?}: rejected before claims stage");
            };
            let checked_debug = dumps(&checked);
            let Err(e) = cfg.check_claims(checked, NOW_MS) else {
                panic!("case {id} {kind:?} {alg:?}: accepted");
            };
            let surface = Surface {
                id,
                response: e.reason(),
                rejection_debug: dumps(&e),
                checked_debug,
            };
            out.push((surface, registry_of(r.token.expose(), iss, &r.kid)));
        }
    }
    let total = CASES.len() * TokenKind::ALL.len() * SigningAlg::ALL.len() * PER_CELL;
    assert!(
        out.len() == total,
        "collected {} of {total} rejections",
        out.len()
    );
    out
}

#[test]
fn sign63_rejection_log_lines_hold_no_token_or_identifier() {
    // 期待: 全件の全ての行で検出 0 件（SECR-23・AAUD-30）。
    for (surface, reg) in rejected_surfaces() {
        assert_clean(surface.id, &surface.log_lines(), &reg);
    }
}

/// 面の集合（応答の材料, 拒否の `Debug`, 署名の段の印の `Debug`）。
fn distinct_surfaces() -> [BTreeSet<String>; 3] {
    let mut out: [BTreeSet<String>; 3] = Default::default();
    for (s, _) in rejected_surfaces() {
        out[0].insert(s.response.to_owned());
        out[1].extend(s.rejection_debug);
        out[2].extend(s.checked_debug);
    }
    out
}

#[test]
fn sign63_rejection_material_is_fixed() {
    // 期待: 応答の材料は入力・鍵に依らない固定値（SIGN-63 の (a)・SECR-11）。
    let first = distinct_surfaces();
    let fixed = |v: &str| BTreeSet::from([v.to_owned()]);
    assert!(first[0] == fixed("iss_mismatch"), "response material");
    assert!(first[1] == fixed("IssMismatch"), "rejection debug");
    // 値の一部の漏れは走査で拾えないので、面を文字列まで固定する。種別 × 方式だけで決まる。
    let mut expected = BTreeSet::new();
    for kind in TokenKind::ALL {
        for alg in SigningAlg::ALL {
            expected.insert(format!(
                "SignatureChecked {{ alg: {alg:?}, kind: {kind:?}, .. }}"
            ));
            expected.insert(format!(
                "SignatureChecked {{\n    alg: {alg:?},\n    kind: {kind:?},\n    ..\n}}"
            ));
        }
    }
    assert!(first[2] == expected, "signature-checked debug");
    // ES256 の鍵と署名を作り直しても同じ（RS256 の合成の鍵・署名と `kid` は固定値）。
    assert!(distinct_surfaces() == first, "surfaces differ between runs");
}

/// 本番ソースの字句の走査。取り込みがあるので試験の範囲に置く。
#[cfg(test)]
mod source_scan {
    /// 拒否の経路の本番ソース（モジュール名, 中身）。
    const REJECTION_SOURCES: [(&str, &str); 9] = [
        ("jws_verify", include_str!("../jws_verify.rs")),
        ("signature_stage", include_str!("signature_stage.rs")),
        ("claims_stage", include_str!("claims_stage.rs")),
        ("claim_sets", include_str!("claim_sets.rs")),
        ("logout", include_str!("claim_sets/logout.rs")),
        ("org_id_policy", include_str!("org_id_policy.rs")),
        // トークンとペイロードのバイト列を渡す先の補助モジュール。
        ("dpop/base64url", include_str!("../dpop/base64url.rs")),
        ("dpop/json_shape", include_str!("../dpop/json_shape.rs")),
        ("dpop/claims", include_str!("../dpop/claims.rs")),
    ];

    const OUTPUT_WORDS: [&str; 9] = [
        "print!",
        "println!",
        "eprint!",
        "eprintln!",
        "dbg!",
        "tracing",
        "log::",
        "metrics::",
        "std::io",
    ];

    /// 行頭の `#[cfg(test)]` が付く項目とコメント行を除いた本番の行。
    fn production_lines(src: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut lines = src.lines();
        while let Some(line) = lines.next() {
            if line == "#[cfg(test)]" {
                let Some(head) = lines.find(|l| !l.starts_with("#[") && !l.starts_with("//"))
                else {
                    break;
                };
                skip_item(head, &mut lines);
            } else if !line.trim_start().starts_with("//") {
                out.push(line);
            }
        }
        out
    }

    /// 項目の残りを読み飛ばす。終わりを字面で決められない形は、本番の行を落とさないよう失敗にする。
    fn skip_item<'a>(head: &str, lines: &mut impl Iterator<Item = &'a str>) {
        let mut line = head;
        loop {
            if line.ends_with('{') {
                // 字下げした `{` は、項目の閉じが列 0 に来るとは限らない。
                assert!(!line.starts_with(' '), "unsupported test item shape");
                // 列 0 の最初の閉じより先は読み飛ばさない。`})` のように続く形は失敗にする。
                let close = lines
                    .find(|l| l.starts_with('}'))
                    .expect("unclosed test item");
                assert!(
                    close == "}" || close.ends_with(';'),
                    "unsupported test item shape"
                );
                return;
            }
            if line.ends_with(';') || line.ends_with('}') {
                return;
            }
            line = lines.next().expect("unterminated test item");
            // rustfmt が項目の途中で列 0 に置く行だけを続きとみなす。
            let continues = line.starts_with([' ', ')', ']', '>', '{', '}']) || line == "where";
            assert!(continues, "unsupported test item shape");
        }
    }

    /// 子モジュールの宣言なら名前を返す。可視性の指定は問わない。
    fn child_module(line: &str) -> Option<&str> {
        let line = line.trim_start();
        let decl = match line.strip_prefix("pub") {
            Some(rest) if rest.starts_with('(') => rest.split_once(')')?.1,
            Some(rest) if rest.starts_with(' ') => rest,
            _ => line,
        };
        let (name, _) = decl.trim_start().strip_prefix("mod ")?.split_once(';')?;
        Some(name)
    }

    /// 出力の語の件数。直前が識別子の一部なら数えない。
    fn output_hits(src: &str) -> usize {
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        production_lines(src)
            .iter()
            .map(|l| {
                OUTPUT_WORDS
                    .iter()
                    .flat_map(|w| l.match_indices(w))
                    .filter(|(i, _)| !l[..*i].chars().next_back().is_some_and(ident))
                    .count()
            })
            .sum()
    }

    #[test]
    fn sign63_rejection_sources_have_no_log_or_print() {
        for (name, src) in REJECTION_SOURCES {
            assert!(!production_lines(src).is_empty(), "{name}: empty");
            let hits = output_hits(src);
            assert!(hits == 0, "{name}: {hits} output word(s)");
            // 本番の子モジュールが一覧から漏れていないこと。
            for line in production_lines(src) {
                if let Some(child) = child_module(line) {
                    assert!(
                        REJECTION_SOURCES.iter().any(|(n, _)| *n == child),
                        "{name}: module {child} is not scanned"
                    );
                }
            }
        }
    }

    #[test]
    fn sign63_source_scan_detects_output_words() {
        for word in OUTPUT_WORDS {
            let src = format!("fn f() {{\n    {word}(x);\n}}\n");
            assert!(output_hits(&src) == 1, "not detected: {word}");
        }
        // 試験の項目より後ろの本番のコードも見る。
        let after = "#[cfg(test)]\nmod t;\n#[cfg(test)]\nimpl A {\n    fn g() { dbg!(1); }\n}\nfn f() {\n    dbg!(1);\n}\n";
        assert!(output_hits(after) == 1, "code after test item");
        // 複数行の項目の後ろも見る。
        let heads = [
            "fn h(\n    a: u8,\n) -> u8 {\n    a\n}",
            "fn h<T>(a: T)\nwhere\n    T: Copy,\n{\n}",
            "const C: [u8; 2] =\n    [1, 2];",
            "static S: F = F::new(|| {\n    a\n});",
            "#[allow(\n    dead_code\n)]\nfn h() {\n}",
        ];
        for head in &heads[..4] {
            let src = format!("#[cfg(test)]\n{head}\nfn p() {{\n    println!(x);\n}}\n");
            assert!(output_hits(&src) == 1, "code after multi-line item: {head}");
        }
        // 決められない形は黙って読み飛ばさずに失敗する。
        for head in [heads[4], "static S: F = F::new(|| {\n    a\n})\n.b();"] {
            let unknown = format!("#[cfg(test)]\n{head}\nfn p() {{\n}}\n");
            assert!(
                std::panic::catch_unwind(|| output_hits(&unknown)).is_err(),
                "unsupported shape passed: {head}"
            );
        }
        let clean = "use logout::x;\n// println!\nfn my_tracing_id() {}\nuse catalog::f;\n";
        assert!(output_hits(clean) == 0, "false positive");
    }

    #[test]
    fn sign63_source_scan_finds_child_modules() {
        for vis in ["", "pub ", "pub(crate) ", "pub(super) ", "pub(in a::b) "] {
            let line = format!("{vis}mod x;");
            assert!(child_module(&line) == Some("x"), "not found: {line}");
        }
        for line in ["pub(crate) use a::mod_x;", "pub fn f();", "mod x {"] {
            assert!(child_module(line).is_none(), "false positive: {line}");
        }
    }
}

#[test]
fn sign63_scan_detects_leaking_shapes() {
    // 同じ登録簿と走査で、漏れる形を検出できること（AAUD-31）。
    let (jwks, _, sets) = inputs(1);
    let (id, iss) = CASES[0];
    let r = &sets[0][0];
    let token = r.token.expose();
    let reg = registry_of(token, iss, &r.kid);
    assert!(jwks.keys.iter().any(|k| k.kid == r.kid), "case {id}: kid");
    let found = |output: String, kind: Option<Kind>, form: Form| {
        scan(&[output], &reg)
            .iter()
            .any(|f: &Finding| f.kind == kind && f.form == form)
    };

    // 各部: ヘッダとペイロードは復号した JSON と base64url、署名部は base64url の形。
    let value = |kind: Kind| {
        let (_, v) = reg.iter().find(|(k, _)| *k == kind).expect("kind");
        v.expose().to_owned()
    };
    let parts: Vec<&str> = token.split('.').collect();
    for (kind, part) in [(HEADER, parts[0]), (PAYLOAD, parts[1])] {
        assert!(
            found(value(kind), Some(kind), Form::Raw),
            "decoded {kind:?}"
        );
        assert!(
            found(part.to_owned(), Some(kind), Form::B64Url),
            "encoded {kind:?}"
        );
    }
    assert!(
        found(parts[2].to_owned(), Some(SIGNATURE), Form::Raw),
        "signature part"
    );

    let with_token = format!("{:?}", (VerifyRejection::IssMismatch, token.to_owned()));
    assert!(
        found(with_token.clone(), Some(TOKEN), Form::Raw),
        "raw token"
    );
    assert!(found(with_token, None, Form::JwtLike), "jwt shape");
    for dump in dumps(&token.as_bytes().to_vec()) {
        assert!(found(dump, Some(TOKEN), Form::Decimal), "token bytes");
    }
    for (kind, value) in [
        (EXTERNAL_ISS, iss),
        (CONFIG_ISS, OWN_ISS),
        (CONFIG_AUD, OWN_AUD),
        (KID, r.kid.as_str()),
    ] {
        assert!(
            found(format!("rejected: {value}"), Some(kind), Form::Raw),
            "identifier {kind:?}"
        );
    }
}
