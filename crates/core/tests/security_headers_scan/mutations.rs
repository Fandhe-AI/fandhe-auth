//! 陽性対照（実物への 1 か所の変異）と陰性対照。

use crate::rules::{self, Violation};
use crate::{Source, parse, production_sources};

const HOME: &str = "core/src/security_headers.rs";
const SUMMARY: &str = "core/src/approval_summary.rs";
const OTHER: &str = "core/src/ui_safety.rs";

type Rule = fn(&[Source]) -> Vec<Violation>;

/// `path` の `from`（ちょうど 1 件）を `to` に替えた本番のソース。
fn replaced(path: &str, from: &str, to: &str) -> Vec<Source> {
    edit(path, |raw| {
        assert_eq!(raw.matches(from).count(), 1, "置き換え先が 1 件でない");
        raw.replace(from, to)
    })
}

fn appended(path: &str, added: &str) -> Vec<Source> {
    edit(path, |raw| format!("{raw}\n{added}\n"))
}

fn edit(path: &str, change: impl FnOnce(&str) -> String) -> Vec<Source> {
    let mut sources = production_sources();
    let s = sources
        .iter_mut()
        .find(|s| s.path == path)
        .expect("対象が無い");
    *s = parse(path, &change(&s.raw)).expect("変異後が読めない");
    sources
}

#[track_caller]
fn detects(rule: Rule, id: &str, sources: &[Source]) {
    let found = rule(sources);
    assert!(found.iter().any(|v| v.rule == id), "{id} が検出しない");
}

#[test]
fn hs1_header_literal_in_another_file() {
    let s = appended(OTHER, r#"const H: &str = "Content-Security-Policy";"#);
    detects(rules::hs1, "HS1", &s);
}

// 同じ規則の別の分岐で通らないよう、what まで確かめる
#[track_caller]
fn detects_what(rule: Rule, what: &str, path: &str, sources: &[Source]) {
    let found = rule(sources);
    assert!(
        found.iter().any(|v| v.what == what && v.path == path),
        "{what} を検出しない"
    );
}

#[test]
fn hs1_deny_literal_in_another_file() {
    let s = appended(OTHER, r#"const D: &str = "DENY";"#);
    detects_what(rules::hs1, "DENY", OTHER, &s);
}

#[test]
fn hs2_frame_options_loosened() {
    let s = replaced(HOME, r#"=> "DENY","#, r#"=> "SAMEORIGIN","#);
    detects(rules::hs2, "HS2", &s);
}

#[test]
fn hs2_hs3_unsafe_inline_variant_added() {
    let s = edit(HOME, |raw| {
        raw.replace(
            "    WasmUnsafeEval,\n",
            "    WasmUnsafeEval,\n    Inline,\n",
        )
        .replace(
            r#"=> "'wasm-unsafe-eval'","#,
            "=> \"'wasm-unsafe-eval'\",\n            Self::Inline => \"'unsafe-inline'\",",
        )
    });
    detects(rules::hs2, "HS2", &s);
    detects(rules::hs3, "HS3", &s);
}

#[test]
fn hs3_style_mode_variant_added() {
    let s = replaced(HOME, "    SelfOnly,\n", "    SelfOnly,\n    Loose,\n");
    detects(rules::hs3, "HS3", &s);
}

#[test]
fn hs4_wasm_exception_widened() {
    let base = "(CspDirective::BaseUri, &[CspSource::None]),";
    let connect = format!("{base}\n(CspDirective::ConnectSrc, &[CspSource::SelfOrigin]),");
    detects(rules::hs4, "HS4", &replaced(HOME, base, &connect));

    let script = "(CspDirective::ScriptSrc, &[CspSource::SelfOrigin]),";
    let wasm = "(CspDirective::ScriptSrc, &[CspSource::SelfOrigin, CspSource::WasmUnsafeEval]),";
    detects(rules::hs4, "HS4", &replaced(HOME, script, wasm));
}

#[test]
fn hs4_approval_file_selects_wasm_screen() {
    let s = appended(
        SUMMARY,
        "fn f() { let _ = ScreenScripting::LoadsWebAuthnWasm; }",
    );
    detects(rules::hs4, "HS4", &s);
    detects(rules::hs7, "HS7", &s);
}

#[test]
fn hs5_new_entry_points() {
    let new = "    pub fn new(csp: ContentSecurityPolicy) -> Self {";
    let raw_csp = format!("    pub fn raw(v: String) -> String {{ v }}\n{new}");
    detects(rules::hs5, "HS5", &replaced(HOME, new, &raw_csp));

    let derive =
        "#[derive(Clone, Debug, PartialEq, Eq)]\n#[non_exhaustive]\npub struct SecurityHeaders {";
    let with_default = derive.replace("Eq)]", "Eq, Default)]");
    detects(rules::hs5, "HS5", &replaced(HOME, derive, &with_default));

    let field = "    frame_options: FrameOptions,\n    content_type_options";
    let public = format!("    pub {}", field.trim_start());
    detects(rules::hs5, "HS5", &replaced(HOME, field, &public));

    let outside = "impl Default for SecurityHeaders { fn default() -> Self { todo!() } }";
    detects(rules::hs5, "HS5", &appended(OTHER, outside));
}

#[test]
fn hs5_outside_impl_with_where_clause_or_other_public_type() {
    for added in [
        "impl Default for SecurityHeaders where Self: Sized { fn default() -> Self { todo!() } }",
        "impl Default for FrameOptions { fn default() -> Self { todo!() } }",
        "impl<T> From<T> for CspSource where T: Iterator<Item = u8> { fn from(_: T) -> Self { todo!() } }",
        "impl crate::security_headers::ScreenHeader { fn f() {} }",
    ] {
        detects_what(rules::hs5, "外の impl", OTHER, &appended(OTHER, added));
    }
    let argument = "fn f(_: impl Into<String>, _: &SecurityHeaders) {}";
    assert_eq!(rules::hs5(&appended(OTHER, argument)), []);
}

#[test]
fn hs5_mut_self_in_definition_file() {
    let s = appended(HOME, "trait T { fn f(&mut self); }");
    detects_what(rules::hs5, "mut self", HOME, &s);
}

#[test]
fn hs5_impl_added_in_definition_file() {
    let added = "impl Default for FrameOptions { fn default() -> Self { Self::Deny } }";
    detects_what(rules::hs5, "impl", HOME, &appended(HOME, added));
}

#[test]
fn hs6_path_attribute() {
    let s = appended(HOME, "#[path = \"x.rs\"]\nmod other;");
    detects_what(rules::hs6, "path", HOME, &s);
}

#[test]
fn hs6_inputs_that_change_the_rules() {
    let branch = "#[cfg(feature = \"loose\")]\nfn f() {}";
    detects(rules::hs6, "HS6", &appended(HOME, branch));
    let env = "fn f() { let _ = std::env::var(\"X\"); }";
    detects(rules::hs6, "HS6", &appended(HOME, env));
}

// 承認のファイルにスクリプトを 1 個だけ足すと落ちる
#[test]
fn hs7_one_script_in_approval_file() {
    for literal in [
        r#""<script src=\"a.js\"></script>""#,
        r#""<script>a()</script>""#,
        r#""<SCRIPT>""#,
        r#""\x3cscript>""#,
        r#""\u{3c}script>""#,
        r##"r#"<svg:script>"#"##,
        r#""<img src=x onerror=a()>""#,
        r#""<a href='JavaScript:a()'>""#,
    ] {
        let s = appended(SUMMARY, &format!("const S: &str = {literal};"));
        let found = rules::hs7(&s);
        assert!(
            found.iter().any(|v| v.rule == "HS7" && v.path == SUMMARY),
            "検出しない: {literal}"
        );
    }
}

#[test]
fn hs7_one_script_outside_approval_files() {
    let s = appended(OTHER, r#"const S: &str = "<script></script>";"#);
    detects(rules::hs7, "HS7", &s);
}

// HS7(b): 一覧に無いファイルが承認の型を使うと落ちる
#[test]
fn hs7_approval_type_used_outside_listed_files() {
    let s = appended(OTHER, "fn f(_: &ApprovalSummary) {}");
    let found = rules::hs7(&s);
    assert!(
        found
            .iter()
            .any(|v| v.rule == "HS7" && v.what == "承認のファイルの一覧が違う"),
        "一覧の違いを検出しない"
    );
}

// HS7(b): 承認のファイルがマークアップの口を使うと落ちる
#[test]
fn hs7_markup_entry_in_approval_file() {
    let s = appended(SUMMARY, r#"fn f() { let _ = html_literal!("<p>"); }"#);
    let found = rules::hs7(&s);
    assert!(
        found
            .iter()
            .any(|v| v.rule == "HS7" && v.path == SUMMARY && v.what == "html_literal"),
        "マークアップの口を検出しない"
    );
}

#[test]
fn comments_test_modules_and_identifiers_are_not_violations() {
    for added in [
        "// 'unsafe-inline' <script> javascript:",
        "/* <script> */",
        "#[cfg(test)]\nmod probe { const S: &str = \"<script> 'unsafe-inline'\"; }",
        "struct ScriptingName;",
    ] {
        assert_eq!(rules::all(&appended(HOME, added)), [], "{added}");
    }
}

#[test]
fn unreadable_source_is_an_error() {
    for raw in [
        "fn f() {",
        "fn f() }",
        "const S: &str = \"a;",
        "const S: &str = r#\"a\";",
        "/* a",
        "#[cfg(test)]\n#[path = \"x.rs\"]\nmod t;",
        "#[cfg(test)]\n# [ path = \"x.rs\" ]\nmod t;",
        "#[path = \"x.rs\"]\n#[cfg(test)]\nmod t;",
        "#[ path = \"x.rs\" ]\n#[cfg(test)]\nmod t {}",
    ] {
        assert!(parse("core/src/x.rs", raw).is_err(), "{raw}");
    }
}
