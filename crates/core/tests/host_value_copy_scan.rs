//! 組込み先が持つ値を本体の本番コードで固定していないことの走査（`HOST-19`。TASK-726 の 7/10）。
//!
//! 対象は `core`・`client`・`secret`・`plugin-oidc` の `src/`。コメント・文字列の中身・`#[cfg(test)]` の項目・
//! `tests/` の下・`tests.rs`・`*_tests.rs`・`test_support.rs` は除く。次が 0 件で合格する。
//! - V1: 値を呼び出し側が渡す型（寿命の上限の 3 型と `RefreshIntervals`）の `::new`・`型名(..)`・`型名 {..}` と、
//!   その型の `impl` の中の `Self::new`
//! - V2: 既定値の無い欄の設定の口（`with_*`）の呼び出し
//! - V3: V1 の型の `Default` の実装・derive、その型の `const`・`static`、`impl` の中の関連定数
//! - U: `#[cfg(test)]` が項目（`mod`・`fn`・`impl` など）以外に付き、除く範囲を決められない（検査不能）
//!
//! 外す口（許可リスト・環境変数・feature）は置かない（`DPOL-30`〜`DPOL-32`）。失敗の表示はファイル・行・規則名だけ。
//! 限界: 数値の一致は見ない。別の名前の定数・マクロ・別名の型・`Self(..)`・`Self {..}`・`<Self>::new` は見えない。
//! V1 は組込み先から渡された値を包むだけの組み立てと、`match` の腕などの分解の型名も違反にする。
//! 人のレビュー（`TASK-83`）の代わりにならず、`HOST-19` を確定にしない（`ACPT-7`）。

use std::fs;
use std::path::{Path, PathBuf};

const CRATES: [&str; 4] = ["core", "client", "secret", "plugin-oidc"];

const HOST_VALUE_TYPES: [&str; 4] = [
    "RefreshIntervals",
    "CommonLifetimeMax",
    "FirstPartyRpLifetimeMax",
    "StatelessExceptionLifetimeMax",
];

const HOST_VALUE_SETTERS: [&str; 9] = [
    "with_max_partition",
    "with_first_passkey_grant_ttl",
    "with_status_probe_interval",
    "with_status_snapshot_max_age",
    "with_external_login_flow_ttl",
    "with_outbox_lease",
    "with_rp_iat_future_tolerance",
    "with_client_assertion_max_lifetime",
    "with_provider_issuer",
];

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn blank(out: &mut [u8], from: usize, to: usize) {
    for b in &mut out[from..to] {
        if *b != b'\n' {
            *b = b' ';
        }
    }
}

/// コメントと、文字列・文字リテラルを空白にする（位置と改行は変えない）。閉じないものは検査不能。
fn mask(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        let start = i;
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                blank(&mut out, start, i);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut depth = 0usize;
                loop {
                    match (b.get(i), b.get(i + 1)) {
                        (Some(b'/'), Some(b'*')) => (depth, i) = (depth + 1, i + 2),
                        (Some(b'*'), Some(b'/')) => (depth, i) = (depth - 1, i + 2),
                        (Some(_), _) => i += 1,
                        (None, _) => panic!("unterminated block comment"),
                    }
                    if depth == 0 {
                        break;
                    }
                }
                blank(&mut out, start, i);
            }
            b'"' => {
                i += 1;
                while *b.get(i).expect("unterminated string") != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                blank(&mut out, start, i);
            }
            b'\'' => {
                // ライフタイムは閉じの `'` が無いので読み飛ばさない。
                let end = if b.get(i + 1) == Some(&b'\\') {
                    (i + 3..b.len()).find(|&j| b[j] == b'\'')
                } else {
                    let width = src[i + 1..].chars().next().map_or(1, char::len_utf8);
                    Some(i + 1 + width).filter(|&j| b.get(j) == Some(&b'\''))
                };
                match end {
                    Some(end) => {
                        i = end + 1;
                        blank(&mut out, start, i);
                    }
                    None => i += 1,
                }
            }
            c if is_ident(c) => {
                while i < b.len() && is_ident(b[i]) {
                    i += 1;
                }
                if !matches!(&b[start..i], b"r" | b"br" | b"cr") {
                    continue;
                }
                let hashes = b[i..].iter().take_while(|&&c| c == b'#').count();
                if b.get(i + hashes) != Some(&b'"') {
                    continue;
                }
                let mut j = i + hashes + 1;
                loop {
                    let c = *b.get(j).expect("unterminated raw string");
                    j += 1;
                    if c == b'"' && b[j..].iter().take_while(|&&c| c == b'#').count() >= hashes {
                        break;
                    }
                }
                i = j + hashes;
                blank(&mut out, start, i);
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).expect("whole characters are blanked")
}

/// 閉じ括弧の次の位置。`from` は開き括弧の位置。
fn after_group(m: &[u8], from: usize) -> usize {
    let mut depth = 0usize;
    for (i, &c) in m.iter().enumerate().skip(from) {
        match c {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return i + 1;
        }
    }
    panic!("unclosed group after cfg(test)");
}

fn skip_spaces(m: &[u8], mut i: usize) -> usize {
    while m.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

fn word_end(m: &[u8], mut i: usize) -> usize {
    while m.get(i).is_some_and(|&c| is_ident(c)) {
        i += 1;
    }
    i
}

/// 属性の後が項目の先頭か（後続の属性と可視性は飛ばす）。欄・腕・引数・式は項目でない。
fn starts_item(m: &[u8], from: usize) -> bool {
    let mut i = skip_spaces(m, from);
    while m.get(i) == Some(&b'#') {
        i = skip_spaces(m, after_group(m, skip_spaces(m, i + 1)));
    }
    if &m[i..word_end(m, i)] == b"pub" {
        i = skip_spaces(m, i + 3);
        if m.get(i) == Some(&b'(') {
            i = skip_spaces(m, after_group(m, i));
        }
    }
    let end = word_end(m, i);
    let next = m.get(skip_spaces(m, end));
    match &m[i..end] {
        b"mod" | b"fn" | b"impl" | b"static" | b"use" | b"struct" | b"enum" | b"trait"
        | b"type" | b"extern" => true,
        // `const {..}`・`unsafe {..}`・`async {..}` は式なので除く。
        b"const" | b"unsafe" | b"async" => next != Some(&b'{'),
        b"macro_rules" => next == Some(&b'!'),
        _ => false,
    }
}

/// 項目の終わり。`;` か、最初の `{` に対応する `}` まで。
fn item_end(m: &[u8], from: usize) -> usize {
    let (mut braces, mut others) = (0usize, 0usize);
    for (i, &c) in m.iter().enumerate().skip(from) {
        match c {
            b'(' | b'[' => others += 1,
            b')' | b']' => others = others.saturating_sub(1),
            b'{' => braces += 1,
            b'}' => {
                braces -= 1;
                if braces == 0 {
                    return i + 1;
                }
            }
            b';' if braces == 0 && others == 0 => return i + 1,
            _ => {}
        }
    }
    panic!("end of a cfg(test) item not found");
}

/// 本番部（コメント・文字列・`#[cfg(test)]` の項目を除いたもの）と、検査不能の行。
/// 項目でない形は除かずに残す。
fn production(src: &str) -> (String, Vec<usize>) {
    let mut m = mask(src).into_bytes();
    let attr = b"#[cfg(test)]";
    let mut unscannable = Vec::new();
    let mut i = 0;
    while i + attr.len() <= m.len() {
        if &m[i..i + attr.len()] != attr {
            i += 1;
        } else if starts_item(&m, i + attr.len()) {
            let end = item_end(&m, i + attr.len());
            blank(&mut m, i, end);
            i = end;
        } else {
            unscannable.push(1 + m[..i].iter().filter(|&&c| c == b'\n').count());
            i += attr.len();
        }
    }
    let code = String::from_utf8(m).expect("whole characters are blanked");
    (code, unscannable)
}

/// 識別子と記号の並び（識別子は 1 語、`::` は 1 語）と行番号。
fn tokens(code: &str) -> Vec<(&str, usize)> {
    let b = code.as_bytes();
    let (mut i, mut line) = (0, 1);
    let mut out = Vec::new();
    while i < b.len() {
        let start = i;
        if is_ident(b[i]) {
            while i < b.len() && is_ident(b[i]) {
                i += 1;
            }
        } else if b[i..].starts_with(b"::") {
            i += 2;
        } else if b[i].is_ascii_punctuation() {
            i += 1;
        } else {
            line += usize::from(b[i] == b'\n');
            i += 1;
            continue;
        }
        out.push((&code[start..i], line));
    }
    out
}

/// `struct` の直前の属性に `derive(.. Default ..)` があるか。
fn derives_default(t: &[(&str, usize)], at: usize) -> bool {
    let head = t[..at]
        .iter()
        .rposition(|(w, _)| matches!(*w, ";" | "}" | "{"))
        .map_or(0, |p| p + 1);
    let head = &t[head..at];
    head.iter().any(|(w, _)| *w == "derive") && head.iter().any(|(w, _)| *w == "Default")
}

/// `at` の型名に付く経路（`a::b::`・先頭の `::`）の最初の語の位置。
fn path_start(t: &[(&str, usize)], at: usize) -> usize {
    let mut i = at;
    while i > 0 && t[i - 1].0 == "::" {
        i -= 1;
        let segment = i.checked_sub(1).map_or("", |p| t[p].0);
        if segment.bytes().next().is_some_and(is_ident)
            && !matches!(segment, "impl" | "for" | "let")
        {
            i -= 1;
        } else {
            break;
        }
    }
    i
}

/// V1 の型の `impl`（trait の実装を含む）の本体の違反。`Self::new` は V1、固有の `impl` の
/// `const`・`static`（`const fn` は除く）は V3。
fn impl_violations(t: &[(&str, usize)]) -> Vec<(&'static str, usize)> {
    let word = |i: usize| t.get(i).map_or("", |(w, _)| *w);
    let mut hits = Vec::new();
    for i in 1..t.len() {
        let head = path_start(t, i).checked_sub(1).map_or("", word);
        let opens = matches!(head, "impl" | "for") && word(i + 1) == "{";
        if !opens || !HOST_VALUE_TYPES.contains(&word(i)) {
            continue;
        }
        let inherent = head == "impl";
        let mut depth = 0usize;
        for (j, &(w, line)) in t.iter().enumerate().skip(i + 1) {
            match w {
                "{" => depth += 1,
                "}" => depth -= 1,
                "Self" if word(j + 1) == "::" && word(j + 2) == "new" => hits.push(("V1", line)),
                // `'static` はライフタイムで、定数ではない。
                "const" | "static" if inherent && word(j + 1) != "fn" && word(j - 1) != "'" => {
                    hits.push(("V3", line));
                }
                _ => {}
            }
            if depth == 0 {
                break;
            }
        }
    }
    hits
}

/// `at` の型名が戻り値の型か。手前の経路・参照・ライフタイムを戻って `->` を探す。
fn is_return_type(t: &[(&str, usize)], at: usize) -> bool {
    let head = t[..at]
        .iter()
        .rposition(|(w, _)| !matches!(*w, "::" | "&" | "'") && !w.bytes().all(is_ident))
        .map_or(0, |p| p + 1);
    head >= 2 && t[head - 2].0 == "-" && t[head - 1].0 == ">"
}

/// 違反の（規則, 行）。
fn violations(src: &str) -> Vec<(&'static str, usize)> {
    let (code, unscannable) = production(src);
    let t = tokens(&code);
    let word = |i: usize| t.get(i).map_or("", |(w, _)| *w);
    let mut hits: Vec<_> = unscannable.into_iter().map(|line| ("U", line)).collect();
    for (i, &(w, line)) in t.iter().enumerate() {
        let before = |n: usize| i.checked_sub(n).map_or("", word);
        if HOST_VALUE_SETTERS.contains(&w) && matches!(before(1), "." | "::") {
            hits.push(("V2", line));
        }
        if !HOST_VALUE_TYPES.contains(&w) {
            continue;
        }
        let built = word(i + 1) == "(" && before(1) != "struct";
        // 経路つきの型名（`a::T`）は、経路の手前の語で `impl`・定数などを判定する。
        let start = path_start(&t, i);
        let head = |n: usize| start.checked_sub(n).map_or("", word);
        // 定義・`impl`・戻り値の型・`let` の分解の直後の `{` は組み立てではない。
        let definition =
            is_return_type(&t, i) || matches!(head(1), "struct" | "impl" | "for" | "let");
        let literal = word(i + 1) == "{" && !definition;
        if built || literal || (word(i + 1) == "::" && word(i + 2) == "new") {
            hits.push(("V1", line));
        }
        let default_impl = head(1) == "for" && head(2) == "Default";
        let constant = head(1) == ":" && matches!(head(3), "const" | "static");
        if default_impl || constant || (before(1) == "struct" && derives_default(&t, i)) {
            hits.push(("V3", line));
        }
    }
    hits.extend(impl_violations(&t));
    hits
}

/// 本番部で定義する `struct` の名前。
fn defined_structs(src: &str) -> Vec<String> {
    let (code, _) = production(src);
    tokens(&code)
        .windows(2)
        .filter(|w| w[0].0 == "struct")
        .map(|w| w[1].0.to_owned())
        .collect()
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|_| panic!("cannot read {}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

fn is_test_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name == "tests.rs"
        || name == "test_support.rs"
        || name.ends_with("_tests.rs")
        || path.components().any(|c| c.as_os_str() == "tests")
}

/// HOST-19: 走査する設定の口は、`AuthConfig` の既定値の無い欄の全てと一致する。欄を足して足さなければ失敗する。
#[test]
fn setters_match_the_fields_without_default() {
    let body = include_str!("../src/auth_config.rs")
        .split_once("pub struct AuthConfig {\n")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .map(|(body, _)| body)
        .expect("struct AuthConfig");
    let mut fields: Vec<String> = body
        .lines()
        .filter_map(|l| l.trim().split_once(": Option<"))
        .map(|(name, _)| format!("with_{name}"))
        .collect();
    let mut setters = HOST_VALUE_SETTERS.to_vec();
    fields.sort_unstable();
    setters.sort_unstable();
    assert_eq!(fields, setters);
}

/// HOST-19: 本体の本番コードに、組込み先が持つ値を固定する箇所は 0 件。
#[test]
fn production_code_does_not_fix_host_held_values() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory");
    let mut found = Vec::new();
    let mut structs = Vec::new();
    for name in CRATES {
        let mut files = Vec::new();
        rs_files(&crates.join(name).join("src"), &mut files);
        let src_dir = crates.join(name).join("src");
        files.retain(|f| !is_test_file(f.strip_prefix(&src_dir).expect("under src")));
        assert!(!files.is_empty(), "no source file in {name}");
        for file in files {
            let src = fs::read_to_string(&file).expect("readable source");
            let shown = file.strip_prefix(crates).expect("under crates").display();
            for (rule, line) in violations(&src) {
                found.push(format!("{shown}:{line} {rule}"));
            }
            structs.extend(defined_structs(&src));
        }
    }
    // 型を改名すると V1・V3 が何にも当たらなくなるので、走査する型名の定義を確かめる。
    for ty in HOST_VALUE_TYPES {
        assert!(structs.iter().any(|s| s == ty), "no struct {ty}");
    }
    assert!(found.is_empty(), "{found:#?}");
}

fn rules(src: &str) -> Vec<&'static str> {
    violations(src).into_iter().map(|(rule, _)| rule).collect()
}

/// 走査の自己試験: 各規則は違反を含むソースで当たる。
#[test]
fn each_rule_detects_its_violation() {
    for ty in HOST_VALUE_TYPES {
        assert_eq!(rules(&format!("fn f() {{ {ty}::new(1); }}")), ["V1"]);
        assert_eq!(rules(&format!("impl Default for {ty} {{}}")), ["V3"]);
        assert_eq!(
            rules(&format!("#[derive(Clone, Default)]\nstruct {ty}(u64);")),
            ["V3"]
        );
        assert_eq!(rules(&format!("const X: {ty} = make();")), ["V3"]);
        assert_eq!(rules(&format!("fn f() {{ {ty}(1); }}")), ["V1"]);
        assert_eq!(rules(&format!("fn f() {{ {ty} {{ v: 1 }}; }}")), ["V1"]);
        let arm = format!("fn f() {{ match x {{ _ => {ty} {{ v: 1 }} }}; }}");
        assert_eq!(rules(&arm), ["V1"]);
        for definition in [
            format!("struct {ty} {{ v: u64 }}"),
            format!("impl {ty} {{}}"),
            format!("impl Clone for {ty} {{}}"),
            format!("fn f() -> {ty} {{ make() }}"),
            format!("fn f() -> super::{ty} {{ make() }}"),
            format!("fn f<'a>() -> &'a {ty} {{ make() }}"),
            format!("fn f() {{ let {ty} {{ v, .. }} = x; }}"),
            format!("impl {ty} {{ fn f(s: &'static str) {{}} }}"),
        ] {
            assert!(rules(&definition).is_empty(), "{definition}");
        }
        assert_eq!(
            rules(&format!("impl {ty} {{ const D: Self = Self(1); }}")),
            ["V3"]
        );
        for header in [format!("impl {ty}"), format!("impl Clone for {ty}")] {
            let by_self = format!("{header} {{ fn f() -> Self {{ Self::new(1) }} }}");
            assert_eq!(rules(&by_self), ["V1"], "{by_self}");
        }
        for path in [format!("crate::a::{ty}"), format!("::a::{ty}")] {
            for definition in [
                format!("impl {path} {{}}"),
                format!("impl Clone for {path} {{}}"),
                format!("fn f() {{ let {path} {{ v, .. }} = x; }}"),
            ] {
                assert!(rules(&definition).is_empty(), "{definition}");
            }
            for fixed in [
                format!("impl Default for {path} {{}}"),
                format!("impl core::default::Default for {path} {{}}"),
                format!("const X: {path} = make();"),
                format!("static X: {path} = make();"),
                format!("impl {path} {{ const D: Self = Self(1); }}"),
            ] {
                assert_eq!(rules(&fixed), ["V3"], "{fixed}");
            }
            let by_self = format!("impl {path} {{ fn f() -> Self {{ Self::new(1) }} }}");
            assert_eq!(rules(&by_self), ["V1"], "{by_self}");
        }
        let other = format!("impl Other {{ fn f() -> Self {{ Self::new(1) }} }} impl {ty} {{}}");
        assert!(rules(&other).is_empty());
        let const_fn = format!("impl {ty} {{ pub const fn get(self) -> u64 {{ self.0 }} }}");
        assert!(rules(&const_fn).is_empty());
    }
    for setter in HOST_VALUE_SETTERS {
        assert_eq!(rules(&format!("fn f() {{ c.{setter}(d); }}")), ["V2"]);
        assert_eq!(
            rules(&format!("fn f() {{ AuthConfig::{setter}(c, d); }}")),
            ["V2"]
        );
    }
}

/// 走査の自己試験: 定義の名前は本番部の `struct` だけから取る。
#[test]
fn defined_structs_skips_comments_and_test_items() {
    let src = "// struct A;\n#[cfg(test)]\nstruct B;\npub(crate) struct C(u64);";
    assert_eq!(defined_structs(src), ["C"]);
}

/// 走査の自己試験: 定義・コメント・文字列・試験の項目は数えず、試験の項目の後の本番コードは数える。
#[test]
fn only_production_code_is_counted() {
    let hit = "CommonLifetimeMax::new(1)";
    for src in [
        "pub fn with_outbox_lease(mut self, v: Duration) -> Self { self }".to_owned(),
        "struct CommonLifetimeMax(u64);".to_owned(),
        format!("// {hit}\n/// {hit}\n//! {hit}\n/* /* {hit} */ {hit} */"),
        format!("const S: &str = \"{hit}\"; const R: &str = r#\"\"{hit}\"#;"),
        format!("#[cfg(test)]\nmod tests {{ fn f() {{ {hit}; }} }}"),
        format!("#[cfg(test)]\npub(super) fn f(a: [u8; 2]) {{ {hit}; }}"),
        format!("#[cfg(test)]\nimpl<S, C, K> T<S, C, K> {{ fn f() {{ {hit}; }} }}"),
        format!("#[cfg(test)]\nmacro_rules! m {{ () => {{ {hit} }} }}"),
        format!("#[cfg(test)]\n#[path = \"x.rs\"]\npub(in crate::a) async fn f() {{ {hit}; }}"),
    ] {
        assert!(rules(&src).is_empty(), "{src}");
    }
    for head in [
        "#[cfg(test)]\nmod tests;",
        "#[cfg(test)]\nconst N: u32 = 1;",
        "#[cfg(test)]\nmod tests { const C: char = '}'; }",
        "#[cfg(test)]\nuse a::{b, c};",
        "fn g<'a>(x: &'a str) -> char { '{' }",
    ] {
        assert_eq!(
            rules(&format!("{head}\nfn f() {{ {hit}; }}")),
            ["V1"],
            "{head}"
        );
    }
}

/// 走査の自己試験: 項目以外に付いた `#[cfg(test)]` は検査不能にし、後続の本番コードを除かない。
#[test]
fn cfg_test_on_a_non_item_is_unscannable() {
    let field = "struct S { #[cfg(test)] probe: u8 }";
    assert_eq!(rules(field), ["U"]);
    for src in [
        "fn f() { S { #[cfg(test)] p: 1, max: CommonLifetimeMax::new(1) }; }",
        "fn f() { match x { #[cfg(test)] A => 1, _ => c.with_outbox_lease(d), }; }",
        "fn f(#[cfg(test)] x: u8) { CommonLifetimeMax::new(1); }",
        "fn f() { #[cfg(test)] unsafe { g() } CommonLifetimeMax::new(1); }",
    ] {
        let hits = rules(src);
        assert_eq!(hits.len(), 2, "{src}");
        assert_eq!(hits[0], "U", "{src}");
    }
}
