//! 接続先ごとの専用の分岐が本体に無いことの走査（`TASK-738` の 7/8・#5428。参照: `PLG-25`・`PLG-41`・`LIB-1`・`LIB-2`）。
//!
//! 読み方: 本体 4 crate（`core`・`secret`・`db-tests`・`client`）の `src/` の本番コードに、
//! 個別の接続先（IdP）の名前が語として 0 件であることを、ソースの走査（発見的）で確かめる。
//! 方式の列挙（OIDC・OAuth・SAML）による分岐は数えない。結果が識別子で変わらないことは 6/8 の試験が見る。
//!
//! 除くもの: 行頭が `//` の行、`#[cfg(test)]` の付く項目、試験専用のファイル（名前の規約は `is_test_file`）。
//! 本番の行に path 属性があれば失敗にする（走査の外のファイルを読み込む形を許さない。解決はしない）。
//! 外す口（許可リスト・環境変数・feature）は置かない（`DPOL-30`〜`DPOL-32`）。誤検出は語の一覧か名前を直して解く。
//!
//! 限界: 一覧に無い名前、`concat!`・マクロで組む名前、エスケープで書いた名前は見えない。
//! ブロックコメント（`/* */`）内は除かず走査する（名前があれば誤検出になり、語か書き方を直して解く）。
//! 語の一覧と試験用ファイルの名前の規約は提案で、人の確認待ち。SDK の依存は `make lib-deps` が受け持つ。
//! 〔仮想〕の確認で、`PLG-25` を確定にせず（`ACPT-7`）、人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::path::{Path, PathBuf};

const BODY_CRATES: [&str; 4] = ["core", "secret", "db-tests", "client"];

// 小文字。`PLG-25` が名指しするのは google・github・okta で、ほかは例示の補い（提案）。
// `line`・`aws` など普通の語や他の名前に含まれるものは誤検出になるため入れない。
const IDP_WORDS: [&str; 21] = [
    "google",
    "github",
    "gitlab",
    "okta",
    "microsoft",
    "entra",
    "azure",
    "apple",
    "auth0",
    "facebook",
    "keycloak",
    "cognito",
    "onelogin",
    "linkedin",
    "twitter",
    "salesforce",
    "discord",
    "slack",
    "yahoo",
    "amazon",
    "octocrab",
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates ディレクトリ")
        .to_path_buf()
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|_| panic!("{} を読めない", dir.display()));
    for e in entries {
        let p = e.expect("エントリ").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn is_test_name(name: &str) -> bool {
    name == "tests" || name == "test_support" || name.ends_with("_tests")
}

/// `src/` からの相対パスで、試験専用のファイルか（名前の規約）。
fn is_test_file(rel: &Path) -> bool {
    rel.components()
        .any(|c| is_test_name(c.as_os_str().to_str().unwrap_or("").trim_end_matches(".rs")))
}

/// 行末の `//` コメントを除く（文字列リテラルの中の `//` は残す。簡易）。
fn strip_line_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let (mut in_str, mut i) = (false, 0);
    while i < b.len() {
        match b[i] {
            b'\\' if in_str => i += 1,
            b'"' => in_str = !in_str,
            b'/' if !in_str && b.get(i + 1) == Some(&b'/') => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

/// `mod` 宣言の名前（`pub`・`pub(crate)`・`pub(in path)` などの可視性と行末コメントを除く）。
fn mod_decl_name(line: &str) -> Option<&str> {
    let mut t = strip_line_comment(line).trim();
    if let Some(r) = t.strip_prefix("pub") {
        let r = r.trim_start();
        t = if r.starts_with('(') {
            r.split_once(')')?.1.trim_start()
        } else if t.len() > r.len() + 3 || r.starts_with("mod ") {
            r
        } else {
            return None;
        };
    }
    let m = t.strip_prefix("mod ")?;
    Some(m.trim_end_matches([';', '{', ' ']))
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// 本番の行（元の行番号つき）。`//` の行と `#[cfg(test)]` の付く 1 項目を除く。
/// 項目の終わりは、属性と同じ字下げの「`;`・`,` で終わる行」か「`}`・`};`・`},` だけの行」（rustfmt 前提）。
/// 終わりが見つからなければ失敗する。
fn production_lines(src: &str) -> Vec<(usize, &str)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t == "#[cfg(test)]" {
            let n = indent(lines[i]);
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim_start().starts_with("#[") {
                j += 1;
            }
            let mut end = None;
            for (k, line) in lines.iter().enumerate().skip(j) {
                let l = strip_line_comment(line).trim();
                let at = indent(line) == n;
                let one_line = k == j && l.contains('{') && l.ends_with('}');
                if one_line
                    || (at
                        && (l.ends_with(';') || l.ends_with(',') || matches!(l, "}" | "};" | "},")))
                {
                    end = Some(k);
                    break;
                }
            }
            i = end.expect("#[cfg(test)] の項目の終わりが見つからない") + 1;
            continue;
        }
        if !t.starts_with("//") {
            out.push((i + 1, lines[i]));
        }
        i += 1;
    }
    out
}

/// camelCase の語に切る（`GitHubPlugin` → git・hub・plugin）。
fn camel_parts(token: &str) -> Vec<String> {
    let cs: Vec<char> = token.chars().collect();
    let mut parts = Vec::new();
    let mut cur = String::new();
    for (i, &c) in cs.iter().enumerate() {
        let prev_lower = i > 0 && !cs[i - 1].is_uppercase();
        let acronym_end =
            i > 0 && cs[i - 1].is_uppercase() && c.is_lowercase() && cur.chars().count() > 1;
        if c.is_uppercase() && prev_lower && !cur.is_empty() {
            parts.push(std::mem::take(&mut cur));
        } else if acronym_end {
            let last = cur.pop().expect("直前の文字");
            parts.push(std::mem::take(&mut cur));
            cur.push(last);
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts.into_iter().map(|p| p.to_lowercase()).collect()
}

/// 行に含まれる一覧の語。語は英数字の連なり（`_`・`-`・`.` は区切り）で、隣り合う camelCase の語の連結も見る。
fn hits(line: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    for token in line
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
    {
        let parts = camel_parts(token);
        for a in 0..parts.len() {
            let mut joined = String::new();
            for p in &parts[a..] {
                joined.push_str(p);
                if let Some(w) = IDP_WORDS.iter().find(|w| **w == joined) {
                    found.push(*w);
                }
            }
        }
    }
    found
}

fn scan(src: &str) -> Vec<(usize, &'static str)> {
    production_lines(src)
        .into_iter()
        .flat_map(|(n, l)| hits(l).into_iter().map(move |w| (n, w)))
        .collect()
}

/// 本番の行にある path 属性（`#[path = ..]`・`#[cfg_attr(.., path = ..)]`・複数行に割れた形）の行番号。
/// 属性の中の識別子 `path` の直後が `=` なら数える（文字列の中は除く）。広めに拒否する側に倒す。
fn path_attr_lines(lines: &[(usize, &str)]) -> Vec<usize> {
    let mut hits = Vec::new();
    let (mut depth, mut in_str) = (0usize, false);
    let mut pending: Option<usize> = None;
    for &(n, line) in lines {
        let b = strip_line_comment(line).as_bytes();
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            if depth == 0 {
                if c == b'#' {
                    let mut j = i + 1;
                    while j < b.len() && (b[j] == b'!' || b[j].is_ascii_whitespace()) {
                        j += 1;
                    }
                    if b.get(j) == Some(&b'[') {
                        depth = 1;
                        i = j;
                    }
                }
            } else if in_str {
                match c {
                    b'\\' => i += 1,
                    b'"' => in_str = false,
                    _ => {}
                }
            } else {
                match c {
                    b'"' => in_str = true,
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            in_str = false;
                            pending = None;
                        }
                    }
                    b'\'' if b.get(i + 2) == Some(&b'\'') => i += 2,
                    b'\'' if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') => i += 3,
                    _ if c.is_ascii_alphabetic() || c == b'_' => {
                        let s = i;
                        while i + 1 < b.len()
                            && (b[i + 1].is_ascii_alphanumeric() || b[i + 1] == b'_')
                        {
                            i += 1;
                        }
                        pending = (&b[s..=i] == b"path").then_some(n);
                    }
                    b'=' if pending.is_some() && b.get(i + 1) != Some(&b'=') => {
                        hits.push(pending.take().expect("pending"));
                    }
                    _ if c.is_ascii_whitespace() => {}
                    _ => pending = None,
                }
            }
            i += 1;
        }
    }
    hits
}

fn body_files() -> Vec<(String, PathBuf)> {
    let mut v = Vec::new();
    for c in BODY_CRATES {
        let src = crates_dir().join(c).join("src");
        let mut files = Vec::new();
        rs_files(&src, &mut files);
        let before = v.len();
        for f in files {
            let rel = f.strip_prefix(&src).expect("src 配下").to_path_buf();
            if !is_test_file(&rel) {
                v.push((format!("{c}/src/{}", rel.display()), f));
            }
        }
        assert!(v.len() > before, "{c}: 走査するファイルが 0 件");
    }
    v
}

#[test]
fn plg25_no_idp_names_in_body_sources() {
    let files = body_files();
    for needed in [
        "core/src/lib.rs",
        "core/src/plugin_registry.rs",
        "core/src/external_login.rs",
    ] {
        assert!(
            files.iter().any(|(n, _)| n == needed),
            "{needed} が走査の対象に無い"
        );
    }
    let mut violations = Vec::new();
    for (name, path) in &files {
        let src = fs::read_to_string(path).unwrap_or_else(|_| panic!("{name} を読めない"));
        // 試験用の名前の `mod` が本番に残ると、そのファイルが走査から外れるため失敗にする。
        for (n, l) in production_lines(&src) {
            if let Some(m) = mod_decl_name(l) {
                assert!(
                    !is_test_name(m),
                    "{name}:{n} 試験用の名前の mod が本番にある"
                );
            }
        }
        for n in path_attr_lines(&production_lines(&src)) {
            violations.push(format!("{name}:{n} path 属性（走査の外を読み込みうる）"));
        }
        for (n, w) in scan(&src) {
            violations.push(format!("{name}:{n} {w}"));
        }
    }
    assert!(
        violations.is_empty(),
        "接続先の名前が本体にある: {violations:?}"
    );
}

// 以下は走査自身の確認（陽性対照・陰性対照）。

#[test]
fn every_word_is_detected_in_each_form() {
    for w in IDP_WORDS {
        let mut cap = w.to_string();
        cap[..1].make_ascii_uppercase();
        for line in [
            format!("let is_{w} = true;"),
            format!("match id {{ \"{w}\" => 1, _ => 0 }}"),
            format!("const U: &str = \"https://accounts.{w}.com/x\";"),
            format!("struct {cap}Client;"),
            format!("fn use_{cap}() {{}}"),
        ] {
            assert!(
                scan(&line).iter().any(|(_, x)| x == &w),
                "検出できない: {w} / {line}"
            );
        }
    }
}

#[test]
fn camel_case_names_are_detected() {
    for line in [
        "struct GitHubPlugin;",
        "let c = OktaClient::new();",
        "let x = isGoogle;",
    ] {
        assert!(!scan(line).is_empty(), "{line}");
    }
}

#[test]
fn branch_added_to_real_registry_is_detected() {
    let path = crates_dir().join("core/src/plugin_registry.rs");
    let src = fs::read_to_string(path).expect("plugin_registry.rs");
    assert!(scan(&src).is_empty(), "変異の前に検出がある");
    let anchor = "        if self.contains(descriptor.plugin_id()) {";
    assert_eq!(
        src.matches(anchor).count(),
        1,
        "差し込み位置の目印が見つからない"
    );
    let mutated = src.replace(
        anchor,
        &format!(
            "        if descriptor.plugin_id().as_str() == \"google\" {{ return Ok(()); }}\n{anchor}"
        ),
    );
    assert!(!scan(&mutated).is_empty(), "変異を検出できない");
}

#[test]
fn violation_after_cfg_test_items_is_detected_with_line() {
    let src = "\
#[cfg(test)]
mod a;
#[cfg(test)]
fn b() {
    let google = 1;
}
#[cfg(test)]
fn c() { let github = 1; }
#[cfg(test)]
mod tests {
    fn d() {
        let okta = 1;
    }
}
fn prod() {
    let slack = 1;
}
";
    assert_eq!(scan(src), vec![(16, "slack")]);
}

#[test]
#[should_panic(expected = "終わりが見つからない")]
fn unclosed_cfg_test_item_panics() {
    let _ = production_lines("#[cfg(test)]\nfn a() {\n    let x = 1;\n");
}

#[test]
fn legitimate_code_has_no_hits() {
    for line in [
        "match method { ExternalAuthMethod::Oidc | ExternalAuthMethod::OAuth => {} Saml => return }",
        "for line in text.lines() {",
        "let h = x.wrapping_mul(31);",
        "let ok_target = 1;",
        "use aws_lc_rs::digest;",
        "// google は例",
        "/// GitHub は例",
    ] {
        assert!(scan(line).is_empty(), "誤検出: {line}");
    }
}

#[test]
fn trailing_comment_does_not_hide_following_production_code() {
    let src = "\
#[cfg(test)]
use a::b; // 試験用
fn p1() { let google = 1; }
#[cfg(test)]
mod t {
    fn x() {}
} // 終わり
fn p2() { let okta = 1; }
#[cfg(test)]
const U: &str = \"https://x\"; // c
fn p3() { let slack = 1; }
";
    let hit: Vec<_> = scan(src).into_iter().map(|(_, w)| w).collect();
    assert_eq!(hit, vec!["google", "okta", "slack"]);
}

#[test]
fn mod_declarations_with_visibility_or_comment_are_parsed() {
    for (line, name) in [
        ("mod tests;", "tests"),
        ("pub mod tests;", "tests"),
        ("pub(crate) mod test_support;", "test_support"),
        ("pub(super) mod tests;", "tests"),
        ("pub(in crate::a) mod x_tests {", "x_tests"),
        ("pub(crate) mod tests; // 試験", "tests"),
        ("    mod tests { // c", "tests"),
    ] {
        assert_eq!(mod_decl_name(line), Some(name), "{line}");
        assert!(is_test_name(name));
    }
    assert_eq!(mod_decl_name("pub fn f() {}"), None);
    assert_eq!(mod_decl_name("pub modem;"), None);
}

fn path_hits(src: &str) -> Vec<usize> {
    path_attr_lines(&production_lines(src))
}

#[test]
fn path_attributes_in_production_are_rejected_in_each_form() {
    for src in [
        "#[path=\"x.rs\"]\nmod m;\n",
        "#[path = \"x.rs\"]\nmod m;\n",
        "# [ path = \"x.rs\" ]\nmod m;\n",
        "#[cfg_attr(unix, path = \"x.rs\")]\nmod m;\n",
        "#[cfg_attr(\n    unix,\n    path = \"x.rs\"\n)]\nmod m;\n",
        "#[cfg_attr(\n    unix,\n    path\n        = \"x.rs\"\n)]\nmod m;\n",
        "#[cfg_attr(a, cfg_attr(b, path = \"x.rs\"))]\nmod m;\n",
        "#![path = \"x.rs\"]\n",
        "mod a {\n    #[path = \"x.rs\"]\n    mod m;\n}\n",
        "#[cfg(test)]\nmod t;\n#[path = \"x.rs\"]\nmod m;\n",
    ] {
        assert!(!path_hits(src).is_empty(), "検出できない: {src}");
    }
    assert_eq!(
        path_hits("fn f() {}\n#[cfg_attr(\n  a,\n  path = \"x\"\n)]\nmod m;\n"),
        vec![4]
    );
}

#[test]
fn path_like_code_is_not_rejected() {
    for src in [
        "#[cfg(test)]\n#[path = \"x.rs\"]\nmod t;\n",
        "#[cfg(test)]\nmod tests {\n    #[path = \"x.rs\"]\n    mod m;\n}\n",
        "fn f(path: &str) {\n    let path = path.len();\n    let _ = path == 1;\n}\n",
        "struct S {\n    path: String,\n}\nfn g(s: &S) -> bool { s.path == s.path }\n",
        "#[derive(Debug)]\nstruct S;\n",
        "#[cfg(feature = \"path\")]\nfn f() {}\n",
        "#[doc = \"path = x\"]\nfn f() {}\n",
        "// #[path = \"x.rs\"]\nfn f() {}\n",
        "use std::path::Path;\nfn f(_: &Path) {}\n",
    ] {
        assert!(path_hits(src).is_empty(), "誤検出: {src}");
    }
}
