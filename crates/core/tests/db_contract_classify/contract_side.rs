//! 契約側（`src/db_contract*`）に DB 固有の語と分類の処理が無いことの走査（AUDB-5・AUDB-30・DPOL-37）。
//!
//! C1: DB 固有の語。C2: 契約側での `StoreError`・`Rejection` の値の構築・参照（分類は実装側の中だけ）。
//! 契約側に C2 が要る段が出たら、走査を緩めず人に伺う。
//! 発見的な走査で、マクロ生成・`use StoreError::*`・行をまたぐ語は見えない。TASK-83 の代わりにならない。
//! 除くのは `//` の行と `#[cfg(test)]` の項目だけ。出力は規則 ID・相対パス:行・語だけで、行の中身は出さない。

use std::fs;
use std::path::{Path, PathBuf};

const C1_EXACT: &[&str] = &[
    "FOR UPDATE",
    "SKIP LOCKED",
    "ON CONFLICT",
    "RETURNING",
    "pg_",
    "sqlx",
    "postgres",
];
const C1_FOLDED: &[&str] = &["sqlstate", "deadlock", "serializ"];
const C2: &[&str] = &[
    "StoreError::Retryable",
    "StoreError::Rejected",
    "StoreError::Unknown",
    "Rejection::",
];

/// 引用符で囲んだ 5 文字の `[0-9A-Z]` で数字を含むもの（SQLSTATE の形）。
fn has_quoted_code(line: &str) -> bool {
    let b = line.as_bytes();
    (0..b.len().saturating_sub(6)).any(|i| {
        b[i] == b'"'
            && b[i + 6] == b'"'
            && b[i + 1..i + 6]
                .iter()
                .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
            && b[i + 1..i + 6].iter().any(|c| c.is_ascii_digit())
    })
}

/// 行の C1 の当たり（語だけを返す）。
pub fn count_c1(line: &str) -> Vec<&'static str> {
    let lower = line.to_ascii_lowercase();
    let mut hits: Vec<&'static str> = C1_EXACT
        .iter()
        .copied()
        .filter(|w| line.contains(w))
        .collect();
    hits.extend(C1_FOLDED.iter().copied().filter(|w| lower.contains(w)));
    if has_quoted_code(line) {
        hits.push("quoted-5-char-code");
    }
    hits
}

fn count_c2(line: &str) -> Vec<&'static str> {
    C2.iter().copied().filter(|w| line.contains(w)).collect()
}

/// 字句の状態（行をまたぐ文字列・ブロックコメント用）。
#[derive(Clone, Copy, Default)]
enum Lex {
    #[default]
    Code,
    Str,
    Raw(usize),
    Block(usize),
}

/// `#[cfg(test)]` の項目の終わりを探す。`{` が開いて閉じる、または `{` の前の `;` で終わる。
/// 文字列・文字リテラル・コメント内の括弧は数えない（DPOL-37）。戻り値は項目が終わったか。
/// 状態は (opened, depth, lex) に持つ。
fn item_ended(text: &str, opened: &mut bool, depth: &mut i64, lex: &mut Lex) -> bool {
    let c: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < c.len() {
        match *lex {
            Lex::Str => {
                if c[i] == '\\' {
                    i += 1;
                } else if c[i] == '"' {
                    *lex = Lex::Code;
                }
            }
            Lex::Raw(n) => {
                if c[i] == '"' && c[i + 1..].iter().take(n).filter(|&&h| h == '#').count() == n {
                    *lex = Lex::Code;
                    i += n;
                }
            }
            Lex::Block(d) => {
                if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    *lex = if d <= 1 { Lex::Code } else { Lex::Block(d - 1) };
                    i += 1;
                } else if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    *lex = Lex::Block(d + 1);
                    i += 1;
                }
            }
            Lex::Code => match c[i] {
                '/' if c.get(i + 1) == Some(&'/') => return false,
                '/' if c.get(i + 1) == Some(&'*') => {
                    *lex = Lex::Block(1);
                    i += 1;
                }
                '"' => *lex = Lex::Str,
                'r' if c[i + 1..].iter().find(|&&h| h != '#') == Some(&'"')
                    && (i == 0 || !(c[i - 1].is_alphanumeric() || c[i - 1] == '_')) =>
                {
                    let n = c[i + 1..].iter().take_while(|&&h| h == '#').count();
                    *lex = Lex::Raw(n);
                    i += n + 1;
                }
                '\'' => {
                    // 文字リテラル（`'{'`・`'\\''` 等）は飛ばす。ライフタイムは閉じ引用符が無い。
                    if c.get(i + 1) == Some(&'\\') {
                        // エスケープの次の文字（`c[i + 2]`）は飛ばし、`c[i + 3..]` から閉じ引用符を探す。
                        // `i` は閉じ引用符の位置に置き、ループ末尾の `i += 1` で直後の文字から読む。
                        if let Some(k) = c
                            .get(i + 3..)
                            .and_then(|r| r.iter().position(|&h| h == '\''))
                        {
                            i += k + 3;
                        }
                    } else if c.get(i + 2) == Some(&'\'') {
                        i += 2;
                    }
                }
                '{' => {
                    *depth += 1;
                    *opened = true;
                }
                '}' => {
                    *depth -= 1;
                    if *opened && *depth <= 0 {
                        return true;
                    }
                }
                ';' if !*opened => return true,
                _ => {}
            },
        }
        i += 1;
    }
    false
}

/// コメント行と `#[cfg(test)]` の項目（`;` で終わる形・括弧の深さが 0 に戻るまでの形）を除いた (行番号, 行)。
fn live_lines(src: &str) -> Vec<(usize, &str)> {
    const ATTR: &str = "#[cfg(test)]";
    let mut out = Vec::new();
    let mut skipping = false;
    let mut opened = false;
    let mut depth: i64 = 0;
    let mut lex = Lex::Code;
    for (i, line) in src.lines().enumerate() {
        let t = line.trim_start();
        if skipping {
            if item_ended(line, &mut opened, &mut depth, &mut lex) {
                skipping = false;
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix(ATTR) {
            // 属性と同じ行に項目が続く形も、その行の残りで終わりを判定する
            opened = false;
            depth = 0;
            lex = Lex::Code;
            skipping = !item_ended(rest, &mut opened, &mut depth, &mut lex);
            continue;
        }
        if t.starts_with("//") {
            continue;
        }
        out.push((i + 1, line));
    }
    out
}

/// (規則 ID, 行番号, 語)。
fn scan(src: &str) -> Vec<(&'static str, usize, &'static str)> {
    let mut v = Vec::new();
    for (n, line) in live_lines(src) {
        v.extend(count_c1(line).into_iter().map(|w| ("C1", n, w)));
        v.extend(count_c2(line).into_iter().map(|w| ("C2", n, w)));
    }
    v
}

/// `.rs` を再帰的に集める（サブディレクトリのモジュールも走査に入れる。読めない場合は失敗させる）。
fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read contract dir")
        .map(|e| e.expect("read dir entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn contract_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![root.join("db_contract.rs")];
    let dir = root.join("db_contract");
    if dir.is_dir() {
        collect_rs(&dir, &mut files);
    }
    files.retain(|p| p.is_file());
    files
}

#[test]
fn contract_side_has_no_db_words_and_no_classification() {
    let files = contract_files();
    assert!(
        files.len() >= 2,
        "no contract files found; scan is not meaningful"
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut report = Vec::new();
    for f in &files {
        let src = fs::read_to_string(f).expect("read contract source");
        let rel = f.strip_prefix(root).unwrap_or(f).display().to_string();
        for (rule, n, w) in scan(&src) {
            report.push(format!("{rule} {rel}:{n} {w}"));
        }
    }
    assert!(
        report.is_empty(),
        "contract side hits:\n{}",
        report.join("\n")
    );
}

#[test]
fn scan_positive_controls() {
    for src in [
        "let s = \"FOR UPDATE\";\n",
        "let s = \"sqlx\";\n",
        "let s = \"SQLSTATE\";\n",
        "let s = \"Deadlock\";\n",
        "let a = \"23505\";\n",
        "fn f() -> StoreError { StoreError::Unknown }\n",
        "let r = Rejection::Expired;\n",
    ] {
        assert!(!scan(src).is_empty(), "{src}");
    }
    // 数字を含まない 5 文字は SQLSTATE の形ではない
    assert!(scan("let a = \"ABCDE\";\n").is_empty());
}

#[test]
fn scan_exclusions_end_correctly() {
    // コメントは除く
    assert!(scan("// FOR UPDATE\n/// sqlstate\n").is_empty());
    // cfg(test) の項目は除くが、閉じた後の行は数える
    let src = "#[cfg(test)]\nmod tests {\n    fn f() { let _ = StoreError::Unknown; }\n}\nlet a = \"23505\";\n";
    let hits = scan(src);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].1, 5);
}

#[test]
fn scan_exclusions_handle_semicolon_and_single_line_items() {
    // 波括弧を持たない項目で解除され、後続の行を数える
    for head in [
        "#[cfg(test)]\nmod t;\n",
        "#[cfg(test)] mod t;\n",
        "#[cfg(test)]\nuse x::y;\n",
        "#[cfg(test)]\nfn f();\n",
        "#[cfg(test)] mod t {}\n",
        "#[cfg(test)] mod t { fn f() {} }\n",
    ] {
        let src = format!("{head}let a = \"23505\";\n");
        assert_eq!(scan(&src).len(), 1, "{head}");
    }
}

#[test]
fn scan_exclusions_ignore_braces_in_strings_and_comments() {
    // 文字列・コメント・文字リテラル・raw 文字列の括弧は項目の終端判定に数えない
    for head in [
        "#[cfg(test)]\nmod t {\n    const S: &str = \"{\";\n}\n",
        "#[cfg(test)]\nmod t {\n    // {\n}\n",
        "#[cfg(test)]\nmod t {\n    /* { */\n}\n",
        "#[cfg(test)]\nmod t {\n    const C: char = '{';\n}\n",
        "#[cfg(test)]\nmod t {\n    const S: &str = r#\"{\"#;\n}\n",
        "#[cfg(test)]\nmod t {\n    const S: &str = \"a\n{\";\n}\n",
        "#[cfg(test)]\nmod t {\n    /* {\n { */\n}\n",
        // エスケープ付き文字リテラルの閉じ引用符の直後の `}` を読み飛ばさない
        "#[cfg(test)]\nmod t { fn f() { let _ = '\\n'} }\n",
        "#[cfg(test)]\nmod t { fn f() { let _ = '\\''} }\n",
    ] {
        let src = format!("{head}let a = \"23505\";\n");
        assert_eq!(scan(&src).len(), 1, "{head}");
    }
    // 項目内の `{` を含む文字列は閉じ括弧を隠さず、項目内の語は数えない
    let src = "#[cfg(test)]\nmod t { const S: &str = \"}\"; fn f() { let _ = StoreError::Unknown; } }\nlet a = \"23505\";\n";
    assert_eq!(scan(src).len(), 1);
}
