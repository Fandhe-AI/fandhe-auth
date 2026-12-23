//! 画面の応答ヘッダの規則の走査（TASK-772 5/6。`UISF-23`・`CSRF-28`〜`CSRF-32`・`CSRF-51`・`D-2026-12-22-9` の (3)(e)）。
//!
//! 入る範囲: 本番メンバーの `src/` のリテラル・識別子・型の形。本体が承認画面へ渡す側にスクリプトを出す口が無いこと
//! （出力のエスケープは `approval_summary.rs` の単体試験が受け持つ）。`#[cfg(test)] mod` は読まない。
//! 入らない範囲: 組込み先が描く画面とそこへ足すスクリプト、ヘッダの付与の実行、描画後の `script` 要素の数、
//! `UISF-23` の画面のスクリプトの中身とキャッシュのヘッダ、`iframe` の実機の試験（`CSRF-12`）、試験専用 crate のページ。
//! 限界: 発見的な文字列の照合で、マクロ・`concat!`・1 文字ずつの組み立ては見えない。
//! 上の ID を満たした根拠や確定ではなく（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにならない。

mod mutations;
mod rules;

#[expect(dead_code, reason = "字句処理を共有し、この走査は一部だけを使う")]
#[path = "../csrf_gate_switch_scan/lexer.rs"]
mod lexer;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use lexer::{all_attrs, attrs_before, compact, is_ident, mask, match_close};

// 本番メンバー（`scripts/check-crypto-primitives.sh` の PROD_DIRS と同じ）。
const PROD_DIRS: [&str; 6] = [
    "core",
    "secret",
    "db-tests",
    "client",
    "plugin-oidc",
    "backend",
];
// 読むファイル数の下限（書いた時点の数より小さくしない）。空振りで通らない床。
const MIN_SCANNED_FILES: usize = 253;

/// 文字列リテラル 1 つ。`text` はエスケープを解いた中身。
#[derive(Clone)]
pub struct Literal {
    pub line: usize,
    pub text: String,
}

/// 本番のソース 1 件。`code` はコメント・文字列の中身・試験の module を空白にしたもの。
#[derive(Clone)]
pub struct Source {
    pub path: String,
    pub raw: String,
    pub code: String,
    pub literals: Vec<Literal>,
    /// `#[cfg(test)] mod x;` が指す、読まないパス（拡張子なし）。
    test_children: Vec<String>,
}

fn check_balance(code: &str) -> Result<(), String> {
    let mut stack = Vec::new();
    for c in code.bytes() {
        match c {
            b'(' => stack.push(b')'),
            b'[' => stack.push(b']'),
            b'{' => stack.push(b'}'),
            b')' | b']' | b'}' if stack.pop() != Some(c) => return Err("括弧が合わない".into()),
            _ => {}
        }
    }
    match stack.is_empty() {
        true => Ok(()),
        false => Err("括弧が閉じない".into()),
    }
}

/// 文字リテラルの中身を空白にする（`'{'` が括弧の対応を崩さないように）。
fn blank_chars(code: String) -> String {
    let mut out = code.into_bytes();
    let mut i = 0;
    while i + 2 < out.len() {
        let end = match (out[i], out[i + 1]) {
            (b'\'', b'\\') => (i + 3..out.len().min(i + 14)).find(|&j| out[j] == b'\''),
            // 1 文字（UTF-8 は最大 4 バイト）の直後の引用符。ライフタイムは当たらない
            (b'\'', first) => {
                let len = match first {
                    0..0x80 => 1,
                    0x80..0xe0 => 2,
                    0xe0..0xf0 => 3,
                    _ => 4,
                };
                (out.get(i + 1 + len) == Some(&b'\'')).then_some(i + 1 + len)
            }
            _ => None,
        };
        if let Some(j) = end {
            out[i + 1..j].fill(b' ');
            i = j;
        }
        i += 1;
    }
    String::from_utf8(out).expect("文字の全体を空白にする")
}

fn skip_ws(s: &str, i: usize) -> usize {
    i + (s[i..].len() - s[i..].trim_start().len())
}

fn word_at(s: &str, i: usize) -> &str {
    let n = s[i..].bytes().take_while(|c| is_ident(*c)).count();
    &s[i..i + n]
}

/// 子の module を探すディレクトリ（拡張子なしの相対名）。
fn module_dir(path: &str) -> String {
    let (dir, file) = path.rsplit_once('/').expect("相対パス");
    match file {
        "lib.rs" | "main.rs" | "mod.rs" => dir.to_string(),
        _ => path.trim_end_matches(".rs").to_string(),
    }
}

/// 空白にする範囲（開始, 終了）。
type Spans = Vec<(usize, usize)>;

/// `#[cfg(test)] mod` の範囲と、読まない子のパス。`mod` 以外の項目は本番として読む。
fn test_modules(path: &str, code: &str) -> Result<(Spans, Vec<String>), String> {
    let (mut spans, mut children) = (Vec::new(), Vec::new());
    for (at, attr) in all_attrs(code) {
        if attr != "cfg(test)" {
            continue;
        }
        let open = at + code[at..].find('[').ok_or("属性が読めない")?;
        let mut i = skip_ws(code, match_close(code, open).ok_or("属性が閉じない")? + 1);
        // `#[path]` は `#[cfg(test)]` の前後どちらでも、空白があっても拒む
        let mut attrs = attrs_before(code, at).0;
        while code[i..].starts_with('#') {
            let open = skip_ws(code, i + 1);
            let close = match_close(code, open).ok_or("属性が閉じない")?;
            attrs.push(compact(&code[open + 1..close]));
            i = skip_ws(code, close + 1);
        }
        if attrs.iter().any(|a| a.starts_with("path")) {
            return Err("試験の module の #[path] は読めない".into());
        }
        if word_at(code, i) == "pub" {
            i = skip_ws(code, i + 3);
            if code[i..].starts_with('(') {
                i = skip_ws(code, match_close(code, i).ok_or("可視性が閉じない")? + 1);
            }
        }
        if word_at(code, i) != "mod" {
            continue;
        }
        i = skip_ws(code, i + 3);
        let name = word_at(code, i);
        let dir = module_dir(path);
        i = skip_ws(code, i + name.len());
        if code[i..].starts_with(';') {
            children.push(format!("{dir}/{name}"));
            spans.push((at, i + 1));
            continue;
        }
        let close = match_close(code, i).ok_or("mod の波括弧が閉じない")?;
        for (k, _) in code[i..close].match_indices("mod ") {
            let n = word_at(code, i + k + 4);
            if code[skip_ws(code, i + k + 4 + n.len())..].starts_with(';') {
                children.push(format!("{dir}/{name}/{n}"));
            }
        }
        spans.push((at, close + 1));
    }
    Ok((spans, children))
}

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('x') => {
                let h: String = it.by_ref().take(2).collect();
                out.extend(u8::from_str_radix(&h, 16).ok().map(char::from));
            }
            Some('u') => {
                let h: String = it.by_ref().skip(1).take_while(|c| *c != '}').collect();
                let n = u32::from_str_radix(&h.replace('_', ""), 16).ok();
                out.extend(n.and_then(char::from_u32));
            }
            Some('n' | 'r' | 't') => out.push(' '),
            Some('\n') => while it.next_if(|c| c.is_whitespace()).is_some() {},
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// コメントを除いた `text` と、文字列の中身も除いた `code` から、文字列リテラルを取り出す。
fn literals(text: &str, code: &str) -> Result<Vec<Literal>, String> {
    let (t, c) = (text.as_bytes(), code.as_bytes());
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let (start, end, next) = if c[i] == b'"' {
            let j = i + 1 + code[i + 1..].find('"').ok_or("文字列が閉じない")?;
            (i + 1, j, j + 1)
        } else if is_ident(c[i]) {
            let word = word_at(code, i);
            let k = i + word.len();
            let hashes = t[k..].iter().take_while(|&&b| b == b'#').count();
            if !matches!(word, "r" | "br" | "cr") || t.get(k + hashes) != Some(&b'"') {
                i = k;
                continue;
            }
            let start = k + hashes + 1;
            let close = format!("\"{}", "#".repeat(hashes));
            let j = start + text[start..].find(&close).ok_or("raw 文字列が閉じない")?;
            (start, j, j + close.len())
        } else {
            i += 1;
            continue;
        };
        let body = &text[start..end];
        out.push(Literal {
            line: lexer::line_of(text, start),
            // raw 文字列の中のエスケープの形も解いて読む（厳しい側）
            text: unescape(body),
        });
        i = next;
    }
    Ok(out)
}

/// ソース 1 件を読む。読めない形は合格にせず誤りにする。
pub fn parse(path: &str, raw: &str) -> Result<Source, String> {
    let fail = |e: String| format!("{path}: {e}");
    // 閉じない文字列・コメントがあると、末尾に足した目印が消える
    let sentinel = "\nfn end_of_source() {}\n";
    let probe = mask(&format!("{raw}{sentinel}"), true);
    if !probe.ends_with(sentinel) {
        return Err(fail("閉じない文字列かコメントがある".into()));
    }
    let code = blank_chars(mask(raw, true));
    check_balance(&code).map_err(fail)?;
    let (spans, test_children) = test_modules(path, &code).map_err(fail)?;
    let (mut code, mut text) = (code.into_bytes(), mask(raw, false).into_bytes());
    for (from, to) in spans {
        for buf in [&mut code, &mut text] {
            for b in &mut buf[from..to] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
        }
    }
    let code = String::from_utf8(code).map_err(|e| fail(e.to_string()))?;
    let text = String::from_utf8(text).map_err(|e| fail(e.to_string()))?;
    let literals = literals(&text, &code).map_err(fail)?;
    Ok(Source {
        path: path.to_string(),
        raw: raw.to_string(),
        code,
        literals,
        test_children,
    })
}

fn walk(dir: &Path, rel: &str, out: &mut Vec<(String, PathBuf)>) {
    for entry in fs::read_dir(dir).expect("src を読めない") {
        let entry = entry.expect("項目を読めない");
        let name = entry.file_name().into_string().expect("UTF-8 の名前");
        let child = format!("{rel}/{name}");
        if entry.file_type().expect("種類を読めない").is_dir() {
            walk(&entry.path(), &child, out);
        } else if name.ends_with(".rs") {
            out.push((child, entry.path()));
        }
    }
}

/// 本番メンバーの本番のソース（`<member>/src/…`）。読むのは 1 回だけで、写しを返す。
pub fn production_sources() -> Vec<Source> {
    static SOURCES: LazyLock<Vec<Source>> = LazyLock::new(read_production_sources);
    SOURCES.clone()
}

fn read_production_sources() -> Vec<Source> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for member in PROD_DIRS {
        walk(
            &crates.join(member).join("src"),
            &format!("{member}/src"),
            &mut files,
        );
    }
    let sources: Vec<Source> = files
        .iter()
        .map(|(rel, path)| {
            let raw = fs::read_to_string(path).expect("ソースを読めない");
            parse(rel, &raw).expect("読めないソースがある")
        })
        .collect();
    let excluded: Vec<String> = sources
        .iter()
        .flat_map(|s| s.test_children.clone())
        .collect();
    sources
        .into_iter()
        .filter(|s| {
            let stem = s.path.trim_end_matches(".rs");
            !excluded
                .iter()
                .any(|x| stem == x || stem.starts_with(&format!("{x}/")))
        })
        .collect()
}

#[test]
fn scan_covers_production_members() {
    let script = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/check-crypto-primitives.sh"),
    )
    .expect("script を読めない");
    let listed: BTreeSet<&str> = script
        .lines()
        .find_map(|l| l.strip_prefix("PROD_DIRS=("))
        .and_then(|l| l.strip_suffix(')'))
        .expect("PROD_DIRS が無い")
        .split_whitespace()
        .collect();
    assert_eq!(listed, BTreeSet::from(PROD_DIRS));

    let sources = production_sources();
    assert!(
        sources.len() >= MIN_SCANNED_FILES,
        "走査数が下限未満: {}",
        sources.len()
    );
    for path in [
        "core/src/security_headers.rs",
        "core/src/security_headers/response_check.rs",
        "core/src/approval_summary.rs",
        "core/src/approval_confirmation.rs",
        "core/src/approval_exchange.rs",
    ] {
        assert!(sources.iter().any(|s| s.path == path), "対象に無い: {path}");
    }
    assert!(
        !sources.iter().any(|s| s.path.contains("/tests")),
        "試験の module を本番として読んでいる"
    );
}

#[test]
fn production_sources_have_no_violations() {
    let found = rules::all(&production_sources());
    assert!(found.is_empty(), "{found:#?}");
}
