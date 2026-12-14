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

/// コメント行と `#[cfg(test)]` の項目（括弧の深さが 0 に戻るまで）を除いた (行番号, 行)。
fn live_lines(src: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut skipping = false;
    let mut opened = false;
    let mut depth: i64 = 0;
    for (i, line) in src.lines().enumerate() {
        let t = line.trim_start();
        if skipping {
            for c in line.chars() {
                match c {
                    '{' => {
                        depth += 1;
                        opened = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            if opened && depth <= 0 {
                skipping = false;
            }
            continue;
        }
        if t.starts_with("#[cfg(test)]") {
            skipping = true;
            opened = false;
            depth = 0;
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

fn contract_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![root.join("db_contract.rs")];
    let dir = root.join("db_contract");
    if let Ok(rd) = fs::read_dir(&dir) {
        let mut sub: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "rs"))
            .collect();
        sub.sort();
        files.extend(sub);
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
