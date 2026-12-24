//! PoC の仮の名前の接頭辞が本体の crate のソースに 0 件であることの走査（`RVPG-13`。TASK-382 の 3/4）。
//!
//! 対象は `crates/*/src/` の全 `.rs`。crate は除かず、コメントも数える。
//! 除くのは `#[cfg(test)]` で宣言された `tests.rs`・`*_tests.rs` だけ（発行の試験が針の文字列を持つ）。
//! 発見的な走査で、`concat!`・`format!` で分けて組む名前・マクロ・組込み先の実装は見えない。
//! 人のレビュー（`TASK-83`）の代わりにならず、`RVPG-13` を確定にしない（ACPT-7）。
//! 許可を外す引数・環境変数は置かない。

use std::fs;
use std::path::{Path, PathBuf};

const POC_PREFIX: &str = "urn:fandhe:poc";
/// 走査が空振りしていないことの下限（実数より十分小さい値）。
const MIN_FILES: usize = 100;

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .to_path_buf()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|_| panic!("{} を読めない", path.display()))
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

/// `parent` が `#[cfg(test)]` の直後の行で `stem` の module を宣言しているか。
fn declares_test_module(parent: &str, stem: &str) -> bool {
    let decls = [
        format!("mod {stem};"),
        format!("pub(crate) mod {stem};"),
        format!("pub(super) mod {stem};"),
    ];
    let lines: Vec<&str> = parent.lines().map(str::trim).collect();
    lines
        .windows(2)
        .any(|w| w[0] == "#[cfg(test)]" && decls.iter().any(|d| d == w[1]))
}

/// 名前が試験ファイルの形で、かつ親が試験の時だけ読み込むものだけを除く。
fn is_test_file(path: &Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    if stem != "tests" && !stem.ends_with("_tests") {
        return false;
    }
    let dir = path.parent().expect("親のディレクトリ");
    [
        dir.join("mod.rs"),
        dir.join("lib.rs"),
        dir.with_extension("rs"),
    ]
    .iter()
    .filter(|p| p.is_file())
    .any(|p| declares_test_module(&read(p), stem))
}

/// 接頭辞を含む行の番号（1 始まり）。ASCII の大文字小文字は区別しない。
fn poc_lines(src: &str) -> Vec<usize> {
    src.lines()
        .enumerate()
        .filter(|(_, l)| l.to_ascii_lowercase().contains(POC_PREFIX))
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn rvpg13_no_poc_name_in_sources() {
    let root = crates_dir();
    let mut files = Vec::new();
    for e in fs::read_dir(&root).expect("crates を読めない") {
        let p = e.expect("エントリ").path();
        if p.is_dir() {
            rs_files(&p.join("src"), &mut files);
        }
    }
    let mut scanned = 0;
    let mut found = Vec::new();
    for f in files.iter().filter(|f| !is_test_file(f)) {
        scanned += 1;
        let rel = f.strip_prefix(&root).expect("相対パス");
        for line in poc_lines(&read(f)) {
            found.push(format!("{}:{line}", rel.display()));
        }
    }
    assert!(scanned >= MIN_FILES, "scanned {scanned} files");
    assert!(found.is_empty(), "PoC name prefix found at {found:?}");
}

#[test]
fn self_test_detects_the_prefix_in_any_case_and_in_comments() {
    assert_eq!(poc_lines("const A: &str = \"urn:fandhe:poc:x\";"), [1]);
    assert_eq!(poc_lines("a\nlet b = \"URN:Fandhe:PoC:y\";"), [2]);
    assert_eq!(poc_lines("// urn:fandhe:poc:z"), [1]);
    assert!(poc_lines("\"https://issuer.example/event/session-revoked\"").is_empty());
}

#[test]
fn self_test_excludes_only_cfg_test_modules() {
    assert!(declares_test_module("#[cfg(test)]\nmod tests;\n", "tests"));
    assert!(!declares_test_module("mod tests;\n", "tests"));
    assert!(!declares_test_module(
        "#[cfg(test)]\nmod a;\nmod tests;\n",
        "tests"
    ));
}
