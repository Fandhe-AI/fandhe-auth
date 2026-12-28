//! ソースの字句の走査の補助（`start_tests`・`linked_login_tests` が使う。試験専用）。

use std::path::Path;

/// 注記でない行に `needles` が現れる件数（`(相対パス, 本文)` ごと）。0 件のファイルは除く。
/// `definition` を渡すと、それを含む定義の行も数えない。
pub(super) fn calls_by_file<'a>(
    sources: &'a [(String, String)],
    needles: &[&str],
    definition: Option<&str>,
) -> Vec<(&'a str, usize)> {
    sources
        .iter()
        .map(|(name, src)| {
            let count = src
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .filter(|l| definition.is_none_or(|d| !l.contains(d)))
                .map(|l| needles.iter().map(|n| l.matches(n).count()).sum::<usize>())
                .sum();
            (name.as_str(), count)
        })
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// `external_login` の本番のファイル。試験専用のファイルは除く。
pub(super) fn external_login_sources() -> Vec<(String, String)> {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let read = |p: std::path::PathBuf| std::fs::read_to_string(p).expect("readable source");
    let mut out = vec![(
        "external_login.rs".to_string(),
        read(src.join("external_login.rs")),
    )];
    for entry in std::fs::read_dir(src.join("external_login")).expect("readable source dir") {
        let path = entry.expect("dir entry").path();
        assert!(path.is_file(), "scan does not descend into directories");
        let name = path.file_name().and_then(|n| n.to_str()).expect("name");
        if !name.ends_with("_tests.rs")
            && name != "memory_flow_store.rs"
            && name != "secrecy_scan.rs"
        {
            out.push((name.to_string(), read(path.clone())));
        }
    }
    out.sort();
    out
}

/// `src` の下の本番の `.rs`（`(相対パス, 本文)`）。`*_tests` の名前と、行頭の `#[cfg(test)] mod … {` は除く。
pub(super) fn crate_sources() -> Vec<(String, String)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("readable source dir") {
            let path = entry.expect("dir entry").path();
            let name = path.file_name().and_then(|n| n.to_str()).expect("name");
            let stem = name.strip_suffix(".rs").unwrap_or(name);
            if stem.ends_with("_tests") || stem == "tests" {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, out);
            } else if name.ends_with(".rs") {
                let body = std::fs::read_to_string(&path).expect("readable source");
                let rel = path.strip_prefix(root).expect("under root");
                out.push((rel.to_string_lossy().into_owned(), without_test_mods(&body)));
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort();
    out
}

fn without_test_mods(body: &str) -> String {
    let mut out = String::new();
    let mut lines = body.lines().peekable();
    while let Some(line) = lines.next() {
        let opens = |next: &&str| next.starts_with("mod ") && next.ends_with('{');
        if line == "#[cfg(test)]" && lines.peek().is_some_and(opens) {
            // rustfmt 済みなら、module の閉じは行頭の `}`。
            let _ = lines.find(|l| *l == "}");
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}
