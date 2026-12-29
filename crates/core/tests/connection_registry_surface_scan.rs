//! `ValidConnection`・`ConnectionRegistry` を外へ渡す公開の関数と trait の実装を固定する走査（`PLG-42`）。
//!
//! 検査を通さない作り方（公開の関数・`From`・`Default`・derive）を足すと落ちる。足すときは、検査を通ることを
//! 確かめてから、下の一覧を直す。あわせて、検査なしで「登録済み」を表していた型と口（`RegisteredConnection`・
//! `ConnectionLookup`）が公開にも crate の中にも無いことと、固定した接続（`PinnedConnection`）を作る所と返す口を固定する。限界: `use` の別名、マクロが作る項目、型の別名を返す関数は見えない。
//! 〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::path::Path;

const TYPES: [&str; 2] = ["ValidConnection", "ConnectionRegistry"];

fn names_type(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| TYPES.contains(&word))
}

/// `source` の中の、対象の型を返す公開の関数・trait の実装・derive。
fn surface(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let header = |at: usize| {
        let mut out = String::new();
        for line in &lines[at..] {
            out.push_str(line.split('{').next().unwrap_or(line).trim());
            out.push(' ');
            if line.contains('{') || line.trim_end().ends_with(';') {
                break;
            }
        }
        out.trim().to_owned()
    };
    let mut found = Vec::new();
    let mut inside = false;
    for (at, line) in lines.iter().enumerate() {
        let code = line.trim_start();
        if code.starts_with("impl") {
            let head = header(at);
            match head.split_once(" for ") {
                Some((_, target)) if names_type(target) => found.push(head.clone()),
                Some(_) => {}
                None => inside = names_type(&head),
            }
        } else if *line == "}" {
            inside = false;
        }
        if code.starts_with("pub ") && code.contains("fn ") {
            let head = header(at);
            if let Some((name, output)) = head.split_once("->")
                && (names_type(output) || (inside && output.contains("Self")))
            {
                let name = name.split("fn ").nth(1).unwrap_or(name);
                let name = name.split(['(', '<']).next().unwrap_or(name);
                found.push(format!("fn {name}"));
            }
        }
        if TYPES
            .iter()
            .any(|t| code.starts_with(&format!("pub struct {t} ")))
        {
            let derives = lines[..at].iter().rev().take_while(|l| l.starts_with("#["));
            found.extend(
                derives
                    .filter(|l| l.contains("derive"))
                    .map(|l| (*l).to_owned()),
            );
        }
    }
    found
}

fn walk(dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            walk(&path, out);
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
            out.extend(surface(&fs::read_to_string(&path).expect("source")));
        }
    }
}

#[test]
fn plg42_only_the_checked_paths_hand_out_connections() {
    let mut found = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "fn connection",
            "fn load",
            "fn load_next",
            "impl fmt::Debug for ConnectionRegistry",
            "impl fmt::Debug for ValidConnection",
        ]
    );
}

// 陽性対照: 検査を通さない作り方を足した形を拾う。
#[test]
fn plg42_the_scan_detects_unchecked_ways_to_make_them() {
    for added in [
        "impl Default for ConnectionRegistry {\n}\n",
        "impl From<ConnectionConfig> for ValidConnection {\n}\n",
        "pub fn unchecked(c: ConnectionConfig) -> ValidConnection {\n}\n",
        "impl ConnectionRegistry {\n    pub fn empty() -> Self {\n    }\n}\n",
        "#[derive(Default)]\npub struct ConnectionRegistry {\n}\n",
    ] {
        assert_eq!(surface(added).len(), 1, "{added}");
    }
}

/// `src` の全ての `.rs`（試験を含む）の、コメントでない行。
fn code_lines(dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            code_lines(&path, out);
        } else if name.ends_with(".rs") {
            let source = fs::read_to_string(&path).expect("source");
            let lines = source.lines().map(str::trim_start);
            out.extend(lines.filter(|l| !l.starts_with("//")).map(str::to_owned));
        }
    }
}

const REMOVED: [&str; 2] = ["RegisteredConnection", "ConnectionLookup"];

/// 外した型と口の名前、`PinnedConnection` を作る式、`PinnedConnection` を返す公開の関数。
fn unchecked_ways(lines: &[String]) -> (Vec<&'static str>, usize, Vec<String>) {
    let word = |line: &str, w: &str| {
        line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|part| part == w)
    };
    let removed = REMOVED
        .into_iter()
        .filter(|name| lines.iter().any(|l| word(l, name)))
        .collect();
    let built = lines
        .iter()
        .filter(|l| l.contains("PinnedConnection {"))
        .filter(|l| !l.contains("struct ") && !l.starts_with("impl") && !l.contains("->"))
        .count();
    let returned = lines
        .iter()
        .filter(|l| l.starts_with("pub ") && l.contains("fn "))
        .filter(|l| {
            l.split_once("->")
                .is_some_and(|(_, output)| word(output, "PinnedConnection"))
        })
        .map(|l| l.trim_end_matches([' ', '{']).to_owned())
        .collect();
    (removed, built, returned)
}

#[test]
fn plg42_no_unchecked_way_to_say_registered_remains() {
    let mut lines = Vec::new();
    code_lines(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut lines,
    );
    let (removed, built, mut returned) = unchecked_ways(&lines);
    assert_eq!(removed, Vec::<&str>::new());
    // `begin_external_login` の 1 か所だけが固定した接続を作る。
    assert_eq!(built, 1);
    // 接続 ID の重ねた確かめは登録簿の引きが完全一致なので、呼び出しを外しても動きの試験では分からない。
    let check = "require_exact_id(found, request.connection_id())?;";
    assert_eq!(lines.iter().filter(|l| l.as_str() == check).count(), 1);
    returned.sort_unstable();
    assert_eq!(
        returned,
        [
            "pub fn pinned(&self) -> &PinnedConnection",
            "pub fn pinned(&self) -> &PinnedConnection",
        ]
    );
}

// 陽性対照: 外した型を戻す形、固定した接続を別の所で作る形・返す公開の関数を足す形を拾う。
#[test]
fn plg42_the_scan_detects_the_removed_ways() {
    let one = |line: &str| unchecked_ways(&[line.to_owned()]);
    assert_eq!(one("pub struct RegisteredConnection {").0, [REMOVED[0]]);
    assert_eq!(one("pub(crate) trait ConnectionLookup {").0, [REMOVED[1]]);
    assert_eq!(one("let pinned = PinnedConnection {").1, 1);
    assert_eq!(
        one("pub fn unchecked(id: ConnectionId) -> PinnedConnection {").2,
        ["pub fn unchecked(id: ConnectionId) -> PinnedConnection"]
    );
}
