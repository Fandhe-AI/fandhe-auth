//! `ValidConnection`・`ConnectionRegistry` を外へ渡す公開の関数と trait の実装を固定する走査（`PLG-42`）。
//!
//! 検査を通さない作り方（公開の関数・`From`・`Default`・derive）を足すと落ちる。足すときは、検査を通ることを
//! 確かめてから、下の一覧を直す。限界: `use` の別名、マクロが作る項目、型の別名を返す関数は見えない。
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
            "impl ConnectionLookup for ConnectionRegistry",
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
