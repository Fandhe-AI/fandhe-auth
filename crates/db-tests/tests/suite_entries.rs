//! TASK-718 2/10: `src/contract/` の全ての表が、入口の一覧（`suite::TABLES`）か
//! 0 件の表の一覧（`suite::EMPTY_TABLES`）にある。足し忘れを試験で落とす（AUDB-6）。

use fandhe_auth_db_tests::suite::{EMPTY_TABLES, TABLES};
use std::collections::BTreeSet;
use std::path::Path;

/// `dir` の下の、`Vec<Case<_>>` を返す `pub fn` の名前を「module::関数」で集める。
fn collect(dir: &Path, prefix: &str, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("contract dir") {
        let file = entry.expect("entry").path();
        let stem = file.file_stem().and_then(|s| s.to_str()).expect("name");
        let module = format!("{prefix}{stem}");
        if file.is_dir() {
            collect(&file, &format!("{module}::"), found);
        } else if file.extension().is_some_and(|e| e == "rs") {
            let source = std::fs::read_to_string(&file).expect("source");
            for name in table_functions(&source) {
                found.push(format!("{module}::{name}"));
            }
        }
    }
}

/// 署名が複数行や `where` 句でも読む。
fn table_functions(source: &str) -> Vec<String> {
    let code: String = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    code.split("pub fn ")
        .skip(1)
        .filter_map(|rest| {
            let signature = rest.split('{').next()?;
            let returned = signature.split_once("->")?.1;
            let returned: String = returned.split_whitespace().collect();
            returned.starts_with("Vec<Case<").then(|| {
                signature
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect()
            })
        })
        .collect()
}

/// 再 export する子 module（`session` など）の表は、親の path で呼ぶので、置き場の名前を畳む。
fn normalized(path: &str) -> (String, String) {
    let mut parts = path.split("::");
    let top = parts.next().unwrap_or_default().to_string();
    let name = path.rsplit("::").next().unwrap_or_default().to_string();
    (top, name)
}

#[test]
fn every_case_table_is_listed_exactly_once() {
    let root = std::env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo test");
    let dir = Path::new(&root).join("src/contract");
    let mut found = Vec::new();
    collect(&dir, "", &mut found);
    assert!(!found.is_empty(), "no table found (AUDB-6)");
    let mut found: Vec<_> = found.iter().map(|p| normalized(p)).collect();
    let mut listed: Vec<_> = TABLES
        .iter()
        .chain(EMPTY_TABLES)
        .map(|(_, table)| normalized(table))
        .collect();
    found.sort();
    listed.sort();
    assert_eq!(found, listed);
}

#[test]
fn every_entry_is_named_after_the_module_of_its_tables() {
    for (contract, table) in TABLES.iter().chain(EMPTY_TABLES) {
        assert_eq!(table.split("::").next(), Some(*contract), "{table}");
    }
    let listed: BTreeSet<_> = TABLES.iter().chain(EMPTY_TABLES).collect();
    assert_eq!(listed.len(), TABLES.len() + EMPTY_TABLES.len());
}

#[test]
fn the_scanner_reads_multi_line_and_where_signatures() {
    let source = [
        "pub fn a<S: X>() -> Vec<Case<S>> {}",
        "pub fn b<",
        "    S: X,",
        ">() -> Vec<Case<S>>",
        "{}",
        "pub fn c<S>() -> Vec<Case<S>>",
        "where",
        "    S: X,",
        "{}",
        "// pub fn d() -> Vec<Case<S>> {}",
        "pub fn e() -> usize {}",
    ]
    .join("\n");
    assert_eq!(table_functions(&source), ["a", "b", "c"]);
}
