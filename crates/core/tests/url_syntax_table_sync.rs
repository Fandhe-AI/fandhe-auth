//! URL の規則と base64url の写しの対照表の同期（`LIB-16`・TASK-320）。core と client の表がバイト単位で同一で、
//! 行が重複せず、行数が変わっていないことを確かめる。判定との一致は各 crate の試験が見る。
//! 読めないときは失敗にする。失敗の表示はパスと行番号だけ。

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|_| panic!("unreadable table: {rel}"))
}

/// (core の表, client の表, 行数)
const TABLES: [(&str, &str, usize); 2] = [
    (
        "src/url_syntax/shared_cases.txt",
        "../client/src/url_syntax/shared_cases.txt",
        40,
    ),
    (
        "src/dpop/base64url/shared_cases.txt",
        "../client/src/authorization_start/base64url_cases.txt",
        9,
    ),
];

#[test]
fn tables_are_byte_identical_and_well_formed() {
    for (core_path, client_path, want_rows) in TABLES {
        let (core, client) = (read(core_path), read(client_path));
        assert!(core == client, "tables differ: {core_path}");
        let mut seen = BTreeSet::new();
        for (n, line) in core.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            assert!(line.contains(' '), "{core_path}:{}: bad row", n + 1);
            assert!(seen.insert(line), "{core_path}:{}: duplicate row", n + 1);
        }
        assert_eq!(seen.len(), want_rows, "{core_path}: row count");
    }
}
