//! DB 契約の書き込みの操作の名前と原子性の形の走査（`TASK-584` の 3/8。参照: `AUDB-1`・`AUDB-2`・`AUDB-3`）。
//!
//! 読む範囲は `src/db_contract.rs` と `src/db_contract/*.rs`。`fn` の署名を集め、次の 2 つを 0 件で保つ。
//! 規則の語の一覧は Claude の案で、決定ではない。
//! - R1 汎用の名前: 汎用の動詞だけ、または「汎用の動詞＋汎用の名詞」の名前（領域の名詞を含む名前は検出しない）。
//! - R2 原子性の外出し: 開始・確定・巻き戻し・ロックを操作にする名前、またはトランザクション・接続の型を署名に出す形。
//!
//! 範囲外: trait 単位の汎用 CRUD の走査（#684）、契約テスト本体の語の走査（#683）、make への結線（#685）、
//! `AUDB-2` の変異による検知（`TASK-585`）。
//!
//! 限界: 文字列の照合で、マクロ生成は見えない。行頭が `//` の行だけを読み飛ばす。
//! 〔仮想〕の確認で、`AUDB-1` の確定の範囲を広げない（`ACPT-7`）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::fs;

const VERBS: [&str; 14] = [
    "insert", "update", "upsert", "delete", "put", "set", "save", "write", "store", "execute",
    "exec", "query", "modify", "patch",
];
const NOUNS: [&str; 10] = [
    "row", "rows", "record", "records", "table", "column", "entity", "item", "raw", "any",
];
const TX_WORDS: [&str; 6] = ["begin", "commit", "rollback", "lock", "unlock", "savepoint"];
const TX_TYPES: [&str; 4] = ["Transaction", "Savepoint", "Connection", "Tx<"];

/// `//` で始まる行を除いたソースから、`fn <名前>` と署名（`;` か `{` まで）を集める。
fn signatures(src: &str) -> Vec<(String, String)> {
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = Vec::new();
    let mut rest = code.as_str();
    while let Some(i) = rest.find("fn ") {
        let before_ok = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let after = &rest[i + 3..];
        if before_ok {
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let end = after.find([';', '{']).unwrap_or(after.len());
            if !name.is_empty() {
                out.push((name, after[..end].to_string()));
            }
        }
        rest = after;
    }
    out
}

/// R1（汎用の名前）の違反の理由を返す（無ければ `None`）。
fn r1_violation(name: &str) -> Option<&'static str> {
    let parts: Vec<&str> = name.split('_').collect();
    if VERBS.contains(&name) {
        return Some("R1: 汎用の動詞だけの名前");
    }
    if parts.len() == 2 && VERBS.contains(&parts[0]) && NOUNS.contains(&parts[1]) {
        return Some("R1: 汎用の動詞＋汎用の名詞の名前");
    }
    None
}

/// R2（原子性の外出し）の違反の理由を返す（無ければ `None`）。名前は全トークンを照合する。
fn r2_violation(name: &str, sig: &str) -> Option<&'static str> {
    if name.split('_').any(|p| TX_WORDS.contains(&p)) {
        return Some("R2: 原子性の開始・終了を操作として外に出す名前");
    }
    if TX_TYPES.iter().any(|t| sig.contains(t)) {
        return Some("R2: トランザクション・接続の型を署名に出す");
    }
    None
}

fn contract_sources() -> Vec<(String, String)> {
    let mut files = vec!["src/db_contract.rs".to_string()];
    let mut dir: Vec<String> = fs::read_dir("src/db_contract")
        .expect("src/db_contract を読めない")
        .map(|e| {
            format!(
                "src/db_contract/{}",
                e.unwrap().file_name().to_string_lossy()
            )
        })
        .filter(|p| p.ends_with(".rs"))
        .collect();
    dir.sort();
    files.extend(dir);
    files
        .into_iter()
        .map(|f| {
            let s = fs::read_to_string(&f).unwrap_or_else(|_| panic!("{f} を読めない"));
            (f, s)
        })
        .collect()
}

#[test]
fn detector_catches_generic_shapes() {
    for (n, s) in [
        ("insert", "insert(&self) -> R"),
        ("update_row", "update_row(&self)"),
        ("delete_record", "delete_record(&self)"),
        ("begin", "begin(&self) -> Tx<'_>"),
        ("rollback_all", "rollback_all(&self)"),
        ("consume", "consume(&self, tx: &mut Transaction)"),
        ("acquire_lock", "acquire_lock(&self)"),
        ("create_savepoint", "create_savepoint(&self)"),
    ] {
        assert!(
            r1_violation(n).is_some() || r2_violation(n, s).is_some(),
            "{n} を検出できない"
        );
    }
    for (n, s) in [
        ("consume", "consume(&self, now: u64)"),
        ("register_credential", "register_credential(&self)"),
        ("delete_credential", "delete_credential(&self)"),
        ("revoke_session", "revoke_session(&self)"),
    ] {
        assert!(
            r1_violation(n).is_none() && r2_violation(n, s).is_none(),
            "{n} を誤検出した"
        );
    }
    // R1 と R2 は独立に評価する（R1 の違反が R2 を隠さない）。
    assert!(r1_violation("insert").is_some() && r2_violation("insert", "insert()").is_none());
    assert!(r2_violation("begin", "begin()").is_some() && r1_violation("begin").is_none());
    let sigs = signatures("// fn insert();\npub trait X {\n    fn consume(&self) -> R;\n}\n");
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].0, "consume");
}

#[test]
fn audb_scan_is_not_vacuous() {
    let srcs = contract_sources();
    assert!(srcs.len() >= 15, "走査したファイルが少ない: {}", srcs.len());
    let traits: usize = srcs
        .iter()
        .map(|(_, s)| s.matches("pub trait ").count())
        .sum();
    assert_eq!(traits, 14, "pub trait の数が 14 ではない");
}

#[test]
fn audb_1_write_ops_have_domain_names() {
    for (f, s) in contract_sources() {
        for (n, _) in signatures(&s) {
            if let Some(r) = r1_violation(&n) {
                panic!("{f}: fn {n}: {r}");
            }
        }
    }
}

#[test]
fn audb_2_no_transaction_exposed() {
    for (f, s) in contract_sources() {
        for (n, sig) in signatures(&s) {
            if let Some(r) = r2_violation(&n, &sig) {
                panic!("{f}: fn {n}: {r}");
            }
        }
    }
}
