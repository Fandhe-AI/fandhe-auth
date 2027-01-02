//! TASK-718 2/10: `src/contract/` の全ての表が、入口の一覧（`suite::TABLES`）か
//! 0 件の表の一覧（`suite::EMPTY_TABLES`）にある。足し忘れを試験で落とす（AUDB-6）。

use fandhe_auth_db_tests::suite::{EMPTY_TABLES, HOST_PORTS, HOST_PORTS_WITHOUT_ENTRY, TABLES};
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

/// コメントでない行で `contract::port` の部品を使うか。`pending_port` などの別名は数えない。
///
/// 直の指定に加え、`use` の文は複数行やまとめた形でも読む。`port` と、`contract` か `super` の
/// 両方の語があれば数える（余分に数えた場合は一覧との不一致で落ちる）。
fn uses_port_parts(source: &str) -> bool {
    let code: String = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    if code.contains("contract::port::") || code.contains("super::port::") {
        return true;
    }
    code.split(';').any(|statement| {
        let mut tokens = statement.split_whitespace();
        if !tokens.any(|t| t == "use") {
            return false;
        }
        let tree = tokens.collect::<Vec<_>>().join(" ");
        let has = |name: &str| {
            tree.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .any(|word| word == name)
        };
        has("port") && (has("contract") || has("super"))
    })
}

/// `dir` の下で依存ポートの部品を使う、最上位の module の名前を集める。
fn collect_port_modules(dir: &Path, top: Option<&str>, found: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).expect("contract dir") {
        let file = entry.expect("entry").path();
        let stem = file.file_stem().and_then(|s| s.to_str()).expect("name");
        let module = top.unwrap_or(stem);
        if file.is_dir() {
            collect_port_modules(&file, Some(module), found);
        } else if file.extension().is_some_and(|e| e == "rs")
            && uses_port_parts(&std::fs::read_to_string(&file).expect("source"))
        {
            found.insert(module.to_string());
        }
    }
}

#[test]
fn every_port_contract_is_listed_as_a_host_port() {
    let root = std::env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo test");
    let dir = Path::new(&root).join("src/contract");
    let mut found = BTreeSet::new();
    collect_port_modules(&dir, None, &mut found);
    assert!(!found.is_empty(), "no port contract found (AUDB-6)");
    let listed: BTreeSet<String> = HOST_PORTS.iter().map(|p| (*p).to_string()).collect();
    assert_eq!(found, listed);
    assert_eq!(listed.len(), HOST_PORTS.len());
}

/// 依存ポートでない契約。新しい契約は、ここか `HOST_PORTS` のどちらかに足す。
const NOT_HOST_PORTS: &[&str] = &[
    "audit",
    "auth_code",
    "credential",
    "device_request",
    "enrollment",
    "external",
    "identity_link",
    "invitation",
    "issuance",
    "issuance_transfer",
    "ledger_application",
    "ledger_backed",
    "ledger_effects",
    "ledger_identity",
    "ledger_invitations",
    "ledger_raw_records",
    "ledger_settlement",
    "pairwise_id",
    "pending_authz",
    "plugin",
    "principal",
    "principal_state",
    "rate_limit",
    "recovery_code",
    "recovery_flow",
    "revocation",
    "session",
    "signing_key",
    "token",
    "tombstone_ledger",
    "type_roundtrip",
    "webauthn_state",
];

/// 部品を使わないポートの契約も、分類しないと落とす。
#[test]
fn every_contract_is_classified_as_a_host_port_or_not() {
    let contracts: BTreeSet<_> = TABLES
        .iter()
        .chain(EMPTY_TABLES)
        .map(|(contract, _)| *contract)
        .collect();
    let classified: BTreeSet<_> = HOST_PORTS.iter().chain(NOT_HOST_PORTS).copied().collect();
    assert_eq!(contracts, classified);
    assert_eq!(classified.len(), HOST_PORTS.len() + NOT_HOST_PORTS.len());
}

#[test]
fn host_ports_have_tables_and_ports_without_entry_have_none() {
    let contracts: BTreeSet<_> = TABLES.iter().map(|(contract, _)| *contract).collect();
    for port in HOST_PORTS {
        assert!(contracts.contains(port), "{port}");
    }
    for port in HOST_PORTS_WITHOUT_ENTRY {
        assert!(!contracts.contains(port), "{port}");
        assert!(!HOST_PORTS.contains(port), "{port}");
    }
}

#[test]
fn the_port_scanner_skips_comments_and_other_port_modules() {
    assert!(uses_port_parts(
        "use crate::contract::port::{Broken, guard};"
    ));
    for source in [
        "use crate::contract::{port::guard, join_all};",
        "use crate::contract::{\n    join_all,\n    port::{Broken, guard},\n};",
        "use crate::{contract::{port}};",
        "use crate::contract::port;",
        "use crate::contract::port as parts;",
        "use super::port::guard;",
        "pub(crate) use super::{join_all, port::guard};",
    ] {
        assert!(uses_port_parts(source), "{source}");
    }
    for source in [
        "//! see [`crate::contract::port::guard`]",
        "use fandhe_auth_client::pending_port::{PendingContext};",
        "use crate::contract::{pending_port, join_all};",
        "use super::pending_port::guard;",
        "use std::net::port;",
    ] {
        assert!(!uses_port_parts(source), "{source}");
    }
}
