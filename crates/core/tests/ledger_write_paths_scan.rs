//! 台帳へ書く経路の走査（`ORST-12`・`AUDB-68`）。
//!
//! 読み方: `crates/core/src` の本番の部分で、次の識別子の呼び出し（`fn` の定義を除く。メソッド形と
//! `Trait::method` 形の両方）が `src/ledger_append.rs` にだけあることを見る。追記はちょうど 1 件。
//! 欠番の操作・再適用・台帳の ID の登録は、呼び出しがどのファイルにも無いことを見る（`AUDB-70`・`ORST-5`）。結線の条件
//! （`ORST-13` の固定など）は未決で、core から結線する変更が `UNWIRED` の行を外す。
//! 除くもの: コメント・文字列、ファイル名が `tests.rs`・`*_tests.rs` か `tests/` の下のもの（試験の module）、
//! `#[cfg(test)]` の付いた波括弧の module。
//! あわせて全 crate の `src` で、本人の状態を変える呼び出しと入力の構築の場所を固定し（`LIFE-49`）、入口の要求の欄を固定する。
//! 見えない範囲: マクロ生成、別の名前で取り込んだ呼び出し、組込み先の repo の呼び出し。
//! 本人の状態のほかの語は、他の crate（参照実装など）の呼び出しも見えない。
//! 発見的で、人のセキュリティレビュー（`TASK-83`）の代わりにならず、`ORST-12` の確定でもない（`ACPT-7`）。

use std::fs;
use std::path::{Path, PathBuf};

const SITE: &str = "ledger_append.rs";
const APPEND: &str = "append_ledger_entry";
const UPDATES: [&str; 6] = [
    "revoke_credential_with_notice",
    "complete_recovery",
    "apply_ledger_mark",
    "suspend_principal",
    "resume_principal",
    "delete_principal",
];

// 台帳の ID の登録と欠番の操作は、運用の手順で人が呼ぶ。本体は呼ばない（自動で呼ばない。#8234・#8145）。
const UNWIRED: [&str; 3] = [
    "settle_ledger_gaps",
    "reapply_ledger_records",
    "register_ledger_id",
];

fn is_id(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// 行コメント・ブロックコメント・文字列・文字リテラルの中身を落とす（生文字列は `#` の数まで見る）。
fn strip(src: &str) -> String {
    let b: Vec<char> = src.chars().collect();
    let at = |i: usize| b.get(i).copied();
    let mut out = String::with_capacity(src.len());
    let (mut i, mut depth) = (0, 0usize);
    while i < b.len() {
        let c = b[i];
        if c == '/' && at(i + 1) == Some('*') {
            depth += 1;
            i += 2;
        } else if depth > 0 {
            if c == '*' && at(i + 1) == Some('/') {
                depth -= 1;
                i += 1;
            }
            i += 1;
        } else if c == '/' && at(i + 1) == Some('/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == 'r' && matches!(at(i + 1), Some('"' | '#')) {
            let hashes = b[i + 1..].iter().take_while(|&&h| h == '#').count();
            if at(i + 1 + hashes) != Some('"') {
                out.push(c);
                i += 1;
                continue;
            }
            i += hashes + 2;
            while i < b.len() && !(b[i] == '"' && (1..=hashes).all(|k| at(i + k) == Some('#'))) {
                i += 1;
            }
            i += 1 + hashes;
            out.push(' ');
        } else if c == '"' {
            i += 1;
            while i < b.len() && b[i] != '"' {
                i += if b[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            out.push(' ');
        } else if c == '\'' && at(i + 1) == Some('\\') {
            i += 3;
            while i < b.len() && b[i] != '\'' {
                i += 1;
            }
            i += 1;
        } else if c == '\'' && at(i + 2) == Some('\'') {
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// `#[cfg(test)]` の直後の波括弧の module を落とす。
fn without_test_modules(stripped: &str) -> String {
    const MARK: &str = "#[cfg(test)]";
    let mut out = String::new();
    let mut rest = stripped;
    while let Some(pos) = rest.find(MARK) {
        let (head, tail) = rest.split_at(pos);
        out.push_str(head);
        let tail = &tail[MARK.len()..];
        let item = tail.trim_start();
        let is_module = item.starts_with("mod ") || item.starts_with("pub(crate) mod ");
        let brace = tail.find('{');
        let semicolon = tail.find(';');
        match brace {
            Some(open) if is_module && semicolon.is_none_or(|s| open < s) => {
                let mut depth = 0usize;
                let mut end = tail.len();
                for (i, c) in tail[open..].char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = open + i + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                rest = &tail[end..];
            }
            _ => rest = tail,
        }
    }
    out.push_str(rest);
    out
}

/// `fn` の定義でない識別子の出現数。
fn uses(src: &str, ident: &str) -> usize {
    let s = without_test_modules(&strip(src));
    s.match_indices(ident)
        .filter(|&(pos, _)| {
            let before = &s[..pos];
            let after = s[pos + ident.len()..].chars().next();
            let whole = !before.chars().next_back().is_some_and(is_id) && !after.is_some_and(is_id);
            let trimmed = before.trim_end();
            let definition = trimmed
                .strip_suffix("fn")
                .is_some_and(|head| !head.ends_with(is_id));
            whole && !definition
        })
        .count()
}

fn is_test_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name == "tests.rs"
        || name.ends_with("_tests.rs")
        || path.components().any(|c| c.as_os_str() == "tests")
}

fn production_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            production_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// 違反の一覧（`相対パス: 識別子: 件数`）。
fn violations(files: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    let mut appends = 0;
    for (path, src) in files {
        let n = uses(src, APPEND);
        appends += n;
        for ident in UNWIRED {
            let n = uses(src, ident);
            if n > 0 {
                found.push(format!("{path}: {ident}: {n}"));
            }
        }
        for ident in UPDATES.iter().chain([&APPEND]) {
            let n = uses(src, ident);
            if n > 0 && path != SITE {
                found.push(format!("{path}: {ident}: {n}"));
            }
        }
    }
    if appends != 1 {
        found.push(format!("{APPEND}: total {appends}"));
    }
    found
}

fn sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = Vec::new();
    production_files(&root, &mut paths);
    paths
        .iter()
        .map(|p| (p.strip_prefix(&root).expect("under src"), p))
        .filter(|(rel, _)| !is_test_file(rel))
        .map(|(rel, p)| {
            (
                rel.to_string_lossy().into_owned(),
                fs::read_to_string(p).expect("read"),
            )
        })
        .collect()
}

#[test]
fn orst12_ledger_and_ledger_backed_updates_have_one_site() {
    let files = sources();
    let site = files.iter().find(|(p, _)| p == SITE).expect("site exists");
    for ident in UPDATES {
        assert_eq!(uses(&site.1, ident), 1, "{ident}");
    }
    assert_eq!(violations(&files), Vec::<String>::new());
}

/// 追記した記録は、追記の戻り（台帳の ID と番号）からだけ組み立てる。登録した ID などを付けて作らない（#8234）。
#[test]
fn orst12_the_site_builds_records_from_receipts_only() {
    let files = sources();
    let (_, src) = files.iter().find(|(p, _)| p == SITE).expect("site exists");
    let site = strip(src);
    assert_eq!(site.matches("LedgerRecord::from_entry(").count(), 1);
    assert_eq!(site.matches("LedgerRecord::new").count(), 0);
    // 戻りを作り直して別の ID を付ける形も置かない。
    assert_eq!(site.matches("LedgerReceipt::new").count(), 0);
}

/// 自己試験: 合成した違反を検出し、定義・コメント・文字列・試験の module は数えない。
#[test]
fn orst12_scan_detects_synthetic_violations() {
    let file = |p: &str, s: &str| (p.to_string(), s.to_string());
    let site = file(SITE, "fn f(l: L) { l.append_ledger_entry(&e); }");
    assert!(violations(std::slice::from_ref(&site)).is_empty());
    for bad in [
        "fn g(l: L) { l.append_ledger_entry(&e); }",
        "fn g(l: L) { TombstoneLedger::append_ledger_entry(l, &e); }",
        "fn g(r: R) { r.revoke_credential_with_notice(x); }",
        "fn g(f: F) { RecoveryFlowStore::complete_recovery(f, x); }",
        "fn g(a: A) { a.apply_ledger_mark(&m); }",
        "fn g(p: P) { p.suspend_principal(x); }",
        "fn g(p: P) { PrincipalStateStore::resume_principal(p, x); }",
        "fn g(p: P) { p.delete_principal(x); }",
        "fn g(a: A) { a.settle_ledger_gaps(&x); }",
        "fn g(a: A) { LedgerApplicationStore::settle_ledger_gaps(a, &x); }",
        "fn g(a: A) { a.reapply_ledger_records(&b); }",
        "fn g(a: A) { LedgerApplicationStore::reapply_ledger_records(a, &b); }",
    ] {
        let files = [site.clone(), file("other.rs", bad)];
        assert!(!violations(&files).is_empty(), "{bad}");
    }
    assert!(!violations(&[]).is_empty());
    let at_site = file(
        SITE,
        "fn f(l: L, a: A) { l.append_ledger_entry(&e); a.settle_ledger_gaps(&x); }",
    );
    assert!(!violations(&[at_site]).is_empty());
    let ignored = "// x.complete_recovery()\nfn complete_recovery() { \"append_ledger_entry\"; }\n\
        #[cfg(test)]\nmod tests { fn t() { if a { r.complete_recovery(x); } } }\n\
        fn complete_recovery_ledger_first() {}";
    assert!(violations(&[site, file("other.rs", ignored)]).is_empty());
}

/// 本人の状態を変える保存の呼び出しと、その入力の構築（`LIFE-49`）。
const STATE_CHANGES: [&str; 6] = [
    "suspend_principal",
    "resume_principal",
    "delete_principal",
    "PrincipalSuspension::new",
    "PrincipalResumption::new",
    "PrincipalDeletion::new",
];

/// 出現してよいファイル（各 1 件）。本体の台帳先行の入口と、契約テストの本体だけ。
const STATE_CHANGE_FILES: [&str; 2] = [
    "core/src/ledger_append.rs",
    "db-tests/src/contract/principal_state.rs",
];

/// `crates/*/src` の本番の部分（`crates/` からの相対パスと中身）と、走査した crate の数。
fn workspace_sources() -> (Vec<(String, String)>, usize) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates");
    let mut paths = Vec::new();
    let mut crates = 0;
    for entry in fs::read_dir(root).expect("read crates") {
        let src = entry.expect("entry").path().join("src");
        if src.is_dir() {
            crates += 1;
            production_files(&src, &mut paths);
        }
    }
    let files = paths
        .iter()
        .map(|p| (p.strip_prefix(root).expect("under crates"), p))
        .filter(|(rel, _)| !is_test_file(rel))
        .map(|(rel, p)| {
            (
                rel.to_string_lossy().into_owned(),
                fs::read_to_string(p).expect("read"),
            )
        })
        .collect();
    (files, crates)
}

/// 期待（表のファイルに各 1 件、ほかは 0 件）と違う出現の一覧。
fn state_change_violations(files: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for ident in STATE_CHANGES {
        for site in STATE_CHANGE_FILES {
            let n: usize = files
                .iter()
                .filter(|(p, _)| p == site)
                .map(|(_, src)| uses(src, ident))
                .sum();
            if n != 1 {
                found.push(format!("{site}: {ident}: {n}"));
            }
        }
        for (path, src) in files {
            let n = uses(src, ident);
            if n > 0 && !STATE_CHANGE_FILES.contains(&path.as_str()) {
                found.push(format!("{path}: {ident}: {n}"));
            }
        }
    }
    found
}

/// 構造体の欄の名前（宣言順）。
fn fields(src: &str, name: &str) -> Vec<String> {
    let s = strip(src);
    let head = format!("struct {name}<'a> {{");
    let start = s.find(&head).expect("struct") + head.len();
    let body = &s[start..start + s[start..].find('}').expect("struct end")];
    body.split(',')
        .filter_map(|field| field.split_once(':'))
        .map(|(name, _)| name.split_whitespace().last().expect("name").to_owned())
        .collect()
}

const ENTRY_FILE: &str = "principal_state_change.rs";
const ADMIN_REQUEST: [&str; 5] = ["presented", "target", "human_confirmed", "now_ms", "window"];
const OWN_REQUEST: [&str; 3] = ["presented", "now_ms", "window"];

// LIFE-49: 本人の状態を変える経路は、本体の台帳先行の入口だけ。
#[test]
fn life_49_state_changes_have_no_other_path_in_any_crate() {
    let (files, crates) = workspace_sources();
    assert!(
        crates >= 10 && files.len() >= 200,
        "{crates} {}",
        files.len()
    );
    assert_eq!(state_change_violations(&files), Vec::<String>::new());
}

// LIFE-49・HAPR-3: 入口の要求は、操作者・役割・組織・自動処理を指定する欄を持たない。
#[test]
fn life_49_the_requests_take_no_actor_organization_or_automation() {
    let files = sources();
    let (_, src) = files.iter().find(|(p, _)| p == ENTRY_FILE).expect("entry");
    assert_eq!(fields(src, "PrincipalStateChangeRequest"), ADMIN_REQUEST);
    assert_eq!(fields(src, "OwnPrincipalDeleteRequest"), OWN_REQUEST);
}

/// 自己試験: 別の crate の呼び出しと、要求に足した欄を検出する。
#[test]
fn life_49_scan_detects_synthetic_paths_and_fields() {
    let (files, _) = workspace_sources();
    for bad in [
        "fn g(p: P) { p.suspend_principal(x); }",
        "fn g(p: P) { PrincipalStateStore::delete_principal(p, x); }",
        "fn g() { PrincipalResumption::new(a, b, c); }",
    ] {
        let mut added = files.clone();
        added.push(("backend/src/lib.rs".to_owned(), bad.to_owned()));
        assert_eq!(state_change_violations(&added).len(), 1, "{bad}");
    }
    let entry = sources();
    let (_, src) = entry.iter().find(|(p, _)| p == ENTRY_FILE).expect("entry");
    for extra in ["actor", "organization"] {
        let head = "struct OwnPrincipalDeleteRequest<'a> {";
        let added = src.replace(head, &format!("{head} pub(crate) {extra}: PrincipalId,"));
        assert_ne!(fields(&added, "OwnPrincipalDeleteRequest"), OWN_REQUEST);
    }
}
