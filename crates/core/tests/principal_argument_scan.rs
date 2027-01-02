//! passkey の操作の要求の型が、認証済みの主体を必須で受けることの走査（`PKEY-41`。`TASK-781` 6/8）。
//!
//! 見るもの: 3 つの要求の型の主体の欄、操作のファイル（`src` 直下の `passkey_*.rs` を含む）に生のセッションの値の型が無いこと、
//! 主体を組み立てる箇所が 1 つで欄が非公開なこと。
//! 主体を作れるのは定義のファイルとその子 module だけなので、組み立ての走査はそこに限る。
//! 発見的な走査で（別名・マクロ経由は見えない）、人のレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::path::Path;

const REQUESTS: [(&str, &str); 3] = [
    ("passkey_add.rs", "PasskeyAddStartRequest"),
    ("passkey_add.rs", "PasskeyAddFinishRequest"),
    ("passkey_delete.rs", "PasskeyDeleteRequest"),
];

const FIELD: &str = "pub(crate) principal: AuthenticatedPrincipal<'a>,";
const DEFINITION: &str = "authenticated_principal.rs";
const CHILD_DIR: &str = "authenticated_principal";

fn src_path(rel: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(rel)
}

/// 行コメントを除いた本文。
fn read(rel: &str) -> String {
    let text = fs::read_to_string(src_path(rel)).unwrap_or_else(|_| panic!("{rel} を読めない"));
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// `struct <name><'a> { … }` の欄の行。
fn fields<'s>(src: &'s str, name: &str) -> Option<Vec<&'s str>> {
    let (_, rest) = src.split_once(&format!("struct {name}<'a> {{"))?;
    let (body, _) = rest.split_once('}')?;
    Some(
        body.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect(),
    )
}

fn takes_principal(src: &str, name: &str) -> bool {
    fields(src, name).is_some_and(|f| f.contains(&FIELD))
}

fn names_presented_session(src: &str) -> bool {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|w| w == "PresentedSession")
}

/// 値を組み立てる形の出現数。型の宣言は数えない。
fn construction_sites(src: &str) -> usize {
    let named = src.matches("AuthenticatedPrincipal {").count();
    let declared = src.matches("struct AuthenticatedPrincipal {").count();
    let turbofish = src.matches("AuthenticatedPrincipal::<").count();
    src.matches("Self {").count() + named + turbofish - declared
}

fn fields_are_private(src: &str) -> bool {
    fields(src, "AuthenticatedPrincipal")
        .is_some_and(|f| !f.is_empty() && f.iter().all(|l| !l.starts_with("pub")))
}

fn definition_sources() -> Vec<String> {
    let mut out = vec![read(DEFINITION)];
    for entry in fs::read_dir(src_path(CHILD_DIR)).expect("子 module の置き場") {
        let name = entry.expect("エントリ").file_name();
        let name = name.to_str().expect("ファイル名");
        out.push(read(&format!("{CHILD_DIR}/{name}")));
    }
    out
}

#[test]
fn pkey41_every_passkey_request_requires_the_principal() {
    for (file, name) in REQUESTS {
        assert!(takes_principal(&read(file), name), "{name}");
    }
}

#[test]
fn pkey41_operations_do_not_take_the_raw_session_value() {
    for (file, _) in REQUESTS {
        assert!(!names_presented_session(&read(file)), "{file}");
    }
}

// 新しく足した passkey の操作のファイルも見る（一覧への書き足し忘れを止める）。
#[test]
fn pkey41_no_passkey_file_names_the_raw_session_value() {
    let mut seen = 0;
    for entry in fs::read_dir(src_path("")).expect("src") {
        let name = entry.expect("エントリ").file_name();
        let name = name.to_str().expect("ファイル名");
        if !name.starts_with("passkey_") || !name.ends_with(".rs") || name.ends_with("_tests.rs") {
            continue;
        }
        seen += 1;
        assert!(!names_presented_session(&read(name)), "{name}");
    }
    assert!(seen >= 4, "対象が減っている: {seen}");
}

// 主体を受ける要求が増えたら、上の一覧と契約テストの `ENTRANCES`（`credential_kind_contract_tests.rs`）の両方に足す。
#[test]
fn pkey41_every_request_with_a_principal_is_listed() {
    let mut found = 0;
    for entry in fs::read_dir(src_path("")).expect("src") {
        let name = entry.expect("エントリ").file_name();
        let name = name.to_str().expect("ファイル名");
        if name.starts_with("passkey_") && name.ends_with(".rs") && !name.ends_with("_tests.rs") {
            found += read(name).matches(FIELD).count();
        }
    }
    assert_eq!(found, REQUESTS.len(), "一覧と `ENTRANCES` に足す");
}

#[test]
fn pkey41_the_principal_is_built_in_one_place() {
    let sources = definition_sources();
    let total: usize = sources.iter().map(|s| construction_sites(s)).sum();
    assert_eq!(total, 1);
    assert!(fields_are_private(&sources[0]));
}

// 陰性対照: 写しを壊すと検出する。
#[test]
fn broken_copies_are_detected() {
    for (file, name) in REQUESTS {
        let src = read(file);
        for broken in [
            src.replace(FIELD, ""),
            src.replace(
                FIELD,
                "pub(crate) principal: Option<AuthenticatedPrincipal<'a>>,",
            ),
            src.replace(FIELD, "pub(crate) presented: &'a PresentedSession,"),
        ] {
            assert!(broken != src, "{name}: 壊せていない");
            assert!(!takes_principal(&broken, name), "{name}");
        }
        let raw = format!("{src}use crate::db_contract::PresentedSession;\n");
        assert!(names_presented_session(&raw), "{file}");
    }

    let definition = read(DEFINITION);
    let second = format!("{definition}fn forge() {{ let _ = AuthenticatedPrincipal {{ }}; }}\n");
    assert_eq!(construction_sites(&second), 2);
    let third =
        format!("{definition}fn forge() {{ let _ = AuthenticatedPrincipal::<'_> {{ }}; }}\n");
    assert_eq!(construction_sites(&third), 2);
    let public = definition.replace("    presented: &'a", "    pub(crate) presented: &'a");
    assert!(public != definition && !fields_are_private(&public));
}
