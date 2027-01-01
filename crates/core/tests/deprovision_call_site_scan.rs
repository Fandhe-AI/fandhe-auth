//! 失効の入口と契約の操作が現れる場所の固定（TASK-754 5/6。`IDLK-11`）。
//!
//! 外部の状態の変化を見て自動で失効・停止を呼ぶ経路が本体に 0 件であることを、出現の場所と件数で確かめる。
//! 対象は `crates/*/src/`。`db-tests` は契約テストが操作を呼ぶのが役目なので対象外。
//! 語は失効の入口（接続・本人・API Key・ログインの完了・ログアウト・passkey の削除）と、ストレージ契約・永続化の契約の失効の操作の全て。
//! 入口や操作を足したら語も足す（自動では拾わない）。
//! 発見的な走査で（別名・マクロ経由は見えない）、人のレビュー（`TASK-83`）の代わりにならない。
//! 正当な結線（`TASK-267` など）を足すときは、期待の表を意図して更新する。許可を外す引数・環境変数は置かない。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const WORDS: [&str; 23] = [
    "revoke_sessions_by_connection",
    "revoke_principal_with_notice",
    "revoke_principal_sessions_with_notice",
    "revoke_session",
    "revoke_session_with_notice",
    "revoke_credential_with_notice",
    "revoke_agent_registration_with_notice",
    "revoke_refresh_lineage",
    "revoke_unused_recovery_codes",
    "revoke_established_by_connection",
    "revoke_all_of_principal",
    "revoke_api_key",
    "revoke_api_key_with_session",
    "revoke_others_api_key_with_session",
    "revoke_after_authorization",
    "complete_login_session",
    "rotate_session_with_notice",
    "revoke_current_session",
    "revoke_other_sessions",
    "revoke_own_session",
    "revoke_own_session_with_notice",
    "delete_passkey_with_session",
    "revoke_refresh",
];
const EXCLUDED_CRATES: [&str; 1] = ["db-tests"];
/// 走査が空振りしていないことの下限（実数より十分小さい値）。
const MIN_FILES: usize = 100;

/// `(ファイル, 語, 件数)`。宣言・定義・実装と、入口の中の呼び出し。
/// `api_key/memory_store.rs` は試験専用の module だが、ファイル名が試験の形でないので走査して固定する。
const EXPECTED: [(&str, &str, usize); 58] = [
    // 転送を待つ参照実装の委譲 1 件（定義と呼び出し。TASK-483 2/6。呼び出し元の明示の操作をそのまま渡す）。
    (
        "adapter-pg/src/issuance_transfer.rs",
        "revoke_refresh_lineage",
        2,
    ),
    (
        "adapter-pg/src/recovery_code.rs",
        "revoke_unused_recovery_codes",
        1,
    ),
    (
        "adapter-pg/src/revocation.rs",
        "revoke_agent_registration_with_notice",
        1,
    ),
    (
        "adapter-pg/src/revocation.rs",
        "revoke_credential_with_notice",
        1,
    ),
    // 参照実装の個別失効の実装 1 件（TASK-231 5/8。本人が指した 1 件の明示の操作）。
    (
        "adapter-pg/src/revocation.rs",
        "revoke_own_session_with_notice",
        1,
    ),
    (
        "adapter-pg/src/revocation.rs",
        "revoke_principal_sessions_with_notice",
        1,
    ),
    (
        "adapter-pg/src/revocation.rs",
        "revoke_principal_with_notice",
        1,
    ),
    (
        "adapter-pg/src/revocation.rs",
        "revoke_session_with_notice",
        1,
    ),
    ("adapter-pg/src/session.rs", "revoke_session", 1),
    // 試験専用の参照実装の trait の実装（定義の行だけ）。
    ("adapter-pg/src/session.rs", "rotate_session_with_notice", 1),
    (
        "adapter-pg/src/session.rs",
        "revoke_sessions_by_connection",
        1,
    ),
    ("adapter-pg/src/token.rs", "revoke_refresh_lineage", 1),
    // RP の本人が明示に行うログアウトで、外部の状態の変化を見て自動で呼ぶ経路ではない（`IDLK-11`・`TASK-325`）。
    (
        "client/src/refresh_coalesce/session_logout.rs",
        "revoke_refresh",
        1,
    ),
    (
        "client/src/refresh_coalesce/session_logout.rs",
        "revoke_session",
        2,
    ),
    // 口の宣言と、更新が保存を捨てた新しい値だけを自動で失効する呼び出し。外部の状態の変化を見る経路に
    // 当たらないと読むのは Claude の読み（`IDLK-11`・`TASK-325`）。
    (
        "client/src/refresh_coalesce/session_refresh.rs",
        "revoke_refresh",
        1,
    ),
    (
        "client/src/refresh_coalesce/session_refresh/revocation.rs",
        "revoke_refresh",
        1,
    ),
    ("core/src/api_key/flow.rs", "revoke_after_authorization", 2),
    ("core/src/api_key/flow.rs", "revoke_api_key", 1),
    ("core/src/api_key/flow.rs", "revoke_api_key_with_session", 1),
    (
        "core/src/api_key/flow.rs",
        "revoke_others_api_key_with_session",
        1,
    ),
    ("core/src/api_key/memory_store.rs", "revoke_api_key", 1),
    ("core/src/api_key/store.rs", "revoke_api_key", 1),
    (
        "core/src/connection_revocation.rs",
        "revoke_established_by_connection",
        1,
    ),
    (
        "core/src/connection_revocation.rs",
        "revoke_sessions_by_connection",
        1,
    ),
    (
        "core/src/db_contract/recovery_code.rs",
        "revoke_unused_recovery_codes",
        1,
    ),
    (
        "core/src/db_contract/revocation.rs",
        "revoke_agent_registration_with_notice",
        1,
    ),
    (
        "core/src/db_contract/revocation.rs",
        "revoke_credential_with_notice",
        1,
    ),
    (
        "core/src/db_contract/revocation.rs",
        "revoke_principal_sessions_with_notice",
        1,
    ),
    (
        "core/src/db_contract/revocation.rs",
        "revoke_principal_with_notice",
        1,
    ),
    (
        "core/src/db_contract/revocation.rs",
        "revoke_own_session_with_notice",
        1,
    ),
    (
        "core/src/db_contract/revocation.rs",
        "revoke_session_with_notice",
        1,
    ),
    ("core/src/db_contract/session.rs", "revoke_session", 1),
    (
        "core/src/db_contract/session.rs",
        "rotate_session_with_notice",
        1,
    ),
    (
        "core/src/db_contract/session.rs",
        "revoke_sessions_by_connection",
        1,
    ),
    ("core/src/db_contract/token.rs", "revoke_refresh_lineage", 1),
    // 本人の passkey の削除の入口（台帳先行）で、外部の状態の変化を見て自動で呼ぶ経路ではない（`IDLK-11`・`ORST-12`）。
    (
        "core/src/ledger_append.rs",
        "revoke_credential_with_notice",
        1,
    ),
    (
        "core/src/principal_revocation.rs",
        "revoke_all_of_principal",
        1,
    ),
    (
        "core/src/principal_revocation.rs",
        "revoke_principal_with_notice",
        1,
    ),
    // 本人が明示に行う passkey の削除で、外部の状態の変化を見て自動で呼ぶ経路ではない（`IDLK-11`・`SESS-33`）。
    (
        "core/src/passkey_delete.rs",
        "delete_passkey_with_session",
        1,
    ),
    // 本人が明示に行うログアウトで、外部の状態の変化を見て自動で呼ぶ経路ではない（`IDLK-11`・`SESS-27`）。
    ("core/src/session_logout.rs", "revoke_current_session", 1),
    (
        "core/src/session_logout.rs",
        "revoke_session_with_notice",
        1,
    ),
    // 本人が明示に行う操作で、外部の状態の変化を見て自動で呼ぶ経路ではない（`IDLK-11`・`SESS-28`）。
    ("core/src/session_logout.rs", "revoke_other_sessions", 1),
    (
        "core/src/session_logout.rs",
        "revoke_principal_sessions_with_notice",
        1,
    ),
    // 本人が明示に行う操作で、外部の状態の変化を見て自動で呼ぶ経路ではない（`IDLK-11`・`SESS-29`）。
    ("core/src/session_logout.rs", "revoke_own_session", 1),
    (
        "core/src/session_logout.rs",
        "revoke_own_session_with_notice",
        1,
    ),
    // ログインの完了で、提示された旧いセッションを終わらせる（外部の状態の変化は見ない。`SESS-10`）。
    ("core/src/session_value.rs", "complete_login_session", 1),
    ("core/src/session_value.rs", "rotate_session_with_notice", 1),
    // 試験専用のメモリ実装の trait の実装（定義の行だけで、本体からの失効の呼び出し経路ではない）。
    (
        "minimal-host/src/memory_store/flow.rs",
        "revoke_unused_recovery_codes",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_agent_registration_with_notice",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_credential_with_notice",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_principal_sessions_with_notice",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_principal_with_notice",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_own_session_with_notice",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_refresh_lineage",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_session",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_session_with_notice",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "revoke_sessions_by_connection",
        1,
    ),
    (
        "minimal-host/src/memory_store/session.rs",
        "rotate_session_with_notice",
        1,
    ),
];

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

/// 行コメントを除いた行の、識別子の単位での語の数。
fn count(src: &str, word: &str) -> usize {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(|l| l.split(|c: char| !(c.is_alphanumeric() || c == '_')))
        .filter(|t| *t == word)
        .count()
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

fn scan() -> (usize, BTreeMap<(String, &'static str), usize>) {
    let root = crates_dir();
    let mut files = Vec::new();
    for e in fs::read_dir(&root).expect("crates を読めない") {
        let p = e.expect("エントリ").path();
        let name = p.file_name().and_then(|n| n.to_str()).expect("crate 名");
        if p.is_dir() && !EXCLUDED_CRATES.contains(&name) {
            rs_files(&p.join("src"), &mut files);
        }
    }
    let mut scanned = 0;
    let mut found = BTreeMap::new();
    for f in files.iter().filter(|f| !is_test_file(f)) {
        scanned += 1;
        let src = read(f);
        let rel = f.strip_prefix(&root).expect("相対パス");
        let rel = rel.to_str().expect("パス").replace('\\', "/");
        for w in WORDS {
            let n = count(&src, w);
            if n > 0 {
                found.insert((rel.clone(), w), n);
            }
        }
    }
    (scanned, found)
}

#[test]
fn idlk_11_revocation_call_sites_are_pinned() {
    let (scanned, found) = scan();
    assert!(scanned >= MIN_FILES, "scanned {scanned} files");
    let want: BTreeMap<(String, &str), usize> = EXPECTED
        .iter()
        .map(|&(f, w, n)| ((f.to_string(), w), n))
        .collect();
    assert_eq!(
        found, want,
        "a revocation call site changed; update EXPECTED only for an explicit operation (IDLK-11)"
    );
}

#[test]
fn self_test_counts_identifiers_only() {
    let word = WORDS[0];
    assert_eq!(count("store.revoke_sessions_by_connection(r)", word), 1);
    assert_eq!(count("a::revoke_sessions_by_connection::<S>", word), 1);
    assert_eq!(count("  /// revoke_sessions_by_connection", word), 0);
    assert_eq!(
        count("revoke_sessions_by_connection_interrupted()", word),
        0
    );
}

#[test]
fn self_test_excludes_only_cfg_test_modules() {
    assert!(declares_test_module("#[cfg(test)]\nmod tests;\n", "tests"));
    assert!(declares_test_module(
        "#[cfg(test)]\npub(crate) mod tests;\n",
        "tests"
    ));
    assert!(!declares_test_module("mod tests;\n", "tests"));
    assert!(!declares_test_module("mod hook_tests;\n", "hook_tests"));
    assert!(!declares_test_module(
        "#[cfg(test)]\nmod a;\nmod tests;\n",
        "tests"
    ));
}
