//! 外部の認証強度が再認証の関門と鮮度の起点へ届かないことの走査（`IDLK-17`・`IDLK-24`・`PLG-16`）。
//!
//! 見るもの: E1 強度の語を持つファイル。E2 外部ログインの module に鮮度の起点を作る語が無い。
//! E3 関門・セッション・操作の入口に外部の側の語が無い。E4 `ActiveAuthentication::Verified` の出現。
//! 対象は core の `src` の本番部（行コメント・`#[cfg(test)]` の項目・試験のファイルを除く）。
//! 強度の判定を結線するときは E1 を、passkey のログインの入口を足すときは E4 を意図して直す。E2・E3 は緩めない。
//!
//! 限界: 発見的な走査で、別名・`use` した列挙子・マクロ・表に無い語・core の外の呼び出しは見えない。
//! 合格で `IDLK-17` を満たした・確定したことにせず（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにならない。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const STRENGTH_WORDS: [&str; 11] = [
    "ExternalStrength",
    "MappedStrength",
    "OidcStrengthTable",
    "OidcStrengthTrust",
    "SamlStrengthTable",
    "SamlStrengthTrust",
    "StrengthTableError",
    "SignedOidcClaims",
    "SamlAuthnContext",
    "decide_oidc_strength",
    "decide_saml_strength",
];

const STRENGTH_FILES: [&str; 2] = [
    "external_login/oidc_strength.rs",
    "external_login/saml_strength.rs",
];

/// 鮮度の起点を作る語。`complete_login_session` と `Absent` は正しい結線で要るので含めない。
const FRESHNESS_WORDS: [&str; 7] = [
    "at_login",
    "record_passkey_reauthentication",
    "reauthenticate_session",
    "SessionReauthentication",
    "record_session_reauthentication",
    "renew_session_value",
    "SessionHolder",
];

const VERIFIED: &str = "ActiveAuthentication::Verified";

const GATE_FILES: [&str; 11] = [
    "reauth_gate.rs",
    "reauth_gate/window.rs",
    "reauth_gate/rejection.rs",
    "session_value.rs",
    "passkey_add.rs",
    "passkey_delete.rs",
    "recovery_code_reissue.rs",
    "contact_change.rs",
    "invitation_issue.rs",
    "api_key/flow.rs",
    "api_key/session_gate.rs",
];

// このほかに `External` で始まる識別子と E1 の語も外部の側とする。
const EXTERNAL_WORDS: [&str; 8] = [
    "EvidenceKind",
    "AuthEvidence",
    "StepUpSatisfied",
    "VerifiedAuthTime",
    "AcceptedLogin",
    "SessionOrigin",
    "oidc_strength",
    "saml_strength",
];

const MIN_SCANNED_FILES: usize = 100;

/// 行全体か、行末コメント（`//`）の手前が `ends` を満たすか。
///
/// 文字列の中の `//` でも切るが、行全体の判定も残すので、項目の終わりが遅れる側には働かない。
fn ends_line(line: &str, ends: impl Fn(&str) -> bool) -> bool {
    ends(line)
        || line
            .match_indices("//")
            .any(|(i, _)| ends(line[..i].trim_end()))
}

/// 行コメントと `#[cfg(test)]` の付いた項目を除いた本番部。
///
/// 項目の終わりは rustfmt の字下げで見る。文字列の中の括弧を数えないためで、早く終わる側の誤りは検出が増える。
fn production(src: &str) -> String {
    let mut lines = src.lines().filter(|l| !l.trim_start().starts_with("//"));
    let mut out = String::new();
    while let Some(line) = lines.next() {
        let Some(rest) = line.trim_start().strip_prefix("#[cfg(test)]") else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let indent = &line[..line.len() - line.trim_start().len()];
        let mut first = rest.trim();
        while first.is_empty() || first.starts_with("#[") {
            first = lines.next().expect("cfg(test) の項目が無い").trim();
        }
        if ends_line(first, |s| s.ends_with([';', ',', '}'])) {
            continue;
        }
        let close = format!("{indent}}}");
        let mut opened = first.ends_with('{');
        loop {
            let l = lines.next().expect("cfg(test) の項目が閉じない").trim_end();
            let closes = ends_line(l, |s| {
                s.strip_prefix(&close)
                    .is_some_and(|t| t.chars().all(|c| matches!(c, ';' | ',' | ')')))
            });
            if closes || (!opened && ends_line(l, |s| s.ends_with(';'))) {
                break;
            }
            opened |= l.ends_with('{');
        }
    }
    out
}

fn idents(src: &str) -> impl Iterator<Item = &str> {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
}

fn is_test_path(rel: &str) -> bool {
    rel.trim_end_matches(".rs")
        .split('/')
        .any(|part| part == "tests" || part.ends_with("_tests"))
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("src を読めない") {
        let path = entry.expect("エントリ").path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// 相対パスから本番部への対応。
fn sources() -> BTreeMap<String, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    files
        .iter()
        .filter_map(|p| {
            let rel = p.strip_prefix(&root).expect("src の下").to_str()?;
            let rel = rel.replace('\\', "/");
            if is_test_path(&rel) {
                return None;
            }
            let src = fs::read_to_string(p).unwrap_or_else(|_| panic!("{rel} を読めない"));
            Some((rel, production(&src)))
        })
        .collect()
}

/// E1: 強度の語を持つファイル。
fn strength_files(files: &BTreeMap<String, String>) -> Vec<&str> {
    files
        .iter()
        .filter(|(_, src)| idents(src).any(|w| STRENGTH_WORDS.contains(&w)))
        .map(|(rel, _)| rel.as_str())
        .collect()
}

/// E2: 外部ログインと外部アサーションの module にある、鮮度の起点を作る (ファイル, 語)。
fn freshness_in_external_modules(files: &BTreeMap<String, String>) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    for (rel, src) in files {
        if !(rel.starts_with("external_login") || rel.starts_with("external_assertion")) {
            continue;
        }
        if let Some(word) = idents(src).find(|w| FRESHNESS_WORDS.contains(w)) {
            out.push((rel.as_str(), word));
        }
        if src.contains(VERIFIED) {
            out.push((rel.as_str(), VERIFIED));
        }
    }
    out
}

/// E3: 関門・セッション・操作の入口にある外部の側の (ファイル, 語)。対象が無ければ失敗する。
fn external_words_in_gates(files: &BTreeMap<String, String>) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    for rel in GATE_FILES {
        let src = files.get(rel).unwrap_or_else(|| panic!("{rel} が無い"));
        let found = idents(src).find(|w| {
            w.starts_with("External") || EXTERNAL_WORDS.contains(w) || STRENGTH_WORDS.contains(w)
        });
        if let Some(word) = found {
            out.push((rel, word));
        }
    }
    out
}

/// E4: `ActiveAuthentication::Verified` の (ファイル, 件数)。
fn verified_sites(files: &BTreeMap<String, String>) -> Vec<(&str, usize)> {
    files
        .iter()
        .map(|(rel, src)| (rel.as_str(), src.matches(VERIFIED).count()))
        .filter(|(_, n)| *n > 0)
        .collect()
}

#[test]
fn idlk_17_strength_words_stay_in_the_two_decision_files() {
    let files = sources();
    assert!(files.len() >= MIN_SCANNED_FILES, "走査数: {}", files.len());
    assert_eq!(strength_files(&files), STRENGTH_FILES);
}

#[test]
fn idlk_17_external_modules_create_no_freshness_origin() {
    assert_eq!(freshness_in_external_modules(&sources()), Vec::new());
}

#[test]
fn idlk_17_gates_and_sessions_take_nothing_from_the_external_side() {
    assert_eq!(external_words_in_gates(&sources()), Vec::new());
}

// 1 件は確立の入口の分岐。本番部に `Verified` を渡す呼び出しは無い。
#[test]
fn idlk_24_no_new_production_site_uses_a_verified_origin() {
    assert_eq!(verified_sites(&sources()), [("session_value.rs", 1)]);
}

fn inject(original: &BTreeMap<String, String>, rel: &str, code: &str) -> BTreeMap<String, String> {
    let mut files = original.clone();
    let src = files.get_mut(rel).expect("対象");
    // 本番部の取り出しを通して足す。`#[cfg(test)]` の項目は落ちる。
    src.push_str(&production(code));
    files
}

// 陰性対照: ソースの写しに違反を足すと検出する。
#[test]
fn scanner_detects_injected_violations() {
    let original = sources();

    let gate = "reauth_gate.rs";
    let files = inject(&original, gate, "fn f(_: ExternalStrength) {}\n");
    assert_eq!(
        external_words_in_gates(&files),
        [(gate, "ExternalStrength")]
    );
    assert!(strength_files(&files).contains(&gate));

    let login = "external_login.rs";
    let files = inject(
        &original,
        login,
        "fn g() { record_passkey_reauthentication(); }\n",
    );
    assert_eq!(
        freshness_in_external_modules(&files),
        [(login, "record_passkey_reauthentication")]
    );

    let accepted = "external_login/accepted_login.rs";
    let code = "fn h() { let _ = ActiveAuthentication::Verified; }\n";
    let files = inject(&original, accepted, code);
    assert_eq!(
        freshness_in_external_modules(&files),
        [(accepted, VERIFIED)]
    );
    assert_eq!(
        verified_sites(&files),
        [(accepted, 1), ("session_value.rs", 1)]
    );
}

#[test]
fn scanner_ignores_words_in_test_items() {
    let original = sources();
    let code = "#[cfg(test)]\nfn t() {\n    ExternalStrength; SessionHolder; ActiveAuthentication::Verified;\n}\n";
    for rel in ["reauth_gate.rs", "external_login.rs"] {
        assert_eq!(inject(&original, rel, code), original, "{rel}");
    }
}
