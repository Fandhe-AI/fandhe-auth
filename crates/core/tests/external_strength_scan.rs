//! 外部の認証強度が再認証の関門と鮮度の起点へ届かないことの走査（`IDLK-17`・`IDLK-24`・`PLG-16`）。
//!
//! 見るもの: E1 強度の語を持つファイル。E2 外部ログインの module に鮮度の起点を作る語が無い。
//! E3 関門・セッション・操作の入口に外部の側の語が無い（関門の語を持つファイルが対象の表に揃うことを含む）。
//! E4 `ActiveAuthentication::Verified` と、`auth_time` を入れる構築の出現。
//! 対象は core の `src` の本番部（行コメント・`#[cfg(test)]` の項目・試験のファイルを除く）。
//! 強度の判定を結線するときは E1 を、passkey のログインの入口を足すときは E4 を意図して直す。E2・E3 は緩めない。
//!
//! 限界: 発見的な走査で、別名・`use` した列挙子・`Self::new`・マクロ・表に無い語・core の外の呼び出しは見えない。
//! 関門の語を呼ばずに新しいファイルに足した重要な操作の入口は、E3 の対象にならない。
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

/// E3 の対象と、本番部に残るはずの定義（取り出しが消しすぎていないことの目印。目印より後ろだけが消えた場合は見えない）。
const GATE_FILES: [(&str, &str); 19] = [
    ("reauth_gate.rs", "fn require_fresh<"),
    ("reauth_gate/window.rs", "fn as_millis("),
    ("reauth_gate/rejection.rs", "fn fold("),
    ("session_value.rs", "fn reauthenticate_session<"),
    ("passkey_add.rs", "fn finish_passkey_add<"),
    ("passkey_delete.rs", "fn delete_passkey_with_session<"),
    (
        "recovery_code_reissue.rs",
        "fn reissue_recovery_codes_with_session<",
    ),
    ("contact_change.rs", "fn change_contact_with_session<"),
    ("invitation_issue.rs", "fn issue_invitation_with_session<"),
    ("invitation_revoke.rs", "fn revoke_invitation_with_session<"),
    (
        "principal_state_change.rs",
        "fn suspend_principal_with_session<",
    ),
    ("reinvite_issue.rs", "fn issue_reinvite_with_session<"),
    ("api_key/flow.rs", "fn to_issue_failure("),
    ("api_key/session_gate.rs", "fn check_recent_auth("),
    ("session_list_display.rs", "fn session_list_display<"),
    ("session_logout.rs", "fn revoke_own_session<"),
    ("db_contract/session.rs", "fn list_principal_sessions("),
    ("db_contract/session_record.rs", "enum SessionRecordColumn"),
    (
        "db_contract/session_auth.rs",
        "struct SessionAuthentication",
    ),
];

/// 関門と起点の更新の語。本番部に持つファイルは全て [`GATE_FILES`] に載せる。
const GATE_WORDS: [&str; 9] = [
    "require_fresh",
    "check_recent_auth",
    "resolve_session",
    "SessionHolder",
    "ReauthGateRefusal",
    "record_passkey_reauthentication",
    "reauthenticate_session",
    "record_session_reauthentication",
    "renew_session_value",
];

// このほかに `External` で始まる識別子、`EXTERNAL_PARTS` を含む識別子、E1 の語も外部の側とする。
const EXTERNAL_WORDS: [&str; 16] = [
    // 開始の固定の段。名前に外部ログインの語が無いので、名指しする。
    "pin_begin_flow",
    "VerifiedEvidence",
    "EvidenceMatched",
    "EvidenceKind",
    "EvidenceAuthTime",
    "AuthEvidence",
    "StepUpSatisfied",
    "VerifiedAuthTime",
    "AcceptedLogin",
    "SessionOrigin",
    "oidc_strength",
    "saml_strength",
    "check_step_up_result",
    "reauth_check",
    "decide_session_auth_time",
    "SessionAuthTime",
];

/// 型名・関数名の一部に現れる外部の側の語。
const EXTERNAL_PARTS: [&str; 2] = ["external_login", "external_assertion"];

/// `auth_time` を入れる公開の構築。ほかに識別子 `at_login` を数える。
const ORIGIN_CONSTRUCTORS: [&str; 3] = [
    "SessionReauthentication::new",
    "SessionRenewal::new",
    "SessionAuthentication::new",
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

fn is_external(word: &str) -> bool {
    word.starts_with("External")
        || EXTERNAL_WORDS.contains(&word)
        || STRENGTH_WORDS.contains(&word)
        || EXTERNAL_PARTS.iter().any(|part| word.contains(part))
}

/// E3: 関門・セッション・操作の入口にある外部の側の (ファイル, 語)。対象が無ければ失敗する。
fn external_words_in_gates(files: &BTreeMap<String, String>) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    for (rel, _) in GATE_FILES {
        let src = files.get(rel).unwrap_or_else(|| panic!("{rel} が無い"));
        if let Some(word) = idents(src).find(|w| is_external(w)) {
            out.push((rel, word));
        }
    }
    out
}

/// E3: 関門の語を持つのに [`GATE_FILES`] に無いファイル。
fn unlisted_gate_users(files: &BTreeMap<String, String>) -> Vec<&str> {
    files
        .iter()
        .filter(|(rel, _)| !GATE_FILES.iter().any(|(gate, _)| gate == rel))
        .filter(|(_, src)| idents(src).any(|w| GATE_WORDS.contains(&w)))
        .map(|(rel, _)| rel.as_str())
        .collect()
}

/// E3: 本番部から目印の定義が消えた対象のファイル。
fn gate_files_without_marker(files: &BTreeMap<String, String>) -> Vec<&str> {
    GATE_FILES
        .iter()
        .filter(|(rel, marker)| !files.get(*rel).is_some_and(|src| src.contains(marker)))
        .map(|(rel, _)| *rel)
        .collect()
}

/// E4: `auth_time` を入れる構築の (語, ファイル, 件数)。`at_login` は定義も数える。
fn origin_sites(files: &BTreeMap<String, String>) -> Vec<(&str, &str, usize)> {
    let mut out = Vec::new();
    for (rel, src) in files {
        let n = idents(src).filter(|w| *w == "at_login").count();
        if n > 0 {
            out.push(("at_login", rel.as_str(), n));
        }
        for needle in ORIGIN_CONSTRUCTORS {
            let n = src.matches(needle).count();
            if n > 0 {
                out.push((needle, rel.as_str(), n));
            }
        }
    }
    out.sort_unstable();
    out
}

/// 本番部の現在の起点の構築。足すときは、外部の側の時刻が入らないことを確かめて意図して直す。
const ORIGIN_SITES: [(&str, &str, usize); 4] = [
    ("SessionReauthentication::new", "session_value.rs", 1),
    ("SessionRenewal::new", "session_value.rs", 1),
    ("at_login", "db_contract/session_record.rs", 2),
    ("at_login", "session_value.rs", 1),
];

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
    let files = sources();
    assert_eq!(gate_files_without_marker(&files), Vec::<&str>::new());
    assert_eq!(external_words_in_gates(&files), Vec::new());
}

#[test]
fn idlk_17_every_file_using_the_gate_is_scanned() {
    let files = sources();
    assert!(files.len() >= MIN_SCANNED_FILES, "走査数: {}", files.len());
    assert_eq!(
        unlisted_gate_users(&files),
        Vec::<&str>::new(),
        "GATE_FILES に足す"
    );
}

#[test]
fn idlk_24_origin_constructors_appear_only_at_the_known_sites() {
    assert_eq!(origin_sites(&sources()), ORIGIN_SITES);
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

// 陰性対照: 全ての外部の語を、全ての対象のファイルの写しに足すと検出する。
#[test]
fn scanner_detects_every_external_word_in_every_gate_file() {
    let sources = sources();
    let gates: BTreeMap<String, String> = GATE_FILES
        .iter()
        .map(|(rel, _)| ((*rel).to_owned(), sources[*rel].clone()))
        .collect();
    let extra = [
        "ExternalIdentityKey",
        "begin_external_login",
        "verify_external_assertion",
    ];
    for word in EXTERNAL_WORDS
        .iter()
        .chain(&STRENGTH_WORDS)
        .chain(&EXTERNAL_PARTS)
        .chain(&extra)
    {
        for (rel, _) in GATE_FILES {
            let files = inject(&gates, rel, &format!("fn f() {{ {word}(); }}\n"));
            assert_eq!(external_words_in_gates(&files), [(rel, *word)]);
        }
    }
}

// 陰性対照: 対象の表に無いファイルが関門の語を持つと検出する。試験の項目の中は数えない。
#[test]
fn scanner_detects_an_unlisted_gate_user() {
    let mut original = sources();
    let new = "new_important_operation.rs";
    original.insert(new.to_owned(), String::new());
    for word in GATE_WORDS {
        let files = inject(&original, new, &format!("fn f() {{ {word}(); }}\n"));
        assert_eq!(unlisted_gate_users(&files), [new], "{word}");
        let code = format!("#[cfg(test)]\nfn t() {{\n    {word}();\n}}\n");
        assert_eq!(inject(&original, new, &code), original, "{word}");
    }
}

// 陰性対照: 目印の定義が本番部から消えた写し・ファイルが無い写しを検出する。
#[test]
fn scanner_detects_a_truncated_gate_file() {
    let original = sources();
    for (rel, marker) in GATE_FILES {
        let mut files = original.clone();
        let src = files.get_mut(rel).expect("対象");
        *src = src.replace(marker, "");
        assert_eq!(gate_files_without_marker(&files), [rel]);
        files.remove(rel);
        assert_eq!(gate_files_without_marker(&files), [rel]);
    }
}

// 陰性対照: 起点の構築を足した写しは表と合わない。起点を入れない構築は数えない。
#[test]
fn scanner_detects_a_new_origin_constructor() {
    let original = sources();
    let rel = "external_login.rs";
    for needle in ORIGIN_CONSTRUCTORS
        .iter()
        .copied()
        .chain(["SessionRecord::at_login"])
    {
        let files = inject(&original, rel, &format!("fn f() {{ {needle}(); }}\n"));
        let word = needle.trim_start_matches("SessionRecord::");
        let mut expected = ORIGIN_SITES.to_vec();
        expected.push((word, rel, 1));
        expected.sort_unstable();
        assert_eq!(origin_sites(&files), expected, "{needle}");
    }
    let code = "fn f() { SessionRecord::at_login_without_active_auth(); }\n";
    assert_eq!(origin_sites(&inject(&original, rel, code)), ORIGIN_SITES);
}
