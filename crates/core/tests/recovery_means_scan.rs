//! 復旧の操作に外部ログインが混ざらないことの走査（`IDLK-16`・`LIFE-20`。TASK-753 3/6）。
//!
//! 見るもの: S1 復旧の側の語を持つファイルに外部ログインの側の語が無い。S2 外部ログインの module の復旧のスコープの出現。
//! S3 セッションのスコープを後から付ける呼び出しが無い。S5 保存の値の型が復旧のスコープとスコープの欄を持たない。S4 手段の列挙と画面の導線の対応。
//! 対象は core の `src` の本番部（行コメント・`#[cfg(test)]` の項目・試験のファイルを除く）。
//!
//! 限界: 発見的な走査で、別名・マクロ経由・語の表に無い型は見えない。波括弧は字面で数える。
//! 〔仮想〕の確認で `IDLK-16` を満たした根拠にせず、人のレビュー（`TASK-83`）の代わりにならない。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use fandhe_auth_core::recovery_screen::RecoveryPath;

const RECOVERY_WORDS: [&str; 23] = [
    "RecoveryFlowStore",
    "RecoveryStart",
    "RecoveryCompletion",
    "RecoveryCodeStore",
    "RecoveryCodeReissue",
    "PresentedRecoveryCode",
    "PresentedReinvitation",
    "ReinvitationRedemption",
    "ReinvitationIssuance",
    "start_recovery",
    "complete_recovery",
    "redeem_reinvitation",
    "issue_reinvitation",
    "complete_recovery_ledger_first",
    "reissue_recovery_codes",
    "generate_recovery_codes",
    "NewRecoveryCode",
    "verify_recovery_code",
    "start_recovery_with_verified_codes",
    "start_recovery_by_handle",
    "VerifiedRecoveryCode",
    "RecoveryConfirmationAccepted",
    "RecoveryRequestId",
];

// このほかに `External` で始まる識別子と、`EXTERNAL_PARTS` を含む識別子も外部ログインの側とする。
const EXTERNAL_WORDS: [&str; 4] = [
    "SessionOrigin",
    "ConnectionId",
    "AcceptedLogin",
    // 開始の固定の段。名前に外部ログインの語が無いので、名指しする。
    "pin_begin_flow",
];

/// メソッド名（snake_case）や型名の一部に現れる外部ログインの側の語。
const EXTERNAL_PARTS: [&str; 7] = [
    "FirstPasskeyGrant",
    "first_passkey_grant",
    "IdentityLink",
    "identity_link",
    "external_identit",
    "external_login",
    "external_assertion",
];

/// 再輸出の置き場。関数の定義が無いことを条件に、S1 の例外にする。
const REEXPORT: &str = "db_contract.rs";

/// 走査から落ちていないことを確かめるファイル。
const MUST_INCLUDE: [&str; 7] = [
    "db_contract/recovery_flow.rs",
    "db_contract/recovery_code.rs",
    "db_contract/invitation.rs",
    "ledger_append.rs",
    "recovery_code_reissue.rs",
    "recovery_code_issue.rs",
    "recovery_code_redeem.rs",
];

const MIN_SCANNED_FILES: usize = 100;

const RECOVERY_SCOPE: &str = "RecoveryPasskeyRegistration";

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

fn count(src: &str, word: &str) -> usize {
    idents(src).filter(|w| *w == word).count()
}

fn is_external(id: &str) -> bool {
    EXTERNAL_WORDS.contains(&id)
        || id.starts_with("External")
        || EXTERNAL_PARTS.iter().any(|part| id.contains(part))
}

/// 外部ログインと外部アサーションの module。
fn is_external_module(rel: &str) -> bool {
    rel.starts_with("external_login") || rel.starts_with("external_assertion")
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

/// S1: 復旧の側と外部ログインの側の語を併せ持つ (ファイル, 語)。
fn mixed(files: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (rel, src) in files {
        if rel == REEXPORT || !idents(src).any(|w| RECOVERY_WORDS.contains(&w)) {
            continue;
        }
        if let Some(word) = idents(src).find(|w| is_external(w)) {
            out.push((rel.clone(), word.to_owned()));
        }
    }
    out
}

/// S1: 外部ログインの module のうち、復旧の側の語を持つファイル。
fn external_modules_with_recovery_words(files: &BTreeMap<String, String>) -> Vec<&str> {
    files
        .iter()
        .filter(|(rel, _)| is_external_module(rel))
        .filter(|(_, src)| idents(src).any(|w| RECOVERY_WORDS.contains(&w)))
        .map(|(rel, _)| rel.as_str())
        .collect()
}

/// S2: 外部ログインの module の、復旧のスコープの (ファイル, 件数)。
fn external_recovery_scopes(files: &BTreeMap<String, String>) -> Vec<(&str, usize)> {
    files
        .iter()
        .filter(|(rel, _)| is_external_module(rel))
        .map(|(rel, src)| (rel.as_str(), count(src, RECOVERY_SCOPE)))
        .filter(|(_, n)| *n > 0)
        .collect()
}

/// S3: (スコープを付ける口の出現するファイルと件数, 代入の値の型の関連関数を呼ぶ件数)。
fn scope_assignments(files: &BTreeMap<String, String>) -> (Vec<(&str, usize)>, usize) {
    let calls = files
        .iter()
        .map(|(rel, src)| (rel.as_str(), count(src, "assign_session_scope")))
        .filter(|(_, n)| *n > 0)
        .collect();
    let built = files
        .values()
        .map(|src| src.matches("SessionScopeAssignment::").count())
        .sum();
    (calls, built)
}

/// 後から付けるスコープの保存の値の型と、それを定義するファイル。
const ASSIGNMENT_TYPE: &str = "SessionScopeAssignment";
const ASSIGNMENT_FILE: &str = "db_contract/session_auth.rs";

/// `ASSIGNMENT_TYPE` の定義と impl（行頭から行頭の `}` まで）を、(定義, impl) で返す。
fn assignment_blocks(src: &str) -> (Vec<String>, Vec<String>) {
    let (mut defs, mut impls) = (Vec::new(), Vec::new());
    let mut lines = src.lines();
    while let Some(head) = lines.next() {
        let into = if head.starts_with("impl") && count(head, ASSIGNMENT_TYPE) > 0 {
            &mut impls
        } else if (head.starts_with("pub struct ") || head.starts_with("pub enum "))
            && count(head, ASSIGNMENT_TYPE) > 0
        {
            &mut defs
        } else {
            continue;
        };
        let mut block = format!("{head}\n");
        if !head.ends_with(['}', ';']) {
            for l in lines.by_ref() {
                block.push_str(l);
                block.push('\n');
                if l == "}" {
                    break;
                }
            }
        }
        into.push(block);
    }
    (defs, impls)
}

/// S5: (定義のスコープの欄の件数, 定義と impl の復旧のスコープの件数, impl の `scope:` の件数)。
fn assignment_recovery_means(src: &str) -> (usize, usize, usize) {
    let (defs, impls) = assignment_blocks(src);
    assert_eq!(defs.len(), 1, "{ASSIGNMENT_TYPE} の定義");
    assert!(!impls.is_empty(), "{ASSIGNMENT_TYPE} の impl が無い");
    let fields = count(&defs[0], "scope") + count(&defs[0], "SessionScope");
    let recovery = defs
        .iter()
        .chain(&impls)
        .map(|b| count(b, RECOVERY_SCOPE))
        .sum();
    let passed = impls.iter().map(|b| b.matches("scope:").count()).sum();
    (fields, recovery, passed)
}

/// `enum RecoveryMeans` の列挙子名。
fn means_variants(src: &str) -> Vec<String> {
    let body = src
        .split("enum RecoveryMeans {")
        .nth(1)
        .expect("RecoveryMeans の定義が無い")
        .split('}')
        .next()
        .expect("閉じ括弧");
    idents(body).map(str::to_owned).collect()
}

#[test]
fn idlk_16_recovery_files_have_no_external_login_words() {
    let files = sources();
    assert!(files.len() >= MIN_SCANNED_FILES, "走査数: {}", files.len());
    for rel in MUST_INCLUDE {
        let src = files.get(rel).unwrap_or_else(|| panic!("{rel} が無い"));
        assert!(idents(src).any(|w| RECOVERY_WORDS.contains(&w)), "{rel}");
    }
    assert_eq!(mixed(&files), Vec::new());
    assert_eq!(
        external_modules_with_recovery_words(&files),
        Vec::<&str>::new()
    );
    assert_eq!(count(&files[REEXPORT], "fn"), 0, "{REEXPORT} に関数がある");
}

#[test]
fn idlk_16_external_login_uses_recovery_scope_only_to_decide_values() {
    assert_eq!(
        external_recovery_scopes(&sources()),
        [
            ("external_login/session_acr.rs", 1),
            ("external_login/session_auth_time.rs", 2),
        ]
    );
}

// 後からの復旧のスコープへの格上げが無い。保存の契約は宣言の 1 件だけで、本体は呼ばない。
#[test]
fn idlk_16_no_production_code_assigns_a_session_scope() {
    let files = sources();
    assert_eq!(
        scope_assignments(&files),
        (vec![("db_contract/session.rs", 1)], 0)
    );
}

#[test]
fn idlk_16_scope_assignment_type_holds_no_recovery_scope() {
    let files = sources();
    assert_eq!(
        assignment_recovery_means(&files[ASSIGNMENT_FILE]),
        (0, 0, 0)
    );
}

// 陰性対照: 復旧を運ぶ欄・構築関数を足し戻した写しを検出する。
#[test]
fn scanner_detects_a_restored_recovery_scope_assignment() {
    let original = sources()[ASSIGNMENT_FILE].clone();
    let head = format!("pub struct {ASSIGNMENT_TYPE} {{\n");
    assert_eq!(original.matches(&head).count(), 1);
    let field = original.replace(&head, &format!("{head}    scope: SessionScope,\n"));
    assert_eq!(assignment_recovery_means(&field), (2, 0, 0));

    let constructor = format!(
        "{original}impl {ASSIGNMENT_TYPE} {{\n    pub fn recovery() -> SessionScope {{\n        SessionScope::{RECOVERY_SCOPE}\n    }}\n}}\n"
    );
    assert_eq!(assignment_recovery_means(&constructor), (0, 1, 0));

    let argument = format!(
        "{original}impl {ASSIGNMENT_TYPE} {{\n    pub fn new(id: SessionId, scope: SessionScope) -> Self {{\n        todo!()\n    }}\n}}\n"
    );
    assert_eq!(assignment_recovery_means(&argument), (0, 0, 1));
}

#[test]
fn idlk_16_recovery_means_match_the_three_screen_paths() {
    let pairs = [
        (RecoveryPath::Passkey, "RemainingPasskey"),
        (RecoveryPath::RecoveryCode, "RecoveryCode"),
        (RecoveryPath::AdminReinviteRequest, "AdminReinvitation"),
    ];
    assert_eq!(pairs.map(|(path, _)| path), RecoveryPath::ALL);
    let mut expected = pairs.map(|(_, means)| means);
    expected.sort_unstable();
    let mut actual = means_variants(&sources()["recovery_means.rs"]);
    actual.sort_unstable();
    assert_eq!(actual, expected);
}

// 陰性対照: ソースの写しに違反を足すと検出する。
#[test]
fn scanner_detects_injected_violations() {
    let mut files = sources();
    let add = |files: &mut BTreeMap<String, String>, rel: &str, code: &str| {
        files.get_mut(rel).expect("対象").push_str(code);
    };
    let target = "db_contract/recovery_flow.rs";
    add(&mut files, target, "fn f(_: ExternalIdentityKey) {}\n");
    assert_eq!(
        mixed(&files),
        [(target.to_owned(), "ExternalIdentityKey".to_owned())]
    );

    let external = "external_login/session_acr.rs";
    add(&mut files, external, "fn h() { start_recovery(); }\n");
    assert_eq!(external_modules_with_recovery_words(&files), [external]);

    add(
        &mut files,
        "external_login/session_acr.rs",
        "const X: SessionScope = SessionScope::RecoveryPasskeyRegistration;\n",
    );
    assert_eq!(
        external_recovery_scopes(&files)[0],
        ("external_login/session_acr.rs", 2)
    );

    add(
        &mut files,
        "ledger_append.rs",
        "fn g() { store.assign_session_scope(SessionScopeAssignment::standard(s, 0)); }\n",
    );
    let (calls, built) = scope_assignments(&files);
    assert_eq!((calls.len(), built), (2, 1));

    let four = "enum RecoveryMeans {\n    A,\n    B,\n    C,\n    ExternalIdentity,\n}\n";
    assert_eq!(means_variants(four).len(), 4);
}

// 陰性対照: snake_case の呼び出し、復旧コードの生成側、外部アサーションの側も検出する。
#[test]
fn scanner_detects_snake_case_and_issue_side_violations() {
    let original = sources();
    let inject = |rel: &str, code: &str| {
        let mut files = original.clone();
        files.get_mut(rel).expect("対象").push_str(code);
        files
    };
    for (rel, word) in [
        ("db_contract/recovery_flow.rs", "issue_first_passkey_grant"),
        (
            "db_contract/recovery_flow.rs",
            "consume_first_passkey_grant",
        ),
        (
            "db_contract/recovery_flow.rs",
            "find_pending_first_passkey_grant",
        ),
        ("db_contract/recovery_flow.rs", "begin_external_login"),
        ("db_contract/recovery_flow.rs", "start_external_login"),
        ("db_contract/recovery_flow.rs", "pin_begin_flow"),
        ("db_contract/recovery_flow.rs", "link_external_identity"),
        ("db_contract/recovery_flow.rs", "list_external_identities"),
        ("db_contract/recovery_flow.rs", "StoredIdentityLink"),
        ("db_contract/recovery_flow.rs", "IdentityLinkOutcome"),
        ("recovery_code_issue.rs", "ExternalIdentityKey"),
        ("recovery_code_redeem.rs", "ExternalIdentityKey"),
    ] {
        let files = inject(rel, &format!("fn f() {{ {word}(); }}\n"));
        assert_eq!(mixed(&files), [(rel.to_owned(), word.to_owned())]);
    }

    for word in [
        "verify_recovery_code",
        "start_recovery_with_verified_codes",
        "start_recovery_by_handle",
        "VerifiedRecoveryCode",
        "RecoveryConfirmationAccepted",
        "RecoveryRequestId",
    ] {
        let module = "external_login/session_acr.rs";
        let files = inject(module, &format!("fn f() {{ {word}(); }}\n"));
        assert_eq!(external_modules_with_recovery_words(&files), [module]);
    }

    let assertion = "external_assertion.rs";
    let files = inject(
        assertion,
        "const X: SessionScope = SessionScope::RecoveryPasskeyRegistration;\n",
    );
    assert_eq!(external_recovery_scopes(&files)[0], (assertion, 1));
}

#[test]
fn scanner_strips_only_test_items() {
    let src = "// External\n#[cfg(test)]\nmod a;\n#[cfg(test)]\n#[allow(dead_code)]\nfn t(\n    x: A,\n) {\n    External\n}\nfn keep() {}\n#[cfg(test)]\nmod tests {\n    External\n}\nfn last() {}\n";
    assert_eq!(production(src), "fn keep() {}\nfn last() {}\n");
    assert!(is_test_path("a/tests/b.rs") && is_test_path("x_tests.rs"));
    assert!(!is_test_path("a/fake.rs"));
}

// 行末コメントが付いても項目の終わりを見つけ、直後の本番行を走査に残す。
#[test]
fn scanner_keeps_lines_after_test_items_with_trailing_comments() {
    for item in [
        "#[cfg(test)]\nmod a; // 注",
        "#[cfg(test)] mod a; // 注",
        "#[cfg(test)]\nuse a::B; // https://example.invalid",
        "#[cfg(test)]\nconst U: &str = \"https://example.invalid\";",
        "#[cfg(test)]\nstatic A: u8 =\n    0; // 注",
        "#[cfg(test)]\nmod t {\n    External\n} // 注",
    ] {
        let src = format!("{item}\nfn keep() {{}}\n");
        assert_eq!(production(&src), "fn keep() {}\n", "{item}");
    }
}
