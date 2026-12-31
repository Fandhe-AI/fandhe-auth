//! 復旧と招待の画面の列挙に無い画面が無いことの走査（#5836・`TASK-775` の 6/8。参照: `UISF-25`・`UISF-15`〜`UISF-17`）。
//!
//! 読み方: 本体は画面を持たない（`LIB-1`）。ここでの「画面」は、注記・入力欄区分の判定を出す型を指す。
//! 判定の入口が `RecoveryScreen`（`src/recovery_screen.rs`）の 1 本だけで、本体の他のコードに
//! 復旧・招待の画面を表す識別子・判定が無いことを、ソースの走査（発見的）で確かめる。
//!
//! 範囲外: 組込み先の画面の走査（外へ移る部分）、契約テストと変異（`tests/recovery_notice_contract.rs`）、文書（`docs/records/task-775.md`）。
//!
//! 限界: 文字列の照合で、マクロ生成は見えない。行頭が `//` の行だけを読み飛ばす。
//! 語の組は `view`・`form` を見ない（`InviteRecordView` 等を拾うため）。試験専用メンバーは合否に入れない。
//! 〔仮想〕の確認で、`UISF-25`（確定）の確定の範囲を広げず、`UISF-15`〜`UISF-17`（検討中）を満たした根拠でもない（`ACPT-7`）。
//! 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use fandhe_auth_core::recovery_input::InputScreenClass;
use fandhe_auth_core::recovery_notice::RecoveryNotice;
use fandhe_auth_core::recovery_screen::RecoveryScreen;

const TARGET: &str = "src/recovery_screen.rs";
// 列挙と、その判定が使う型を持つ 3 ファイル。ここだけが画面の判定を持てる。
const RECOVERY_FILES: [&str; 3] = [
    "src/recovery_input.rs",
    "src/recovery_notice.rs",
    "src/recovery_screen.rs",
];
// 本番メンバー（`scripts/check-crypto-primitives.sh` の PROD_DIRS と同じ）。
const PROD_SRC: [&str; 6] = [
    "src",
    "../secret/src",
    "../db-tests/src",
    "../client/src",
    "../plugin-oidc/src",
    "../backend/src",
];
// 走査するファイル数の下限（許す 3 ファイルを除く、書いた時点の数）。空振りで通らない床で、緩めない。
const MIN_SCANNED_FILES: usize = 64;

fn read(file: &str) -> String {
    fs::read_to_string(file).unwrap_or_else(|_| panic!("{file} を読めない"))
}

/// 本番のコード（`#[cfg(test)]` より前）だけを返す。区切りがちょうど 1 つでなければ失敗する。
fn production(src: &str) -> &str {
    let marker = "#[cfg(test)]";
    assert_eq!(
        src.matches(marker).count(),
        1,
        "cfg(test) の区切りが 1 つではない"
    );
    src.split(marker).next().unwrap()
}

fn code_lines(src: &str) -> Vec<&str> {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect()
}

/// 識別子（`[A-Za-z0-9_]` の連なり）をまるごと切り出す。部分文字列では照合しない。
fn idents(src: &str) -> Vec<&str> {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect()
}

/// `fn` の署名から (可視性, 名前, 戻り値の部分) を集める。
fn fn_signatures(src: &str) -> Vec<(String, String, String)> {
    let lines = code_lines(src);
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim_start();
        let (v, after) = if let Some(r) = t.strip_prefix("pub(crate) ") {
            ("pub(crate)", r)
        } else if t.starts_with("pub(") {
            ("pub(restricted)", t.split_once(") ").map_or("", |(_, r)| r))
        } else if let Some(r) = t.strip_prefix("pub ") {
            ("pub", r)
        } else {
            ("private", t)
        };
        let mut rest0 = after;
        while let Some(r) = ["const ", "async ", "unsafe "]
            .iter()
            .find_map(|q| rest0.strip_prefix(q))
        {
            rest0 = r;
        }
        if rest0.starts_with("fn ") {
            let mut sig = String::new();
            let mut j = i;
            while j < lines.len() {
                sig.push_str(lines[j].trim());
                sig.push(' ');
                if lines[j].contains('{') {
                    break;
                }
                j += 1;
            }
            let rest = &sig[sig.find("fn ").unwrap() + 3..];
            let name = rest.split(['(', '<']).next().unwrap().trim().to_string();
            let ret = sig.split("->").nth(1).unwrap_or("").to_string();
            out.push((v.to_string(), name, ret));
            i = j;
        }
        i += 1;
    }
    out
}

fn returning(sigs: &[(String, String, String)], vis: &str, ty: &str) -> BTreeSet<String> {
    sigs.iter()
        .filter(|(v, _, r)| v == vis && r.contains(ty))
        .map(|(_, n, _)| n.clone())
        .collect()
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|_| panic!("{dir:?} を読めない")) {
        let file = entry.unwrap().path();
        if file.is_dir() {
            rs_files(&file, out);
        } else if file.extension().is_some_and(|e| e == "rs") {
            out.push(file);
        }
    }
}

fn prod_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in PROD_SRC {
        rs_files(Path::new(dir), &mut files);
    }
    assert!(
        files.iter().any(|f| f == Path::new(TARGET)),
        "走査した一覧に {TARGET} が無い（パッケージの根で動いていない）"
    );
    files
}

fn is_allowed(file: &Path) -> bool {
    RECOVERY_FILES.iter().any(|a| file == Path::new(a))
}

/// 復旧・招待の語と、画面・段の語の両方を含む識別子（小文字化して判定）。
fn is_screen_like(id: &str) -> bool {
    let l = id.to_lowercase();
    ["recover", "reinvit", "invit"]
        .iter()
        .any(|w| l.contains(w))
        && ["screen", "page", "stage", "step"]
            .iter()
            .any(|w| l.contains(w))
}

// UISF-25: 復旧・招待の画面を思わせる識別子は、許す 3 ファイルの外に 0 件。
#[test]
fn uisf_25_no_recovery_screen_identifiers_outside_enumeration() {
    let mut scanned = 0;
    for file in prod_files() {
        if is_allowed(&file) {
            continue;
        }
        scanned += 1;
        let src = fs::read_to_string(&file).unwrap();
        let code = code_lines(&src).join("\n");
        for id in idents(&code) {
            let lib_mod = file == Path::new("src/lib.rs") && id == "recovery_screen";
            assert!(!is_screen_like(id) || lib_mod, "{file:?} に {id}");
        }
    }
    assert!(scanned >= MIN_SCANNED_FILES, "走査数が下限未満: {scanned}");
}

// UISF-25: 画面の判定の型・関数・リテラルは、許す 3 ファイルの外に 0 件。
#[test]
fn uisf_25_screen_judgement_only_in_enumeration() {
    let banned_idents = [
        "RecoveryScreen",
        "RecoveryPath",
        "required_notices",
        "allowed_fields",
        "InputScreenClass",
        "VaultKeyNotRestored",
    ];
    for file in prod_files() {
        if is_allowed(&file) {
            continue;
        }
        let src = fs::read_to_string(&file).unwrap();
        let code = code_lines(&src).join("\n");
        let found: BTreeSet<&str> = idents(&code).into_iter().collect();
        for id in banned_idents {
            assert!(!found.contains(id), "{file:?} に {id}");
        }
    }
}

/// `pub enum RecoveryScreen { … }` の列挙子名。
fn enum_variants(prod: &str) -> Vec<String> {
    let body = prod
        .split("pub enum RecoveryScreen {")
        .nth(1)
        .expect("RecoveryScreen の定義が無い")
        .split('}')
        .next()
        .unwrap();
    code_lines(body)
        .into_iter()
        .map(|l| l.trim().trim_end_matches(',').to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

// UISF-25: ソースの列挙子と `ALL` が一致する（ALL に無い画面が 0 件）。
#[test]
fn uisf_25_recovery_screen_variants_match_all() {
    let src = read(TARGET);
    let variants = enum_variants(production(&src));
    let set: BTreeSet<String> = variants.iter().cloned().collect();
    assert_eq!(set.len(), variants.len(), "列挙子が重複している");
    let all: BTreeSet<String> = RecoveryScreen::ALL
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
    assert_eq!(set, all);
}

/// `const NAME: TYPE = …` の (名前, 型) を集める（`const fn` は含まない）。
fn declared_consts(code: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(p) = code[from..].find("const ") {
        let at = from + p;
        from = at + 6;
        if code[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let rest = &code[from..];
        let Some((name, after)) = rest.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let ty = after.split('=').next().unwrap_or("").trim();
        out.push((name.to_string(), ty.to_string()));
    }
    out
}

/// `impl RecoveryScreen {` から、列 0 の `}` までの本体。
fn impl_body(prod: &str) -> String {
    let mut out = Vec::new();
    let mut on = false;
    for l in prod.lines() {
        if l == "impl RecoveryScreen {" {
            on = true;
        } else if on && l == "}" {
            break;
        } else if on {
            out.push(l);
        }
    }
    assert!(!out.is_empty(), "impl RecoveryScreen が無い");
    out.join("\n")
}

/// 別の入口になる定数の名前（RecoveryScreen 型は全て、impl 内の Self 型は ALL 以外）。
fn side_door_consts(consts: &[(String, String)], body: &str) -> Vec<String> {
    let in_impl = declared_consts(body);
    let mut bad: Vec<String> = consts
        .iter()
        .filter(|(_, t)| idents(t).contains(&"RecoveryScreen"))
        .map(|(n, _)| n.clone())
        .collect();
    bad.extend(
        in_impl
            .iter()
            .filter(|(n, t)| idents(t).contains(&"Self") && n != "ALL")
            .map(|(n, _)| n.clone()),
    );
    bad
}

// UISF-25: 画面の判定を返す関数・定数・trait 実装に、別の入口が無い。
#[test]
fn uisf_25_no_side_doors_in_recovery_screen() {
    let src = read(TARGET);
    let prod = production(&src);
    let sigs = fn_signatures(prod);
    let expect = |ty: &str, want: &[&str]| {
        assert_eq!(returning(&sigs, "pub", ty), names(want), "{ty}");
        for vis in ["pub(crate)", "pub(restricted)", "private"] {
            assert!(returning(&sigs, vis, ty).is_empty(), "{ty} {vis}");
        }
    };
    expect("InputScreenClass", &["input_class"]);
    expect("RecoveryNotice", &["required_notices"]);
    expect("RecoveryScreen", &[]);
    // 定数: 型に RecoveryScreen を持つ定数は 0 件、`impl RecoveryScreen` 内の Self 型の定数は ALL だけ。
    let consts = declared_consts(&code_lines(prod).join("\n"));
    assert!(side_door_consts(&consts, &impl_body(prod)).is_empty());
    // impl 内で Self を返す関数も別の入口とみなす。
    let in_impl = fn_signatures(&impl_body(prod));
    assert!(
        in_impl.iter().all(|(_, _, r)| !idents(r).contains(&"Self")),
        "Self を返す関数がある"
    );
    let impls: Vec<&str> = code_lines(prod)
        .into_iter()
        .map(str::trim)
        .filter(|l| l.starts_with("impl"))
        .filter(|l| idents(l).contains(&"RecoveryScreen"))
        .collect();
    assert_eq!(impls, vec!["impl RecoveryScreen {"]);
}

// UISF-25・UISF-15: 復旧の区分の画面と再招待の受け取りは、全て注記の判定を通る。
#[test]
fn uisf_25_every_recovery_class_screen_requires_vault_notice() {
    for s in RecoveryScreen::ALL {
        if s.input_class() == InputScreenClass::Recovery || s == RecoveryScreen::ReinviteReceive {
            assert!(
                s.required_notices()
                    .contains(&RecoveryNotice::VaultKeyNotRestored),
                "{s:?}"
            );
        }
    }
}

// 走査器の陽性対照と陰性対照。
#[test]
fn scanner_positive_controls() {
    assert!(is_screen_like("InviteLandingPage"));
    assert!(is_screen_like("RecoveryStage"));
    assert!(!is_screen_like("InviteRecordView"));
    assert!(!is_screen_like("InvitationVerifyError"));
    let bad = "fn f() -> InputScreenClass { InputScreenClass::Recovery }\n";
    assert!(idents(bad).contains(&"InputScreenClass"));
    let sigs = fn_signatures("pub fn forge() -> RecoveryScreen {\n}\n");
    assert_eq!(returning(&sigs, "pub", "RecoveryScreen"), names(&["forge"]));
    let neg = "RecoveryCodeOutsideRecoveryScreen";
    assert!(!idents(neg).contains(&"RecoveryScreen"));
    assert_eq!(
        enum_variants("pub enum RecoveryScreen {\n    A,\n    B,\n}\n"),
        vec!["A", "B"]
    );
    // 定数・Self の別の入口の陽性対照（enum・impl が先行しても見る）。
    let pre = "pub enum RecoveryScreen {\n    A,\n}\nimpl RecoveryScreen {\n    pub const ALL: [Self; 1] = [Self::A];\n    pub const EXTRA: Self = Self::A;\n    pub fn make() -> Self {\n    }\n}\n";
    let body = impl_body(pre);
    let cs = declared_consts(pre);
    assert_eq!(side_door_consts(&cs, &body), vec!["EXTRA"]);
    assert!(
        fn_signatures(&body)
            .iter()
            .any(|(_, _, r)| idents(r).contains(&"Self"))
    );
    let outer = declared_consts("pub const X: RecoveryScreen = a;\npub const fn f() {}\n");
    assert_eq!(side_door_consts(&outer, ""), vec!["X"]);
    assert!(Path::new("../backend/src/recovery_screen.rs") != Path::new(TARGET));
}
