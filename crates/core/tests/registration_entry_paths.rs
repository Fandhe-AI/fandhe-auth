//! 登録の導線の列挙と、他の導線が 0 件であることの走査（#5790・`TASK-770` の 5/8。参照: `UISF-3`・`UISF-27`・`UISF-28`）。
//!
//! 読み方: 本体は画面を持たない（`LIB-1`・`LIB-3`）。ここでの「導線」は、本体の公開 API で登録の判定
//! （`RegistrationEntryDecision`）を得る道を指す。判定を作る入口が `RegistrationEntryRule::decide` の 1 本だけで、
//! 本体の他のコードに登録の判定・導線の型・自己登録を思わせる識別子が無いことを、ソースの走査（発見的）で確かめる。
//!
//! 範囲外: 本人を作る経路の全体の走査（`LIFE-5`・`TASK-249`）、承認画面の走査（`TASK-174`）、負の試験（#5791。`tests/screen_access_negative.rs`）、
//! 変異の検知（#5792）、組込み先の画面の走査（外へ移る部分）。
//!
//! 限界: 文字列の照合で、マクロ生成は見えない。行頭が `//` の行だけを読み飛ばす。試験専用メンバーは合否に入れない。
//! 〔仮想〕の確認で、`UISF-3`・`UISF-27`・`UISF-28`（検討中）を満たした根拠や「確定」ではない（`ACPT-7`）。
//! 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use fandhe_auth_core::screen_access::{
    ExistingIdentityEntry, RegistrationEntry, RegistrationEntryDecision, RegistrationEntryRule,
};

const TARGET: &str = "src/screen_access.rs";
// 本番メンバー（`scripts/check-crypto-primitives.sh` の PROD_DIRS と同じ）。
const PROD_SRC: [&str; 6] = [
    "src",
    "../secret/src",
    "../db-tests/src",
    "../client/src",
    "../plugin-oidc/src",
    "../backend/src",
];
// 走査するファイル数の下限（`screen_access.rs` を除く、書いた時点の数）。空振りで通らない床で、緩めない。
const MIN_SCANNED_FILES: usize = 37;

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

fn compact(src: &str) -> String {
    code_lines(src)
        .concat()
        .chars()
        .filter(|c| !c.is_whitespace())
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

/// `const`・`static` の宣言の型に、禁じる型名が現れる箇所の数（`const fn` は除く）。
fn typed_consts(norm: &str, banned: &[&str]) -> usize {
    let mut n = 0;
    for item in norm.split(';') {
        for kw in ["const ", "static "] {
            for (pos, _) in item.match_indices(kw) {
                if item[pos..].starts_with("const fn ") {
                    continue;
                }
                let decl = item[pos..].split('=').next().unwrap();
                if banned.iter().any(|b| decl.contains(b)) {
                    n += 1;
                }
            }
        }
    }
    n
}

fn has_spec_id(cell: &str) -> bool {
    cell.split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'))
        .any(|t| {
            t.split_once('-').is_some_and(|(a, b)| {
                !a.is_empty()
                    && a.chars().all(|c| c.is_ascii_uppercase())
                    && !b.is_empty()
                    && b.chars().all(|c| c.is_ascii_digit())
            })
        })
}

/// 節「導線の列挙」の表の行（出所, 渡す値, 判定, 根拠）。
fn doc_rows(src: &str) -> Vec<Vec<String>> {
    let mut in_section = false;
    let mut rows = Vec::new();
    for line in src.lines() {
        if line.starts_with("//! # ") {
            in_section = line.starts_with("//! # 導線の列挙");
            continue;
        }
        if !in_section {
            continue;
        }
        let Some(rest) = line.strip_prefix("//! |") else {
            continue;
        };
        let cols: Vec<String> = rest
            .trim_end_matches('|')
            .split('|')
            .map(|c| c.trim().to_string())
            .collect();
        if cols[0] == "出所" || cols[0].starts_with("---") {
            continue;
        }
        assert_eq!(cols.len(), 4, "{line}");
        rows.push(cols);
    }
    rows
}

// TASK-770・UISF-28: 出所ごとの導線の期待。表と decide の両方をこれと照合する。
fn expected() -> Vec<(&'static str, Option<RegistrationEntry>, &'static str)> {
    use RegistrationEntry::{Invitation, Recovery, Reinvite};
    vec![
        ("招待の受け取り", Some(Invitation), "CreateIdentity"),
        ("復旧セッション", Some(Recovery), "BindToExistingIdentity"),
        ("再招待の受け取り", Some(Reinvite), "BindToExistingIdentity"),
        ("ログイン画面", None, "Refuse"),
        ("承認画面", None, "Refuse"),
        ("復旧コードの入力画面・ホーム", None, "Refuse"),
        ("外部 IdP・password・メールのリンク", None, "Refuse"),
    ]
}

fn entry_label(e: Option<RegistrationEntry>) -> String {
    e.map_or("`None`".to_string(), |v| format!("`Some({v:?})`"))
}

// 受け入れ条件 (a): 導線の列挙が文書にあり、型・decide と一致する。
#[test]
fn task_770_entry_table_matches_decide() {
    let rows = doc_rows(&read(TARGET));
    let want = expected();
    assert_eq!(rows.len(), want.len(), "導線の表の行数");
    for (row, (origin, entry, decision)) in rows.iter().zip(want.iter()) {
        assert_eq!(&row[0], origin);
        assert_eq!(row[1], entry_label(*entry), "{origin}");
        assert_eq!(row[2], format!("`{decision}`"), "{origin}");
        assert!(has_spec_id(&row[3]), "根拠の ID が無い: {origin}");
        let got = format!("{:?}", RegistrationEntryRule::decide(*entry));
        assert!(got.starts_with(decision), "{origin}: {got}");
    }
    // Some の行は全導線を漏れなく 1 回ずつ含み、本人を作る行は招待の 1 行だけ。
    let some: BTreeSet<String> = want
        .iter()
        .filter_map(|(_, e, _)| e.map(|v| format!("{v:?}")))
        .collect();
    let all: BTreeSet<String> = RegistrationEntry::ALL
        .iter()
        .map(|v| format!("{v:?}"))
        .collect();
    assert_eq!(some, all);
    assert_eq!(
        want.iter()
            .filter(|(_, _, d)| *d == "CreateIdentity")
            .count(),
        1
    );
    assert_eq!(
        RegistrationEntryRule::decide(Some(RegistrationEntry::Recovery)),
        RegistrationEntryDecision::BindToExistingIdentity(ExistingIdentityEntry::Recovery)
    );
    assert_eq!(
        RegistrationEntryRule::decide(Some(RegistrationEntry::Reinvite)),
        RegistrationEntryDecision::BindToExistingIdentity(ExistingIdentityEntry::Reinvite)
    );
}

// 受け入れ条件 (b): 判定・既存の本人の導線を返す関数は decide だけ。
#[test]
fn task_770_only_decide_returns_decisions() {
    let src = read(TARGET);
    let sigs = fn_signatures(production(&src));
    for ty in ["RegistrationEntryDecision", "ExistingIdentityEntry"] {
        let pub_set = if ty == "RegistrationEntryDecision" {
            names(&["decide"])
        } else {
            BTreeSet::new()
        };
        assert_eq!(returning(&sigs, "pub", ty), pub_set, "{ty}");
        for vis in ["pub(crate)", "pub(restricted)", "private"] {
            assert!(returning(&sigs, vis, ty).is_empty(), "{ty} {vis}");
        }
    }
}

// 受け入れ条件 (b): 判定の構築は decide の中だけ（数は decide の腕の数）。
#[test]
fn task_770_decision_literals_are_fixed() {
    let src = read(TARGET);
    let c = compact(production(&src));
    assert_eq!(
        c.matches("RegistrationEntryDecision::CreateIdentity")
            .count(),
        1
    );
    assert_eq!(
        c.matches("RegistrationEntryDecision::BindToExistingIdentity(")
            .count(),
        2
    );
    assert_eq!(c.matches("Self::CreateIdentity").count(), 0);
    assert_eq!(c.matches("Self::BindToExistingIdentity").count(), 0);
    assert_eq!(c.matches("useRegistrationEntryDecision").count(), 0);
    assert_eq!(c.matches("asRegistrationEntryDecision").count(), 0);
}

// 受け入れ条件 (b): const・static・trait 実装・derive による別の入口が無い。
#[test]
fn task_770_no_side_doors() {
    let src = read(TARGET);
    let prod = production(&src);
    let norm = code_lines(prod).join(" ");
    let banned = ["RegistrationEntryDecision", "ExistingIdentityEntry"];
    assert_eq!(typed_consts(&norm, &banned), 0);
    let impls: BTreeSet<String> = code_lines(prod)
        .into_iter()
        .map(str::trim)
        .filter(|l| l.starts_with("impl"))
        .filter(|l| {
            l.split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|w| {
                    [
                        "RegistrationEntry",
                        "RegistrationEntryRule",
                        "RegistrationEntryDecision",
                        "ExistingIdentityEntry",
                    ]
                    .contains(&w)
                })
        })
        .map(str::to_string)
        .collect();
    assert_eq!(
        impls,
        names(&["impl RegistrationEntry {", "impl RegistrationEntryRule {"])
    );
    let derives: Vec<&str> = code_lines(prod)
        .into_iter()
        .map(str::trim)
        .filter(|l| l.starts_with("#[derive("))
        .collect();
    assert_eq!(derives.len(), 8);
    assert!(
        derives
            .iter()
            .all(|d| *d == "#[derive(Debug, Clone, Copy, PartialEq, Eq)]")
    );
}

// 受け入れ条件 (b): 本番メンバーの他のファイルに、導線・判定の識別子も自己登録の識別子も 0 件。
#[test]
fn task_770_no_other_entry_points_in_prod_sources() {
    let mut files = Vec::new();
    for dir in PROD_SRC {
        rs_files(Path::new(dir), &mut files);
    }
    assert!(
        files.iter().any(|f| f.ends_with(TARGET)),
        "走査した一覧に {TARGET} が無い（パッケージの根で動いていない）"
    );
    let idents = [
        "RegistrationEntryDecision",
        "ExistingIdentityEntry",
        "CreateIdentity",
        "BindToExistingIdentity",
        "RegistrationEntryRule",
    ];
    let signup = [
        "signup",
        "sign_up",
        "selfregist",
        "self_regist",
        "openregist",
        "open_regist",
        "register_btn",
        "register-btn",
    ];
    let mut scanned = 0;
    for file in &files {
        let is_target = file.ends_with(TARGET);
        let code = code_lines(&fs::read_to_string(file).unwrap()).join("\n");
        let lower = code.to_lowercase();
        for w in signup {
            assert!(!lower.contains(w), "{file:?} に {w}");
        }
        if is_target {
            continue;
        }
        for id in idents {
            assert!(!code.contains(id), "{file:?} に {id}");
        }
        scanned += 1;
    }
    assert!(scanned >= MIN_SCANNED_FILES, "走査数が下限未満: {scanned}");
}

// 走査器の陽性対照: 違反の材料を渡すと拾える。
#[test]
fn task_770_scanner_positive_control() {
    let bad = [
        "pub fn forge() -> RegistrationEntryDecision {\n",
        "    RegistrationEntryDecision::CreateIdentity\n}\n",
        "pub(crate) fn inner() -> Option<ExistingIdentityEntry> {\n}\n",
    ]
    .concat();
    let sigs = fn_signatures(&bad);
    assert_eq!(
        returning(&sigs, "pub", "RegistrationEntryDecision"),
        names(&["forge"])
    );
    assert_eq!(
        returning(&sigs, "pub(crate)", "ExistingIdentityEntry"),
        names(&["inner"])
    );
    assert_eq!(
        compact(&bad)
            .matches("RegistrationEntryDecision::CreateIdentity")
            .count(),
        1
    );
    let consts = "pub const BYPASS: RegistrationEntryDecision = x; const fn f() -> u8 { 0 } static S: ExistingIdentityEntry = y;";
    assert_eq!(
        typed_consts(
            consts,
            &["RegistrationEntryDecision", "ExistingIdentityEntry"]
        ),
        2
    );
    assert_eq!(
        doc_rows("//! # 導線の列挙\n//! | a | `None` | `Refuse` | `UISF-3` |\n").len(),
        1
    );
}
