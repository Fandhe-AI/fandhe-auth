//! 前段の口（`AttemptGate`）を取らない公開の検証の関数の走査（`TASK-815` 4/8。`HOST-26`）。Docker 不要。
//!
//! 範囲は `crates/*/src` のうち試験専用でない全 crate（`#[cfg(test)]` を除く）。外す口は置かない。
//! G1 検証の関数の候補（`self` の受け手も型を受けると数える）は、口を引数に取るか固定の表にあること。G2 口の答えを外へ出さない・持たない。
//! G3 前段を通ったことを示す型（定義は欄が非公開の struct）と、口を取る関数の戻り値を固定する。G4 `InviteLookup` を公開しない（#7982）。
//! 表の区分 `Pending` は利用者の判定待ちで、「0 件」はこれを除いた件数。`HOST-26` は検討中のまま（`ACPT-7`）。
//!
//! 限界: マクロが作るコード・別名の再輸出・外部 crate の型と trait の実装の引数は見えない。
//! `SecretString` を欄に持つ型は、種の型を除き G1 の候補に広げない。
//! 種の型を受けず動詞で始まらない関数は候補に入らない。trait のメソッドの `self` は実装する型と読まない。口を欄に持つ型の `self`・`AttemptGate` を継ぐ trait は
//! 口と読まない。`Option` で包んだ口は見分けない。口を引数に取ることは、検証の前に 1 回呼ぶことを示さない。
//! 〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。規則 ID と表の形は案で人の確認待ち。

mod lex;
mod selftest;
mod table;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use lex::{Parsed, has};
use table::{Kind, TABLE};

/// 暗号の走査の script の一覧（`PROD_DIRS`・`TEST_ONLY_DIRS`）。並びは整列する。
fn script_list(key: &str) -> Vec<String> {
    let script = fs::read_to_string(crates_dir().join("../scripts/check-crypto-primitives.sh"))
        .expect("script");
    let line = script
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix("=("))
        .expect("一覧の行");
    let mut out: Vec<String> = line
        .trim_end_matches(')')
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    out.sort_unstable();
    out
}

/// 本番の crate。増減は `host26_crate_lists_match_the_crypto_scan` で落ちる。
const PRODUCTION: [&str; 6] = [
    "backend",
    "client",
    "core",
    "db-tests",
    "plugin-oidc",
    "secret",
];
/// 試験専用の crate の数。script の表が増えて走査の外が広がるのを検知する。
const TEST_ONLY_COUNT: usize = 8;
/// 提示された秘密の型。`SecretString` だけは、欄に持つ型へ広げない。
const SEEDS: [&str; 10] = [
    "PresentedInvitation",
    "PresentedReinvitation",
    "PresentedRecoveryCode",
    "AuthCodeValue",
    "PresentedRefresh",
    "UserCodeHmac",
    "UserCode",
    "DeliveredCode",
    "InviteValueChecked",
    "SecretString",
];
/// 検証の動詞。名前の最初の語（`try` は読み飛ばす）が、この語か三人称の形なら候補。
const VERBS: [&str; 13] = [
    "verify",
    "check",
    "consume",
    "redeem",
    "exchange",
    "validate",
    "authenticate",
    "match",
    "judge",
    "decide",
    "accept",
    "confirm",
    "complete",
];
const GATE: &str = "AttemptGate";
const ANSWER: &str = "AttemptDecision";
const GATE_FILE: &str = "core/src/attempt_gate.rs";
const LOOKUP: &str = "InviteLookup";
/// 口を取る公開の関数と戻り値。増えたら、通ったことを示す型が増えていないかを人が見る。
const GATED: [(&str, &str, &str); 1] = [(
    "core/src/invitation.rs",
    "check_invite_value",
    "Result < InviteValueChecked , InviteInvalid >",
)];
/// 口の許可の後にだけ得られる型（判定待ち）と、返す・受け取る公開の関数。
const MARKERS: [(&str, &[&str], &[&str]); 2] = [
    (
        "InviteValueChecked",
        &["check_invite_value"],
        &["decide_invite_start"],
    ),
    ("InviteStartAccepted", &["decide_invite_start"], &[]),
];
/// 型・定数の名前の語に現れたら、通ったことを示すものとみなす。
const PASS_WORDS: [&str; 3] = ["passed", "admitted", "admission"];

struct Unit {
    path: String,
    parsed: Parsed,
    test_mods: Vec<String>,
    whole_file_is_test: bool,
}

fn unit(path: &str, src: &str) -> Result<Unit, String> {
    let read = || -> Result<Unit, String> {
        let p = lex::production(lex::tokens(src)?)?;
        // `lib.rs`・`main.rs`・`mod.rs` の mod は同じディレクトリ、ほかは自分の名前のディレクトリ。
        let base = path
            .trim_end_matches(".rs")
            .trim_end_matches("/lib")
            .trim_end_matches("/main")
            .trim_end_matches("/mod");
        Ok(Unit {
            path: path.to_owned(),
            parsed: lex::parse(&p.tokens)?,
            test_mods: p.test_mods.iter().map(|m| format!("{base}/{m}")).collect(),
            whole_file_is_test: p.whole_file_is_test,
        })
    };
    read().map_err(|e| format!("{path}: {e}"))
}

/// 試験専用の別ファイルを除いた本番のファイル。
fn production_units<'a>(all: &[&'a Unit]) -> Vec<&'a Unit> {
    let mods: Vec<&String> = all.iter().flat_map(|u| &u.test_mods).collect();
    all.iter()
        .copied()
        .filter(|u| {
            !u.whole_file_is_test
                && !mods
                    .iter()
                    .any(|m| u.path == format!("{m}.rs") || u.path.starts_with(&format!("{m}/")))
        })
        .collect()
}

/// 秘密の型と、それを欄に持つ公開の型。
fn carriers(units: &[&Unit]) -> Vec<String> {
    let mut out: Vec<String> = SEEDS
        .iter()
        .filter(|s| **s != "SecretString")
        .map(|s| (*s).to_owned())
        .collect();
    loop {
        let before = out.len();
        for t in units.iter().flat_map(|u| &u.parsed.types) {
            if t.public && !out.contains(&t.name) && t.fields.iter().any(|f| out.contains(f)) {
                out.push(t.name.clone());
            }
        }
        if before == out.len() {
            return out;
        }
    }
}

fn is_verb(name: &str) -> bool {
    let mut words = name.split('_');
    let mut first = words.next().unwrap_or_default();
    if first == "try" {
        first = words.next().unwrap_or_default();
    }
    first == "verifies"
        || VERBS.iter().any(|v| {
            first
                .strip_prefix(v)
                .is_some_and(|rest| matches!(rest, "" | "s" | "es"))
        })
}

/// 型引数の境界・`where`・`impl`／`dyn` に口がある。型引数の名前としての出現は数えない。
fn takes_gate(input: &[String]) -> bool {
    // 口の名前を型引数の名前にした形は、口と読まない。
    if input.windows(2).any(|w| w[0] == "<" && w[1] == GATE) {
        return false;
    }
    input.iter().enumerate().any(|(i, x)| {
        let mut head = i;
        while head >= 2 && input[head - 1] == "::" {
            head -= 2;
        }
        x == GATE && head > 0 && matches!(input[head - 1].as_str(), ":" | "+" | "impl" | "dyn")
    })
}

/// 名前を `_` と大文字の境目で語に分け、通ったことを示す語があるか。
fn says_passed(name: &str) -> bool {
    let mut spaced = String::new();
    let mut lower = false;
    for c in name.chars() {
        if c == '_' || (c.is_uppercase() && lower) {
            spaced.push(' ');
        }
        lower = c.is_lowercase();
        spaced.extend(c.to_lowercase().filter(|c| *c != '_'));
    }
    spaced.split_whitespace().any(|w| PASS_WORDS.contains(&w))
}

struct Report {
    bad: Vec<String>,
    /// 表を要らない `new`（戻り値が型そのもの）の数。
    constructors: usize,
    public_funcs: usize,
}

fn judge(all: &[&Unit]) -> Report {
    let units = production_units(all);
    let carriers = carriers(&units);
    let mut r = Report {
        bad: Vec::new(),
        constructors: 0,
        public_funcs: 0,
    };
    let mut rows: Vec<(&str, &str, &str)> = TABLE.iter().map(|x| (x.0, x.1, x.2)).collect();
    let mut gated = GATED.to_vec();
    let mut lookup = 0;
    for u in &units {
        let path = u.path.as_str();
        for f in &u.parsed.funcs {
            // G2: 許すのは `AttemptGate::admit` の戻り値だけ。
            let admit = path == GATE_FILE && f.owner == GATE && f.name == "admit";
            if f.public && (has(&f.input, &[ANSWER]) || (!admit && has(&f.output, &[ANSWER]))) {
                r.bad.push(format!("G2 {path} fn {}", f.name));
            }
            if !f.public {
                continue;
            }
            r.public_funcs += 1;
            // G3: 通ったことを示す型を返す・受け取る公開の関数は固定。
            for (marker, returned_by, taken_by) in MARKERS {
                if has(&f.output, &[marker]) && !returned_by.contains(&f.name.as_str()) {
                    r.bad.push(format!("G3 {path} returns {marker} {}", f.name));
                }
                let takes = has(&f.input, &[marker]) || (f.receiver && f.owner == marker);
                if takes && !taken_by.contains(&f.name.as_str()) {
                    r.bad.push(format!("G3 {path} takes {marker} {}", f.name));
                }
            }
            if takes_gate(&f.input) {
                let out = f.output.join(" ");
                let at = gated
                    .iter()
                    .position(|g| *g == (path, f.name.as_str(), out.as_str()));
                match at {
                    Some(i) => {
                        gated.remove(i);
                    }
                    None => r.bad.push(format!("G3 {path} gated {}", f.name)),
                }
                continue;
            }
            // G1
            // `self` の受け手は、指す型を受けるのと同じに数える。
            let secret = has(&f.input, &["SecretString"])
                || f.input.iter().any(|x| carriers.contains(x))
                || (f.receiver && (f.owner == "SecretString" || carriers.contains(&f.owner)));
            if !secret && !is_verb(&f.name) {
                continue;
            }
            // 照合の結果を返せる形（`Option`・`Result`・async など）の `new` は表に要る。
            if f.name == "new" && !f.is_async && f.output == [f.owner.clone()] {
                r.constructors += 1;
                continue;
            }
            let key = (path, f.owner.as_str(), f.name.as_str());
            match rows.iter().position(|x| *x == key) {
                Some(i) => {
                    rows.remove(i);
                }
                None => r.bad.push(format!("G1 {path} {}::{}", f.owner, f.name)),
            }
        }
        for t in &u.parsed.types {
            if has(&t.fields, &[ANSWER]) {
                r.bad.push(format!("G2 {path} field of {}", t.name));
            }
            for (marker, ..) in MARKERS {
                if has(&t.fields, &[marker]) {
                    r.bad
                        .push(format!("G3 {path} field {marker} of {}", t.name));
                }
            }
            if MARKERS.iter().any(|m| m.0 == t.name) && !t.sealed {
                r.bad.push(format!("G3 {path} open {}", t.name));
            }
            if t.public && (says_passed(&t.name) || t.name.starts_with(GATE)) {
                r.bad.push(format!("G3 {path} name {}", t.name));
            }
        }
        for (name, public, header) in &u.parsed.traits {
            if *public && has(header, &[ANSWER]) {
                r.bad.push(format!("G2 {path} trait {name}"));
            }
            if name == GATE && path != GATE_FILE {
                r.bad.push(format!("G3 {path} second {GATE}"));
            }
            if name == LOOKUP {
                lookup += 1;
                if *public {
                    r.bad.push(format!("G4 {path} pub trait {LOOKUP}"));
                }
            }
        }
        for i in &u.parsed.impls {
            let header: Vec<String> = i.trait_part.iter().chain(&i.target).cloned().collect();
            if has(&header, &[ANSWER]) {
                r.bad.push(format!("G2 {path} impl"));
            }
            for (marker, ..) in MARKERS {
                if has(&header, &[marker]) && i.trait_part.last().is_none_or(|x| x != "Debug") {
                    r.bad.push(format!("G3 {path} impl {marker}"));
                }
            }
        }
        for (name, traits) in &u.parsed.derives {
            if MARKERS.iter().any(|m| m.0 == name) && has(traits, &["Clone", "Copy", "Default"]) {
                r.bad.push(format!("G3 {path} derive {name}"));
            }
        }
        for d in &u.parsed.decls {
            let renamed = |w: &str| d.body.windows(2).any(|p| p[0] == w && p[1] == "as");
            // 別名は非公開でも、公開の署名から名前を隠せるので数える。
            let exposes = |w: &str| match d.kind {
                "type" => has(&d.body, &[w]),
                "use" => has(&d.body, &[w]) && (d.public || renamed(w)),
                _ => d.public && has(&d.body, &[w]),
            };
            if exposes(ANSWER) {
                r.bad.push(format!("G2 {path} {} {}", d.kind, d.name));
            }
            for (marker, ..) in MARKERS {
                if exposes(marker) {
                    r.bad.push(format!("G3 {path} {} {marker}", d.kind));
                }
            }
            if d.kind == "use" && d.body.windows(2).any(|p| p[0] == "as" && p[1] == GATE) {
                r.bad.push(format!("G3 {path} alias as {GATE}"));
            }
            if d.kind == "use" && d.public && has(&d.body, &[LOOKUP]) {
                r.bad.push(format!("G4 {path} pub use {LOOKUP}"));
            }
            if d.public && matches!(d.kind, "const" | "static") && says_passed(&d.name) {
                r.bad.push(format!("G3 {path} name {}", d.name));
            }
        }
    }
    // 表や固定の行だけが残るのも違反（改名・移動の検知）。
    r.bad
        .extend(rows.iter().map(|x| format!("G1 {} -{}::{}", x.0, x.1, x.2)));
    r.bad
        .extend(gated.iter().map(|x| format!("G3 {} -gated {}", x.0, x.1)));
    if lookup == 0 {
        r.bad.push(format!("G4 -trait {LOOKUP}"));
    }
    r.bad.sort_unstable();
    r.bad.dedup();
    r
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// 試験専用の表に無いディレクトリは本番として走査する。
fn production_crates() -> Vec<String> {
    let test_only = script_list("TEST_ONLY_DIRS");
    let mut out: Vec<String> = fs::read_dir(crates_dir())
        .expect("crates")
        .map(|e| e.expect("エントリ"))
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !test_only.contains(n))
        .collect();
    out.sort_unstable();
    out
}

fn collect(dir: &Path, rel: &str, out: &mut Vec<Unit>) {
    for e in fs::read_dir(dir).unwrap_or_else(|_| panic!("{rel} を読めない")) {
        let e = e.expect("エントリ");
        let name = format!("{rel}/{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            collect(&e.path(), &name, out);
        } else if name.ends_with(".rs") {
            let src = fs::read_to_string(e.path()).unwrap_or_else(|_| panic!("{name} を読めない"));
            out.push(unit(&name, &src).unwrap_or_else(|e| panic!("検査不能 {e}")));
        }
    }
}

/// 本番の全 crate の `src`。読むのは 1 回だけ。
fn real() -> &'static [Unit] {
    static REAL: OnceLock<Vec<Unit>> = OnceLock::new();
    REAL.get_or_init(|| {
        let mut out = Vec::new();
        for c in production_crates() {
            collect(
                &crates_dir().join(&c).join("src"),
                &format!("{c}/src"),
                &mut out,
            );
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        out
    })
}

#[test]
fn host26_public_verifiers_take_the_attempt_gate() {
    let all: Vec<&Unit> = real().iter().collect();
    let r = judge(&all);
    assert!(r.bad.is_empty(), "{:#?}", r.bad);
    // 空振りの防止（実数より十分小さい下限）。
    assert!(
        production_units(&all).len() >= 250,
        "走査したファイルが少ない"
    );
    assert!(r.public_funcs >= 900, "公開の関数が少ない");
    assert!(r.constructors >= 7, "構築子が少ない");
}

#[test]
fn host26_scan_sentinels_exist() {
    let units = production_units(&real().iter().collect::<Vec<_>>());
    let types: Vec<&str> = units
        .iter()
        .flat_map(|u| &u.parsed.types)
        .filter(|t| t.public)
        .map(|t| t.name.as_str())
        .collect();
    // 種の型は公開でないものもある（`UserCode`・`DeliveredCode`）ので、定義の有無だけを見る。
    let defined: Vec<&str> = units
        .iter()
        .flat_map(|u| &u.parsed.types)
        .map(|t| t.name.as_str())
        .collect();
    for name in SEEDS {
        assert!(defined.contains(&name), "型が無い {name}");
    }
    for name in [ANSWER, "InviteValueChecked", "InviteStartAccepted"] {
        assert!(types.contains(&name), "公開の型が無い {name}");
    }
    let public = |file: &str, name: &str| {
        units
            .iter()
            .filter(|u| u.path == file)
            .flat_map(|u| &u.parsed.funcs)
            .find(|f| f.public && f.name == name)
    };
    let admit = public(GATE_FILE, "admit").expect("admit");
    assert_eq!(admit.owner, GATE);
    assert!(has(&admit.output, &[ANSWER]));
    let check = public("core/src/invitation.rs", "check_invite_value").expect("check");
    assert!(takes_gate(&check.input));
    assert!(public("core/src/invitation.rs", "decide_invite_start").is_some());
}

#[test]
fn host26_pending_rows_are_counted() {
    let pending = TABLE
        .iter()
        .filter(|x| matches!(x.3, Kind::Pending))
        .count();
    // 記録（`docs/records/attempt-gate-scan-task-815.md`）の件数と揃える。
    assert_eq!(pending, table::PENDING);
    assert!(TABLE.iter().all(|x| !x.4.is_empty()));
}

#[test]
fn host26_crate_lists_match_the_crypto_scan() {
    assert_eq!(production_crates(), PRODUCTION);
    assert_eq!(script_list("PROD_DIRS"), PRODUCTION);
    let test_only = script_list("TEST_ONLY_DIRS");
    assert_eq!(test_only.len(), TEST_ONLY_COUNT);
    for name in test_only {
        let manifest = fs::read_to_string(crates_dir().join(&name).join("Cargo.toml"))
            .unwrap_or_else(|_| panic!("{name} を読めない"));
        assert!(
            manifest.lines().any(|l| l.trim() == "publish = false"),
            "{name} に publish = false が無い"
        );
    }
}
