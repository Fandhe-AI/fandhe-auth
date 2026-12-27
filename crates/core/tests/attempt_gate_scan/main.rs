//! 前段の口（`AttemptGate`）を取らない公開の検証の関数の走査（`TASK-815` 4/8。`HOST-26`）。Docker 不要。
//!
//! 範囲は `crates/*/src` のうち試験専用でない全 crate（`#[cfg(test)]` を除く）。外す口は置かない。
//! G1 検証の関数の候補（`self` の受け手・戻り値・公開の定数・再輸出の名前も見る）は、口を引数に取るか固定の表にあること。G2 口の答えを外へ出さない・持たない。
//! G3 前段を通ったことを示す型（定義は欄が非公開の struct）と、口を取る関数（囲みで取る形を含む）の戻り値を固定し、口を持つ公開の型を置かない。G4 照会の口 `InviteLookup` を公開の形で戻さない（照会は `InvitationStore` の判定待ちの行。#7982）。
//! G5 本番に口の実装と `admit` の既定の本体を置かず、G6 `AttemptDecision::Allow` を作らない（`port.rs`。5/8）。組込み先の実装の計数は外。
//! G7 秘密を持つ公開の型は種の型か固定の表にあり、G8 G1 で見えない trait の実装で秘密や検証に当たるものを置かない（`later.rs`。7/8）。
//! 表の区分 `Pending` は利用者の判定待ちで、「0 件」はこれを除いた件数。`HOST-26` は検討中のまま（`ACPT-7`）。
//!
//! 限界（詳細は `docs/records/attempt-gate-scan-task-815.md` と `attempt-gate-later-task-815.md`）: マクロが組み立てる名前・外部 crate の型の中身は見えない。
//! `SecretString` を欄に持つ型は、種の型を除き G1 の候補に広げない（`SecretString` の別名は数える）。
//! 種の型を受けも返しもせず動詞で始まらない関数は候補に入らない。trait のメソッドの `self` は実装する型と読まない。
//! `Option` で包んだ口は見分けない。口を引数に取ることは、検証の前に 1 回呼ぶことを示さない。
//! 〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。規則 ID と表の形は案で人の確認待ち。

mod exempt;
mod later;
mod lex;
mod port;
mod production;
mod selftest;
mod table;
mod types;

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
/// 試験専用の crate。script の表が変わって走査の外が広がるのを検知する。
/// もう 1 つの stub の crate は、core に名前を書けない（SESS-41 の検査）ので、件数と名前の終わりで固定する。
const TEST_ONLY: [&str; 8] = [
    "adapter-pg",
    "e2e-harness",
    "it-harness",
    "load-harness",
    "minimal-host",
    "rp-stub",
    "third-party-host",
    "trial-deps",
];
/// 種の型: 外から提示された秘密の値の型。足さない型の理由は記録に書く。`SecretString` だけは、欄に持つ型へ広げない。
const SEEDS: [&str; 18] = [
    "PresentedInvitation",
    "PresentedReinvitation",
    "PresentedRecoveryCode",
    "AuthCodeValue",
    "PresentedRefresh",
    "UserCodeHmac",
    "UserCode",
    "DeliveredCode",
    "PresentedSession",
    "PendingAuthzKey",
    "RegistrationBinding",
    "BrowserBinding",
    "UntrustedExternalInput",
    "IdToken",
    "ApiKeyValue",
    "CallbackParams",
    "PresentedToken",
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
    "verify_invitation",
    "Result < VerifiedInvitation , InvitationVerifyError >",
)];
/// 口の許可の後にだけ得られる型（判定待ち）と、返す・受け取る公開の関数。
const MARKERS: [(&str, &[&str], &[&str]); 1] =
    [("VerifiedInvitation", &["verify_invitation"], &[])];
/// G3 の例外は 1 件だけ（file・型・メソッド）。検証の結果は検証した値を持ち、後の段はその値を使うので、
/// 読み出し 1 つ（受け方と戻り値の型も固定）と固有の `impl` を認める（#7982・`D-2026-12-27-1` の (3)(f)）。
const EXEMPT: (&str, &str, &str) = ("core/src/invitation.rs", "VerifiedInvitation", "invitation");
const EXEMPT_SIG: [&str; 2] = ["& self", "& PresentedInvitation"];
/// 型・定数の名前の語に現れたら、通ったことを示すものとみなす。
const PASS_WORDS: [&str; 3] = ["passed", "admitted", "admission"];

struct Unit {
    path: String,
    parsed: Parsed,
    test_mods: Vec<String>,
    /// 本番の宣言が指す mod。
    mods: Vec<String>,
    whole_file_is_test: bool,
    /// 本番の字句の列。
    tokens: Vec<String>,
}

/// crate の根か（`crate/src/..` の形のパス。拡張子は除く）。`src/bin` の直下は、どれも根になりうる。
fn is_root(stem: &str) -> bool {
    let below: Vec<&str> = stem.split('/').skip(2).collect();
    matches!(
        below[..],
        ["lib" | "main"] | ["bin", _] | ["bin", _, "main"]
    )
}

/// 子の mod のファイルを置くディレクトリ。crate の根と `mod.rs` は同じ、ほかは自分の名前。
fn module_dir(path: &str) -> &str {
    let stem = path.strip_suffix(".rs").unwrap_or(path);
    match stem.rsplit_once('/') {
        Some((dir, name)) if name == "mod" || is_root(stem) => dir,
        _ => stem,
    }
}

fn unit(path: &str, src: &str) -> Result<Unit, String> {
    let read = || -> Result<Unit, String> {
        let p = production::production(&lex::tokens(src)?)?;
        let base = module_dir(path);
        let full = |mods: &[String]| -> Vec<String> {
            mods.iter().map(|m| format!("{base}/{m}")).collect()
        };
        let test_mods = full(&p.test_mods);
        // crate の根と同じファイルを指すと、根まで除いてしまう。
        if let Some(m) = test_mods
            .iter()
            .find(|m| is_root(m) || m.ends_with("/src/bin"))
        {
            return Err(format!("試験の mod が crate の根を指す {m}"));
        }
        Ok(Unit {
            path: path.to_owned(),
            parsed: lex::parse(&p.tokens)?,
            test_mods,
            mods: full(&p.mods),
            whole_file_is_test: p.whole_file_is_test,
            tokens: p.tokens,
        })
    };
    read().map_err(|e| format!("{path}: {e}"))
}

/// 試験専用の別ファイルを除いた本番のファイル。同じ mod を本番でも宣言していれば除かない。
fn production_units<'a>(all: &[&'a Unit]) -> Vec<&'a Unit> {
    let declared: Vec<&String> = all.iter().flat_map(|u| &u.mods).collect();
    let mods: Vec<&String> = all
        .iter()
        .flat_map(|u| &u.test_mods)
        .filter(|m| !declared.contains(m))
        .collect();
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

/// 秘密を持つ名前と、その名前が見える範囲（`None` は全体）。
type Named = (String, Option<String>);

/// 可視性の印が無い名前が見えるのは、定義した module とその子孫だけ。短い名前の衝突を全体へ広げない。
fn scope(path: &str, private: bool) -> Option<String> {
    private.then(|| module_dir(path).to_owned())
}

fn named(set: &[Named], path: &str, x: &str) -> bool {
    set.iter().any(|(name, scope)| {
        name == x
            && scope.as_deref().is_none_or(|dir| {
                module_dir(path)
                    .strip_prefix(dir)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
    })
}

/// `set` に、その名前を指す別名（`type`・`use .. as ..`）を足す。非公開の別名も公開の署名に書けるので数える。
fn add_aliases(units: &[&Unit], set: &mut Vec<Named>) {
    for u in units {
        for d in &u.parsed.decls {
            let holds = d.body.iter().any(|x| named(set, &u.path, x));
            if d.kind == "type" && holds && !named(set, &u.path, &d.name) {
                set.push((d.name.clone(), scope(&u.path, d.private)));
            }
            for (from, to) in d.renames() {
                if named(set, &u.path, from) && !named(set, &u.path, to) {
                    set.push((to.to_owned(), scope(&u.path, d.private)));
                }
            }
        }
    }
}

/// `set` に、その別名と、それを欄か型引数に持つ型を、増えなくなるまで足す。
fn spread(units: &[&Unit], mut set: Vec<Named>) -> Vec<Named> {
    loop {
        let before = set.len();
        add_aliases(units, &mut set);
        for u in units {
            for t in &u.parsed.types {
                let mut parts = t.fields.iter().chain(&t.bounds);
                if parts.any(|f| named(&set, &u.path, f)) && !named(&set, &u.path, &t.name) {
                    set.push((t.name.clone(), scope(&u.path, t.private)));
                }
            }
        }
        if before == set.len() {
            return set;
        }
    }
}

/// 秘密の型・その別名・それを持つ型。`SecretString` は別名だけを足し、欄に持つ型へは広げない。
fn carriers(units: &[&Unit]) -> Vec<Named> {
    let (mut plain, held): (Vec<Named>, Vec<Named>) = SEEDS
        .iter()
        .map(|s| ((*s).to_owned(), None))
        .partition(|s| s.0 == "SecretString");
    loop {
        let before = plain.len();
        add_aliases(units, &mut plain);
        if before == plain.len() {
            break;
        }
    }
    let mut out = spread(units, held);
    out.append(&mut plain);
    out
}

/// `set` の型を引数に取る関数ポインタ・`Fn` 系の型があるか。値として渡せる検証の関数を見る。
fn calls_with(set: &[Named], path: &str, t: &[String]) -> bool {
    (0..t.len()).any(|i| {
        let callable = matches!(
            t[i].as_str(),
            "fn" | "Fn" | "FnMut" | "FnOnce" | "AsyncFn" | "AsyncFnMut" | "AsyncFnOnce"
        );
        callable
            && lex::closing(t, i + 1)
                .is_ok_and(|end| t[i + 1..end].iter().any(|x| named(set, path, x)))
    })
}

/// 種の型を引数に取る関数の型の別名。
fn callable_aliases(units: &[&Unit], carriers: &[Named]) -> Vec<Named> {
    let mut out = Vec::new();
    for u in units {
        for d in u.parsed.decls.iter().filter(|d| d.kind == "type") {
            if calls_with(carriers, &u.path, &d.body) {
                out.push((d.name.clone(), scope(&u.path, d.private)));
            }
        }
    }
    spread(units, out)
}

fn is_verb(name: &str) -> bool {
    let name = name.strip_prefix("r#").unwrap_or(name);
    let mut words = name.split('_').filter(|w| !w.is_empty());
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

/// 型引数の境界・`where`・`impl`／`dyn` に口がある。口と同じ名前の型引数（`params`）があれば、
/// パスの付かない名前はその型引数を指すので、口と読まない。
fn takes_gate(input: &[String], params: &[String]) -> bool {
    let hidden = has(params, &[GATE]);
    input.iter().enumerate().any(|(i, x)| {
        let mut head = i;
        while head >= 2 && input[head - 1] == "::" {
            head -= 2;
        }
        x == GATE
            && !(hidden && head == i)
            && head > 0
            && matches!(input[head - 1].as_str(), ":" | "+" | "impl" | "dyn")
    })
}

/// 名前を `_` と大文字の境目で語に分け、通ったことを示す語があるか。
fn says_passed(name: &str) -> bool {
    let c: Vec<char> = name.chars().collect();
    let mut spaced = String::new();
    for (i, ch) in c.iter().enumerate() {
        // `OTPPassed` は `P` と `Passed` の間、`Gate2Passed` は `2` と `P` の間でも分ける。
        let after_upper = i > 0 && c[i - 1].is_uppercase();
        let before_lower = c.get(i + 1).is_some_and(|n| n.is_lowercase());
        if *ch == '_' || (ch.is_uppercase() && (!after_upper || before_lower)) {
            spaced.push(' ');
        }
        spaced.extend(ch.to_lowercase().filter(|c| *c != '_'));
    }
    spaced.split_whitespace().any(|w| PASS_WORDS.contains(&w))
}

/// 外の crate が見る名前が、通ったことを示すか、口の名前に似ているか。
fn names_proof(name: &str) -> bool {
    says_passed(name) || (name.starts_with(GATE) && name != GATE)
}

/// 通った後の型に付けてよい derive だけか。値を作る・複製する derive は外から型を得る道になる。
fn derives_are_allowed(traits: &[String]) -> bool {
    traits
        .split(|x| x == ",")
        .all(|one| one.is_empty() || matches!(one, [x] if x == "Debug"))
}

struct Report {
    bad: Vec<String>,
    /// 表を要らない `new`（戻り値が型そのもの）の数。
    constructors: usize,
    public_funcs: usize,
    /// `match` の腕の `AttemptDecision::Allow` の数。
    allow_arms: usize,
}

fn judge(all: &[&Unit]) -> Report {
    let units = production_units(all);
    let carriers = carriers(&units);
    let callables = callable_aliases(&units, &carriers);
    let gate_holders = spread(&units, vec![(GATE.to_owned(), None)]);
    let mut r = Report {
        bad: Vec::new(),
        constructors: 0,
        public_funcs: 0,
        allow_arms: 0,
    };
    r.allow_arms = port::check(&units, &mut r.bad);
    later::check(&units, &carriers, &mut r.bad);
    let mut rows: Vec<(&str, &str, &str)> = TABLE.iter().map(|x| (x.0, x.1, x.2)).collect();
    let mut gated = GATED.to_vec();
    for u in &units {
        let path = u.path.as_str();
        let mentions = |t: &[String]| t.iter().any(|x| named(&carriers, path, x));
        // 種の型を受ける関数を、値として持つ型か。
        let hands_out = |t: &[String]| {
            calls_with(&carriers, path, t) || t.iter().any(|x| named(&callables, path, x))
        };
        for f in &u.parsed.funcs {
            // G2: 許すのは `AttemptGate::admit` の戻り値だけ。
            let admit = path == GATE_FILE && f.owner == GATE && f.name == "admit";
            let takes_answer = has(&f.input, &[ANSWER]) || has(&f.outer, &[ANSWER]);
            if f.public && (takes_answer || (!admit && has(&f.output, &[ANSWER]))) {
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
                let takes = has(&f.input, &[marker])
                    || has(&f.outer, &[marker])
                    || (f.receiver && f.owner == marker);
                let exempt = (path, f.owner.as_str(), f.name.as_str()) == EXEMPT
                    && [f.input.join(" "), f.output.join(" ")] == EXEMPT_SIG;
                if takes && !exempt && !taken_by.contains(&f.name.as_str()) {
                    r.bad.push(format!("G3 {path} takes {marker} {}", f.name));
                }
            }
            // 口を戻り値で渡すと、受けた側が検証の外で口を持てる。
            if has(&f.output, &[GATE]) {
                r.bad.push(format!("G3 {path} returns the gate {}", f.name));
            }
            // 囲みの `impl`・`trait` で口を受ける形も、口を取る関数として固定に掛ける。
            if takes_gate(&f.input, &f.params) || takes_gate(&f.outer, &f.outer_params) {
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
            let secret = [&f.input, &f.outer, &f.output].iter().any(|t| mentions(t))
                || (f.receiver && named(&carriers, path, &f.owner))
                || hands_out(&f.output);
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
            if has(&t.fields, &[ANSWER]) || has(&t.bounds, &[ANSWER]) {
                r.bad.push(format!("G2 {path} field of {}", t.name));
            }
            for (marker, ..) in MARKERS {
                if has(&t.fields, &[marker]) || has(&t.bounds, &[marker]) {
                    r.bad
                        .push(format!("G3 {path} field {marker} of {}", t.name));
                }
            }
            if MARKERS.iter().any(|m| m.0 == t.name) && !t.sealed {
                r.bad.push(format!("G3 {path} open {}", t.name));
            }
            if t.public && named(&gate_holders, path, &t.name) {
                r.bad.push(format!("G3 {path} holds the gate {}", t.name));
            }
            if t.public && hands_out(&t.fields) {
                r.bad.push(format!("G1 {path} field of {}", t.name));
            }
            // 口と同じ名前の型は、非公開でも口と読み違える。
            if t.name == GATE || (t.public && names_proof(&t.name)) {
                r.bad.push(format!("G3 {path} name {}", t.name));
            }
        }
        for (name, public, header) in &u.parsed.traits {
            if *public && has(header, &[ANSWER]) {
                r.bad.push(format!("G2 {path} trait {name}"));
            }
            for (marker, ..) in MARKERS {
                if *public && has(header, &[marker]) {
                    r.bad.push(format!("G3 {path} trait {name} {marker}"));
                }
            }
            if *public && takes_gate(header, &lex::type_params(header)) {
                r.bad.push(format!("G3 {path} trait {name} on the gate"));
            }
            if *public && names_proof(name) {
                r.bad.push(format!("G3 {path} name {name}"));
            }
            if name == GATE && path != GATE_FILE {
                r.bad.push(format!("G3 {path} second {GATE}"));
            }
            if name == LOOKUP && *public {
                r.bad.push(format!("G4 {path} pub trait {LOOKUP}"));
            }
        }
        for i in &u.parsed.impls {
            let parts = i.trait_part.iter().chain(&i.target).chain(&i.bounds);
            let header: Vec<String> = parts.cloned().collect();
            if has(&header, &[ANSWER]) {
                r.bad.push(format!("G2 {path} impl"));
            }
            // 例外の固有の `impl`。中のメソッドは上の関数の規則で数える。
            let exempt = path == EXEMPT.0
                && i.trait_part.is_empty()
                && i.bounds.is_empty()
                && i.target == [EXEMPT.1];
            for (marker, ..) in MARKERS {
                if has(&header, &[marker])
                    && !exempt
                    && i.trait_part.last().is_none_or(|x| x != "Debug")
                {
                    r.bad.push(format!("G3 {path} impl {marker}"));
                }
            }
        }
        for (name, traits) in &u.parsed.derives {
            if MARKERS.iter().any(|m| m.0 == name) && !derives_are_allowed(traits) {
                r.bad.push(format!("G3 {path} derive {name}"));
            }
        }
        for d in &u.parsed.decls {
            let renamed = |w: &str| d.renames().any(|(from, _)| from == w);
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
            // 口の別名は、口を取る関数の判定から名前を隠す。
            if (d.kind == "type" && has(&d.body, &[GATE])) || renamed(GATE) {
                r.bad.push(format!("G3 {path} alias of {GATE}"));
            }
            // 公開の定数の関数と、検証の名前を付ける再輸出も、公開の関数と同じに表へ掛ける。
            let mut exposed: Vec<&str> = Vec::new();
            if d.public && d.kind == "use" {
                exposed.extend(d.renames().map(|(_, to)| to).filter(|to| is_verb(to)));
            }
            if d.public
                && matches!(d.kind, "const" | "static")
                && (mentions(&d.body) || hands_out(&d.body))
            {
                exposed.push(&d.name);
            }
            for name in exposed {
                match rows.iter().position(|x| *x == (path, "", name)) {
                    Some(i) => {
                        rows.remove(i);
                    }
                    None => r.bad.push(format!("G1 {path} ::{name}")),
                }
            }
            let is_gate = d.kind == "type" && d.name == GATE;
            if is_gate || d.renames().any(|(_, to)| to == GATE) {
                r.bad.push(format!("G3 {path} alias as {GATE}"));
            }
            if d.kind == "use" && d.public && has(&d.body, &[LOOKUP]) {
                r.bad.push(format!("G4 {path} pub use {LOOKUP}"));
            }
            if d.public && (names_proof(&d.name) || d.renames().any(|(_, to)| names_proof(to))) {
                r.bad.push(format!("G3 {path} name {}", d.name));
            }
        }
    }
    // 表や固定の行だけが残るのも違反（改名・移動の検知）。
    r.bad
        .extend(rows.iter().map(|x| format!("G1 {} -{}::{}", x.0, x.1, x.2)));
    r.bad
        .extend(gated.iter().map(|x| format!("G3 {} -gated {}", x.0, x.1)));
    r.bad.sort_unstable();
    r.bad.dedup();
    r
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// `crates` の下のディレクトリのうち、`test_only` に無いものは本番として走査する。
fn crate_dirs(crates: &Path, test_only: &[String]) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(crates)
        .expect("crates")
        .map(|e| e.expect("エントリ"))
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !test_only.contains(n))
        .collect();
    out.sort_unstable();
    out
}

fn production_crates() -> Vec<String> {
    crate_dirs(&crates_dir(), &script_list("TEST_ONLY_DIRS"))
}

fn collect(dir: &Path, rel: &str, out: &mut Vec<Unit>) -> Result<(), String> {
    for e in fs::read_dir(dir).map_err(|_| format!("{rel} を読めない"))? {
        let e = e.map_err(|_| format!("{rel} のエントリを読めない"))?;
        let name = format!("{rel}/{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            collect(&e.path(), &name, out)?;
        } else if name.ends_with(".rs") {
            let src = fs::read_to_string(e.path()).map_err(|_| format!("{name} を読めない"))?;
            out.push(unit(&name, &src).map_err(|e| format!("検査不能 {e}"))?);
        }
    }
    Ok(())
}

/// `crates` の下の本番の全 crate の `src`。`src` が無い・読めないときは `Err`。
fn read_crates(crates: &Path, test_only: &[String]) -> Result<Vec<Unit>, String> {
    let mut out = Vec::new();
    for c in crate_dirs(crates, test_only) {
        collect(&crates.join(&c).join("src"), &format!("{c}/src"), &mut out)?;
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// 実物の本番のソース。読むのは 1 回だけ。
fn real() -> &'static [Unit] {
    static REAL: OnceLock<Vec<Unit>> = OnceLock::new();
    REAL.get_or_init(|| {
        read_crates(&crates_dir(), &script_list("TEST_ONLY_DIRS")).unwrap_or_else(|e| panic!("{e}"))
    })
}

#[test]
fn host26_public_verifiers_take_the_attempt_gate() {
    let all: Vec<&Unit> = real().iter().collect();
    let r = judge(&all);
    assert!(r.bad.is_empty(), "{:#?}", r.bad);
    // 空振りの防止（実数 378・1403・15 の約 9 割）。
    assert!(
        production_units(&all).len() >= 340,
        "走査したファイルが少ない"
    );
    assert!(r.public_funcs >= 1262, "公開の関数が少ない");
    assert!(r.constructors >= 13, "構築子が少ない");
    // G6 の除く形が実物に当たっていること。
    assert!(r.allow_arms >= 1, "`match` の腕の Allow が無い");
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
    for name in [ANSWER, "VerifiedInvitation", "InvitationVerifyError"] {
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
    let check = public("core/src/invitation.rs", "verify_invitation").expect("verify");
    assert!(takes_gate(&check.input, &check.params));
    let read = public(EXEMPT.0, EXEMPT.2).expect("例外のメソッド");
    assert_eq!(read.owner, EXEMPT.1);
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
    let (named, rest): (Vec<_>, Vec<_>) = test_only
        .iter()
        .map(String::as_str)
        .partition(|n| TEST_ONLY.contains(n));
    assert_eq!(named, TEST_ONLY);
    assert!(
        rest.len() == 1 && rest[0].ends_with("-stub"),
        "試験専用の crate が増えた: {rest:?}"
    );
    let manifest = |name: &str| {
        fs::read_to_string(crates_dir().join(name).join("Cargo.toml"))
            .unwrap_or_else(|_| panic!("{name} を読めない"))
    };
    for name in PRODUCTION {
        // 根のファイルを別の場所に置く形は、走査するファイルと mod の場所を取り違える。
        assert!(
            !manifest(name)
                .lines()
                .any(|l| l.contains("path") && l.contains(".rs")),
            "{name} が根のファイルの場所を変えている"
        );
    }
    for name in &test_only {
        assert!(
            manifest(name)
                .lines()
                .any(|l| l.trim() == "publish = false"),
            "{name} に publish = false が無い"
        );
    }
}
