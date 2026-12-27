//! 口の実装と許可を作る箇所の判定（`attempt_gate_scan` の部品。`TASK-815` 5/8。`HOST-26`）。規則 ID は案で人の確認待ち。
//!
//! G5 本番に `AttemptGate` の実装を置かず、trait のメソッドは本体の無い `admit` だけ。
//! G6 本番で `AttemptDecision::Allow` を書くのは、定義の列挙子と、それだけをパターンにする `match` の腕だけ。
//! 組込み先の実装が実際に計数するかは、この走査の外。

use super::lex::{closing, is, is_name};
use super::{ANSWER, GATE, GATE_FILE, Unit};

/// 許可を作れる derive（`Default`・`Deserialize` など）が混ざらないように、許す名前を固定する。
const DERIVES: [&str; 5] = ["Debug", "Clone", "Copy", "PartialEq", "Eq"];

/// 違反を `bad` に足し、`match` の腕の `AttemptDecision::Allow` の数を返す。
pub(super) fn check(units: &[&Unit], bad: &mut Vec<String>) -> usize {
    let mut arms = 0;
    let (mut traits, mut enums) = (0, 0);
    for u in units {
        let path = u.path.as_str();
        for target in gate_impls(&u.tokens) {
            bad.push(format!("G5 {path} impl {GATE} for {target}"));
        }
        if path == GATE_FILE {
            traits += u.parsed.traits.iter().filter(|t| t.0 == GATE).count();
            let mut admit = 0;
            for f in u.parsed.funcs.iter().filter(|f| f.owner == GATE) {
                if f.name == "admit" {
                    admit += 1;
                } else {
                    bad.push(format!("G5 {path} method {}", f.name));
                }
                if f.has_body {
                    bad.push(format!("G5 {path} default body {}", f.name));
                }
            }
            if admit != 1 {
                bad.push(format!("G5 {path} admit x{admit}"));
            }
            for t in u.parsed.types.iter().filter(|t| t.name == ANSWER) {
                enums += 1;
                if !t.fields.iter().filter(|x| *x != ",").eq(["Allow", "Deny"]) {
                    bad.push(format!("G6 {path} variants"));
                }
            }
        }
        for (name, traits) in &u.parsed.derives {
            let allowed = traits
                .split(|x| x == ",")
                .all(|one| one.is_empty() || matches!(one, [x] if DERIVES.contains(&x.as_str())));
            if name == ANSWER && !allowed {
                bad.push(format!("G6 {path} derive"));
            }
        }
        // glob の取り込みは名前の出所を字句で追えないので、置かない。
        for d in u.parsed.decls.iter().filter(|d| d.kind == "use") {
            for from in [ANSWER, "attempt_gate"] {
                if globs(&d.body, from) {
                    bad.push(format!("G6 {path} glob of {from}"));
                }
            }
        }
        arms += allows(u, bad);
    }
    if traits != 1 {
        bad.push(format!("G5 {GATE_FILE} trait {GATE} x{traits}"));
    }
    if enums != 1 {
        bad.push(format!("G6 {GATE_FILE} enum {ANSWER} x{enums}"));
    }
    arms
}

/// 字句の `AttemptGate for 型`（`<..>`・`::<..>` を挟む形を含む）の型を並べる。
/// マクロの定義や呼び出しの中の `impl` は解析した実装に入らないことがあるので、字句を直接見る。
fn gate_impls(t: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for i in (0..t.len()).filter(|&i| t[i] == GATE) {
        let mut at = i + 1;
        if is(t, at, "::") && is(t, at + 1, "<") {
            at += 1;
        }
        if is(t, at, "<") {
            let mut depth = 0;
            while at < t.len() {
                match t[at].as_str() {
                    "<" => depth += 1,
                    ">" => depth -= 1,
                    _ => {}
                }
                at += 1;
                if depth == 0 {
                    break;
                }
            }
        }
        if is(t, at, "for") {
            let target: Vec<&str> = t[at + 1..]
                .iter()
                .map(String::as_str)
                .take_while(|x| !matches!(*x, "{" | ";" | "where"))
                .collect();
            out.push(target.join(" "));
        }
    }
    out
}

/// `use` の字句が `module::*` か `module::{.., *}` を含むか。
fn globs(body: &[String], module: &str) -> bool {
    (0..body.len()).filter(|&k| body[k] == "*").any(|k| {
        let mut at = k;
        if at > 0 && body[at - 1] != "::" {
            // まとめた形は、対応の取れていない `{` の前を見る。
            let mut depth = 0;
            while at > 0 {
                at -= 1;
                match body[at].as_str() {
                    "}" => depth += 1,
                    "{" if depth == 0 => break,
                    "{" => depth -= 1,
                    _ => {}
                }
            }
        }
        at >= 2 && body[at - 1] == "::" && body[at - 2] == module
    })
}

/// 定義の `enum AttemptDecision { .. }` の字句の範囲。定義の列挙子だけを除くために使う。
fn definition(t: &[String]) -> std::ops::Range<usize> {
    (0..t.len())
        .find(|&i| is(t, i, "enum") && is(t, i + 1, ANSWER))
        .and_then(|i| Some(i + 2..closing(t, i + 2).ok()?))
        .unwrap_or_default()
}

/// `at` から始まるパスが腕のパターンの先頭にあるか。直前が `{`・`,`・`}` で、直接の囲みが `{`、
/// どの囲みもマクロの呼び出し・定義でないこと。迷う形（or パターンやマクロの中の `match`）は違反の側に倒す。
fn starts_arm(t: &[String], mut at: usize) -> bool {
    while at >= 2 && t[at - 1] == "::" && is_name(&t[at - 2]) {
        at -= 2;
    }
    if at == 0 || !matches!(t[at - 1].as_str(), "{" | "," | "}") {
        return false;
    }
    let (mut depth, mut inner) = (0, true);
    for j in (0..at).rev() {
        match t[j].as_str() {
            ")" | "]" | "}" => depth += 1,
            "(" | "[" | "{" if depth > 0 => depth -= 1,
            open @ ("(" | "[" | "{") => {
                // `name!(..)` と `macro_rules! name { .. }`。
                if (inner && open != "{")
                    || (j >= 1 && t[j - 1] == "!")
                    || (j >= 3 && t[j - 3] == "macro_rules")
                {
                    return false;
                }
                inner = false;
            }
            _ => {}
        }
    }
    !inner
}

/// `AttemptDecision` を名指すファイルの `Allow` のうち、`match` の腕でないものを違反にする。
/// `Self::Allow`・`<AttemptDecision>::Allow`・再輸出も落ちる。
fn allows(u: &Unit, bad: &mut Vec<String>) -> usize {
    let t = &u.tokens;
    if !t.iter().any(|x| x == ANSWER) {
        return 0;
    }
    let skip = if u.path == GATE_FILE {
        definition(t)
    } else {
        0..0
    };
    let mut arms = 0;
    for i in (0..t.len()).filter(|i| t[*i] == "Allow" && !skip.contains(i)) {
        let named = i >= 2 && t[i - 2] == ANSWER && t[i - 1] == "::";
        if named && is(t, i + 1, "=") && is(t, i + 2, ">") && starts_arm(t, i - 2) {
            arms += 1;
        } else {
            bad.push(format!("G6 {} builds Allow", u.path));
        }
    }
    arms
}
