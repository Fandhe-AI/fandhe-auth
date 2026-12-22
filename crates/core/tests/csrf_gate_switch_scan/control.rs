//! Gate 無しの対照が流れなくなる形の走査（規則 K6。`TASK-526` の 3/4・#636。参照: `CSRF-8`・`CSRF-7`）。
//!
//! 読み方: e2e-harness の `tests/csrf_attack_env.rs`・同 crate とルートの `Cargo.toml` を文字列で読み、0 件で合格とする。
//! 必須の試験が `#[test]` だけの属性で最上位にちょうど 1 件あり、`assert` を持ち `return` を持たないこと、
//! ファイルの内側の属性が `cfg(unix)` だけであること、crate が試験の対象から外れないことを固定する。
//! 読めない・無い・構造が違うときは合格にせず失敗にする。外す口（許可リスト・環境変数・引数）は置かない。
//!
//! 限界: 発見的な文字列の走査で、実行されたことの証明ではない（詳細は `docs/records/task-526-gate-ci.md` の 3/4）。
//! 規則の名前 K6 は提案で人の確認待ち。〔仮想〕の確認で `CSRF-8` を確定にしない（`ACPT-7`）。出力は規則 ID と相対パス:行だけ。

use super::lexer::{all_attrs, attrs_before, compact, idents, mask, match_close};
use super::{Violation, repo_root, v};
use std::fs;

const TEST_FILE: &str = "crates/e2e-harness/tests/csrf_attack_env.rs";
const HARNESS_MANIFEST: &str = "crates/e2e-harness/Cargo.toml";
const ROOT_MANIFEST: &str = "Cargo.toml";
const HARNESS: &str = "\"crates/e2e-harness\"";

/// 必須の試験と、本体に `Ungated` の語を要するか。
const REQUIRED: [(&str, bool); 6] = [
    (
        "same_request_is_rejected_when_gated_and_changes_state_when_ungated",
        true,
    ),
    ("ungated_three_attacks_in_order_all_change_state", true),
    ("ungated_still_needs_a_matching_cookie_and_post", true),
    ("ungated_control_succeeds_for_every_form", true),
    (
        "control_check_reports_failure_when_the_attack_does_not_succeed",
        true,
    ),
    (
        "browser_control_tally_fails_when_any_attack_is_missing",
        false,
    ),
];

fn k6(path: &str, code: &str, off: usize) -> Violation {
    v("K6", path, code, off)
}

/// `#` で始まる TOML のコメントを除く（文字列の中の `#` は残す。改行は保つ）。
fn strip_toml_comments(src: &str) -> String {
    let mut out = String::new();
    for line in src.lines() {
        let mut quote = None;
        let end = line
            .char_indices()
            .find(|&(_, c)| {
                match quote {
                    Some(q) if c == q => quote = None,
                    None if c == '"' || c == '\'' => quote = Some(c),
                    None if c == '#' => return true,
                    _ => {}
                }
                false
            })
            .map_or(line.len(), |(i, _)| i);
        out.push_str(&line[..end]);
        out.push('\n');
    }
    out
}

/// 引用符の中身を同じ長さの空白にする（文字列内の括弧を構造と数えないため）。閉じない文字列・複数行文字列は失敗。
fn blank_strings(toml: &str) -> Result<String, String> {
    if toml.contains("\"\"\"") || toml.contains("'''") {
        return Err("multi-line string".to_owned());
    }
    let (mut out, mut quote, mut escaped) = (String::new(), None, false);
    for c in toml.chars() {
        match quote {
            Some(_) if c == '\n' => return Err("unterminated string".to_owned()),
            Some(q) if c == q && !escaped => {
                quote = None;
                out.push(c);
            }
            Some(q) => {
                escaped = q == '"' && c == '\\' && !escaped;
                out.extend(std::iter::repeat_n(' ', c.len_utf8()));
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                }
                out.push(c);
            }
        }
    }
    quote.map_or(Ok(out), |_| Err("unterminated string".to_owned()))
}

/// `[workspace]` の `key = [..]` の中身の要素と、キーの位置。キーが無ければ `None`。
/// 見出しは括弧の深さ 0 の行だけで判定する（値の中の `[..]` の行を見出しと誤認しない）。
fn workspace_array(toml: &str, key: &str) -> Result<Option<(Vec<String>, usize)>, String> {
    let shape = blank_strings(toml)?;
    let (mut in_workspace, mut off, mut depth) = (false, 0, 0usize);
    for line in shape.split_inclusive('\n') {
        let original = &toml[off..off + line.len()];
        let t = line.trim();
        if depth == 0 && t.starts_with('[') && t.ends_with(']') {
            in_workspace = original.trim() == "[workspace]";
        } else if depth == 0
            && in_workspace
            && let Some(eq) = line.find('=')
            && original[..eq].trim().trim_matches(['"', '\'']) == key
        {
            let rest = shape[off + eq + 1..].trim_start();
            let open = shape.len() - rest.len();
            let close = match_close(&shape, open).filter(|_| rest.starts_with('['));
            let close = close.ok_or_else(|| format!("unreadable array: {key}"))?;
            let mut start = open + 1;
            let items = shape[open + 1..close]
                .split(',')
                .map(|s| {
                    let item = compact(&toml[start..start + s.len()]).replace('\'', "\"");
                    start += s.len() + 1;
                    item
                })
                .filter(|s| !s.is_empty())
                .collect();
            return Ok(Some((items, off)));
        }
        for c in line.chars() {
            match c {
                '[' | '{' => depth += 1,
                ']' | '}' => depth = depth.checked_sub(1).ok_or("unbalanced bracket")?,
                _ => {}
            }
        }
        off += line.len();
    }
    if depth != 0 {
        return Err("unbalanced bracket".to_owned());
    }
    Ok(None)
}

fn scan_control(
    test_src: &str,
    harness_manifest: &str,
    root_manifest: &str,
) -> Result<Vec<Violation>, String> {
    let mut out = Vec::new();
    let code = mask(test_src, true);
    let ids = idents(&code);
    let depth = |at: usize| -> isize {
        code[..at]
            .bytes()
            .map(|c| match c {
                b'{' => 1,
                b'}' => -1,
                _ => 0,
            })
            .sum()
    };

    for (name, needs_ungated) in REQUIRED {
        let found: Vec<usize> = ids
            .windows(2)
            .filter(|w| w[0].text == "fn" && w[1].text == name && depth(w[0].start) == 0)
            .map(|w| w[0].start)
            .collect();
        let [def] = found[..] else {
            out.push(k6(TEST_FILE, &code, found.get(1).copied().unwrap_or(0)));
            continue;
        };
        if attrs_before(&code, def).0 != ["test"] {
            out.push(k6(TEST_FILE, &code, def));
        }
        let open = code[def..].find('{').map(|k| def + k).ok_or("no body")?;
        let close = match_close(&code, open).ok_or("unbalanced body")?;
        let body = idents(&code[open..close]);
        let asserts = body
            .iter()
            .any(|i| i.text.starts_with("assert") && code[open + i.end..].starts_with('!'));
        if !asserts
            || body.iter().any(|i| i.text == "return")
            || (needs_ungated && !body.iter().any(|i| i.text == "Ungated"))
        {
            out.push(k6(TEST_FILE, &code, def));
        }
    }

    let inner: Vec<(usize, String)> = all_attrs(&code)
        .into_iter()
        .filter(|(off, _)| code[off + 1..].trim_start().starts_with('!'))
        .collect();
    if !matches!(&inner[..], [(_, a)] if a == "cfg(unix)") {
        let off = inner.iter().find(|(_, a)| a != "cfg(unix)");
        out.push(k6(TEST_FILE, &code, off.map_or(0, |(o, _)| *o)));
    }

    let harness = strip_toml_comments(harness_manifest);
    let mut off = 0;
    for line in harness.split_inclusive('\n') {
        let t = compact(line).replace(['"', '\''], "");
        if t.starts_with("autotests")
            || t.starts_with("package.autotests")
            || t.starts_with("[[test]]")
        {
            out.push(k6(HARNESS_MANIFEST, &harness, off));
        }
        off += line.len();
    }

    let root = strip_toml_comments(root_manifest);
    let (members, at) = workspace_array(&root, "members")?.ok_or("members not found")?;
    if !members.iter().any(|m| m == HARNESS) {
        out.push(k6(ROOT_MANIFEST, &root, at));
    }
    if let Some((exclude, at)) = workspace_array(&root, "exclude")?
        && exclude.iter().any(|m| m == HARNESS)
    {
        out.push(k6(ROOT_MANIFEST, &root, at));
    }
    if let Some((default, at)) = workspace_array(&root, "default-members")?
        && !default.iter().any(|m| m == HARNESS)
    {
        out.push(k6(ROOT_MANIFEST, &root, at));
    }
    Ok(out)
}

#[test]
fn k6_ungated_control_is_not_silently_skipped() {
    let root = repo_root();
    let read =
        |p: &str| fs::read_to_string(root.join(p)).unwrap_or_else(|_| panic!("K6 unreadable: {p}"));
    let found = scan_control(
        &read(TEST_FILE),
        &read(HARNESS_MANIFEST),
        &read(ROOT_MANIFEST),
    )
    .unwrap_or_else(|e| panic!("scan impossible: {e}"));
    let hits: Vec<String> = found.iter().map(ToString::to_string).collect();
    assert!(hits.is_empty(), "K6 violations:\n{}", hits.join("\n"));
}

const GOOD_HARNESS: &str = "[package]\nname = \"x\" # autotests = false\n";
const GOOD_ROOT: &str = "[workspace]\nresolver = \"3\" # exclude\nmembers = [\n  \"crates/core\",\n  \"crates/e2e-harness\", # x\n]\nexclude = [\"crates/trial-deps/fuzz\"]\n";

/// 仕込みは文字列で組み立てる（実際の属性・コードとして書かない）。
fn good_test_src() -> String {
    let mut s = "#![cfg(unix)]\nmod support;\n".to_owned();
    for (name, _) in REQUIRED {
        s.push_str(&format!(
            "\n#[test]\nfn {name}() {{\n    let m = \"{{ return\";\n    assert_eq!(run(Ungated, m), 1);\n}}\n"
        ));
    }
    s
}

fn hits(test_src: &str, harness: &str, root: &str) -> usize {
    scan_control(test_src, harness, root)
        .expect("scan")
        .iter()
        .filter(|x| x.rule == "K6")
        .count()
}

#[test]
fn k6_accepts_the_good_shape() {
    assert_eq!(hits(&good_test_src(), GOOD_HARNESS, GOOD_ROOT), 0);
}

#[test]
fn k6_detects_each_way_of_not_running_the_control() {
    let good = good_test_src();
    let name = REQUIRED[0].0;
    let head = format!("#[test]\nfn {name}()");
    let item = {
        let a = good.find(&head).expect("item");
        let b = a + good[a..].find("\n}\n").expect("end") + 3;
        good[a..b].to_owned()
    };
    let edit = |from: &str, to: &str| {
        assert!(good.contains(from), "{from}");
        good.replacen(from, to, 1)
    };
    let attr = |a: &str| edit(&head, &format!("{a}\n{head}"));
    let cases = [
        attr("#[ignore]"),
        attr("#[ignore = \"later\"]"),
        attr("#[cfg(any())]"),
        attr("#[cfg_attr(unix, ignore)]"),
        attr("#[should_panic]"),
        edit(&head, &format!("fn {name}()")),
        edit(&item, ""),
        edit(&format!("fn {name}("), &format!("fn {name}_v2(")),
        edit(&item, &format!("{item}{item}")),
        edit(&item, &format!("/*\n{item}*/\n")),
        edit(&item, &format!("#[cfg(any())]\nmod off {{\n{item}}}\n")),
        edit(
            &item,
            &format!("macro_rules! off {{ () => {{\n{item}}} }}\n"),
        ),
        edit("#![cfg(unix)]", "#![cfg(windows)]"),
        edit("#![cfg(unix)]", "#![cfg(unix)]\n#![cfg(any())]"),
        edit("    let m", "    return;\n    let m"),
        edit("assert_eq!(", "let _ = ("),
        edit("run(Ungated", "run(Gated"),
    ];
    for (i, src) in cases.iter().enumerate() {
        assert!(hits(src, GOOD_HARNESS, GOOD_ROOT) > 0, "case {i}");
    }

    for extra in ["autotests = false\n", "[[test]]\nname = \"y\"\n"] {
        let harness = format!("{GOOD_HARNESS}{extra}");
        assert!(hits(&good, &harness, GOOD_ROOT) > 0, "{extra}");
    }
    for bad in [
        GOOD_ROOT.replace(
            "  \"crates/e2e-harness\", # x\n",
            "  # \"crates/e2e-harness\",\n",
        ),
        GOOD_ROOT.replace("fuzz\"]", "fuzz\", \"crates/e2e-harness\"]"),
        GOOD_ROOT.replace("fuzz\"]", "fuzz\",\n  \"crates/e2e-harness\",\n]"),
        GOOD_ROOT.replace("fuzz\"]", "a]b\", \"crates/e2e-harness\"]"),
        GOOD_ROOT.replace(
            "exclude = [\"crates/trial-deps/fuzz\"]",
            "x = [\n[1]\n]\nexclude = [\"crates/e2e-harness\"]",
        ),
        GOOD_ROOT.replace(
            "exclude = [\"crates/trial-deps/fuzz\"]",
            "\"exclude\" = [\"crates/e2e-harness\"]",
        ),
        format!("{GOOD_ROOT}default-members = [\"crates/core\"]\n"),
    ] {
        assert!(hits(&good, GOOD_HARNESS, &bad) > 0);
    }
    for unreadable in [
        "[workspace]\n",
        "[workspace]\nmembers = \"x\"\n",
        "[workspace]\nx = [\n",
        "[workspace]\nx = \"\"\"\n",
    ] {
        assert!(scan_control(&good, GOOD_HARNESS, unreadable).is_err());
    }
}
