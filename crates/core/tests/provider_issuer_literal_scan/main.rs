//! 本体のソースに発行者 `iss` の固定値が無いことの走査（`TASK-780` 5/6。`DPOL-48`。検討中）。Docker 不要。
//!
//! 範囲は試験専用でない crate の `src`（`backend`・`client`・`core`・`db-tests`・`plugin-oidc`・`secret`）。
//! コメント・doc コメント、`#[cfg(test)]` の項目と試験の mod、`tests/`、試験専用の crate は除く。
//! `cfg(any(test, ..))` などは本番として数える。外す引数・環境変数は置かない（`DPOL-30`〜`DPOL-32`）。
//! F1 `://` の後ろがある文字列は、固定の表と件数まで一致する。`db-tests` は表でなく予約ドメインで見る。
//! F2 `://` で終わる文字列は、接頭辞の照合の直接の引数か、表の行だけ。
//! F3 `env!`・`option_env!`・`include_str!`・`include_bytes!` は、呼び出しも、名前を単独でマクロに渡す形も 0 件。
//! `include` は名前を渡す形を F3 で数え、直接の呼び出しは共有の部品が検査不能にする。
//!
//! 限界: `://` を含まない値（スキームの無いホスト名などを生の `&str` の `iss` の口へ直接渡す形を含む。口の置き換えは #5316）と
//! 断片の組み立て、バイト配列・数値・文字の組み立て、手続きマクロ、外の crate の定数、
//! 実行時の環境変数、表の URL の使い回し、`src` の外（`build.rs` など）、内側の括弧や `,`・`;` 以外の
//! 区切りでマクロに渡す名前は見えない。〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。規則 ID と
//! 表は案で人の確認待ち（`docs/records/task-780-provider-issuer.md` の 5/6）。

#[expect(
    dead_code,
    reason = "字句と項目の解析を共有し、この走査は一部だけを使う"
)]
#[path = "../attempt_gate_scan/lex.rs"]
mod lex;
#[path = "../attempt_gate_scan/production.rs"]
mod production;
#[expect(dead_code, reason = "読み込みの部品を共有し、この走査は一部だけを使う")]
#[path = "../attempt_gate_scan/units.rs"]
mod units;

mod literals;
mod table;

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use table::TABLE;
use units::{Unit, crate_dirs, crates_dir, production_units, script_list, unit};

/// 走査する crate。
const SCANNED: [&str; 6] = [
    "backend",
    "client",
    "core",
    "db-tests",
    "plugin-oidc",
    "secret",
];
/// 表でなく予約ドメインで判定するファイルの接頭辞（公開する契約テストの部品で、URL は試験の入力）。
const RESERVED_ONLY: &str = "db-tests/";

/// 置き換えた文字列を中身ごと持つ本番のファイルを作る。
fn kept_unit(path: &str, src: &str) -> Result<Unit, String> {
    let kept = literals::keep(src).map_err(|e| format!("{path}: {e}"))?;
    unit(path, &kept)
}

/// `i` の次がマクロの呼び出しの `!` と開き括弧か。`!=` は `!` と `=` に分かれるので括弧まで見る。
fn is_macro_call(tokens: &[String], i: usize) -> bool {
    lex::is(tokens, i + 1, "!") && ["(", "[", "{"].iter().any(|d| lex::is(tokens, i + 2, d))
}

/// `i` が `use` 宣言の中か。型の変換の `as` と別名の取り込みを分ける。
fn in_use(tokens: &[String], i: usize) -> bool {
    let mut before = tokens[..i].iter().rev();
    before
        .find(|t| *t == "use" || *t == ";")
        .is_some_and(|t| t == "use")
}

/// 本番の文字列（行, 中身）。`concat!` の中の文字列はつないで 1 つにする。
fn literals_of(tokens: &[String]) -> Result<Vec<(usize, String)>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "concat" && is_macro_call(tokens, i) {
            let end = lex::closing(tokens, i + 2)?;
            let parts: Vec<_> = tokens[i + 2..end]
                .iter()
                .filter_map(|t| literals::decode(t))
                .collect();
            if let Some((line, _)) = parts.first() {
                out.push((*line, parts.iter().map(|p| p.1.as_str()).collect()));
            }
            i = end;
        } else {
            out.extend(literals::decode(&tokens[i]));
        }
        i += 1;
    }
    Ok(out)
}

/// ホストが予約ドメインの URL だけか。`://` ごとに、末尾の差し込みと port を除いたホストを見る。
fn only_reserved_hosts(value: &str) -> bool {
    value.split("://").skip(1).all(|rest| {
        let end = rest.find(['/', '?', '#', '\\', ' ', '"']);
        let authority = &rest[..end.unwrap_or(rest.len())];
        let mut host = authority;
        while let Some(head) = host.strip_suffix('}').and_then(|h| h.rsplit_once('{')) {
            host = head.0;
        }
        if let Some((name, port)) = host.rsplit_once(':')
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            host = name;
        }
        // ホストと port・差し込みに使う文字だけを認める。`@` や `,` で別のホストを並べる形を落とす。
        authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:{}".contains(&b))
            && [".example", ".invalid", ".test"]
                .iter()
                .any(|tld| host.ends_with(tld))
    })
}

/// 接頭辞の照合の直接の引数か。
fn is_prefix_argument(tokens: &[String], i: usize) -> bool {
    i >= 2
        && lex::is(tokens, i - 1, "(")
        && ["strip_prefix", "starts_with", "split_once"]
            .iter()
            .any(|name| lex::is(tokens, i - 2, name))
        && lex::is(tokens, i + 1, ")")
}

/// `i` の名前が、区切り（開閉の括弧・`,`・`;`）に挟まれて単独で並ぶか。手前は経路の `::` も認める。
fn is_lone_argument(tokens: &[String], i: usize) -> bool {
    let next_to = |j: usize, set: &[&str]| set.iter().any(|d| lex::is(tokens, j, d));
    i > 0
        && next_to(i - 1, &["(", "[", "{", ",", ";", "::"])
        && next_to(i + 1, &[")", "]", "}", ",", ";"])
}

/// マクロの呼び出しの直接の引数の位置か。内側の括弧の中（`vec![f(env)]` の `env`）は数えない。
fn in_macro_arguments(tokens: &[String], i: usize) -> bool {
    let mut depth = 0;
    let opener = (0..i).rev().find(|&j| match tokens[j].as_str() {
        "(" | "[" | "{" if depth == 0 => true,
        "(" | "[" | "{" => {
            depth -= 1;
            false
        }
        ")" | "]" | "}" => {
            depth += 1;
            false
        }
        _ => false,
    });
    opener.is_some_and(|open| open >= 2 && is_macro_call(tokens, open - 2))
}

/// F3 の対象のマクロの呼び出し・マクロへの単独の引数・`use` の別名の取り込みがある行。
/// 8 字句以内で、`;` より前に引数の文字列が無ければ 0。
fn embedding_lines(tokens: &[String]) -> Vec<usize> {
    const MACROS: [&str; 5] = [
        "env",
        "option_env",
        "include",
        "include_str",
        "include_bytes",
    ];
    (0..tokens.len())
        .filter(|&i| MACROS.contains(&tokens[i].as_str()))
        .filter(|&i| {
            is_macro_call(tokens, i)
                || (lex::is(tokens, i + 1, "as") && in_use(tokens, i))
                || (is_lone_argument(tokens, i) && in_macro_arguments(tokens, i))
        })
        .map(|i| {
            let mut after = tokens[i..].iter().take(8).take_while(|t| *t != ";");
            after
                .find_map(|t| literals::decode(t))
                .map_or(0, |(line, _)| line)
        })
        .collect()
}

/// 違反の列。見つけた文字列は出さず、ファイル・行・規則名だけを出す（`SECR-23`）。
fn judge(all: &[&Unit], table: &[(&str, &str, usize, &str)]) -> Vec<String> {
    let mut bad = Vec::new();
    // 表の行ごとの、当たった行番号。
    let mut hits: Vec<Vec<usize>> = vec![Vec::new(); table.len()];
    for u in production_units(all) {
        let tokens = &u.tokens;
        bad.extend(
            embedding_lines(tokens)
                .iter()
                .map(|line| format!("F3 {}:{line}", u.path)),
        );
        // 接頭辞の照合の直接の引数は、F2 の対象から除く。
        let prefixes: Vec<(usize, String)> = (0..tokens.len())
            .filter(|&i| is_prefix_argument(tokens, i))
            .filter_map(|i| literals::decode(&tokens[i]))
            .filter(|(_, v)| v.find("://") == v.len().checked_sub(3))
            .collect();
        let mut prefixes: Vec<_> = prefixes.into_iter().map(Some).collect();
        let found = match literals_of(tokens) {
            Ok(found) => found,
            Err(e) => {
                bad.push(format!("検査不能 {}: {e}", u.path));
                continue;
            }
        };
        for (line, value) in found {
            let Some(at) = value.find("://") else {
                continue;
            };
            let rule = if at + 3 == value.len() { "F2" } else { "F1" };
            let literal = Some((line, value.clone()));
            if let Some(slot) = prefixes.iter_mut().find(|p| **p == literal) {
                *slot = None;
                continue;
            }
            if rule == "F1" && u.path.starts_with(RESERVED_ONLY) {
                if !only_reserved_hosts(&value) {
                    bad.push(format!("F1 {}:{line}", u.path));
                }
                continue;
            }
            match table.iter().position(|r| r.0 == u.path && r.1 == value) {
                Some(row) => hits[row].push(line),
                None => bad.push(format!("{rule} {}:{line}", u.path)),
            }
        }
    }
    // 件数の違いと、使われない行も違反（削除・移動・使い回しの検知）。
    for (row, (file, _, count, _)) in table.iter().enumerate() {
        if hits[row].len() != *count {
            bad.push(format!(
                "表の {row} 行目 {file} の件数が違う {:?}",
                hits[row]
            ));
        }
    }
    bad.sort_unstable();
    bad
}

fn read(dir: &Path, rel: &str, out: &mut Vec<Unit>) -> Result<(), String> {
    for e in fs::read_dir(dir).map_err(|_| format!("{rel} を読めない"))? {
        let e = e.map_err(|_| format!("{rel} のエントリを読めない"))?;
        let name = format!("{rel}/{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            read(&e.path(), &name, out)?;
        } else if name.ends_with(".rs") {
            let src = fs::read_to_string(e.path()).map_err(|_| format!("{name} を読めない"))?;
            out.push(kept_unit(&name, &src)?);
        }
    }
    Ok(())
}

/// 走査する crate のソース。読むのは 1 回だけ。読めなければ検査不能として落とす。
fn real() -> &'static [Unit] {
    static REAL: OnceLock<Vec<Unit>> = OnceLock::new();
    REAL.get_or_init(|| {
        let skip = script_list("TEST_ONLY_DIRS");
        assert_eq!(crate_dirs(&crates_dir(), &skip), SCANNED);
        let mut out = Vec::new();
        for c in SCANNED {
            let src = crates_dir().join(c).join("src");
            read(&src, &format!("{c}/src"), &mut out).unwrap_or_else(|e| panic!("検査不能 {e}"));
        }
        out
    })
}

#[test]
fn dpol48_no_fixed_provider_issuer_in_body_sources() {
    let all: Vec<&Unit> = real().iter().collect();
    let bad = judge(&all, &TABLE);
    assert!(bad.is_empty(), "{bad:#?}");
    // 空振りの防止（書いた時点の数の約 9 割）。
    let scanned = production_units(&all);
    let strings: usize = scanned
        .iter()
        .map(|u| literals_of(&u.tokens).expect("文字列").len())
        .sum();
    println!("files={} literals={strings}", scanned.len());
    for c in SCANNED {
        let prefix = format!("{c}/src/");
        assert!(
            scanned.iter().any(|u| u.path.starts_with(&prefix)),
            "{c} の本番のファイルが 0 件"
        );
    }
    assert!(scanned.len() >= 450, "走査したファイルが少ない");
    assert!(strings >= 8900, "走査した文字列が少ない");
}

/// 置き換えた後の字句は、置き換えた分を除けば元の字句と同じ。
#[test]
fn keeping_strings_does_not_change_other_tokens() {
    fn walk(dir: &Path, count: &mut usize) {
        for e in fs::read_dir(dir).expect("dir") {
            let path = e.expect("エントリ").path();
            if path.is_dir() {
                walk(&path, count);
            } else if path.extension().is_some_and(|x| x == "rs") {
                let src = fs::read_to_string(&path).expect("source");
                let kept = literals::keep(&src).expect("前処理");
                let mut tokens = lex::tokens(&kept).expect("字句");
                tokens.retain(|t| literals::decode(t).is_none());
                assert!(
                    tokens == lex::tokens(&src).expect("字句"),
                    "{}",
                    path.strip_prefix(crates_dir())
                        .unwrap_or(Path::new("?"))
                        .display()
                );
                *count += 1;
            }
        }
    }
    let mut count = 0;
    for c in SCANNED {
        walk(&crates_dir().join(c).join("src"), &mut count);
    }
    assert!(count >= real().len(), "読んだファイルが足りない");
}

/// 合成のファイルにだけ使うホスト。違反の表示に出ないことも見る。
const MARK: &str = "zz-marker";

/// 合成のファイルだけを空の表で判定する。
fn with_added(files: &[(&str, &str)]) -> Vec<String> {
    let added: Vec<Unit> = files
        .iter()
        .map(|(path, src)| kept_unit(path, src).expect("合成のソース"))
        .collect();
    let all: Vec<&Unit> = added.iter().collect();
    judge(&all, &[])
}

const ADDED: &str = "core/src/zz_added.rs";

fn assert_rejected(path: &str, rule: &str, src: &str) {
    let bad = with_added(&[(path, src)]);
    assert!(
        bad.len() == 1 && bad[0].starts_with(&format!("{rule} {path}:")),
        "{src}: {bad:#?}"
    );
    assert!(
        !bad[0].contains(MARK) && !bad[0].contains("://"),
        "{bad:#?}"
    );
}

#[test]
fn fixed_issuer_forms_are_rejected() {
    for (rule, src) in [
        ("F1", r#"const ISSUER: &str = "https://zz-marker.example";"#),
        (
            "F1",
            r#"fn f(c: C) { c.provider_issuer().unwrap_or("https://zz-marker.example"); }"#,
        ),
        ("F1", r##"const A: &str = r#"https://zz-marker.example"#;"##),
        ("F1", r#"const A: &[u8] = b"https://zz-marker.example";"#),
        (
            "F1",
            r#"const A: &str = "https:\u{2f}\x2fzz-marker.example";"#,
        ),
        ("F1", r#"const A: &str = "HTTPS://ZZ-MARKER.EXAMPLE";"#),
        (
            "F1",
            r#"const A: &str = concat!("https:/", "/zz-marker.example");"#,
        ),
        ("F1", r#"fn f() { format!("https://{ZZ_HOST}"); }"#),
        (
            "F1",
            r#"fn f(a: &str) { a.strip_prefix("https://zz-marker.example"); }"#,
        ),
        (
            "F1",
            r#"macro_rules! m { () => { "https://zz-marker.example" }; }"#,
        ),
        (
            "F1",
            r#"#[cfg(any(test, feature = "x"))] const A: &str = "https://zz-marker.example";"#,
        ),
        (
            "F1",
            r#"#[cfg(all(test, feature = "x"))] const A: &str = "https://zz-marker.example";"#,
        ),
        (
            "F1",
            r#"#[cfg_attr(test, allow(dead_code))] const A: &str = "https://zz-marker.example";"#,
        ),
        ("F2", r#"fn f(s: &mut String) { s.push_str("https://"); }"#),
        ("F2", r#"const SCHEME: &str = "https://";"#),
        ("F3", r#"const A: Option<&str> = option_env!("ZZ_ISSUER");"#),
        ("F3", r#"const A: &str = env!("ZZ_ISSUER");"#),
        ("F3", r#"const A: &str = include_str!("zz.txt");"#),
        ("F3", r#"const A: &[u8] = include_bytes!("zz.bin");"#),
        ("F3", r#"use std::env as zz;"#),
        ("F3", r#"use std::{fs, env as zz};"#),
        ("F3", r#"const A: &str = env!["ZZ_ISSUER"];"#),
        ("F3", r#"const A: &str = env! { "ZZ_ISSUER" };"#),
        (
            "F3",
            r#"macro_rules! via { ($m:ident, $k:literal) => { $m!($k) } } const A: &str = via!(env, "ZZ_ISSUER");"#,
        ),
        (
            "F3",
            r#"const A: Option<&str> = via!("ZZ_ISSUER", option_env);"#,
        ),
        ("F3", r#"const A: &str = via![std::include_str; "zz.txt"];"#),
        ("F3", r#"const A: &[u8] = via! { include_bytes };"#),
        (
            "F3",
            r#"macro_rules! via { ($m:ident, $k:literal) => { $m!($k) } } const A: &str = via!(include, "zz.inc");"#,
        ),
    ] {
        assert_rejected(ADDED, rule, src);
    }
    // 違反の行は、文をまたいで探さない。
    let bad = with_added(&[(ADDED, "use std::env as zz;\nconst A: &str = \"x\";")]);
    assert_eq!(bad, [format!("F3 {ADDED}:0")]);
    // `include!` の直接の呼び出しは共有の部品が検査不能にする。
    assert!(kept_unit(ADDED, r#"include!("zz.rs");"#).is_err());
}

#[test]
fn comments_test_code_and_prefix_checks_are_not_counted() {
    for src in [
        "// https://zz-marker.example\n/* https://zz-marker.example */\nfn f() {}",
        "//! https://zz-marker.example\n/// https://zz-marker.example\nfn f() {}",
        r#"#[cfg(test)] mod t { const A: &str = "https://zz-marker.example"; }"#,
        r#"#![cfg(test)] const A: &str = "https://zz-marker.example";"#,
        r#"fn f(a: &str) { a.strip_prefix("https://"); a.starts_with("http://"); a.split_once("://"); }"#,
        "fn f() { if env != other {} self.env != x; env as u8; include_str != x; concat != x; }",
        "use std::fs; fn f() { env as u8; }",
        "fn f() { g(env, include_str); m!(env.len(), x != env, env as u8, self.env); }",
        "fn f() { vec![g(env), |env, kind| h(env)]; }",
    ] {
        let bad = with_added(&[(ADDED, src)]);
        assert!(bad.is_empty(), "{src}: {bad:#?}");
    }
    let bad = with_added(&[
        (ADDED, "#[cfg(test)] mod zz_tests;"),
        (
            "core/src/zz_added/zz_tests.rs",
            r#"const A: &str = "https://zz-marker.example";"#,
        ),
    ]);
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn db_tests_urls_are_limited_to_reserved_domains() {
    const FILE: &str = "db-tests/src/zz_added.rs";
    for url in [
        "https://zz-marker.example",
        "https://zz-marker.invalid:8443/x",
        "https://a.zz-marker.test?q",
        "https://zz-{tag}.example{port}",
        "https://{tenant}.example:{port}/x",
    ] {
        let src = format!("const A: &str = \"{url}\";");
        let bad = with_added(&[(FILE, &src)]);
        assert!(bad.is_empty(), "{url}: {bad:#?}");
    }
    for url in [
        "https://zz-marker.com",
        "https://zz-marker.example.com",
        "https://zz-marker.example@zz-marker.com",
        "https://zz-marker.com/a.example",
        "https://{host}",
        "https://zz-marker.example and https://zz-marker.com",
        "https://zz-marker.com,a.example",
    ] {
        assert_rejected(FILE, "F1", &format!("const A: &str = \"{url}\";"));
    }
}

#[test]
fn table_rows_match_file_literal_and_count() {
    let real = real();
    let all: Vec<&Unit> = real.iter().collect();
    // 行を消すと、その文字列が違反になる。
    let without: Vec<_> = TABLE.iter().copied().skip(1).collect();
    let bad = judge(&all, &without);
    assert!(
        bad.len() == 1 && bad[0].starts_with(&format!("F1 {}:", TABLE[0].0)),
        "{bad:#?}"
    );
    // 使われない行。
    let mut extra = TABLE.to_vec();
    extra.push(("core/src/zz_added.rs", "https://zz-marker.example", 1, ""));
    let bad = judge(&all, &extra);
    assert!(bad.len() == 1 && bad[0].starts_with("表の "), "{bad:#?}");
    // 同じ文字列を別のファイルに置く。
    let src = format!("const A: &str = \"{}\";", TABLE[0].1);
    let added = kept_unit(ADDED, &src).expect("合成のソース");
    let mut moved: Vec<&Unit> = real.iter().collect();
    moved.push(&added);
    let bad = judge(&moved, &TABLE);
    assert!(
        bad.len() == 1 && bad[0].starts_with(&format!("F1 {ADDED}:")),
        "{bad:#?}"
    );
    // 同じファイルで 2 回使う。
    let file = TABLE[0].0;
    let text = fs::read_to_string(crates_dir().join(file)).expect("source");
    let doubled = kept_unit(file, &format!("{src}\n{text}")).expect("変異のソース");
    let all: Vec<&Unit> = real
        .iter()
        .map(|u| if u.path == file { &doubled } else { u })
        .collect();
    let bad = judge(&all, &TABLE);
    assert!(
        bad.len() == 1 && bad[0].starts_with("表の 0 行目"),
        "{bad:#?}"
    );
    assert!(!bad[0].contains("://"), "{bad:#?}");
}
