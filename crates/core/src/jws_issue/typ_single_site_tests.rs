//! `typ` の綴りの置き場とヘッダの組み立て箇所の走査の試験（SIGN-9。TASK-351 の 1/6。〔モック〕）。
//! 範囲は core の本番のコードだけ。client の写しは crate の依存の向き（LIB-16・DPOL-7）により範囲外。
//! 発見的な走査で、通っても SIGN-9 を満たしたことにはならない（ACPT-7）。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::*;

fn src_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `#[cfg(test)]` の直後（他の属性・空行は飛ばす）にある `mod 名前;` の名前。
fn test_gated_modules(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut gated = false;
    for line in src.lines().map(str::trim) {
        if line == "#[cfg(test)]" {
            gated = true;
        } else if line.is_empty() || line.starts_with("#[") {
            continue;
        } else {
            if gated {
                // `pub `・`pub(crate) `・`pub(in crate::x) ` などの可視性を外す。
                let rest = match line.strip_prefix("pub") {
                    Some(r) if r.starts_with(' ') => r.trim_start(),
                    Some(r) if r.starts_with('(') => {
                        r.split_once(')').map_or(line, |(_, t)| t.trim_start())
                    }
                    _ => line,
                };
                // `mod 名前;` と、子のファイルを持つ `mod 名前 {`（中身は inline）の両方。
                if let Some(name) = rest
                    .strip_prefix("mod ")
                    .and_then(|r| r.strip_suffix(';').or_else(|| r.strip_suffix('{')))
                {
                    out.push(name.trim().to_string());
                }
            }
            gated = false;
        }
    }
    out
}

/// 試験専用として宣言されたモジュールの実ファイル（子のディレクトリの下も含む）。
fn test_gated_files(files: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    for p in files {
        let src = fs::read_to_string(p).unwrap();
        let stem = p.file_stem().unwrap().to_string_lossy().to_string();
        let parent = p.parent().unwrap();
        let base = if stem == "lib" || stem == "mod" {
            parent.to_path_buf()
        } else {
            parent.join(&stem)
        };
        for m in test_gated_modules(&src) {
            let file = base.join(format!("{m}.rs"));
            let dir_mod = base.join(&m).join("mod.rs");
            for cand in [file, dir_mod] {
                if cand.exists() {
                    out.insert(cand);
                }
            }
            let sub = base.join(&m);
            if sub.is_dir() {
                let mut inner = Vec::new();
                rs_files(&sub, &mut inner);
                out.extend(inner);
            }
        }
    }
    out
}

fn code_lines(src: &str) -> impl Iterator<Item = &str> {
    src.lines().filter(|l| !l.trim_start().starts_with("//"))
}

fn count(hay: &str, needle: &str) -> usize {
    hay.matches(needle).count()
}

/// 3 つの綴りの出現数（大小を区別しない）。
fn spelling_hits(line: &str) -> [usize; 3] {
    let l = line.to_ascii_lowercase();
    [
        count(&l, "at+jwt"),
        count(&l, "logout+jwt"),
        count(&l, "\"jwt\"") + count(&l, "application/jwt"),
    ]
}

/// ヘッダの `typ` を組む書き方（キーを読むだけの書き方は数えない）。
fn typ_emit_hits(line: &str) -> usize {
    count(line, "\\\"typ\\\"") + count(line, "\"typ\":")
}

fn rel(p: &Path) -> String {
    p.strip_prefix(src_root()).unwrap().display().to_string()
}

struct Scan {
    prod: Vec<PathBuf>,
    gated: BTreeSet<PathBuf>,
}

fn scan() -> Scan {
    let mut files = Vec::new();
    rs_files(&src_root(), &mut files);
    let gated = test_gated_files(&files);
    let prod = files.into_iter().filter(|p| !gated.contains(p)).collect();
    Scan { prod, gated }
}

#[test]
fn sign9_typ_spellings_live_only_in_token_kind() {
    // 前提: core の本番のファイル。期待: 3 つの綴りが jws_issue.rs にだけ各 1 件（SIGN-9）。
    let s = scan();
    assert!(!s.prod.is_empty());
    for want in ["dpop/failure_record.rs", "external_login/secrecy_scan.rs"] {
        assert!(
            s.gated.iter().any(|p| rel(p) == want),
            "gated exclusion missing: {want}"
        );
    }
    // 名前が試験用のファイルは全て `#[cfg(test)]` の宣言で除外されていること
    // （名前だけでは除外しない。本番に混ざった試験名のファイルは走査の対象に残す）。
    for p in &s.prod {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        assert!(
            !(name.ends_with("_tests.rs") || name == "tests.rs" || name == "test_support.rs"),
            "test-named file is not cfg(test)-gated: {}",
            rel(p)
        );
    }
    let mut total = [0usize; 3];
    for p in &s.prod {
        let src = fs::read_to_string(p).unwrap();
        let mut here = [0usize; 3];
        for l in code_lines(&src) {
            for (h, n) in here.iter_mut().zip(spelling_hits(l)) {
                *h += n;
            }
        }
        if rel(p) != "jws_issue.rs" {
            assert_eq!(here, [0, 0, 0], "{}: {here:?}", rel(p));
        }
        for (t, n) in total.iter_mut().zip(here) {
            *t += n;
        }
    }
    assert_eq!(total, [1, 1, 1]);
}

#[test]
fn sign9_typ_header_is_built_at_one_site() {
    // 期待: ヘッダの `typ` を組む箇所は jws_issue.rs の 1 か所で、値は kind.typ()（SIGN-9）。
    let s = scan();
    let mut total = 0;
    for p in &s.prod {
        let src = fs::read_to_string(p).unwrap();
        let n: usize = code_lines(&src).map(typ_emit_hits).sum();
        if n > 0 {
            assert_eq!(rel(p), "jws_issue.rs");
        }
        total += n;
    }
    assert_eq!(total, 1);
    let src = fs::read_to_string(src_root().join("jws_issue.rs")).unwrap();
    let lines: Vec<&str> = src.lines().collect();
    let at = lines
        .iter()
        .position(|l| !l.trim_start().starts_with("//") && typ_emit_hits(l) > 0)
        .unwrap();
    assert!(
        lines[at..(at + 5).min(lines.len())]
            .iter()
            .any(|l| l.contains("kind.typ()"))
    );
}

#[test]
fn sign9_scan_detects_other_spellings() {
    // 陽性対照: 別の綴り・別の組み立ての書き方を拾い、キーを読むだけの書き方は拾わない。
    for l in [
        "\"at+JWT\"",
        "\"application/at+jwt\"",
        "\"Logout+JWT\"",
        "\"jwt\"",
        "\"application/JWT\"",
    ] {
        assert!(spelling_hits(l).iter().sum::<usize>() >= 1, "{l}");
    }
    // application/jwt は 3 つ目の綴りとして数える（SIGN-9）。
    assert_eq!(spelling_hits("\"application/jwt\"")[2], 1);
    assert_eq!(spelling_hits("\"Application/JWT\"")[2], 1);
    assert_eq!(typ_emit_hits("\"{\\\"typ\\\":\\\"x\\\"}\""), 1);
    assert_eq!(typ_emit_hits("r#\"{\"typ\":\"JWT\"}\"#"), 1);
    assert_eq!(typ_emit_hits("header_string(p, \"typ\")"), 0);
    assert_eq!(code_lines("// \"JWT\"\n/// at+jwt\nx").count(), 1);
}

#[test]
fn sign9_test_gated_module_parser_has_positive_control() {
    let src = "#[cfg(test)]\nmod a;\nmod b;\n#[cfg(test)]\n#[allow(dead_code)]\npub(crate) mod c;";
    assert_eq!(test_gated_modules(src), ["a", "c"]);
    assert_eq!(
        test_gated_modules("#[cfg(test)]\npub(in crate::a) mod d;"),
        ["d"]
    );
    let inline = "#[cfg(test)]\nmod t {\n    mod x;\n}";
    assert_eq!(test_gated_modules(inline), ["t"]);
}

#[test]
fn sign9_typ_constants_are_distinct_and_exact() {
    let typs: Vec<&str> = TokenKind::ALL.iter().map(|k| k.typ()).collect();
    assert_eq!(typs, ["JWT", "at+jwt", "logout+jwt"]);
    let lower: BTreeSet<String> = typs.iter().map(|t| t.to_ascii_lowercase()).collect();
    assert_eq!(lower.len(), 3);
}
