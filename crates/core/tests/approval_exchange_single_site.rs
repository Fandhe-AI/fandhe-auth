//! 承認の交換の呼び出し箇所が 1 つであることの走査（`TASK-789` 1/6。参照: `HAPR-19`・`DGRT-9`・`AUDB-2`）。
//!
//! 読み方: 本番メンバーの `src` で、識別子 `exchange_device_request`（`fn` の定義を除く）がちょうど 1 件で、
//! `core/src/approval_exchange.rs` にあることを見る。契約テストの本体の `db-tests` は契約の操作を直接呼ぶのが役目なので除く。
//! 限界: 文字列の照合で、マクロ生成は見えない。コメント・文字・文字列・生文字列を除く（字句解析の完全な代わりではない）。発見的で、人のセキュリティレビュー（`TASK-83`）の
//! 代わりにならず、`HAPR-19` を満たした根拠や確定ではない（`ACPT-7`）。

use std::fs;
use std::path::{Path, PathBuf};

const IDENT: &str = "exchange_device_request";
const SITE: &str = "src/approval_exchange.rs";
const PROD_SRC: [&str; 5] = [
    "src",
    "../secret/src",
    "../client/src",
    "../plugin-oidc/src",
    "../backend/src",
];

fn is_id(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `r` の直後が `#*"` なら (`#` の数, 本文の開始位置)。
fn raw_open(b: &[char], mut i: usize) -> Option<(usize, usize)> {
    let mut h = 0;
    while b.get(i) == Some(&'#') {
        h += 1;
        i += 1;
    }
    (b.get(i) == Some(&'"')).then_some((h, i + 1))
}

/// `r` が生文字列の開始か: 直前が識別子でない、または単独の `b`・`c` 接頭辞（その直前が識別子でない）。
fn raw_prefix_ok(b: &[char], i: usize) -> bool {
    match i.checked_sub(1) {
        None => true,
        Some(k) if b[k] == 'b' || b[k] == 'c' => !k.checked_sub(1).is_some_and(|j| is_id(b[j])),
        Some(k) => !is_id(b[k]),
    }
}

/// コメント（行・ブロック）と文字・文字列・生文字列リテラルの中身を空白に置き換える。
fn strip(src: &str) -> String {
    let b: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let (mut i, mut depth) = (0, 0usize);
    while i < b.len() {
        let c = b[i];
        let n = b.get(i + 1).copied();
        if depth > 0 {
            if c == '*' && n == Some('/') {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    out.push(' ');
                }
            } else if c == '/' && n == Some('*') {
                depth += 1;
                i += 2;
            } else {
                i += 1;
            }
        } else if c == '/' && n == Some('*') {
            depth = 1;
            i += 2;
        } else if c == '/' && n == Some('/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == 'r' && raw_prefix_ok(&b, i) && raw_open(&b, i + 1).is_some() {
            // 生文字列 r"..."・r#"..."#・br#"..."#・cr#"..."#（`r` の直前が単独の `b`・`c` でもよい）。
            let (hashes, start) = raw_open(&b, i + 1).unwrap();
            i = start;
            while i < b.len() && !(b[i] == '"' && (1..=hashes).all(|k| b.get(i + k) == Some(&'#')))
            {
                i += 1;
            }
            i += 1 + hashes;
            out.push(' ');
        } else if c == '\'' {
            // 文字リテラル（'"'・'\''・'\n'）は読み飛ばし、ライフタイムはそのまま残す。
            if n == Some('\\') {
                // `'\` と、エスケープされた 1 文字（`'` を含む）を進めてから閉じ引用符まで読む。
                i += 3;
                while i < b.len() && b[i] != '\'' {
                    i += 1;
                }
                i += 1;
                out.push(' ');
            } else if b.get(i + 2) == Some(&'\'') {
                i += 3;
                out.push(' ');
            } else {
                out.push(c);
                i += 1;
            }
        } else if c == '"' {
            i += 1;
            while i < b.len() && b[i] != '"' {
                i += if b[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            out.push(' ');
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// `fn` の直後でない識別子の出現数。
fn call_sites(src: &str) -> usize {
    let s = strip(src);
    let mut n = 0;
    for (pos, _) in s.match_indices(IDENT) {
        let before = s[..pos].chars().next_back();
        let after = s[pos + IDENT.len()..].chars().next();
        if before.is_some_and(is_id) || after.is_some_and(is_id) {
            continue;
        }
        if s[..pos].trim_end().ends_with("fn")
            && !s[..pos].trim_end().trim_end_matches("fn").ends_with(is_id)
        {
            continue;
        }
        n += 1;
    }
    n
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap_or_else(|_| panic!("{dir:?} を読めない")) {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn hapr19_exchange_is_called_from_exactly_one_site() {
    let mut hits = Vec::new();
    let mut scanned = 0;
    for d in PROD_SRC {
        let mut files = Vec::new();
        rs_files(Path::new(d), &mut files);
        for f in files {
            scanned += 1;
            let n = call_sites(&fs::read_to_string(&f).unwrap());
            if n > 0 {
                hits.push((f.to_string_lossy().replace("\\", "/"), n));
            }
        }
    }
    assert!(scanned > 50, "走査したファイルが少なすぎる: {scanned}");
    assert_eq!(hits, vec![(SITE.to_string(), 1)], "呼び出し箇所: {hits:?}");
}

#[test]
fn hapr19_scan_prod_dirs_match_crypto_scan() {
    let script = fs::read_to_string("../../scripts/check-crypto-primitives.sh").unwrap();
    let line = script
        .lines()
        .find(|l| l.starts_with("PROD_DIRS=("))
        .expect("PROD_DIRS が見つからない");
    let mut want: Vec<String> = line["PROD_DIRS=(".len()..line.len() - 1]
        .split_whitespace()
        .filter(|d| *d != "db-tests")
        .map(|d| {
            if d == "core" {
                "src".into()
            } else {
                format!("../{d}/src")
            }
        })
        .collect();
    let mut have: Vec<String> = PROD_SRC.iter().map(|s| (*s).to_string()).collect();
    want.sort();
    have.sort();
    assert_eq!(have, want);
}

#[test]
fn hapr19_scan_counts_second_site_trait_path_and_zero() {
    assert_eq!(call_sites("x.exchange_device_request(&i, 1).await"), 1);
    assert_eq!(
        call_sites("DeviceRequestStore::exchange_device_request(&s, &i, 1)"),
        1
    );
    assert_eq!(call_sites("let f = S::exchange_device_request;"), 1);
    assert_eq!(
        call_sites("a.exchange_device_request(&i, 1); b.exchange_device_request(&i, 2)"),
        2
    );
    assert_eq!(call_sites("fn other() {}"), 0);
}

#[test]
fn hapr19_scan_ignores_comments_strings_and_definitions() {
    assert_eq!(call_sites("// x.exchange_device_request(&i, 1)\n"), 0);
    assert_eq!(call_sites("/// `exchange_device_request`\nfn f() {}"), 0);
    assert_eq!(call_sites("/* a /* exchange_device_request */ b */"), 0);
    assert_eq!(call_sites("let s = \"exchange_device_request\";"), 0);
    assert_eq!(call_sites("fn exchange_device_request(&self) {}"), 0);
    assert_eq!(call_sites("exchange_device_request_other(1)"), 0);
}

#[test]
fn hapr19_scan_handles_char_and_raw_string_literals() {
    assert_eq!(
        call_sites("let q = '\"'; x.exchange_device_request(&i, 1)"),
        1
    );
    assert_eq!(
        call_sites("let q = '\\''; x.exchange_device_request(&i, 1)"),
        1
    );
    assert_eq!(
        call_sites("let s = r#\"a\"b exchange_device_request\"#; y"),
        0
    );
    assert_eq!(
        call_sites("let s = r#\"\" exchange_device_request\"#; x.exchange_device_request(1)"),
        1
    );
    assert_eq!(
        call_sites("let q = ['\\'', '\"']; x.exchange_device_request(&i, 1)"),
        1
    );
    assert_eq!(
        call_sites("let s = br#\"a\"b exchange_device_request\"#; y"),
        0
    );
    assert_eq!(
        call_sites("let s = br#\"a\" b\"#; x.exchange_device_request(1)"),
        1
    );
    assert_eq!(
        call_sites("let s = cr#\"a\" b\"#; x.exchange_device_request(1)"),
        1
    );
    assert_eq!(call_sites("return/*c*/exchange_device_request(1)"), 1);
    assert_eq!(
        call_sites("fn f<'a>(x: &'a S) { x.exchange_device_request(1) }"),
        1
    );
}
