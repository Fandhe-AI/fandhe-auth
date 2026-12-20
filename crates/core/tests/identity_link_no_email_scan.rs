//! 連結の経路にメール・連絡先の口が無いことの走査（`TASK-751` 6/8・#5516。参照: `IDLK-4`・`LIFE-19`）。
//!
//! 読み方: 連結の型・契約・完了処理の入口のソースに、語 `mail`・`contact` が 0 件であること（E1。コメントも数える）と、
//! 連結の型・trait の形がメールを受ける欄・引数を持たないこと（E2）を、ソースの走査（発見的）で確かめる。
//! 文書に書くときは日本語の「メール」を使う。外す口（許可リスト・環境変数・feature）は置かない。
//! 語の一覧は提案で、人の確認待ち。〔仮想〕の確認で、`IDLK-4` を確定にせず（`ACPT-7`・`CG-2`）、
//! 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::path::{Path, PathBuf};

const WORDS: [&str; 2] = ["mail", "contact"];

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|_| panic!("{} を読めない", dir.display()));
    for e in entries {
        let p = e.expect("エントリ").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn targets() -> Vec<PathBuf> {
    let s = src_dir();
    let mut v = vec![
        s.join("external_assertion.rs"),
        s.join("db_contract/identity_link.rs"),
        s.join("external_login.rs"),
    ];
    for sub in ["external_assertion", "external_login"] {
        let before = v.len();
        rs_files(&s.join(sub), &mut v);
        // 呼び出しごとに 1 件以上集められたことを確かめる。
        assert!(v.len() > before, "{sub} から対象を集められない");
    }
    v
}

/// E1: 語の当たり。`(規則, 行番号, 語)`。
fn e1(src: &str) -> Vec<(&'static str, usize, &'static str)> {
    let mut out = Vec::new();
    for (n, line) in src.lines().enumerate() {
        let l = line.to_lowercase();
        for w in WORDS {
            if l.contains(w) {
                out.push(("E1", n + 1, w));
            }
        }
    }
    out
}

/// `head` で始まる項目の `{}` の中身。無ければ `Err`。
fn block<'a>(src: &'a str, head: &str) -> Result<&'a str, String> {
    let a = src.find(head).ok_or(format!("{head} が無い"))?;
    let open = a + src[a..].find('{').ok_or("開きが無い")?;
    let mut depth = 0usize;
    for (i, c) in src[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(&src[open + 1..open + i]);
                }
            }
            _ => {}
        }
    }
    Err("閉じが無い".into())
}

/// コメント行を除いた各行（前後の空白を除く）。
fn code_lines(b: &str) -> Vec<&str> {
    b.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
        .collect()
}

/// E2: struct の欄の型の並び（整列後）が `allowed`（整列後）と完全に一致する。同じ型の重複・不足も見分ける。
fn e2_struct(src: &str, head: &str, allowed: &[&str]) -> Result<Vec<String>, String> {
    let lines = code_lines(block(src, head)?);
    let mut bad = Vec::new();
    let mut tys: Vec<&str> = Vec::new();
    for l in &lines {
        let ty = l
            .split_once(':')
            .map(|(_, t)| t.trim().trim_end_matches(',').trim());
        match ty {
            Some(t) if allowed.contains(&t) => tys.push(t),
            _ => bad.push(format!("{head} の欄が許可の型でない")),
        }
    }
    let mut want: Vec<&str> = allowed.to_vec();
    want.sort_unstable();
    tys.sort_unstable();
    if tys != want {
        bad.push(format!("{head} の欄の型の並びが期待と違う: {tys:?}"));
    }
    Ok(bad)
}

/// E2: trait の `fn` の引数の型（`self` 以外）が `allowed` だけ。`fn` が 0 件なら `Err`。
fn e2_trait(src: &str, head: &str, allowed: &[&str]) -> Result<Vec<String>, String> {
    let b = block(src, head)?;
    let mut bad = Vec::new();
    let mut fns = 0;
    let mut rest = b;
    while let Some(i) = rest.find("fn ") {
        fns += 1;
        let after = &rest[i..];
        let open = after.find('(').ok_or("引数の開きが無い")?;
        // 括弧の深さを数え、対応する閉じ括弧を求める（タプル・関数ポインタの型を含む）。
        let mut depth = 0usize;
        let mut close = None;
        let mut args = Vec::new();
        let mut start = open + 1;
        for (i, c) in after[open..].char_indices() {
            let i = open + i;
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        args.push(&after[start..i]);
                        close = Some(i);
                        break;
                    }
                }
                ',' if depth == 1 => {
                    args.push(&after[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        let close = close.ok_or("引数の閉じが無い")?;
        for arg in args {
            let a = arg.trim();
            if a.is_empty() || a == "&self" {
                continue;
            }
            match a.split_once(':') {
                Some((_, t)) if allowed.contains(&t.trim()) => {}
                _ => bad.push(format!("{head} の fn の引数が許可の型でない")),
            }
        }
        rest = &after[close..];
    }
    if fns == 0 {
        return Err(format!("{head} に fn が無い"));
    }
    Ok(bad)
}

fn e2(link_src: &str, key_src: &str) -> Result<Vec<String>, String> {
    let mut v = e2_struct(
        link_src,
        "pub struct ExternalIdentityLink",
        &["PrincipalId", "ExternalIdentityKey"],
    )?;
    v.extend(e2_struct(
        key_src,
        "pub struct ExternalIdentityKey",
        &["ConnectionId", "AssertionIssuer", "ExternalSubject"],
    )?);
    v.extend(e2_struct(
        link_src,
        "pub struct LinkedIdentitySummary",
        &["ConnectionId", "Option<i64>", "Option<i64>"],
    )?);
    v.extend(e2_struct(
        link_src,
        "pub struct StoredIdentityLink",
        &["PrincipalId", "ExternalIdentityKey", "i64", "Option<i64>"],
    )?);
    v.extend(e2_struct(
        link_src,
        "pub struct ExternalIdentityUnlink",
        &["PrincipalId", "ExternalIdentityKey"],
    )?);
    v.extend(e2_trait(
        link_src,
        "pub trait IdentityLinkStore",
        &[
            "Recorded<ExternalIdentityLink>",
            "Recorded<ExternalIdentityUnlink>",
            "&ExternalIdentityKey",
            "&PrincipalId",
        ],
    )?);
    Ok(v)
}

fn read(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_else(|_| panic!("{} を読めない", p.display()))
}

#[test]
fn identity_link_path_has_no_email_words_and_shapes() {
    let files = targets();
    assert!(files.len() >= 3, "対象のファイルが少ない");
    let mut errs = Vec::new();
    for f in &files {
        for (rule, line, w) in e1(&read(f)) {
            let rel = f.strip_prefix(src_dir()).unwrap().display();
            errs.push(format!("{rule} {rel}:{line} {w}"));
        }
    }
    let link_src = read(&src_dir().join("db_contract/identity_link.rs"));
    let key_src = read(&src_dir().join("external_assertion/identity_key.rs"));
    errs.extend(e2(&link_src, &key_src).expect("E2 の対象が見つかる"));
    assert!(errs.is_empty(), "{errs:#?}");
}

#[test]
fn scan_detects_synthetic_violations() {
    assert_eq!(
        e1("struct A {\n  e: u8, // E-Mail\n}\nfn contact()").len(),
        2
    );
    let stored = "pub struct StoredIdentityLink {\n p: PrincipalId,\n k: ExternalIdentityKey,\n a: i64,\n b: Option<i64>,\n}\npub struct ExternalIdentityUnlink {\n p: PrincipalId,\n k: ExternalIdentityKey,\n}";
    let summ = format!(
        "pub struct LinkedIdentitySummary {{\n c: ConnectionId,\n a: Option<i64>,\n b: Option<i64>,\n}}\n{stored}"
    );
    let summ = summ.as_str();
    let bad_struct = "pub struct ExternalIdentityLink {\n principal: PrincipalId,\n key: ExternalIdentityKey,\n email: Contact,\n}";
    let key = "pub struct ExternalIdentityKey {\n a: ConnectionId,\n b: AssertionIssuer,\n c: ExternalSubject,\n}";
    let ok_trait = "pub trait IdentityLinkStore {\n fn f(&self, k: &ExternalIdentityKey);\n}";
    assert!(
        !e2(&format!("{bad_struct}\n{summ}\n{ok_trait}"), key)
            .unwrap()
            .is_empty()
    );
    // 要約の欄に subject が入る形は失敗する。
    let bad_summary = "pub struct ExternalIdentityLink {\n principal: PrincipalId,\n key: ExternalIdentityKey,\n}\npub struct LinkedIdentitySummary {\n a: ConnectionId,\n b: ExternalSubject,\n}\n{STORED}\n{TRAIT}";
    assert!(
        !e2(
            &bad_summary
                .replace("{TRAIT}", ok_trait)
                .replace("{STORED}", stored),
            key
        )
        .unwrap()
        .is_empty()
    );
    // 保存の型に文字列の欄が増える形・型だけ違う形（欄の数は同じ）は失敗する。
    for bad_stored in [
        stored.replace("b: Option<i64>,", "b: Option<i64>,\n t: String,"),
        stored.replace("a: i64,", "a: Option<i64>,"),
    ] {
        let src = format!(
            "pub struct ExternalIdentityLink {{\n principal: PrincipalId,\n key: ExternalIdentityKey,\n}}\npub struct LinkedIdentitySummary {{\n c: ConnectionId,\n a: Option<i64>,\n b: Option<i64>,\n}}\n{bad_stored}\n{ok_trait}"
        );
        assert!(!e2(&src, key).unwrap().is_empty());
    }
    // 解除の入力の型に余分な欄が増える形は失敗する。
    let bad_unlink = "pub struct ExternalIdentityUnlink {\n p: PrincipalId,\n e: Contact,\n}";
    assert!(
        !e2(
            &format!(
                "pub struct ExternalIdentityLink {{\n principal: PrincipalId,\n key: ExternalIdentityKey,\n}}\npub struct LinkedIdentitySummary {{\n c: ConnectionId,\n a: Option<i64>,\n b: Option<i64>,\n}}\n{}\n{ok_trait}",
                stored.replace("pub struct ExternalIdentityUnlink", "pub struct Other") + "\n" + bad_unlink
            ),
            key
        )
        .unwrap()
        .is_empty()
    );
    let bad_trait = "pub struct ExternalIdentityLink {\n principal: PrincipalId,\n key: ExternalIdentityKey,\n}\npub trait IdentityLinkStore {\n fn f(&self, e: &Contact);\n}";
    assert!(!e2(&format!("{summ}\n{bad_trait}"), key).unwrap().is_empty());
    let good = format!(
        "{summ}\n{}\n{ok_trait}",
        bad_trait.split("pub trait").next().unwrap()
    );
    assert!(e2(&good, key).unwrap().is_empty());
}

#[test]
fn scan_fails_closed_when_targets_are_missing() {
    assert!(e2("", "").is_err());
    assert!(e2_struct("pub struct X {\n}", "pub struct X", &[]).is_ok());
    let bad = e2_struct(
        "pub struct X {\n a: u8,\n}",
        "pub struct X",
        &["PrincipalId"],
    );
    assert!(!bad.unwrap().is_empty());
    assert!(e2_trait("pub trait T {\n}", "pub trait T", &[]).is_err());
    // 括弧を含む型の後続引数も走査する。
    let nested = "pub trait T {\n fn f(&self, a: (u8, u8), b: &Contact);\n}";
    assert_eq!(
        e2_trait(nested, "pub trait T", &["(u8, u8)"])
            .unwrap()
            .len(),
        1
    );
}
