//! 契約に登録状態を戻す口が無いことの走査（`TASK-758` 3/6。参照: `IDLK-21` の操作 (3)・`IDLK-25`・`AUDB-79`）。
//!
//! 読み方: `db_contract` のソースで、`EnrollmentStore` の `fn` が読み取りと許可の 3 操作の 4 つだけ（C1。`TASK-796` 2/6 で列挙を意図して更新。規則は緩めない）、`CredentialEnrollment` の
//! 固有の `fn` が `is_enrolled` だけ（C2）、状態を引数に取る `fn` が 0 件（C3）、型名が定義と再公開の外に現れない（C4）を確かめる。
//! 文字列の照合でマクロ生成は見えない。対象が 0 件・見出しが無い形は失敗にし、外す口は置かない。
//! 正当な書き込みを足すときは列挙を意図して更新し、規則は緩めない。語の一覧は提案で人の確認待ち。
//! 〔仮想〕の確認で、`IDLK-21` を確定にせず（`ACPT-7`・`CG-2`）、人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::path::{Path, PathBuf};

const TY: &str = "credentialenrollment";

/// `EnrollmentStore` が持ってよい操作の固定の列挙（順序込み）。登録状態を戻す口はここに入れない（`AUDB-6`）。
const ALLOWED_OPS: [&str; 4] = [
    "credential_enrollment",
    "issue_first_passkey_grant",
    "consume_first_passkey_grant",
    "find_pending_first_passkey_grant",
];

/// コメント行と `#[cfg(test)]` 以降を除き、空白を畳んで小文字にする。
fn code(src: &str) -> String {
    let mut out = String::new();
    for l in src.lines() {
        let t = l.trim();
        if t == "#[cfg(test)]" {
            break;
        }
        if t.starts_with("//") {
            continue;
        }
        out.push_str(t);
        out.push(' ');
    }
    out.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// `head` の次の `{` から対応する `}` までの中身。
fn block<'a>(s: &'a str, head: &str) -> Result<&'a str, String> {
    let a = s.find(head).ok_or(format!("{head} が無い"))?;
    let open = a + s[a..].find('{').ok_or("開きが無い")?;
    let mut depth = 0usize;
    for (i, c) in s[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(&s[open + 1..open + i]);
                }
            }
            _ => {}
        }
    }
    Err("閉じが無い".into())
}

/// `fn <名前>(<引数>)` の `(名前, 引数)`。
fn fns(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("fn ") {
        let after = &rest[i + 3..];
        rest = after;
        // 名前は `(` か `<`（ジェネリック）の手前まで。ジェネリクスは `<>` の対を飛ばして引数の `(` を探す。
        let Some(name_end) = after.find(['(', '<']) else {
            break;
        };
        let name = after[..name_end].trim().to_owned();
        if name.is_empty() || name.contains(|c: char| !(c.is_alphanumeric() || c == '_')) {
            continue;
        }
        let mut open = name_end;
        if after[name_end..].starts_with('<') {
            let (mut angle, mut prev) = (0usize, ' ');
            let mut found = None;
            for (k, c) in after[name_end..].char_indices() {
                match c {
                    '<' => angle += 1,
                    '>' if prev != '-' => {
                        angle -= 1;
                        if angle == 0 {
                            found = Some(name_end + k + 1);
                            break;
                        }
                    }
                    _ => {}
                }
                prev = c;
            }
            match found {
                Some(e) if after[e..].starts_with('(') => open = e,
                _ => continue,
            }
        }
        let mut depth = 0usize;
        for (j, c) in after[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        out.push((name.clone(), after[open + 1..open + j].to_owned()));
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn names(s: &str) -> Vec<String> {
    fns(s).into_iter().map(|(n, _)| n).collect()
}

/// `pub use ...;` の文を除く。
fn without_pub_use(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("pub use ") {
        out.push_str(&rest[..i]);
        match rest[i..].find(';') {
            Some(e) => rest = &rest[i + e + 1..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// 違反した規則。`files` は `(相対名, ソース)`。見出しが無い形は `Err`（fail-closed）。
fn check(files: &[(String, String)]) -> Result<Vec<&'static str>, String> {
    if files.is_empty() {
        return Err("対象が 0 件".into());
    }
    let mut bad = Vec::new();
    let mut trait_seen = false;
    let mut impl_seen = false;
    for (name, src) in files {
        let c = code(src);
        if let Ok(b) = block(&c, "pub trait enrollmentstore") {
            trait_seen = true;
            if names(b) != ALLOWED_OPS {
                bad.push("C1");
            }
        }
        let mut rest = c.as_str();
        while let Some(i) = rest.find(&format!("impl {TY} {{")) {
            impl_seen = true;
            let b = block(&rest[i..], &format!("impl {TY} {{"))?;
            if names(b) != ["is_enrolled"] {
                bad.push("C2");
            }
            rest = &rest[i + 1..];
        }
        if fns(&c).iter().any(|(_, args)| args.contains(TY)) {
            bad.push("C3");
        }
        if name.rsplit('/').next() != Some("enrollment.rs") && without_pub_use(&c).contains(TY) {
            bad.push("C4");
        }
    }
    if !trait_seen || !impl_seen {
        return Err("EnrollmentStore か impl が見つからない".into());
    }
    Ok(bad)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap_or_else(|_| panic!("{} を読めない", dir.display())) {
        let p = e.expect("エントリ").path();
        if p.is_dir() {
            collect(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn real_files() -> Vec<(String, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = vec![src.join("db_contract.rs")];
    collect(&src.join("db_contract"), &mut paths);
    paths
        .into_iter()
        .map(|p| {
            let s = fs::read_to_string(&p).unwrap_or_else(|_| panic!("{} を読めない", p.display()));
            (p.to_string_lossy().into_owned(), s)
        })
        .collect()
}

#[test]
fn contract_has_no_way_to_revert_enrollment() {
    let files = real_files();
    assert!(files.len() > 2, "対象が少なすぎる");
    assert_eq!(check(&files), Ok(vec![]));
}

const GOOD: &str = "pub enum CredentialEnrollment { NotEnrolled, Enrolled }\n\
    impl CredentialEnrollment {\n    pub const fn is_enrolled(self) -> bool { true }\n}\n\
    pub trait EnrollmentStore: Send + Sync {\n    // fn revert(&self);\n\
    fn credential_enrollment(\n        &self,\n        p: &PrincipalId,\n    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send;\n\
    fn issue_first_passkey_grant(&self, g: Recorded<NewFirstPasskeyGrant>) -> impl Future<Output = Result<(), StoreError>> + Send { async move { Err(StoreError::Unknown) } }\n\
    fn consume_first_passkey_grant(&self, r: Recorded<FirstPasskeyGrantRedemption>, n: i64) -> impl Future<Output = Result<(), StoreError>> + Send { async move { Err(StoreError::Unknown) } }\n\
    fn find_pending_first_passkey_grant(&self, p: &PrincipalId, s: &SessionId, n: i64) -> impl Future<Output = Result<Option<PendingFirstPasskeyGrant>, StoreError>> + Send { async move { Err(StoreError::Unknown) } }\n}\n\
    #[cfg(test)]\nmod tests { fn set_enrollment(e: CredentialEnrollment) {} }\n";

fn f(name: &str, src: &str) -> (String, String) {
    (name.to_owned(), src.to_owned())
}

#[test]
fn scan_flags_synthetic_violations_and_accepts_the_good_shape() {
    let reexport = f(
        "db_contract.rs",
        "pub use enrollment::{CredentialEnrollment, EnrollmentStore};\n// CredentialEnrollment\n",
    );
    let base = || vec![f("db_contract/enrollment.rs", GOOD), reexport.clone()];
    assert_eq!(check(&base()), Ok(vec![]));

    // C1: trait に戻す操作を足す（複数行の宣言も数える）。
    let c1 = GOOD.replace(
        "fn credential_enrollment(",
        "fn reset_enrollment(\n        &self,\n        p: &PrincipalId,\n    ) -> impl Future<Output = Result<(), StoreError>> + Send;\n    fn credential_enrollment(",
    );
    assert_eq!(
        check(&[f("db_contract/enrollment.rs", &c1), reexport.clone()]),
        Ok(vec!["C1"])
    );

    // C1: 5 つ目の操作（許可の操作に似た名前でも、列挙に無ければ立つ）。
    let c1b = GOOD.replace(
        "fn credential_enrollment(",
        "fn clear_first_passkey_grant(&self) -> impl Future<Output = Result<(), StoreError>> + Send;\n    fn credential_enrollment(",
    );
    assert_eq!(
        check(&[f("db_contract/enrollment.rs", &c1b), reexport.clone()]),
        Ok(vec!["C1"])
    );

    // C1: 許可の操作が 1 つ欠けても立つ（列挙は固定）。
    let c1c = GOOD.replace("find_pending_first_passkey_grant", "x_pending");
    assert_eq!(
        check(&[f("db_contract/enrollment.rs", &c1c), reexport.clone()]),
        Ok(vec!["C1"])
    );

    // C2: 型に戻す関数を足す。
    let c2 = GOOD.replace(
        "pub const fn is_enrolled",
        "pub fn revert(self) -> Self { self }\n    pub const fn is_enrolled",
    );
    assert_eq!(
        check(&[f("db_contract/enrollment.rs", &c2), reexport.clone()]),
        Ok(vec!["C2"])
    );

    // C3: 状態を引数に取る関数（欄を経由する形は C4 で見つかる）。
    let mut v = base();
    v.push(f(
        "db_contract/other.rs",
        "pub fn put(\n    p: &PrincipalId,\n    e: CredentialEnrollment,\n) {}\n",
    ));
    let r = check(&v).expect("check");
    assert!(r.contains(&"C3") && r.contains(&"C4"), "{r:?}");

    // C3: ジェネリック関数・接尾辞だけ一致するファイル名も走査から外れない。
    let mut v = base();
    v.push(f(
        "db_contract/other.rs",
        "pub fn put<T: Fn(u8) -> u8>(e: CredentialEnrollment, t: T) {}\n",
    ));
    let r = check(&v).expect("check");
    assert!(r.contains(&"C3"), "{r:?}");
    let mut v = base();
    v.push(f(
        "db_contract/pre_enrollment.rs",
        "pub struct Change { pub to: CredentialEnrollment }\n",
    ));
    assert_eq!(check(&v), Ok(vec!["C4"]));

    // C4: 他のファイルの構造体の欄。
    let mut v = base();
    v.push(f(
        "db_contract/other.rs",
        "pub struct Change { pub to: CredentialEnrollment }\n",
    ));
    assert_eq!(check(&v), Ok(vec!["C4"]));

    // 誤検出しない対照: 他のファイルのコメントとテストの中の型名。
    let mut v = base();
    v.push(f(
        "db_contract/other.rs",
        "// CredentialEnrollment\n#[cfg(test)]\nmod t { fn g(e: CredentialEnrollment) {} }\n",
    ));
    assert_eq!(check(&v), Ok(vec![]));
}

#[test]
fn scan_fails_closed_when_targets_are_missing() {
    assert!(check(&[]).is_err());
    assert!(check(&[f("db_contract/x.rs", "pub struct A;\n")]).is_err());
}
