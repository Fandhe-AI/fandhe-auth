//! 連結の行が保存する項目の走査（`TASK-757` 4/6。参照: `IDLK-19`・`PLG-12`・`AUDB-74` の操作 (6)）。
//!
//! 読み方: 連結の型・契約のソースを、コメントと `#[cfg(test)]` 以降を除いて走査する（発見的。マクロ生成は見えない）。
//! R1 保存の型の欄の（名前, 型）が許可の組と完全一致、R2 コードにトークン・claims・JSON の語が 0 件、
//! R3 保存の型に値を足す口が無い、R4 `IdentityLinkStore` の戻り値の型が許可の集合内。
//! 対象が無い・読めない形は失敗にする。外す口（許可リストの外出し・環境変数・feature）は置かない。
//! 語と置き場は提案で人の確認待ち。〔仮想〕の確認で、`IDLK-19` を満たした・確定にしない（`ACPT-7`・`CG-2`）。
//! 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::path::Path;

const WORDS: [&str; 8] = [
    "token", "claim", "json", "jwt", "bearer", "refresh", "payload", "secret",
];
const LINK_FIELDS: [(&str, &str); 4] = [
    ("principal", "PrincipalId"),
    ("key", "ExternalIdentityKey"),
    ("linked_at_ms", "i64"),
    ("last_login_at_ms", "Option<i64>"),
];
const KEY_FIELDS: [(&str, &str); 3] = [
    ("connection_id", "ConnectionId"),
    ("issuer", "AssertionIssuer"),
    ("subject", "ExternalSubject"),
];
const LINK_FNS: [&str; 5] = [
    "new",
    "principal",
    "key",
    "linked_at_ms",
    "last_login_at_ms",
];
const NEW_PARAMS: [&str; 3] = ["ExternalIdentityLink", "i64", "Option<i64>"];
const STORE_OUTPUTS: [&str; 5] = [
    "IdentityUnlinkOutcome",
    "IdentityLinkOutcome",
    "Option<PrincipalId>",
    "Vec<ExternalIdentityKey>",
    "Vec<LinkedIdentitySummary>",
];

/// コメントと `#[cfg(test)]` 以降を除いたコード部分。
fn code_part(src: &str) -> String {
    let mut out = String::new();
    for line in src.lines() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        let code = line.split("//").next().unwrap_or("");
        // 行番号を実ファイルと一致させるため、コメント・空行も改行だけ残す
        if !code.trim().is_empty() {
            out.push_str(code);
        }
        out.push('\n');
    }
    out
}

/// `head` に続く最初の `{}` の中身。無い・閉じないなら `Err`。
fn block<'a>(src: &'a str, head: &str) -> Result<&'a str, String> {
    let a = src.find(head).ok_or(format!("{head} が無い"))?;
    let open = a + src[a..].find('{').ok_or(format!("{head} の開きが無い"))?;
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
    Err(format!("{head} の閉じが無い"))
}

/// R1: struct の欄が許可の（名前, 型）と完全一致。
fn r1(src: &str, head: &str, allowed: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let mut got: Vec<(String, String)> = Vec::new();
    let mut bad = Vec::new();
    for l in block(src, head)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        if l.starts_with("#[") {
            continue;
        }
        match l.split_once(':') {
            Some((n, t)) if !n.contains(' ') => got.push((
                n.trim().to_owned(),
                t.trim().trim_end_matches(',').trim().to_owned(),
            )),
            _ => bad.push(format!("R1 {head}: 読めない行または可視性つきの欄")),
        }
    }
    let mut want: Vec<(String, String)> = allowed
        .iter()
        .map(|(n, t)| ((*n).to_owned(), (*t).to_owned()))
        .collect();
    want.sort();
    got.sort();
    if got != want {
        bad.push(format!(
            "R1 {head}: 欄の（名前, 型）が許可の組と違う（{} 欄）",
            got.len()
        ));
    }
    Ok(bad)
}

/// R2: コード部分の語の当たり。
fn r2(code: &str, file: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (n, line) in code.lines().enumerate() {
        let l = line.to_lowercase();
        for w in WORDS {
            if l.contains(w) {
                out.push(format!("R2 {file}:{}: 語 {w}", n + 1));
            }
        }
    }
    out
}

/// `src` の中の `fn name(` の（名前, 引数の文字列）。
fn fns(body: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find("fn ") {
        let after = &rest[i + 3..];
        let open = after.find('(').ok_or("fn の引数の開きが無い")?;
        let name = after[..open].trim().to_owned();
        let mut depth = 0usize;
        let mut end = None;
        for (j, c) in after[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + j);
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = end.ok_or("fn の引数の閉じが無い")?;
        out.push((name, after[open + 1..end].to_owned()));
        rest = &after[end..];
    }
    Ok(out)
}

/// R3: `impl StoredIdentityLink` の `fn` の名前の集合と `new` の引数の型。
fn r3(src: &str) -> Result<Vec<String>, String> {
    let head = "impl StoredIdentityLink {";
    let mut names: Vec<String> = Vec::new();
    let mut bad = Vec::new();
    let mut from = 0;
    while let Some(i) = src[from..].find(head) {
        let at = from + i;
        let body = block(&src[at..], head)?;
        for (n, args) in fns(body)? {
            if n == "new" {
                let tys: Vec<&str> = args
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .filter_map(|a| a.split_once(':').map(|(_, t)| t.trim()))
                    .collect();
                if tys != NEW_PARAMS {
                    bad.push("R3 new の引数の型が許可の並びと違う".to_owned());
                }
            }
            names.push(n);
        }
        from = at + head.len();
    }
    if from == 0 {
        return Err("impl StoredIdentityLink が無い".into());
    }
    names.sort();
    let mut want: Vec<String> = LINK_FNS.iter().map(|s| (*s).to_owned()).collect();
    want.sort();
    if names != want {
        bad.push(format!(
            "R3 fn の名前の集合が許可と違う（{} 件）",
            names.len()
        ));
    }
    Ok(bad)
}

/// R4: trait の各 `fn` の `Output = Result<T, StoreError>` の `T`。
fn r4(src: &str) -> Result<Vec<String>, String> {
    let b = block(src, "pub trait IdentityLinkStore")?;
    let n_fn = b.matches("fn ").count();
    let mut bad = Vec::new();
    let mut seen = 0;
    let mut rest = b;
    while let Some(i) = rest.find("Output = Result<") {
        let after = &rest[i + "Output = Result<".len()..];
        let end = after
            .find(", StoreError>")
            .ok_or("戻り値の StoreError が読めない")?;
        if !STORE_OUTPUTS.contains(&after[..end].trim()) {
            bad.push("R4 戻り値の型が許可の集合に無い".to_owned());
        }
        seen += 1;
        rest = &after[end..];
    }
    if n_fn == 0 || seen != n_fn {
        return Err(format!("R4 fn {n_fn} 件に対し読めた戻り値 {seen} 件"));
    }
    Ok(bad)
}

/// 全規則。`Err` は検査不能。
fn check(link_src: &str, key_src: &str) -> Result<Vec<String>, String> {
    let link = code_part(link_src);
    let key = code_part(key_src);
    if link.trim().is_empty() || key.trim().is_empty() {
        return Err("対象が空".into());
    }
    let mut v = r1(&link, "pub struct StoredIdentityLink", &LINK_FIELDS)?;
    v.extend(r1(&key, "pub struct ExternalIdentityKey", &KEY_FIELDS)?);
    v.extend(r2(&link, "identity_link.rs"));
    v.extend(r2(&key, "identity_key.rs"));
    v.extend(r3(&link)?);
    v.extend(r4(&link)?);
    Ok(v)
}

fn read(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(rel);
    fs::read_to_string(&p).unwrap_or_else(|_| panic!("{rel} を読めない"))
}

#[test]
fn stored_items_are_limited_to_the_allowed_set() {
    let v = check(
        &read("db_contract/identity_link.rs"),
        &read("external_assertion/identity_key.rs"),
    )
    .expect("検査不能");
    assert!(v.is_empty(), "違反 {} 件: {v:?}", v.len());
}

fn real() -> (String, String) {
    (
        read("db_contract/identity_link.rs"),
        read("external_assertion/identity_key.rs"),
    )
}

/// 変異を入れて、`rule` の違反が出ることを確かめる。
fn flags(rule: &str, link: String, key: String) {
    let v = check(&link, &key).expect("検査不能");
    assert!(
        v.iter().any(|m| m.starts_with(rule)),
        "{rule} が検出されない: {v:?}"
    );
}

fn mutate(src: &str, from: &str, to: &str) -> String {
    assert!(src.contains(from), "変異の対象が見つからない");
    src.replacen(from, to, 1)
}

#[test]
fn scan_flags_synthetic_violations() {
    let (l, k) = real();
    // R1: 欄の追加・改名・型違い・鍵側の追加。
    let anchor = "    last_login_at_ms: Option<i64>,\n}\n";
    flags(
        "R1",
        mutate(
            &l,
            anchor,
            "    last_login_at_ms: Option<i64>,\n    extra: String,\n}\n",
        ),
        k.clone(),
    );
    flags(
        "R1",
        mutate(
            &l,
            "    linked_at_ms: i64,\n",
            "    linked_at_ms: String,\n",
        ),
        k.clone(),
    );
    flags(
        "R1",
        mutate(
            &l,
            "    key: ExternalIdentityKey,\n    linked_at_ms",
            "    id: ExternalIdentityKey,\n    linked_at_ms",
        ),
        k.clone(),
    );
    flags(
        "R1",
        mutate(&l, anchor, "    pub last_login_at_ms: Option<i64>,\n}\n"),
        k.clone(),
    );
    flags(
        "R1",
        l.clone(),
        mutate(
            &k,
            "    subject: ExternalSubject,\n}",
            "    subject: ExternalSubject,\n    note: String,\n}",
        ),
    );
    // R2: 各語（コード部分に足す）。
    for w in WORDS {
        flags("R2", format!("fn x() {{ let {w}_v = 1; }}\n{l}"), k.clone());
    }
    // R3: 口の追加・引数の追加。
    flags(
        "R3",
        mutate(
            &l,
            "impl StoredIdentityLink {\n",
            "impl StoredIdentityLink {\n    pub fn with_extra(self, _v: String) -> Self {\n        self\n    }\n",
        ),
        k.clone(),
    );
    flags(
        "R3",
        mutate(
            &l,
            "        last_login_at_ms: Option<i64>,\n    ) -> Self {",
            "        last_login_at_ms: Option<i64>,\n        extra: String,\n    ) -> Self {",
        ),
        k.clone(),
    );
    // R4: 戻り値の型。
    flags(
        "R4",
        mutate(
            &l,
            "Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send;",
            "Output = Result<String, StoreError>> + Send;",
        ),
        k,
    );
}

#[test]
fn comments_and_test_code_are_not_counted() {
    let (l, k) = real();
    let ok = format!("// token claim json\n{l}");
    assert_eq!(check(&ok, &k).expect("検査不能"), Vec::<String>::new());
}

#[test]
fn scan_fails_closed_when_targets_are_missing() {
    let (l, k) = real();
    assert!(check("", &k).is_err());
    assert!(check(&l, "// only comments\n").is_err());
    assert!(check("fn only() {}\n", &k).is_err());
    assert!(check(&l, "fn only() {}\n").is_err());
    assert!(
        check(
            &l.replace("pub trait IdentityLinkStore", "pub trait Other"),
            &k
        )
        .is_err()
    );
    assert!(check(&l.replace("impl StoredIdentityLink {", "impl Other {"), &k).is_err());
    let unclosed = &l[..l.find("impl StoredIdentityLink {").unwrap() + 30];
    assert!(check(unclosed, &k).is_err());
}
