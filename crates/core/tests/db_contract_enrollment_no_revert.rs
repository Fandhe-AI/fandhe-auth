//! 契約に登録状態を戻す口が無いことの走査（`TASK-758` 3/6。参照: `IDLK-21` の操作 (3)・`IDLK-25`・`AUDB-79`）。
//!
//! 読み方: `db_contract` のソースで、`EnrollmentStore` の `fn` が読み取りと許可の 3 操作の 4 つだけ（C1。`TASK-796` 2/6 で列挙を意図して更新。規則は緩めない）、`CredentialEnrollment` の
//! 固有の `fn` が `is_enrolled` だけ（C2）、状態を引数に取る `fn` が 0 件（C3）、型名が定義と再公開の外に現れない（C4）を確かめる。
//! 文字列の照合でマクロ生成は見えない。対象が 0 件・見出しが無い形は失敗にし、外す口は置かない。
//! 正当な書き込みを足すときは列挙を意図して更新し、規則は緩めない。語の一覧は提案で人の確認待ち。
//! 保存の義務の走査（`TASK-796` 3/6。規則は案で人の確認待ち）: C5 は trait の `fn` のうち credential を運ぶ入力（`NewCredential`、または欄の型が
//! `NewCredential`・欄名が `first_credential`/`new_credential` の構造体）を取るものが固定の 6 つ（`WRITERS`）と一致し、各 doc が保存の義務の語を持つこと。
//! そのうち `ENROLLED_ONLY` の操作は、進める語の代わりに「登録済みの本人にだけ保存し、登録状態は変えない」の語を持つこと（`IDLK-17`）。
//! C6 は取り除く 2 操作（`REMOVERS`）の doc が登録状態を変えない義務の語を持つこと。doc の文字列の照合で、意味までは見ない。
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

/// 登録状態の保存の義務を持つ操作の固定の列挙（`credential` を運ぶ入力を取る trait の `fn`）。
const WRITERS: [&str; 6] = [
    "register_credential",
    "register_additional_credential",
    "redeem_invitation",
    "redeem_reinvitation",
    "complete_recovery",
    "consume_first_passkey_grant",
];
/// `WRITERS` のうち、登録済みの本人にだけ保存して登録状態を進めない操作（`IDLK-17`）。
const ENROLLED_ONLY: [&str; 1] = ["register_additional_credential"];
const SE_KEYS: [&str; 2] = [
    "登録状態の保存（",
    "登録済みの本人にだけ保存し、登録状態は変えない",
];
/// credential を取り除く操作の固定の列挙。
const REMOVERS: [&str; 2] = ["revoke_credential_with_notice", "complete_recovery"];
/// 保存の側の doc の 1 行が持つ語（C5）と、取り除く側の語（C6）。
const SW_KEYS: [&str; 2] = ["登録状態の保存（", "未登録のときだけ登録済みへ進める"];
const SR_KEYS: [&str; 2] = ["登録状態の保存（", "登録状態は変えない"];
const CARRIER_FIELDS: [&str; 2] = ["first_credential", "new_credential"];

struct TraitFn {
    name: String,
    args: String,
    doc: Vec<String>,
}

fn brace_delta(t: &str) -> isize {
    t.chars().fold(0, |d, c| match c {
        '{' => d + 1,
        '}' => d - 1,
        _ => d,
    })
}

fn fn_name(t: &str) -> Option<&str> {
    let mut t = t;
    loop {
        let before = t;
        for p in ["pub ", "pub(crate) ", "const ", "async ", "unsafe "] {
            t = t.strip_prefix(p).unwrap_or(t);
        }
        if t == before {
            break;
        }
    }
    let rest = t.strip_prefix("fn ")?;
    let end = rest.find(['(', '<'])?;
    Some(rest[..end].trim())
}

/// `(` から対応する `)` までの中身（行をまたぐ）。
fn paren_args(lines: &[&str], start: usize) -> Option<String> {
    let mut joined = String::new();
    for l in &lines[start..] {
        joined.push_str(l.trim());
        joined.push(' ');
        if let Some(a) = joined.find('(') {
            let mut depth = 0usize;
            for (i, c) in joined[a..].char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(joined[a + 1..a + i].to_owned());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

/// 構造体の `(名前, 欄の (名前, 型) の一覧)` と、trait の `fn`（doc つき）。`#[cfg(test)]` 以降は読まない。
#[allow(clippy::type_complexity)]
fn scan_items(src: &str) -> Result<(Vec<(String, Vec<(String, String)>)>, Vec<TraitFn>), String> {
    let lines: Vec<&str> = src
        .lines()
        .take_while(|l| l.trim() != "#[cfg(test)]")
        .collect();
    let (mut structs, mut fns) = (Vec::new(), Vec::new());
    let (mut depth, mut doc) = (0isize, Vec::<String>::new());
    let mut trait_base: Option<isize> = None;
    let mut cur: Option<(String, Vec<(String, String)>)> = None;
    for (i, raw) in lines.iter().enumerate() {
        let t = raw.trim();
        if let Some(d) = t.strip_prefix("///") {
            doc.push(d.trim().to_owned());
            continue;
        }
        if t.starts_with("//") || t.starts_with("#[") {
            continue;
        }
        if t.starts_with("pub trait ") && trait_base.is_none() {
            trait_base = Some(depth);
        } else if let Some(b) = trait_base
            && depth == b + 1
            && let Some(name) = fn_name(t)
        {
            let args = paren_args(&lines, i).ok_or("fn の引数の閉じが無い")?;
            fns.push(TraitFn {
                name: name.to_owned(),
                args,
                doc: std::mem::take(&mut doc),
            });
        }
        let top = depth == 0;
        if top
            && let Some(rest) = t.strip_prefix("pub struct ")
            && rest.contains('{')
        {
            cur = Some((
                rest.split(['{', ' ']).next().unwrap_or("").to_owned(),
                vec![],
            ));
        } else if let Some((_, fields)) = cur.as_mut()
            && depth == 1
            && let Some((n, ty)) = t.trim_start_matches("pub ").split_once(':')
        {
            fields.push((
                n.trim().to_owned(),
                ty.trim().trim_end_matches(',').to_owned(),
            ));
        }
        doc.clear();
        let before = depth;
        depth += brace_delta(t);
        if depth == 0 {
            if let Some(c) = cur.take() {
                structs.push(c);
            }
            // `pub trait` の宣言と `{` が別行でも、`{` に入る前は解除しない。
            if before > 0 || t.contains('}') {
                trait_base = None;
            }
        }
    }
    Ok((structs, fns))
}

/// 引数の型から `&`・`mut`・`Recorded<…>` を剥がした名前の一覧。
fn arg_types(args: &str) -> Vec<String> {
    let (mut parts, mut depth, mut cur) = (Vec::new(), 0usize, String::new());
    for c in args.chars() {
        match c {
            '<' | '(' => depth += 1,
            '>' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    parts.push(cur);
    parts
        .iter()
        .filter_map(|p| p.split_once(':'))
        .map(|(_, ty)| {
            let mut ty = ty.trim();
            loop {
                let next = ty
                    .trim_start_matches('&')
                    .trim()
                    .trim_start_matches("mut ")
                    .trim();
                let next = next
                    .strip_prefix("Recorded<")
                    .and_then(|r| r.strip_suffix('>'))
                    .unwrap_or(next);
                if next == ty {
                    break;
                }
                ty = next;
            }
            ty.to_owned()
        })
        .collect()
}

fn has_line(doc: &[String], keys: &[&str]) -> bool {
    doc.iter().any(|l| keys.iter().all(|k| l.contains(k)))
}

/// C5・C6。対象の `fn` が 1 つも無い・運ぶ入力の型が 0 件の形は `Err`（fail-closed）。
fn check_enrollment_writes(files: &[(String, String)]) -> Result<Vec<&'static str>, String> {
    let (mut carriers, mut all_fns) = (vec!["NewCredential".to_owned()], Vec::new());
    for (_, src) in files {
        let (structs, fns) = scan_items(src)?;
        for (n, fields) in structs {
            if fields
                .iter()
                .any(|(f, ty)| ty == "NewCredential" || CARRIER_FIELDS.contains(&f.as_str()))
            {
                carriers.push(n);
            }
        }
        all_fns.extend(fns);
    }
    if all_fns.is_empty() {
        return Err("trait の fn が 0 件".into());
    }
    let mut bad = Vec::new();
    let mut found: Vec<&str> = all_fns
        .iter()
        .filter(|f| arg_types(&f.args).iter().any(|t| carriers.contains(t)))
        .map(|f| f.name.as_str())
        .collect();
    if found.is_empty() {
        return Err("credential を運ぶ入力を取る fn が 0 件".into());
    }
    found.sort_unstable();
    let mut want = WRITERS.to_vec();
    want.sort_unstable();
    if found != want {
        bad.push("C5");
    }
    for w in WRITERS {
        let keys = if ENROLLED_ONLY.contains(&w) {
            &SE_KEYS
        } else {
            &SW_KEYS
        };
        let ok = all_fns
            .iter()
            .filter(|f| f.name == w)
            .all(|f| has_line(&f.doc, keys));
        if !ok || !all_fns.iter().any(|f| f.name == w) {
            bad.push("C5");
        }
    }
    for r in REMOVERS {
        let ok = all_fns
            .iter()
            .filter(|f| f.name == r)
            .all(|f| has_line(&f.doc, &SR_KEYS));
        if !ok || !all_fns.iter().any(|f| f.name == r) {
            bad.push("C6");
        }
    }
    bad.sort_unstable();
    bad.dedup();
    Ok(bad)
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

#[test]
fn contract_docs_carry_the_enrollment_write_obligations() {
    let files = real_files();
    assert_eq!(check_enrollment_writes(&files), Ok(vec![]));
}

const SW: &str =
    "登録状態の保存（`IDLK-21`）: 同じ単位で、登録状態を未登録のときだけ登録済みへ進める。";
const SR: &str = "登録状態の保存（`IDLK-25`）: 取り除いても登録状態は変えない。";
const SE: &str = "登録状態の保存（`IDLK-21`）: 登録済みの本人にだけ保存し、登録状態は変えない。";

/// 合成の契約のソース。`extra` は trait に足す `fn`。
fn writes_src(sw: &[&str], sr: &[&str], extra: &str) -> String {
    let doc = |n: &str| {
        let mut d = String::new();
        if sw.contains(&n) {
            let line = if ENROLLED_ONLY.contains(&n) { SE } else { SW };
            d.push_str(&format!("    /// {line}\n"));
        }
        if sr.contains(&n) {
            d.push_str(&format!("    /// {SR}\n"));
        }
        d
    };
    let w = |n: &str, arg: &str| {
        format!(
            "{}    // memo\n    fn {n}(\n        &self,\n        a: {arg},\n    ) -> impl Future<Output = Result<(), StoreError>> + Send;\n",
            doc(n)
        )
    };
    format!(
        concat!(
            "pub struct NewCredential {{\n    principal: PrincipalId,\n}}\n",
            "pub struct InvRedeem {{\n    first_credential: CredentialId,\n}}\n",
            "pub struct Reinv {{\n    new_credential: CredentialId,\n}}\n",
            "pub struct Recov {{\n    credential: NewCredential,\n}}\n",
            "pub struct Grant {{\n    credential: NewCredential,\n}}\n",
            "pub struct Addition {{\n    new_credential: CredentialId,\n}}\n",
            "pub struct RegistrationAttempt {{\n    credential: CredentialId,\n}}\n",
            "pub trait Store: Send + Sync {{\n{}{}{}{}{}{}{}{}",
            "    // fn fake(&self, a: NewCredential);\n{}}}\n",
            "#[cfg(test)]\nmod tests {{ fn t(a: NewCredential) {{}} }}\n",
        ),
        w("register_credential", "&NewCredential"),
        w("register_additional_credential", "&Addition"),
        w("redeem_invitation", "Recorded<InvRedeem>"),
        w("redeem_reinvitation", "Recorded<Reinv>"),
        w("complete_recovery", "Recorded<Recov>"),
        w("consume_first_passkey_grant", "Recorded<Grant>"),
        w("revoke_credential_with_notice", "Recorded<Rev>"),
        w("note_attempt", "Recorded<RegistrationAttempt>"),
        extra,
    )
}

const ALL_W: [&str; 6] = [
    "register_credential",
    "register_additional_credential",
    "redeem_invitation",
    "redeem_reinvitation",
    "complete_recovery",
    "consume_first_passkey_grant",
];
const ALL_R: [&str; 2] = ["revoke_credential_with_notice", "complete_recovery"];

fn run(src: &str) -> Result<Vec<&'static str>, String> {
    check_enrollment_writes(&[f("db_contract/x.rs", src)])
}

#[test]
fn write_scan_flags_synthetic_violations_and_accepts_the_good_shape() {
    // 良い形と、運ぶ入力でない `RegistrationAttempt` の `fn` は数えない。
    assert_eq!(run(&writes_src(&ALL_W, &ALL_R, "")), Ok(vec![]));

    // C5: 保存の語を 1 つから消す。
    let mut w = ALL_W.to_vec();
    w.retain(|n| *n != "redeem_reinvitation");
    assert_eq!(run(&writes_src(&w, &ALL_R, "")), Ok(vec!["C5"]));

    // C5: 登録済みの本人だけの操作が、進める側の語しか持たない。
    let advancing = writes_src(&ALL_W, &ALL_R, "").replace(SE, SW);
    assert_eq!(run(&advancing), Ok(vec!["C5"]));

    // C5: 運ぶ入力を取る 7 つ目の fn（名前が似ていても列挙に無ければ立つ）。
    let extra = "    fn register_credential_again(\n        &self,\n        a: &NewCredential,\n    ) -> impl Future<Output = Result<(), StoreError>> + Send;\n";
    assert_eq!(run(&writes_src(&ALL_W, &ALL_R, extra)), Ok(vec!["C5"]));
    let extra =
        "    fn redeem_more(&self, a: Recorded<InvRedeem>) -> impl Future<Output = ()> + Send;\n";
    assert_eq!(run(&writes_src(&ALL_W, &ALL_R, extra)), Ok(vec!["C5"]));

    // C5: 列挙の 1 つが欠ける。
    let gone = writes_src(&ALL_W, &ALL_R, "").replace("fn redeem_invitation(", "fn redeem_other(");
    assert_eq!(run(&gone), Ok(vec!["C5"]));

    // C6: 取り除く側の語を消す。
    assert_eq!(
        run(&writes_src(&ALL_W, &["complete_recovery"], "")),
        Ok(vec!["C6"])
    );
    assert_eq!(run(&writes_src(&ALL_W, &[], "")), Ok(vec!["C6"]));

    // コメントアウトした fn（`// fn fake`）は数えない（良い形で通ることが対照）。
}

#[test]
fn write_scan_fails_closed_without_targets() {
    assert!(check_enrollment_writes(&[]).is_err());
    assert!(run("pub struct A;\n").is_err());
    assert!(run("pub trait T {\n    fn a(&self, x: u8);\n}\n").is_err());
}
