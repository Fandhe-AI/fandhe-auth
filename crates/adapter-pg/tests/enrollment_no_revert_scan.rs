//! 登録状態を戻す書き込みが無いことの走査（`TASK-758` 3/6。参照: `IDLK-21`・`IDLK-25`・`AUDB-79`）。Docker 不要。
//!
//! 読み方: `src/` の本番部分（コメント行と `#[cfg(test)]` 以降を除く）で、登録状態の表に触れるファイルが
//! `credential.rs`・`enrollment.rs` だけ（R1）、表への更新・削除・破棄・変更が 0 件（R2）、`enrolled` を書く箇所が
//! 「登録済みにする」1 つだけ（R3）、未登録を書く文が準備専用の 1 つで上書きしない（R4）、credential を保存する文が 2 つだけで、
//! 片方は未登録のときだけの条件付き更新を含み、もう片方は登録済みの本人にだけ書く条件を同じ文に持つ（R5。`IDLK-17`）ことを確かめる。文字列の照合でマクロ生成は見えない。対象が 0 件・見出しが無い形は失敗にし、
//! 外す口は置かない。正当な書き込み（`TASK-759` 等）を足すときは列挙を意図して更新し、規則は緩めない。語の一覧は提案で人の確認待ち。
//! 〔仮想〕の確認で、`IDLK-21` を確定にせず（`ACPT-7`・`CG-2`）、人のセキュリティレビュー（`TASK-83`）の代わりにならない。

use std::fs;
use std::path::{Path, PathBuf};

const TABLE: &str = "principal_enrollments";

/// 登録状態を進めない保存の文の形（`IDLK-17`）。条件と書き込みが 1 文で、条件が欠けた形は通さない。
const ENROLLED_ONLY: &str = "insert into credentials (credential_id, principal_id) select $1, $2 where exists (select 1 from principal_enrollments e where e.principal_id = $2 and e.enrolled)";

/// コメント行と `#[cfg(test)]` 以降を除き、行継続を畳み、空白を揃えて小文字にする。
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
        let (body, cont) = match t.strip_suffix('\\') {
            Some(b) => (b, true),
            None => (t, false),
        };
        out.push_str(body);
        if !cont {
            out.push(' ');
        }
    }
    out.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// `needle` の直前の `const ` から次の `;` までの文。
fn statement<'a>(s: &'a str, needle: &str) -> Option<&'a str> {
    let at = s.find(needle)?;
    let start = s[..at].rfind("const ")?;
    let end = at + s[at..].find(';')?;
    Some(&s[start..end])
}

/// 違反した規則。`files` は `(ファイル名, ソース)`。必須の行が無い形は `Err`（fail-closed）。
fn check(files: &[(String, String)]) -> Result<Vec<&'static str>, String> {
    if files.is_empty() {
        return Err("対象が 0 件".into());
    }
    let mut bad = Vec::new();
    let (mut sets, mut advancing, mut enrolled_only) = (0, 0, 0);
    let (mut seen_c, mut seen_e) = (false, false);
    for (name, src) in files {
        let c = code(src);
        let base = name.rsplit('/').next().unwrap_or(name);
        seen_c |= base == "credential.rs";
        seen_e |= base == "enrollment.rs";
        if c.contains(TABLE) && base != "credential.rs" && base != "enrollment.rs" {
            bad.push("R1");
        }
        for verb in [
            format!("update {TABLE}"),
            format!("delete from {TABLE}"),
            format!("truncate {TABLE}"),
            format!("truncate table {TABLE}"),
            format!("drop table {TABLE}"),
            format!("drop table if exists {TABLE}"),
            format!("alter table {TABLE}"),
        ] {
            if c.contains(&verb) {
                bad.push("R2");
            }
        }
        for (i, _) in c.match_indices("set enrolled") {
            sets += 1;
            if !c[i..].starts_with("set enrolled = true") {
                bad.push("R3");
            }
        }
        if base == "enrollment.rs" {
            let Some(seed) = statement(&c, &format!("insert into {TABLE}")) else {
                return Err("準備の文が無い".into());
            };
            if !seed.contains("values ($1, false)") || seed.contains("on conflict") {
                bad.push("R4");
            }
            if c.replacen(seed, "", 1).contains("false") {
                bad.push("R4");
            }
        }
        for (i, _) in c.match_indices("insert into credentials") {
            let before = &c[c[..i].rfind("const ").unwrap_or(0)..i];
            if before.contains(&format!("where not {TABLE}.enrolled")) && !before.contains("false")
            {
                advancing += 1;
            } else if c[i..].starts_with(&format!("{ENROLLED_ONLY}\";")) {
                enrolled_only += 1;
            } else {
                bad.push("R5");
            }
        }
    }
    if !seen_c || !seen_e {
        return Err("credential.rs か enrollment.rs が無い".into());
    }
    if sets != 1 {
        bad.push("R3");
    }
    if advancing != 1 || enrolled_only != 1 {
        bad.push("R5");
    }
    bad.sort_unstable();
    bad.dedup();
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

#[test]
fn no_statement_reverts_enrollment() {
    let mut paths = Vec::new();
    collect(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut paths,
    );
    assert!(paths.len() > 5, "対象が少なすぎる");
    let files: Vec<_> = paths
        .into_iter()
        .map(|p| {
            let s = fs::read_to_string(&p).unwrap_or_else(|_| panic!("{} を読めない", p.display()));
            (p.to_string_lossy().into_owned(), s)
        })
        .collect();
    assert_eq!(check(&files), Ok(vec![]));
}

const CRED: &str = "pub(crate) const INSERT: &str = \"WITH enrolled AS (\\\n\
    INSERT INTO principal_enrollments (principal_id, enrolled) VALUES ($2, TRUE) \\\n\
    ON CONFLICT (principal_id) DO UPDATE SET enrolled = TRUE \\\n\
    WHERE NOT principal_enrollments.enrolled) \\\n\
    INSERT INTO credentials (credential_id, principal_id) VALUES ($1, $2)\";\n\
    const ADD: &str = \"INSERT INTO credentials (credential_id, principal_id) \\\n\
    SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM principal_enrollments e \\\n\
    WHERE e.principal_id = $2 AND e.enrolled)\";\n\
    // DELETE FROM principal_enrollments\n\
    #[cfg(test)]\nmod t { const X: &str = \"UPDATE principal_enrollments SET enrolled = FALSE\"; }\n";

const ENR: &str = "const SCHEMA: &str = \"CREATE TABLE IF NOT EXISTS principal_enrollments (enrolled boolean NOT NULL)\";\n\
    const SEED: &str =\n    \"INSERT INTO principal_enrollments (principal_id, enrolled) VALUES ($1, FALSE)\";\n";

fn f(name: &str, src: &str) -> (String, String) {
    (name.to_owned(), src.to_owned())
}

fn base() -> Vec<(String, String)> {
    vec![f("src/credential.rs", CRED), f("src/enrollment.rs", ENR)]
}

fn with(extra: &str) -> Vec<(String, String)> {
    let mut v = base();
    v.push(f("src/other.rs", extra));
    v
}

#[test]
fn scan_accepts_the_good_shape_and_flags_synthetic_violations() {
    assert_eq!(check(&base()), Ok(vec![]));

    // 別ファイルが表に触れる・行を削除する（複数行に分けた形を含む）。
    assert_eq!(
        check(&with(
            "const D: &str = \"DELETE \\\n    FROM principal_enrollments\";\n"
        )),
        Ok(vec!["R1", "R2"])
    );
    assert_eq!(
        check(&with(
            "const D: &str = \"TRUNCATE   principal_enrollments\";\n"
        )),
        Ok(vec!["R1", "R2"])
    );
    // 登録済みから戻す更新（本ファイル内・別ファイル）。
    let upd = CRED.replace("SET enrolled = TRUE", "SET enrolled = FALSE");
    assert_eq!(
        check(&[f("src/credential.rs", &upd), f("src/enrollment.rs", ENR)]),
        Ok(vec!["R3", "R5"])
    );
    assert_eq!(
        check(&with(
            "const U: &str = \"UPDATE principal_enrollments SET enrolled = FALSE\";\n"
        )),
        Ok(vec!["R1", "R2", "R3"])
    );
    // 準備の文が上書きする・FALSE が増える。
    let seed = ENR.replace("FALSE)\"", "FALSE) ON CONFLICT (principal_id) DO NOTHING\"");
    assert_eq!(
        check(&[f("src/credential.rs", CRED), f("src/enrollment.rs", &seed)]),
        Ok(vec!["R4"])
    );
    let extra = format!("{ENR}const Z: &str = \"x = FALSE\";\n");
    assert_eq!(
        check(&[f("src/credential.rs", CRED), f("src/enrollment.rs", &extra)]),
        Ok(vec!["R4"])
    );
    // credential の保存の文: 条件が無い・2 つ目がある。
    let no_cond = CRED.replace("WHERE NOT principal_enrollments.enrolled", "");
    assert_eq!(
        check(&[
            f("src/credential.rs", &no_cond),
            f("src/enrollment.rs", ENR)
        ]),
        Ok(vec!["R5"])
    );
    assert_eq!(
        check(&with(
            "const C: &str = \"INSERT INTO credentials (a) VALUES ($1)\";\n"
        )),
        Ok(vec!["R5"])
    );
    // 追加の保存の文: 登録済みの条件が無い・否定した・文ごと無い。
    for (from, to) in [
        (" AND e.enrolled)", ")"),
        ("AND e.enrolled)", "AND NOT e.enrolled)"),
        ("AND e.enrolled)", "AND e.enrolled OR TRUE)"),
        (
            "const ADD: &str = \"INSERT INTO credentials",
            "const ADD: &str = \"SELECT",
        ),
    ] {
        let changed = CRED.replace(from, to);
        assert_ne!(changed, CRED);
        assert_eq!(
            check(&[
                f("src/credential.rs", &changed),
                f("src/enrollment.rs", ENR)
            ]),
            Ok(vec!["R5"])
        );
    }

    // 誤検出しない対照: コメントと `#[cfg(test)]` 以降の語、表に触れない別ファイル。
    assert_eq!(
        check(&with(
            "// UPDATE principal_enrollments\nconst Q: &str = \"UPDATE sessions SET x = FALSE\";\n#[cfg(test)]\nmod t { const U: &str = \"DELETE FROM principal_enrollments\"; }\n"
        )),
        Ok(vec![])
    );
}

#[test]
fn scan_fails_closed_when_targets_are_missing() {
    assert!(check(&[]).is_err());
    assert!(check(&[f("src/credential.rs", CRED)]).is_err());
    assert!(
        check(&[
            f("src/credential.rs", CRED),
            f("src/enrollment.rs", "const A: u8 = 1;\n")
        ])
        .is_err()
    );
}
