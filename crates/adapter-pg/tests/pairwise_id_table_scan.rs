//! pairwise の保存の表に触れる SQL が決めた形だけであることの走査（`TASK-707` 6/8。`AUDB-72`・`AAUD-42`・`CLM-41`）。Docker 不要。
//!
//! 許す形の列挙で判定し、知らない形は違反にする（更新・削除・破棄・結合・ビュー等を含む）。外す口は置かない。
//! T1 表の名前が現れるのは保存の実装の 1 ファイルだけ。T2 表の名前の出現は、作成・挿入・`FROM … WHERE`・一意制約の名前だけ。
//! T3 読み取りは鍵の 3 列が全て等値の 2 文だけ。T4 書き込みは `DO NOTHING RETURNING` の 2 文だけ。
//!
//! 文字列のエスケープは復号して照合する。保存の実装の文字列で扱わない形は失敗にする。
//!
//! 限界: マクロが作るコード・`include!`・`include_str!`・実行時に組み立てる SQL・依存先の crate・組込み先の実装は見えない。
//! `crates/*/tests/` は範囲外（更新・削除を試す文が意図してある）。
//! 〔仮想〕の静的な走査で、`AUDB-72`・`CLM-41`・`AAUD-42` を確定にせず（`ACPT-7`・`CG-2`）、人のレビュー（`TASK-83`）の代わりにならない。
//! 規則 ID と許す形は提案で人の確認待ち。失敗の文言は規則・相対パス・識別子だけを出す。

use std::fs;
use std::path::{Path, PathBuf};

const PG: &str = "adapter-pg/src/pairwise_id.rs";
/// (表, 値の列, 一意制約の名前)。
const TABLES: [(&str, &str, &str); 2] = [
    ("pairwise_subs", "sub", "pairwise_subs_principal_sector_key"),
    ("pairwise_sids", "sid", "pairwise_sids_lineage_client_key"),
];
const READS: [&str; 2] = [
    "select sub from pairwise_subs where principal_id = $1 and sector_kind = $2 and sector = $3",
    "select sid from pairwise_sids where lineage_kind = $1 and lineage_id = $2 and client_id = $3",
];

/// `\` の次の位置から 1 つのエスケープを読み、(文字, 読んだ数) を返す。行の継続は文字なし。扱わない形は `None`。
fn escape(c: &[char]) -> Option<(Option<char>, usize)> {
    let hex = |digits: &[char]| {
        let text: String = digits.iter().filter(|d| **d != '_').collect();
        u32::from_str_radix(&text, 16).ok().and_then(char::from_u32)
    };
    Some(match *c.first()? {
        'n' => (Some('\n'), 1),
        'r' => (Some('\r'), 1),
        't' => (Some('\t'), 1),
        '0' => (Some('\0'), 1),
        q @ ('\\' | '\'' | '"') => (Some(q), 1),
        'x' => (Some(hex(c.get(1..3)?)?), 3),
        'u' if c.get(1) == Some(&'{') => {
            let end = c.iter().position(|d| *d == '}')?;
            (Some(hex(&c[2..end])?), end + 1)
        }
        '\n' | '\r' => {
            let blank = |d: &&char| matches!(**d, ' ' | '\t' | '\n' | '\r');
            (None, c.iter().take_while(blank).count())
        }
        _ => return None,
    })
}

/// ソース全体のエスケープを復号する（T1 用）。文字列の外も復号するので、検出が増える側だけに働く。
fn decoded(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        match (c[i] == '\\').then(|| escape(&c[i + 1..])).flatten() {
            Some((ch, len)) => {
                out.extend(ch);
                i += 1 + len;
            }
            None => {
                out.push(c[i]);
                i += 1;
            }
        }
    }
    out
}

/// コメントを除いたコードと、エスケープを復号した文字列リテラルの中身の一覧。
fn split(src: &str) -> Result<(String, Vec<String>), String> {
    let c: Vec<char> = src.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let (mut code, mut literals) = (String::new(), Vec::new());
    let mut i = 0;
    while i < c.len() {
        if c[i] == '/' && at(i + 1) == '/' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if c[i] == '/' && at(i + 1) == '*' {
            // Rust のブロックコメントは入れ子になる。
            let mut depth = 0;
            loop {
                if i >= c.len() {
                    return Err("コメントが閉じない".into());
                }
                if c[i] == '/' && at(i + 1) == '*' {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && at(i + 1) == '/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c[i] == 'r' && (at(i + 1) == '"' || at(i + 1) == '#') {
            // この 2 表の実装は raw 文字列を使わない。読み違えないよう失敗にする。
            return Err("raw 文字列は扱わない".into());
        } else if c[i] == '\''
            && (at(i + 1) == '"' && at(i + 2) == '\'' || at(i + 1) == '\\' && at(i + 2) == '"')
        {
            // 文字列の開始と読み違えないよう失敗にする。
            return Err("文字リテラルの引用符は扱わない".into());
        } else if c[i] == '"' {
            i += 1;
            let mut text = String::new();
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    let (ch, len) = escape(&c[i + 1..]).ok_or("扱わないエスケープ")?;
                    text.extend(ch);
                    i += 1 + len;
                } else {
                    text.push(c[i]);
                    i += 1;
                }
            }
            if i >= c.len() {
                return Err("文字列が閉じない".into());
            }
            literals.push(normalize(&text));
            code.push('"');
            code.push_str(&text);
            code.push('"');
            i += 1;
        } else {
            code.push(c[i]);
            i += 1;
        }
    }
    Ok((normalize(&code), literals))
}

/// 空白を 1 つに揃えて小文字にする。
fn normalize(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// 末尾の `#[cfg(test)] mod tests` より前。試験の module の後ろに項目があれば `Err`。
fn production(src: &str) -> Result<&str, String> {
    let Some(at) = src.find("#[cfg(test)]\nmod tests {") else {
        return if src.contains("#[cfg(test)]") {
            Err("試験の module の形が違う".into())
        } else {
            Ok(src)
        };
    };
    let tail = &src[at..];
    let end = tail.find("\n}").ok_or("試験の module が閉じない")? + 2;
    if !tail[end..].trim().is_empty() {
        return Err("試験の module の後ろに項目がある".into());
    }
    Ok(&src[..at])
}

/// T2: 表の名前の出現を分類し、形ごとの件数を確かめる。
fn occurrences(code: &str, table: &str, constraint: &str, bad: &mut Vec<String>) {
    // 作成・挿入・読み取り・制約の名前。
    let mut seen = [0; 4];
    for (i, _) in code.match_indices(table) {
        let (before, rest) = (&code[..i], &code[i..]);
        let after = &rest[table.len()..];
        let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
        let name_len = rest.find(|ch| !word(ch)).unwrap_or(rest.len());
        if &rest[..name_len] == constraint {
            seen[3] += 1;
        } else if before.ends_with("create table if not exists ") && after.starts_with(" (") {
            seen[0] += 1;
        } else if before.ends_with("insert into ") && after.starts_with(" (") {
            seen[1] += 1;
        } else if before.ends_with("from ")
            && !before.ends_with("delete from ")
            && after.starts_with(" where ")
        {
            seen[2] += 1;
        } else {
            bad.push(format!("T2 {table}"));
        }
    }
    if seen != [1, 1, 1, 2] {
        bad.push(format!("T2 {table} count"));
    }
}

/// 違反の列。`files` は `(crates/ からの相対パス, ソース)`。対象の欠け・読めない形は `Err`（fail-closed）。
fn check(files: &[(String, String)]) -> Result<Vec<String>, String> {
    let mut bad = Vec::new();
    for (path, src) in files {
        let (raw, unescaped) = (src.to_lowercase(), decoded(src).to_lowercase());
        let named = |(t, _, _): &(&str, &str, &str)| raw.contains(t) || unescaped.contains(t);
        if path != PG && TABLES.iter().any(named) {
            bad.push(format!("T1 {path}"));
        }
    }
    let (_, src) = files
        .iter()
        .find(|(p, _)| p == PG)
        .ok_or("保存の実装のファイルが無い")?;
    let (code, literals) = split(production(src)?)?;
    for (table, _, constraint) in TABLES {
        occurrences(&code, table, constraint, &mut bad);
    }
    let selects: Vec<&str> = literals
        .iter()
        .map(String::as_str)
        .filter(|l| {
            l.split(|c: char| !c.is_ascii_alphabetic())
                .any(|w| w == "select")
        })
        .collect();
    if selects != READS {
        bad.push("T3 select".into());
    }
    for word in ["fetch_all", "fetch_many", ".fetch(", "query_as"] {
        if code.contains(word) {
            bad.push(format!("T3 {word}"));
        }
    }
    let inserts: Vec<&String> = literals
        .iter()
        .filter(|l| l.starts_with("insert "))
        .collect();
    let shaped = inserts.len() == TABLES.len()
        && inserts
            .iter()
            .zip(TABLES)
            .all(|(sql, (table, column, key))| {
                sql.starts_with(&format!("insert into {table} ("))
                    && sql.ends_with(&format!(
                        "on conflict on constraint {key} do nothing returning {column}"
                    ))
                    && !sql.contains(';')
            });
    if !shaped {
        bad.push("T4 insert".into());
    }
    if code.contains("do update") {
        bad.push("T4 do update".into());
    }
    bad.sort_unstable();
    bad.dedup();
    Ok(bad)
}

fn collect(dir: &Path, rel: &str, out: &mut Vec<(String, String)>) {
    for e in fs::read_dir(dir).unwrap_or_else(|_| panic!("{rel} を読めない")) {
        let e = e.expect("エントリ");
        let name = format!("{rel}/{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            collect(&e.path(), &name, out);
        } else if name.ends_with(".rs") {
            let src = fs::read_to_string(e.path()).unwrap_or_else(|_| panic!("{name} を読めない"));
            out.push((name, src));
        }
    }
}

/// `crates/*/src` の全 `*.rs`。crate の一覧は固定しない。
fn real() -> Vec<(String, String)> {
    let crates: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut out = Vec::new();
    for e in fs::read_dir(crates).expect("crates") {
        let e = e.expect("エントリ");
        let src = e.path().join("src");
        if src.is_dir() {
            let rel = format!("{}/src", e.file_name().to_string_lossy());
            collect(&src, &rel, &mut out);
        }
    }
    out.sort();
    out
}

/// 実物の保存の実装を書き換えて判定する。`from` が無ければ失敗（空振りを防ぐ）。
fn replaced(from: &str, to: &str) -> Vec<String> {
    let mut files = real();
    let (_, src) = files.iter_mut().find(|(p, _)| p == PG).expect("実装");
    assert!(src.contains(from), "{from}");
    *src = src.replacen(from, to, 1);
    check(&files).expect("読める形")
}

/// 実物の保存の実装の、試験の module の前に文を足して判定する。
fn added(sql: &str) -> Vec<String> {
    let marker = "#[cfg(test)]\nmod tests {";
    replaced(marker, &format!("const X: &str = {sql};\n{marker}"))
}

#[test]
fn table_statements_are_insert_and_keyed_read_only() {
    assert_eq!(check(&real()).expect("読める形"), Vec::<String>::new());
}

#[test]
fn scan_flags_synthetic_statements() {
    let mut files = real();
    files.push(("client/src/extra.rs".into(), "// PAIRWISE_SUBS\n".into()));
    assert_eq!(check(&files), Ok(vec!["T1 client/src/extra.rs".to_owned()]));

    // 行の継続で分けた形と小文字を含む。
    for sql in [
        "\"UPDATE \\\n    pairwise_subs SET sub = $1\"",
        "\"delete from pairwise_subs where principal_id = $1\"",
        "\"TRUNCATE pairwise_subs\"",
        "\"DROP TABLE pairwise_subs\"",
        "\"UPDATE public.pairwise_subs SET sub = $1\"",
        "\"CREATE VIEW v AS TABLE pairwise_subs\"",
    ] {
        let got = added(sql);
        assert!(
            got.contains(&"T2 pairwise_subs".to_owned()),
            "{sql} {got:?}"
        );
    }
    // 行末が `\` のコメントは、次の行を取り込まない。
    let marker = "#[cfg(test)]\nmod tests {";
    let hidden = "// note \\\nconst X: &str = \"DELETE FROM pairwise_subs\";";
    let got = replaced(marker, &format!("{hidden}\n{marker}"));
    assert_eq!(got, ["T2 pairwise_subs"]);
    let key = "principal_id = $1 AND sector_kind = $2 AND sector = $3";
    for (from, to) in [
        (key, "principal_id = $1 AND sector_kind = $2"),
        (key, "principal_id = $1 OR sector_kind = $2 AND sector = $3"),
        ("SELECT sub FROM", "SELECT principal_id FROM"),
        ("SELECT sub FROM", "SELECT * FROM"),
    ] {
        assert_eq!(replaced(from, to), ["T3 select"], "{to}");
    }
    let join = added("\"SELECT sub FROM pairwise_subs JOIN pairwise_sids ON true\"");
    for rule in ["T2 pairwise_subs", "T2 pairwise_sids", "T3 select"] {
        assert!(join.contains(&rule.to_owned()), "{rule} {join:?}");
    }
    assert_eq!(
        replaced(".fetch_optional(pool)", ".fetch_all(pool)"),
        ["T3 fetch_all"]
    );
    assert_eq!(
        replaced(
            "DO NOTHING RETURNING sid",
            "DO UPDATE SET sid = $4 RETURNING sid"
        ),
        ["T4 do update", "T4 insert"]
    );
}

#[test]
fn scan_decodes_escapes() {
    for sql in [
        r#""DELETE FROM \x70airwise_subs""#,
        r#""DELETE FROM \u{7_0}airwise_subs""#,
        "\"DELETE FROM pairwise_\\\n    subs\"",
    ] {
        let got = added(sql);
        assert!(
            got.contains(&"T2 pairwise_subs".to_owned()),
            "{sql} {got:?}"
        );
        let mut files = real();
        files.push(("client/src/extra.rs".into(), sql.into()));
        assert_eq!(
            check(&files),
            Ok(vec!["T1 client/src/extra.rs".to_owned()]),
            "{sql}"
        );
    }
    let good = real().into_iter().find(|(p, _)| p == PG).expect("実装").1;
    for escaped in [r#""\q""#, r#""\x7""#, r#""\u{d800}""#] {
        let src = format!("const E: &str = {escaped};\n{good}");
        assert_eq!(
            check(&[(PG.to_owned(), src)]),
            Err("扱わないエスケープ".into()),
            "{escaped}"
        );
    }
}

#[test]
fn scan_ignores_comments_and_test_module() {
    let comment = "// UPDATE pairwise_subs\n/* /* \" */ DELETE FROM pairwise_sids */\n#[cfg(test)]\nmod tests {";
    assert_eq!(
        replaced("#[cfg(test)]\nmod tests {", comment),
        Vec::<String>::new()
    );
    assert_eq!(
        replaced(
            "mod tests {",
            "mod tests {\n    const U: &str = \"UPDATE pairwise_subs SET sub = $1\";"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn scan_fails_closed() {
    assert!(check(&[]).is_err());
    let good = real().into_iter().find(|(p, _)| p == PG).expect("実装").1;
    for broken in [
        format!("{good}const Z: &str = \"DELETE FROM pairwise_subs\";\n"),
        good.replace("mod tests {", "mod other {"),
        format!("const S: &str = \"open;\n{}", good.replace('"', "'")),
    ] {
        assert!(check(&[(PG.to_owned(), broken)]).is_err());
    }
    // `"` を含む文字リテラルは区切りを読み違えるので扱わない（偶数個なら文字列は閉じる）。
    for literal in [r#"'"'"#, r#"'\"'"#] {
        let src = format!("const C: [char; 2] = [{literal}, {literal}];\n{good}");
        assert_eq!(
            check(&[(PG.to_owned(), src)]),
            Err("文字リテラルの引用符は扱わない".into()),
            "{literal}"
        );
    }
}
