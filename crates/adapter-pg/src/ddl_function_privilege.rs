//! DDL の関数の作成と `PUBLIC` からの `REVOKE` の対応の検査（AUDB-80。TASK-797 2/4）。Docker 不要で、`make test` で流れる。
//!
//! 発見的な走査で、実行時に組み立てる SQL は見えない。`grant` と `public` の両方を含むリテラル（関数本体・`DO` を含む）は
//! 中を読まずに不合格に倒す。正の確かめは
//! PostgreSQL のカタログを読む `tests/function_privilege_pg.rs`。合格は組込み先の合格・AUDB-80 の確定に数えない（ACPT-7）。
//! 読めない形と対応の取れない形は不合格に倒す。

use std::collections::BTreeMap;

use crate::ddl_time_columns::ALL_DDL;

#[derive(Debug, PartialEq, Eq)]
enum Lexeme {
    /// 引用なしは小文字化した語（`.` を含む）。引用付きの名前は引用符ごと持つ。
    Word(String),
    Literal(String),
    Punct(char),
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '.'
}

/// `'…'`・`$tag$…$tag$` は 1 個の `Literal`、コメントは捨てる。閉じていなければ `None`。
fn lex(sql: &str) -> Option<Vec<Lexeme>> {
    let mut out = Vec::new();
    let mut rest = sql;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("--") {
            rest = rest.find('\n').map_or("", |i| &rest[i..]);
        } else if rest.starts_with("/*") {
            let mut depth = 0usize;
            loop {
                if let Some(r) = rest.strip_prefix("/*") {
                    depth += 1;
                    rest = r;
                } else if let Some(r) = rest.strip_prefix("*/") {
                    depth -= 1;
                    rest = r;
                    if depth == 0 {
                        break;
                    }
                } else {
                    let n = rest.chars().next()?.len_utf8();
                    rest = &rest[n..];
                }
            }
        } else if c == '\'' || c == '"' {
            // 引用符の二重書き（`''`・`""`）は区切りでなく 1 つの文字。
            let mut text = String::new();
            let mut body = &rest[1..];
            loop {
                let end = body.find(c)?;
                text.push_str(&body[..end]);
                body = &body[end + 1..];
                let Some(after) = body.strip_prefix(c) else {
                    break;
                };
                text.push(c);
                body = after;
            }
            out.push(if c == '\'' {
                Lexeme::Literal(text)
            } else {
                Lexeme::Word(format!("\"{text}\""))
            });
            rest = body;
        } else if let Some(tag) = dollar_tag(rest) {
            let body = &rest[tag.len()..];
            let end = body.find(tag)?;
            out.push(Lexeme::Literal(body[..end].to_string()));
            rest = &body[end + tag.len()..];
        } else if is_word_char(c) {
            let end = rest.find(|c| !is_word_char(c)).unwrap_or(rest.len());
            out.push(Lexeme::Word(rest[..end].to_ascii_lowercase()));
            rest = &rest[end..];
        } else {
            if !c.is_whitespace() {
                out.push(Lexeme::Punct(c));
            }
            rest = &rest[c.len_utf8()..];
        }
    }
    Some(out)
}

/// 先頭の `$$`・`$tag$`。`$1` は対象外。
fn dollar_tag(s: &str) -> Option<&str> {
    let body = s.strip_prefix('$')?;
    let end = body.find('$')?;
    let tag = &body[..end];
    let valid = !tag.starts_with(|c: char| c.is_ascii_digit())
        && tag.chars().all(|c| c.is_alphanumeric() || c == '_');
    valid.then(|| &s[..end + 2])
}

fn word(t: &[Lexeme], i: usize) -> Option<&str> {
    match t.get(i) {
        Some(Lexeme::Word(w)) => Some(w),
        _ => None,
    }
}

/// `i` の名前と、あれば引数の括弧を読み、名前と次の位置を返す。
fn function_ref(t: &[Lexeme], i: usize) -> Option<(&str, usize)> {
    let name = word(t, i)?;
    let mut next = i + 1;
    if t.get(next) == Some(&Lexeme::Punct('(')) {
        let mut depth = 0usize;
        loop {
            match t.get(next)? {
                Lexeme::Punct('(') => depth += 1,
                Lexeme::Punct(')') => depth -= 1,
                _ => {}
            }
            next += 1;
            if depth == 0 {
                break;
            }
        }
    }
    Some((name, next))
}

/// 関数か集約を作る文の名前の位置。
fn create_function_name_at(t: &[Lexeme]) -> Option<usize> {
    if word(t, 0) != Some("create") {
        return None;
    }
    let i = if (word(t, 1), word(t, 2)) == (Some("or"), Some("replace")) {
        3
    } else {
        1
    };
    matches!(word(t, i), Some("function" | "aggregate")).then_some(i + 1)
}

/// 文字列としての「関数・集約を作る」の出現数（大文字小文字・空白・行の継続の違いは数えに含める）。
fn count_create_function(text: &str) -> usize {
    let joined = text
        .to_ascii_lowercase()
        .replace("\\n", " ")
        .replace("\\t", " ")
        .replace("\\\r\n", " ")
        .replace("\\\n", " ");
    let flat = joined.split_whitespace().collect::<Vec<_>>().join(" ");
    [
        "create function",
        "create or replace function",
        "create aggregate",
        "create or replace aggregate",
    ]
    .iter()
    .map(|form| flat.matches(form).count())
    .sum()
}

/// 突き合わせる出現数。順に、関数を作る・関数への `PUBLIC` の付与・既定の権限の変更。
fn count_exposing(text: &str) -> [usize; 3] {
    let joined = text
        .to_ascii_lowercase()
        .replace("\\n", " ")
        .replace("\\t", " ");
    // 引用符と `\` は区切りにして落とす。`;` は文の終わりとして残す。
    let words: Vec<&str> = joined
        .split_inclusive(';')
        .flat_map(|part| {
            part.split(|c: char| !is_word_char(c))
                .filter(|w| !w.is_empty())
                .chain(part.ends_with(';').then_some(";"))
        })
        .collect();
    let grants = (0..words.len())
        .filter(|&i| words[i] == "grant")
        .filter(|&i| {
            let rest = &words[i + 1..];
            let end = rest.iter().position(|w| *w == ";").unwrap_or(rest.len());
            grants_function_to_public(&rest[..end])
        })
        .count();
    let defaults = words
        .windows(3)
        .filter(|w| *w == ["alter", "default", "privileges"])
        .count();
    [count_create_function(text), grants, defaults]
}

/// `grant` より後の語の並びが、関数を `PUBLIC` に付ける形か。
fn grants_function_to_public(words: &[&str]) -> bool {
    let Some(on) = words.iter().position(|w| *w == "on") else {
        return false;
    };
    let target = &words[on + 1..];
    let target = target.strip_prefix(&["all"]).unwrap_or(target);
    matches!(
        target.first(),
        Some(&("function" | "functions" | "routine" | "routines"))
    ) && target
        .iter()
        .position(|w| *w == "to")
        .is_some_and(|to| target[to..].contains(&"public"))
}

#[derive(Default)]
struct State {
    /// 関数の名前と、`PUBLIC` の実行権限が残るか。
    functions: BTreeMap<String, bool>,
    unreadable: Vec<String>,
}

impl State {
    fn statement(&mut self, t: &[Lexeme]) {
        let has = |w: &str| (0..t.len()).any(|i| word(t, i) == Some(w));
        let verb = word(t, 0);
        // `E'…'` は `\'` で区切りを読み違える。
        if t.windows(2)
            .any(|w| matches!(w, [Lexeme::Word(e), Lexeme::Literal(_)] if e == "e"))
        {
            self.unreadable.push("escape string".to_string());
        }
        // 本体や `DO` の中の付与は文として読めない。
        if t.iter().any(|x| {
            matches!(x, Lexeme::Literal(s) if {
                let s = s.to_ascii_lowercase();
                s.contains("grant") && s.contains("public")
            })
        }) {
            self.unreadable.push("grant in literal".to_string());
        }
        if t.iter()
            .any(|x| matches!(x, Lexeme::Literal(s) if count_create_function(s) > 0))
        {
            self.unreadable
                .push("create function in literal".to_string());
        }
        if let Some(at) = create_function_name_at(t) {
            match function_ref(t, at) {
                Some((name, next)) if next > at + 1 => {
                    // 同じ名前の 2 つ目は多重定義を区別できないので不合格。
                    if self.functions.insert(name.to_string(), true).is_some() {
                        self.unreadable.push(format!("duplicate create: {name}"));
                    }
                }
                _ => self.unreadable.push("create function".to_string()),
            }
            return;
        }
        match verb {
            Some("drop") if matches!(word(t, 1), Some("function" | "aggregate")) => {
                let at = if word(t, 2) == Some("if") { 4 } else { 2 };
                match function_ref(t, at) {
                    // 1 文で複数を落とす形は、残りの名前が「残る」側のままになる。
                    // `IF EXISTS` は引数が違うと何も落とさず、名前だけでは区別できない。
                    Some((name, _)) if at == 4 && self.functions.contains_key(name) => {
                        self.unreadable.push(format!("drop if exists: {name}"));
                    }
                    Some((name, _)) => {
                        self.functions.remove(name);
                    }
                    None => self.unreadable.push("drop function".to_string()),
                }
            }
            Some("alter")
                if matches!(word(t, 1), Some("function" | "aggregate" | "routine"))
                    && (has("rename") || has("schema")) =>
            {
                self.unreadable.push("alter function".to_string());
            }
            Some("revoke") => {
                let mut i = 1;
                match word(t, i) {
                    Some("execute") => i += 1,
                    Some("all") => {
                        i += 1 + usize::from(word(t, i + 1) == Some("privileges"));
                    }
                    _ => return,
                }
                if (word(t, i), word(t, i + 1)) != (Some("on"), Some("function")) {
                    return;
                }
                let Some((name, next)) = function_ref(t, i + 2) else {
                    return;
                };
                if word(t, next) == Some("from")
                    && (next..t.len()).any(|j| word(t, j) == Some("public"))
                    && let Some(exposed) = self.functions.get_mut(name)
                {
                    *exposed = false;
                }
            }
            Some("grant" | "alter") => {
                let to = (0..t.len()).find(|&i| word(t, i) == Some("to"));
                // 引用付きの `"public"` も PostgreSQL では `PUBLIC` になる。
                let to_public = to.is_some_and(|i| {
                    (i..t.len()).any(|j| matches!(word(t, j), Some("public" | "\"public\"")))
                });
                let about_functions = ["function", "functions", "routine", "routines"]
                    .iter()
                    .any(|w| has(w));
                if !(has("grant") && to_public && about_functions) {
                    return;
                }
                let on = (0..t.len()).find(|&i| word(t, i) == Some("on"));
                let single = on
                    .filter(|&i| word(t, i + 1) == Some("function"))
                    .and_then(|i| function_ref(t, i + 2))
                    .filter(|&(_, next)| word(t, next) == Some("to"));
                match single.and_then(|(name, _)| self.functions.get_mut(name)) {
                    Some(exposed) => *exposed = true,
                    None => self.unreadable.push("grant to public".to_string()),
                }
            }
            _ => {}
        }
    }
}

/// `ddls` を順に読み、`PUBLIC` から外していない関数の名前と、読めなかった形を返す。空なら合格。
fn exposed_functions(ddls: &[&str]) -> Vec<String> {
    let mut state = State::default();
    for ddl in ddls {
        match lex(ddl) {
            Some(lexemes) => {
                for statement in lexemes.split(|t| *t == Lexeme::Punct(';')) {
                    state.statement(statement);
                }
            }
            None => state.unreadable.push("unterminated".to_string()),
        }
    }
    let mut found: Vec<String> = state
        .functions
        .into_iter()
        .filter_map(|(name, exposed)| exposed.then_some(name))
        .collect();
    found.extend(state.unreadable);
    found
}

const CREATE: &str = "CREATE FUNCTION f(a integer) RETURNS integer LANGUAGE sql AS $$ SELECT a; $$";
const REVOKE: &str = "REVOKE EXECUTE ON FUNCTION f(integer) FROM PUBLIC";

#[test]
fn ddl_leaves_no_function_executable_by_public() {
    assert!(ALL_DDL.len() >= 30, "ddl collected: {}", ALL_DDL.len());
    assert_eq!(exposed_functions(ALL_DDL), Vec::<String>::new());
}

#[test]
fn revoked_after_create_passes() {
    let grant = "GRANT EXECUTE ON FUNCTION f(integer) TO app_role";
    assert!(exposed_functions(&[CREATE, REVOKE, grant]).is_empty());
    let one = "create  or\nreplace function f() returns trigger language plpgsql \
        as $body$ begin return new; end $body$; revoke all privileges on function f() from public;";
    assert!(exposed_functions(&[one]).is_empty());
    // ドル引用の中の `'` は区切りに数えない。
    let dollar = "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql \
        AS $tag$ BEGIN RAISE NOTICE 'x'; -- don't\n END $tag$; \
        REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC; SELECT 'a''b', $$ ' $$";
    assert!(exposed_functions(&[dollar]).is_empty());
    let after = "SELECT $$ ' $$; GRANT EXECUTE ON FUNCTION f(integer) TO PUBLIC; SELECT $q$ ' $q$";
    assert_eq!(exposed_functions(&[CREATE, REVOKE, after]), ["f"]);
}

const AGGREGATE: &str = "CREATE AGGREGATE f(integer) (SFUNC = int4pl, STYPE = integer)";

// 集約は `CREATE AGGREGATE` で作り、権限は `ON FUNCTION` で外す（P3。`CREATE FUNCTION … WINDOW` は関数の形で拾う）。
#[test]
fn aggregates_are_checked_like_functions() {
    let drop = "DROP AGGREGATE f(integer)";
    let replace = "CREATE OR REPLACE AGGREGATE f(integer) (SFUNC = int4pl, STYPE = integer)";
    for case in [
        &[AGGREGATE][..],
        &[replace],
        &[AGGREGATE, REVOKE, drop, AGGREGATE],
    ] {
        assert_eq!(exposed_functions(case), ["f"], "{case:?}");
    }
    assert!(exposed_functions(&[AGGREGATE, REVOKE]).is_empty());
    assert!(exposed_functions(&[AGGREGATE, REVOKE, drop]).is_empty());
    for case in [
        &[AGGREGATE, REVOKE, "ALTER AGGREGATE f(integer) RENAME TO g"][..],
        &["DO $$ BEGIN EXECUTE 'CREATE AGGREGATE h() ...'; END $$"],
    ] {
        assert!(!exposed_functions(case).is_empty(), "{case:?}");
    }
    assert_eq!(
        count_create_function("CREATE AGGREGATE a; create or replace\\naggregate b"),
        2
    );
}

#[test]
fn omissions_are_detected() {
    let other = "REVOKE EXECUTE ON FUNCTION g(integer) FROM PUBLIC";
    let commented = "-- REVOKE EXECUTE ON FUNCTION f(integer) FROM PUBLIC";
    let option_only = "REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION f(integer) FROM PUBLIC";
    let regrant = "GRANT EXECUTE ON FUNCTION f(integer) TO PUBLIC";
    let quoted = r#"GRANT EXECUTE ON FUNCTION f(integer) TO "public""#;
    let drop = "DROP FUNCTION f(integer)";
    let cases: &[&[&str]] = &[
        &[CREATE],
        &[CREATE, other],
        &[REVOKE, CREATE],
        &[CREATE, commented],
        &[CREATE, option_only],
        &[CREATE, REVOKE, regrant],
        &[CREATE, REVOKE, quoted],
        &[CREATE, REVOKE, drop, CREATE],
    ];
    for (i, case) in cases.iter().enumerate() {
        assert_eq!(exposed_functions(case), ["f"], "case {i}");
    }
}

#[test]
fn unreadable_forms_fail_closed() {
    let cases: &[&[&str]] = &[
        &["CREATE FUNCTION"],
        &["SELECT 'unterminated"],
        &["DO $$ BEGIN EXECUTE 'CREATE FUNCTION h() ...'; END $$"],
        &[
            CREATE,
            REVOKE,
            "CREATE OR REPLACE FUNCTION f() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
            REVOKE,
        ],
        &[CREATE, REVOKE, "ALTER FUNCTION f(integer) RENAME TO g"],
        &[
            CREATE,
            REVOKE,
            "GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO PUBLIC",
        ],
        &[
            CREATE,
            REVOKE,
            "GRANT EXECUTE ON FUNCTION g(), f(integer) TO PUBLIC",
        ],
        &["ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO PUBLIC"],
        // 引数の違う名前の `IF EXISTS` は何も落とさないことがあり、元の関数が残る。
        &[
            CREATE,
            "DROP FUNCTION IF EXISTS f(text)",
            "CREATE FUNCTION f(a text) RETURNS text LANGUAGE sql AS $$ SELECT a; $$",
            "REVOKE EXECUTE ON FUNCTION f(text) FROM PUBLIC",
        ],
        // `E'…'` の `\'` は字句の区切りを誤り、後ろの文がリテラルに呑まれる。
        &[
            CREATE,
            REVOKE,
            r"SELECT E'\''; GRANT EXECUTE ON FUNCTION f(integer) TO PUBLIC; SELECT e'\''",
        ],
        &[
            CREATE,
            REVOKE,
            "DO $$ BEGIN GRANT EXECUTE ON FUNCTION f(integer) TO PUBLIC; END $$",
        ],
        &[
            "CREATE FUNCTION g() RETURNS void LANGUAGE plpgsql AS $$ BEGIN GRANT EXECUTE ON FUNCTION f(integer) TO PUBLIC; END $$",
            "REVOKE EXECUTE ON FUNCTION g() FROM PUBLIC",
        ],
        &[
            "CREATE FUNCTION g() RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'CREATE FUNCTION h() ...'; END $$",
            "REVOKE EXECUTE ON FUNCTION g() FROM PUBLIC",
        ],
        // 二重書きの引用符が `grant` と `public` の間にあっても 1 つのリテラルとして読む。
        &[
            CREATE,
            REVOKE,
            "DO 'BEGIN GRANT EXECUTE ON FUNCTION f(integer) /* it''s */ TO PUBLIC; END'",
        ],
        &[
            CREATE,
            REVOKE,
            "DO 'BEGIN GRANT EXECUTE ON FUNCTION f(integer) /* x */ TO PUBLIC; END'",
        ],
        // `"a""b"` は `"a"` とは別の名前で、落としても `"a"` は残る。
        &[
            r#"CREATE FUNCTION "a"() RETURNS integer LANGUAGE sql AS 'SELECT 1'"#,
            r#"DROP FUNCTION "a""b"()"#,
        ],
    ];
    let passed: Vec<usize> = (0..cases.len())
        .filter(|&i| exposed_functions(cases[i]).is_empty())
        .collect();
    assert_eq!(passed, Vec::<usize>::new(), "cases that passed");
}

#[test]
fn exposing_statements_are_counted_in_source_text() {
    let cases: &[(&str, [usize; 3])] = &[
        (
            r#"const G: &str = "GRANT EXECUTE ON FUNCTION f(integer) TO PUBLIC";"#,
            [0, 1, 0],
        ),
        (
            "const G: &str = \"grant all\\n on all routines in schema x \\\n to app, \\\"public\\\"\";",
            [0, 1, 0],
        ),
        (
            r#"const D: &str = "ALTER DEFAULT  PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC";"#,
            [0, 0, 1],
        ),
        (
            r#"const G: &str = "GRANT EXECUTE ON FUNCTION public.f() TO app"; // public"#,
            [0, 0, 0],
        ),
        (
            r#"const G: &str = "GRANT SELECT ON TABLE t TO PUBLIC";"#,
            [0, 0, 0],
        ),
    ];
    for (i, (text, expected)) in cases.iter().enumerate() {
        assert_eq!(count_exposing(text), *expected, "case {i}");
    }
}

// `ALL_DDL` の外に置いた DDL（名前に `SCHEMA` の無い定数・直書き）を落とす。
#[test]
fn every_function_statement_in_src_is_in_all_ddl() {
    assert_eq!(
        count_create_function("CREATE \\\n  OR REPLACE\\nFUNCTION x"),
        1
    );
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut in_src = [0; 3];
    let mut files = 0;
    for entry in std::fs::read_dir(src).expect("read src") {
        let path = entry.expect("entry").path();
        // このモジュール自身は検査の語を持つので除く。下の階層ができたら読み込みで落ちる。
        if path
            .file_name()
            .is_some_and(|n| n == "ddl_function_privilege.rs")
        {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("read source file");
        for (sum, n) in in_src.iter_mut().zip(count_exposing(&text)) {
            *sum += n;
        }
        files += 1;
    }
    assert!(files >= 20, "source files read: {files}");
    let mut in_ddl = [0; 3];
    for ddl in ALL_DDL {
        for (sum, n) in in_ddl.iter_mut().zip(count_exposing(ddl)) {
            *sum += n;
        }
    }
    assert_eq!(in_src, in_ddl, "function statements outside ALL_DDL");
}
