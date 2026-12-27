//! 契約側（`src/db_contract*`）に DB 固有の語と分類の処理が無いことの走査（AUDB-5・AUDB-30・DPOL-37）。
//!
//! C1: DB 固有の語。C2: 契約側での `StoreError`・`Rejection` の値の構築・参照（分類は実装側の中だけ）。
//! 契約側に C2 が要る段が出たら、走査を緩めず人に伺う。
//! 頭は行頭のほか `}`・`;`・`{`・`]`・`*/`・`unsafe`／`default` の後の `impl` から取り、行末の `//` を落として終わりを探す。
//! const 引数・`[T; N]` の中の `{`・`;` では閉じない。ブロックコメント・文字列中の `//`・マクロが作る `impl` は見えない。
//! C2 は、値の構築の補助（`unsupported`。未対応の既定の実装が使う）の呼び出しと、定義の外での型への `impl` も数える。
//! 許すのは `UNSUPPORTED_ALLOWED` の (ファイル名, 行, 件数) だけで、他の形・他のファイル・件数の超過は当たりになる。
//! 発見的な走査で、マクロ生成・`use StoreError::*`・行をまたぐ語は見えない。TASK-83 の代わりにならない。
//! 除くのは `//` の行と `#[cfg(test)]` の項目だけ。出力は規則 ID・相対パス:行・語だけで、行の中身は出さない。

use std::fs;
use std::path::{Path, PathBuf};

const C1_EXACT: &[&str] = &[
    "FOR UPDATE",
    "SKIP LOCKED",
    "ON CONFLICT",
    "RETURNING",
    "pg_",
    "sqlx",
    "postgres",
];
const C1_FOLDED: &[&str] = &["sqlstate", "deadlock", "serializ"];
const C2: &[&str] = &[
    "StoreError::Retryable",
    "StoreError::Rejected",
    "StoreError::Unknown",
    "Rejection::",
];

/// 既定の実装が未対応を返すための補助（`StoreError::unsupported`）の許す形。(`db_contract/` からの相対パス, 行の全体〔前後の空白を除く〕, 最大の件数)。
/// 定義は `pub(super)`（契約側の module の中に限る）で、呼び出しは `EnrollmentStore` の既定の実装の 3 件と `SessionStore` の既定の実装の 3 件（`insert_session`〔TASK-213 3/8〕・`rotate_session_with_notice`〔TASK-218 1/6〕・`renew_session_value`〔TASK-219 1/8〕）と、`RevocationStore` の既定の実装の 1 件（`revoke_own_session_with_notice`〔TASK-231 5/8〕）と、`InvitationStore` の既定の実装の 1 件（`issue_invitation`〔TASK-245 1/8〕）と、`LedgerApplicationStore` の既定の実装の 1 件（`apply_ledger_mark`〔TASK-618 2/8。人の確認待ち〕）だけ。
/// 可視性を `pub(crate)` 以上に戻した定義の行・別のファイル（サブディレクトリの同名のファイルを含む）・別の形・件数の超過は C2 の当たりになる。
const UNSUPPORTED_ALLOWED: &[(&str, &str, usize)] = &[
    (
        "store_error.rs",
        "pub(super) const fn unsupported() -> Self {",
        1,
    ),
    ("enrollment.rs", "Err(StoreError::unsupported())", 3),
    ("session.rs", "Err(StoreError::unsupported())", 3),
    ("revocation.rs", "Err(StoreError::unsupported())", 1),
    ("invitation.rs", "Err(StoreError::unsupported())", 1),
    ("tombstone_ledger.rs", "Err(StoreError::unsupported())", 1),
];
/// `StoreError`・`Rejection` の定義のファイル（`db_contract/` からの相対パス）。ここでだけ型への `impl` を持てる。
const ERROR_TYPES_FILE: &str = "store_error.rs";

/// 引用符で囲んだ 5 文字の `[0-9A-Z]` で数字を含むもの（SQLSTATE の形）。
fn has_quoted_code(line: &str) -> bool {
    let b = line.as_bytes();
    (0..b.len().saturating_sub(6)).any(|i| {
        b[i] == b'"'
            && b[i + 6] == b'"'
            && b[i + 1..i + 6]
                .iter()
                .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
            && b[i + 1..i + 6].iter().any(|c| c.is_ascii_digit())
    })
}

/// 行の C1 の当たり（語だけを返す）。
pub fn count_c1(line: &str) -> Vec<&'static str> {
    let lower = line.to_ascii_lowercase();
    let mut hits: Vec<&'static str> = C1_EXACT
        .iter()
        .copied()
        .filter(|w| line.contains(w))
        .collect();
    hits.extend(C1_FOLDED.iter().copied().filter(|w| lower.contains(w)));
    if has_quoted_code(line) {
        hits.push("quoted-5-char-code");
    }
    hits
}

fn count_c2(line: &str) -> Vec<&'static str> {
    C2.iter().copied().filter(|w| line.contains(w)).collect()
}

/// 識別子の境界で語 `word` が現れるか。
fn has_word(line: &str, word: &str) -> bool {
    let is_id = |c: char| c.is_alphanumeric() || c == '_';
    line.match_indices(word).any(|(i, _)| {
        !line[..i].chars().next_back().is_some_and(is_id)
            && !line[i + word.len()..].chars().next().is_some_and(is_id)
    })
}

/// 行末の `//` 以降を落としたコード部分。文字列中の `//`・ブロックコメントは見ない（発見的な走査の限界）。
fn strip_line_comment(line: &str) -> &str {
    line.find("//").map_or(line, |i| &line[..i])
}

/// コード部分の中で、項目の位置にある語 `impl` のバイト位置（AUDB-5・AUDB-30）。
/// 前が行頭・`]`（属性）・`}`・`;`・`{`・`*/` のとき項目とみなし、前の `unsafe`・`default` は読み飛ばす。
/// `-> impl Trait`・`x: impl Trait` のような型の位置の `impl` は拾わない。
fn impl_starts(code: &str) -> Vec<usize> {
    let is_id = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = Vec::new();
    for (p, _) in code.match_indices("impl") {
        if code[..p].chars().next_back().is_some_and(is_id)
            || code[p + 4..].chars().next().is_some_and(is_id)
        {
            continue;
        }
        let mut before = code[..p].trim_end();
        loop {
            let stripped = ["unsafe", "default"].iter().find_map(|w| {
                before
                    .strip_suffix(w)
                    .filter(|r| !r.chars().next_back().is_some_and(is_id))
            });
            match stripped {
                Some(r) => before = r.trim_end(),
                None => break,
            }
        }
        let ok =
            before.is_empty() || before.ends_with([']', '}', ';', '{']) || before.ends_with("*/");
        if ok {
            out.push(p);
        }
    }
    out
}

/// 頭の終わり（`<`・`(`・`[` の外の最初の `{`・`;` の位置）。
/// 深さが 1 以上の `{`（const 引数）は対応する `}` まで飛ばし、対応が無ければ未終了（`None`）。
fn header_end(code: &str) -> Option<usize> {
    let cs: Vec<(usize, char)> = code.char_indices().collect();
    let mut depth = 0i32;
    let mut k = 0;
    while k < cs.len() {
        let (i, c) = cs[k];
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' if k > 0 && cs[k - 1].1 == '-' => {}
            '>' | ')' | ']' => depth = (depth - 1).max(0),
            '{' | ';' if depth == 0 => return Some(i),
            '{' => {
                let mut nest = 0;
                loop {
                    match cs.get(k).map(|x| x.1) {
                        Some('{') => nest += 1,
                        Some('}') => nest -= 1,
                        Some(_) => {}
                        None => return None,
                    }
                    if nest == 0 {
                        break;
                    }
                    k += 1;
                }
            }
            _ => {}
        }
        k += 1;
    }
    None
}

/// 頭（終わりの前まで。複数行はつないだもの）が `StoreError`・`Rejection` の語を含むか。
/// `::` の後ろも語として数え、型の引数・境界に出る形（`impl From<Rejection> for X`）も数える（広めに当てる側）。
fn impl_header_names_error_type(header: &str) -> bool {
    has_word(header, "StoreError") || has_word(header, "Rejection")
}

/// 閉じていない `impl` の頭。`code` は終わりの判定用（行末コメントを除く）、`names` は語を数える本文。
struct OpenHeader {
    start: usize,
    code: String,
    names: String,
}

/// 1 行ぶんの頭の処理。開いている頭を進め、行内の新しい頭を開き、当たった頭の開始行を返す。
fn step_impl_headers(open: &mut Vec<OpenHeader>, n: usize, line: &str) -> Vec<usize> {
    let code = strip_line_comment(line);
    let mut hits = Vec::new();
    let mut still = Vec::new();
    for mut h in open.drain(..) {
        let base = h.code.len() + 1;
        h.code.push(' ');
        h.code.push_str(code);
        match header_end(&h.code) {
            Some(e) => {
                let names = format!("{} {}", h.names, &h.code[base.min(e)..e]);
                if impl_header_names_error_type(&names) {
                    hits.push(h.start);
                }
            }
            None => {
                h.names.push(' ');
                h.names.push_str(line);
                still.push(h);
            }
        }
    }
    for p in impl_starts(code) {
        let sub = &code[p..];
        match header_end(sub) {
            Some(e) => {
                if impl_header_names_error_type(&sub[..e]) {
                    hits.push(n);
                }
            }
            None => still.push(OpenHeader {
                start: n,
                code: sub.to_string(),
                names: line[p..].to_string(),
            }),
        }
    }
    *open = still;
    hits
}

/// 字句の状態（行をまたぐ文字列・ブロックコメント用）。
#[derive(Clone, Copy, Default)]
enum Lex {
    #[default]
    Code,
    Str,
    Raw(usize),
    Block(usize),
}

/// `#[cfg(test)]` の項目の終わりを探す。`{` が開いて閉じる、または `{` の前の `;` で終わる。
/// 文字列・文字リテラル・コメント内の括弧は数えない（DPOL-37）。戻り値は項目が終わったか。
/// 状態は (opened, depth, lex) に持つ。
fn item_ended(text: &str, opened: &mut bool, depth: &mut i64, lex: &mut Lex) -> bool {
    let c: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < c.len() {
        match *lex {
            Lex::Str => {
                if c[i] == '\\' {
                    i += 1;
                } else if c[i] == '"' {
                    *lex = Lex::Code;
                }
            }
            Lex::Raw(n) => {
                if c[i] == '"' && c[i + 1..].iter().take(n).filter(|&&h| h == '#').count() == n {
                    *lex = Lex::Code;
                    i += n;
                }
            }
            Lex::Block(d) => {
                if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    *lex = if d <= 1 { Lex::Code } else { Lex::Block(d - 1) };
                    i += 1;
                } else if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    *lex = Lex::Block(d + 1);
                    i += 1;
                }
            }
            Lex::Code => match c[i] {
                '/' if c.get(i + 1) == Some(&'/') => return false,
                '/' if c.get(i + 1) == Some(&'*') => {
                    *lex = Lex::Block(1);
                    i += 1;
                }
                '"' => *lex = Lex::Str,
                'r' if c[i + 1..].iter().find(|&&h| h != '#') == Some(&'"')
                    && (i == 0 || !(c[i - 1].is_alphanumeric() || c[i - 1] == '_')) =>
                {
                    let n = c[i + 1..].iter().take_while(|&&h| h == '#').count();
                    *lex = Lex::Raw(n);
                    i += n + 1;
                }
                '\'' => {
                    // 文字リテラル（`'{'`・`'\\''` 等）は飛ばす。ライフタイムは閉じ引用符が無い。
                    if c.get(i + 1) == Some(&'\\') {
                        // エスケープの次の文字（`c[i + 2]`）は飛ばし、`c[i + 3..]` から閉じ引用符を探す。
                        // `i` は閉じ引用符の位置に置き、ループ末尾の `i += 1` で直後の文字から読む。
                        if let Some(k) = c
                            .get(i + 3..)
                            .and_then(|r| r.iter().position(|&h| h == '\''))
                        {
                            i += k + 3;
                        }
                    } else if c.get(i + 2) == Some(&'\'') {
                        i += 2;
                    }
                }
                '{' => {
                    *depth += 1;
                    *opened = true;
                }
                '}' => {
                    *depth -= 1;
                    if *opened && *depth <= 0 {
                        return true;
                    }
                }
                ';' if !*opened => return true,
                _ => {}
            },
        }
        i += 1;
    }
    false
}

/// コメント行と `#[cfg(test)]` の項目（`;` で終わる形・括弧の深さが 0 に戻るまでの形）を除いた (行番号, 行)。
fn live_lines(src: &str) -> Vec<(usize, &str)> {
    const ATTR: &str = "#[cfg(test)]";
    let mut out = Vec::new();
    let mut skipping = false;
    let mut opened = false;
    let mut depth: i64 = 0;
    let mut lex = Lex::Code;
    for (i, line) in src.lines().enumerate() {
        let t = line.trim_start();
        if skipping {
            if item_ended(line, &mut opened, &mut depth, &mut lex) {
                skipping = false;
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix(ATTR) {
            // 属性と同じ行に項目が続く形も、その行の残りで終わりを判定する
            opened = false;
            depth = 0;
            lex = Lex::Code;
            skipping = !item_ended(rest, &mut opened, &mut depth, &mut lex);
            continue;
        }
        if t.starts_with("//") {
            continue;
        }
        out.push((i + 1, line));
    }
    out
}

/// (規則 ID, 行番号, 語)。`file` は `db_contract/` からの相対パスで、`unsupported` の許す形と型への `impl` の判定に使う。
fn scan_file(file: &str, src: &str) -> Vec<(&'static str, usize, &'static str)> {
    let mut v = Vec::new();
    let mut used = vec![0usize; UNSUPPORTED_ALLOWED.len()];
    let mut open_impl: Vec<OpenHeader> = Vec::new();
    for (n, line) in live_lines(src) {
        v.extend(count_c1(line).into_iter().map(|w| ("C1", n, w)));
        v.extend(count_c2(line).into_iter().map(|w| ("C2", n, w)));
        if has_word(line, "unsupported") {
            let t = line.trim();
            let slot = UNSUPPORTED_ALLOWED
                .iter()
                .position(|(f, l, _)| *f == file && *l == t);
            match slot {
                Some(k) if used[k] < UNSUPPORTED_ALLOWED[k].2 => used[k] += 1,
                _ => v.push(("C2", n, "unsupported")),
            }
        }
        for start in step_impl_headers(&mut open_impl, n, line) {
            if file != ERROR_TYPES_FILE {
                v.push(("C2", start, "impl-error-type-outside-definition"));
            }
        }
    }
    // 閉じないまま終わった頭も判定する
    for h in open_impl {
        if file != ERROR_TYPES_FILE && impl_header_names_error_type(&h.names) {
            v.push(("C2", h.start, "impl-error-type-outside-definition"));
        }
    }
    v
}

/// ファイル名を問わない走査（C1・値の構築の語の試験用。`unsupported` の許す形が無いファイルとして数える）。
fn scan(src: &str) -> Vec<(&'static str, usize, &'static str)> {
    scan_file("other.rs", src)
}

/// `.rs` を再帰的に集める（サブディレクトリのモジュールも走査に入れる。読めない場合は失敗させる）。
fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read contract dir")
        .map(|e| e.expect("read dir entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `src/db_contract/` からの相対パス（`/` 区切り）。`src/db_contract.rs` は `db_contract.rs`。
fn contract_rel(f: &Path) -> String {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let r = f
        .strip_prefix(src.join("db_contract"))
        .or_else(|_| f.strip_prefix(&src))
        .unwrap_or(f);
    r.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn contract_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![root.join("db_contract.rs")];
    let dir = root.join("db_contract");
    if dir.is_dir() {
        collect_rs(&dir, &mut files);
    }
    files.retain(|p| p.is_file());
    files
}

#[test]
fn contract_side_has_no_db_words_and_no_classification() {
    let files = contract_files();
    assert!(
        files.len() >= 2,
        "no contract files found; scan is not meaningful"
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut report = Vec::new();
    for f in &files {
        let src = fs::read_to_string(f).expect("read contract source");
        let rel = f.strip_prefix(root).unwrap_or(f).display().to_string();
        let name = contract_rel(f);
        for (rule, n, w) in scan_file(&name, &src) {
            report.push(format!("{rule} {rel}:{n} {w}"));
        }
    }
    assert!(
        report.is_empty(),
        "contract side hits:\n{}",
        report.join("\n")
    );
}

#[test]
fn scan_positive_controls() {
    for src in [
        "let s = \"FOR UPDATE\";\n",
        "let s = \"sqlx\";\n",
        "let s = \"SQLSTATE\";\n",
        "let s = \"Deadlock\";\n",
        "let a = \"23505\";\n",
        "fn f() -> StoreError { StoreError::Unknown }\n",
        "let r = Rejection::Expired;\n",
    ] {
        assert!(!scan(src).is_empty(), "{src}");
    }
    // 数字を含まない 5 文字は SQLSTATE の形ではない
    assert!(scan("let a = \"ABCDE\";\n").is_empty());
}

#[test]
fn scan_exclusions_end_correctly() {
    // コメントは除く
    assert!(scan("// FOR UPDATE\n/// sqlstate\n").is_empty());
    // cfg(test) の項目は除くが、閉じた後の行は数える
    let src = "#[cfg(test)]\nmod tests {\n    fn f() { let _ = StoreError::Unknown; }\n}\nlet a = \"23505\";\n";
    let hits = scan(src);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].1, 5);
}

#[test]
fn scan_exclusions_handle_semicolon_and_single_line_items() {
    // 波括弧を持たない項目で解除され、後続の行を数える
    for head in [
        "#[cfg(test)]\nmod t;\n",
        "#[cfg(test)] mod t;\n",
        "#[cfg(test)]\nuse x::y;\n",
        "#[cfg(test)]\nfn f();\n",
        "#[cfg(test)] mod t {}\n",
        "#[cfg(test)] mod t { fn f() {} }\n",
    ] {
        let src = format!("{head}let a = \"23505\";\n");
        assert_eq!(scan(&src).len(), 1, "{head}");
    }
}

#[test]
fn scan_exclusions_ignore_braces_in_strings_and_comments() {
    // 文字列・コメント・文字リテラル・raw 文字列の括弧は項目の終端判定に数えない
    for head in [
        "#[cfg(test)]\nmod t {\n    const S: &str = \"{\";\n}\n",
        "#[cfg(test)]\nmod t {\n    // {\n}\n",
        "#[cfg(test)]\nmod t {\n    /* { */\n}\n",
        "#[cfg(test)]\nmod t {\n    const C: char = '{';\n}\n",
        "#[cfg(test)]\nmod t {\n    const S: &str = r#\"{\"#;\n}\n",
        "#[cfg(test)]\nmod t {\n    const S: &str = \"a\n{\";\n}\n",
        "#[cfg(test)]\nmod t {\n    /* {\n { */\n}\n",
        // エスケープ付き文字リテラルの閉じ引用符の直後の `}` を読み飛ばさない
        "#[cfg(test)]\nmod t { fn f() { let _ = '\\n'} }\n",
        "#[cfg(test)]\nmod t { fn f() { let _ = '\\''} }\n",
    ] {
        let src = format!("{head}let a = \"23505\";\n");
        assert_eq!(scan(&src).len(), 1, "{head}");
    }
    // 項目内の `{` を含む文字列は閉じ括弧を隠さず、項目内の語は数えない
    let src = "#[cfg(test)]\nmod t { const S: &str = \"}\"; fn f() { let _ = StoreError::Unknown; } }\nlet a = \"23505\";\n";
    assert_eq!(scan(src).len(), 1);
}

fn c2_words(file: &str, src: &str) -> Vec<&'static str> {
    scan_file(file, src)
        .into_iter()
        .filter(|(r, _, _)| *r == "C2")
        .map(|(_, _, w)| w)
        .collect()
}

#[test]
fn unsupported_allowed_forms_pass_and_other_forms_are_caught() {
    let def = "impl StoreError {\n    pub(super) const fn unsupported() -> Self {\n        Self::Unknown\n    }\n}\n";
    // 許す形: 定義 1 件・既定の実装の 3 件
    assert!(c2_words("store_error.rs", def).is_empty());
    let three = "Err(StoreError::unsupported())\n".repeat(3);
    assert!(c2_words("enrollment.rs", &three).is_empty());
    // 件数の超過（4 件目）
    let four = "Err(StoreError::unsupported())\n".repeat(4);
    assert_eq!(c2_words("enrollment.rs", &four), ["unsupported"]);
    // session.rs は 3 件まで（4 件目は超過）
    assert!(c2_words("session.rs", &three).is_empty());
    assert_eq!(c2_words("session.rs", &four), ["unsupported"]);
    // 別のファイル（契約側の他の module。可視性は module の中に限るだけで、ファイルは走査が縛る）
    assert_eq!(
        c2_words("token.rs", "Err(StoreError::unsupported())\n"),
        ["unsupported"]
    );
    // 別の形（束縛・関数の参照・別名・空白・行末のコメント）
    for src in [
        "let e = StoreError::unsupported();\n",
        "x.map_err(StoreError::unsupported)\n",
        "Err(E::unsupported())\n",
        "Err(StoreError::unsupported ())\n",
        "Err(StoreError::unsupported()) // x\n",
        "Err(StoreError::unsupported()).into()\n",
    ] {
        assert_eq!(c2_words("enrollment.rs", src), ["unsupported"], "{src}");
    }
    // 定義の可視性を戻した形
    for vis in ["pub(crate)", "pub", ""] {
        let src = format!("    {vis} const fn unsupported() -> Self {{\n");
        assert_eq!(c2_words("store_error.rs", &src), ["unsupported"], "{vis}");
    }
    // サブディレクトリの同名のファイルは許可表に当たらない（`db_contract/` からの相対パスで照合する）
    assert_eq!(c2_words("sub/enrollment.rs", &three), ["unsupported"; 3]);
    assert_eq!(
        c2_words(
            "sub/store_error.rs",
            "pub(super) const fn unsupported() -> Self {\n"
        ),
        ["unsupported"]
    );
    // 語の境界: 別の識別子は数えない
    assert!(c2_words("other.rs", "let unsupported_alphabet = 1;\n").is_empty());
    // cfg(test) の項目・コメントは除く
    assert!(
        c2_words(
            "other.rs",
            "#[cfg(test)]\nmod t { fn f() { let _ = StoreError::unsupported(); } }\n"
        )
        .is_empty()
    );
    assert!(c2_words("other.rs", "// StoreError::unsupported()\n").is_empty());
}

#[test]
fn error_type_impls_outside_the_definition_file_are_caught() {
    for src in [
        "impl StoreError {\n",
        "impl  StoreError {\n",
        "impl Rejection {\n",
        "impl From<X> for StoreError {\n",
        "impl<T> From<T> for Rejection\n",
    ] {
        assert_eq!(
            c2_words("enrollment.rs", src),
            ["impl-error-type-outside-definition"],
            "{src}"
        );
        assert!(c2_words("store_error.rs", src).is_empty(), "{src}");
    }
    // パスを付けた形・`impl<T>` の後の改行・複数行の頭・`where` 付き
    for src in [
        "impl From<X> for super::StoreError {\n",
        "impl From<X> for crate::db_contract::StoreError {\n",
        "impl crate::db_contract::Rejection {\n",
        "impl<T>\n    From<T>\n    for StoreError\n{\n",
        "impl<T> From<T>\nfor super::Rejection\nwhere\n    T: Send,\n{\n",
        "impl<T: Send>\n\n    Foo for StoreError {}\n",
        "impl Foo for StoreError;\n",
    ] {
        assert_eq!(
            c2_words("enrollment.rs", src),
            ["impl-error-type-outside-definition"],
            "{src}"
        );
        assert!(c2_words("store_error.rs", src).is_empty(), "{src}");
        // サブディレクトリの同名のファイルは定義のファイルではない
        assert_eq!(
            c2_words("sub/store_error.rs", src),
            ["impl-error-type-outside-definition"],
            "{src}"
        );
    }
    // 閉じないまま終わる頭も数える
    assert_eq!(
        c2_words("enrollment.rs", "impl<T>\n    for StoreError\n"),
        ["impl-error-type-outside-definition"]
    );
    // 頭の後の本体（`{` の後）の語は頭ではない
    assert!(
        c2_words(
            "enrollment.rs",
            "impl Foo for Bar {\n    fn f() -> StoreError;\n}\n"
        )
        .is_empty()
    );
    // 型を使うだけの行は当たらない
    assert!(c2_words("enrollment.rs", "impl EnrollmentStore for Unit {\n").is_empty());
    assert!(
        c2_words(
            "enrollment.rs",
            "impl<T> Foo for Unit<T>\nwhere\n    T: Send,\n{\n"
        )
        .is_empty()
    );
    assert!(
        c2_words(
            "enrollment.rs",
            "pub trait X: Send { fn f() -> Result<(), StoreError>; }\n"
        )
        .is_empty()
    );
}

/// 実際のファイルへの変異: 抜け道を作る変更が走査で落ちる（今のファイルは当たり 0 件）。
#[test]
fn real_files_mutations_are_caught() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/db_contract");
    let store_error = fs::read_to_string(root.join("store_error.rs")).expect("read store_error.rs");
    let enrollment = fs::read_to_string(root.join("enrollment.rs")).expect("read enrollment.rs");
    assert!(c2_words("store_error.rs", &store_error).is_empty());
    assert!(c2_words("enrollment.rs", &enrollment).is_empty());

    // 可視性を戻す
    let widened = store_error.replacen(
        "pub(super) const fn unsupported",
        "pub(crate) const fn unsupported",
        1,
    );
    assert_ne!(widened, store_error, "mutation did not apply");
    assert_eq!(c2_words("store_error.rs", &widened), ["unsupported"]);

    // 既定の実装の外（新しい関数の本体）で呼ぶ: 件数の超過になる
    let extra = format!(
        "{enrollment}\nfn bypass() -> Result<(), StoreError> {{\n    Err(StoreError::unsupported())\n}}\n"
    );
    assert_eq!(c2_words("enrollment.rs", &extra), ["unsupported"]);

    // 別のファイルへ同じ行を移す（サブディレクトリの同名のファイルを含む）
    for other in ["token.rs", "sub/enrollment.rs"] {
        assert_eq!(
            c2_words(other, &enrollment).len(),
            3,
            "the three defaults must be caught in {other}"
        );
    }
    // 定義のファイルの内容をサブディレクトリの同名のファイルに置く
    assert!(!c2_words("sub/store_error.rs", &store_error).is_empty());
}

const IMPL_WORD: &str = "impl-error-type-outside-definition";

fn impl_hits(file: &str, src: &str) -> Vec<usize> {
    scan_file(file, src)
        .into_iter()
        .filter(|(_, _, w)| *w == IMPL_WORD)
        .map(|(_, n, _)| n)
        .collect()
}

/// 当たる形: 定義のファイルの外では 1 件、定義のファイルでは 0 件、サブディレクトリの同名では 1 件。
#[test]
fn impl_header_gaps_are_closed() {
    for src in [
        // 1 行に 2 つ目の impl
        "impl Foo for Bar {} impl Baz for StoreError {}\n",
        "impl Foo for Bar { } impl<T> From<T> for Rejection {\n",
        "impl<T>\n    Foo<T> for Bar {} impl X for StoreError {}\n",
        // const 引数・配列長の中の `{`・`;`
        "impl Foo<{ N }> for StoreError {\n",
        "impl Foo<{ 1 + 2 }, { N }> for Rejection {}\n",
        "impl Foo<{\n    N\n}> for StoreError {\n",
        "impl From<[u8; 4]> for StoreError {\n",
        // 途中の行の行末コメント
        "impl<T> // {\n    From<T> for StoreError\n{\n",
        "impl<T> From<T> // ;\nfor Rejection {\n",
        // unsafe・属性と同じ行
        "unsafe impl Send for StoreError {}\n",
        "unsafe impl Sync for Rejection {}\n",
        "#[allow(unused)] impl From<X> for StoreError {\n",
        "#[doc(hidden)] unsafe impl Send for StoreError {}\n",
        "#[allow(x)]\nunsafe impl Send for Rejection {}\n",
        // 以前から当たる形（緩めていない）
        "impl Foo for Bar // StoreError\n{\n",
    ] {
        assert_eq!(impl_hits("enrollment.rs", src).len(), 1, "{src}");
        assert!(impl_hits("store_error.rs", src).is_empty(), "{src}");
        assert_eq!(impl_hits("sub/store_error.rs", src).len(), 1, "{src}");
    }
    // 2 つとも当たる形は 2 件で、同じ開始行
    assert_eq!(
        impl_hits(
            "enrollment.rs",
            "impl A for StoreError {} impl B for Rejection {}\n"
        ),
        [1, 1]
    );
    // 開始行は頭の最初の行
    assert_eq!(
        impl_hits(
            "enrollment.rs",
            "x();\nimpl<T>\n    Foo<{ N }> for StoreError {\n"
        ),
        [2]
    );
}

/// 当たらない形: 実ファイルにある型の位置の `impl`・コメント中・本体の中の語。
#[test]
fn impl_header_gaps_do_not_overreach() {
    for src in [
        "    ) -> impl Future<Output = Result<(), StoreError>> + Send;\n",
        "    ) -> impl Future<Output = Result<(), StoreError>> + Send {\n",
        "    pub fn new(name: impl Into<String>) -> Option<Self> {\n",
        "fn f(x: impl Into<Rejection>) {}\n",
        "impl Foo for Bar { fn f() -> impl Iterator<Item = StoreError> {} }\n",
        "impl Foo for Bar { // StoreError\n",
        "x(); // impl X for StoreError {\n",
        "impl Foo<{ N }> for Bar {}\n",
        "unsafe impl Send for Unit {}\n",
    ] {
        assert!(impl_hits("enrollment.rs", src).is_empty(), "{src}");
    }
}

/// 実際のファイルへの変異: 追加した 3 つの形が走査で落ちる。
#[test]
fn real_files_impl_header_mutations_are_caught() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/db_contract");
    let enrollment = fs::read_to_string(root.join("enrollment.rs")).expect("read enrollment.rs");
    assert!(impl_hits("enrollment.rs", &enrollment).is_empty());
    for tail in [
        "\nunsafe impl Send for StoreError {}\n",
        "\nimpl Foo for Bar {} impl Baz for StoreError {}\n",
        "\nimpl<T> // {\n    From<T> for Rejection\n{\n}\n",
    ] {
        let mutated = format!("{enrollment}{tail}");
        assert_ne!(mutated, enrollment, "mutation did not apply");
        assert_eq!(impl_hits("enrollment.rs", &mutated).len(), 1, "{tail}");
    }
}
