//! 判定の関数の自由文の引数と、LLM・AI の API の語・自動承認の語の走査（`TASK-456` の 8/8。#556。参照: `HAPR-8`・`HAPR-9`・`HAPR-10`・`D-2026-12-12-13`・`D-2026-12-12-14`）。
//!
//! 読み方: 本番の全 crate（`PROD_SRC`）の本番部を字句に分け、次を数える。固定の表との照合で、表を緩めて通さない。
//! R1 名前の規則（PoC-11 の手順 7 と同じ語）の判定の関数の、自由文らしい名前の文字列の引数。
//! R2 型の規則（`D-2026-12-12-14`）。引数の型を欄・列挙子・別名・境界までたどり、文字列を運ぶ型を数える。
//! R3 LLM・AI の API の語、R4 自動承認の語（PoC-8 の S3 の語に足した語。本番全体）。
//!
//! 限界: マクロが作るコード・`include!`・別名の再輸出・外部 crate の型の中身・trait のメソッド宣言は見えない。
//! 〔仮想〕の静的な走査で、`HAPR-9` を満たした根拠でも確定でもない（`ACPT-7`・`CG-2`）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。
//! 失敗の文言には規則・パス・行・識別子と型の名前だけを出し、リテラルの本文は出さない。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

// 本番メンバー（`scripts/check-crypto-primitives.sh` の PROD_DIRS と同じ）。
const PROD_SRC: [&str; 6] = [
    "src",
    "../secret/src",
    "../db-tests/src",
    "../client/src",
    "../plugin-oidc/src",
    "../backend/src",
];

struct Lit {
    pos: usize,
    /// エスケープを Rust の規則で復号した文字列（raw 文字列はそのまま）。W1 の照合に使う。
    decoded: String,
}

/// 通常文字列のエスケープ（`\xHH`・`\u{..}`・`\n` と行継続）を復号する。
fn unescape(t: &str) -> String {
    let c: Vec<char> = t.chars().collect();
    let mut o = String::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] != '\\' {
            o.push(c[i]);
            i += 1;
            continue;
        }
        i += 1;
        match c.get(i).copied() {
            Some('n') => o.push('\n'),
            Some('r') => o.push('\r'),
            Some('t') => o.push('\t'),
            Some('0') => o.push('\0'),
            Some('x') => {
                let h: String = c.iter().skip(i + 1).take(2).collect();
                if let Some(ch) = u32::from_str_radix(&h, 16).ok().and_then(char::from_u32) {
                    o.push(ch);
                }
                i += 2;
            }
            Some('u') => {
                let rest: String = c[i + 1..].iter().collect();
                if let Some(end) = rest.find('}') {
                    let h: String = rest[..end]
                        .chars()
                        .filter(|x| *x != '_' && *x != '{')
                        .collect();
                    if let Some(ch) = u32::from_str_radix(&h, 16).ok().and_then(char::from_u32) {
                        o.push(ch);
                    }
                    i += rest[..=end].chars().count();
                }
            }
            Some('\n') => {
                while c.get(i + 1).is_some_and(|x| x.is_whitespace()) {
                    i += 1;
                }
            }
            Some(ch) => o.push(ch),
            None => {}
        }
        i += 1;
    }
    o
}

struct Lexed {
    chars: Vec<char>,
    masked: String,
    lits: Vec<Lit>,
}

/// コメントと文字列の中身を空白にした `masked`（添字は元の文字位置と同じ）と、文字列リテラルの一覧を作る。
fn lex(src: &str) -> Result<Lexed, String> {
    let c: Vec<char> = src.chars().collect();
    let mut m = c.clone();
    let mut lits = Vec::new();
    let blank = |m: &mut Vec<char>, a: usize, b: usize| {
        for ch in &mut m[a..b] {
            if *ch != '\n' {
                *ch = ' ';
            }
        }
    };
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        match c[i] {
            '/' if next == Some('/') => {
                let mut j = i;
                while j < c.len() && c[j] != '\n' {
                    j += 1;
                }
                blank(&mut m, i, j);
                i = j;
            }
            '/' if next == Some('*') => {
                let (mut j, mut depth) = (i + 2, 1);
                while depth > 0 {
                    if j + 1 >= c.len() {
                        return Err("ブロックコメントが閉じない".into());
                    }
                    if c[j] == '/' && c[j + 1] == '*' {
                        depth += 1;
                        j += 2;
                    } else if c[j] == '*' && c[j + 1] == '/' {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                blank(&mut m, i, j);
                i = j;
            }
            'r' if matches!(next, Some('"' | '#'))
                && (i == 0
                    || !ident(c[i - 1])
                    || (matches!(c[i - 1], 'b' | 'c') && (i < 2 || !ident(c[i - 2])))) =>
            {
                let mut j = i + 1;
                while c.get(j) == Some(&'#') {
                    j += 1;
                }
                if c.get(j) != Some(&'"') {
                    i += 1;
                    continue;
                }
                let hashes = j - i - 1;
                let body = j + 1;
                let mut k = body;
                loop {
                    if k >= c.len() {
                        return Err("raw 文字列が閉じない".into());
                    }
                    if c[k] == '"' && (1..=hashes).all(|h| c.get(k + h) == Some(&'#')) {
                        break;
                    }
                    k += 1;
                }
                let raw: String = c[body..k].iter().collect();
                lits.push(Lit {
                    pos: j,
                    decoded: raw,
                });
                blank(&mut m, body, k);
                i = k + 1 + hashes;
            }
            '"' => {
                let mut j = i + 1;
                let mut text = String::new();
                loop {
                    match c.get(j) {
                        None => return Err("文字列が閉じない".into()),
                        Some('\\') => {
                            text.push('\\');
                            if let Some(n) = c.get(j + 1) {
                                text.push(*n);
                            }
                            j += 2;
                        }
                        Some('"') => break,
                        Some(ch) => {
                            text.push(*ch);
                            j += 1;
                        }
                    }
                }
                let decoded = unescape(&text);
                lits.push(Lit { pos: i, decoded });
                blank(&mut m, i + 1, j);
                i = j + 1;
            }
            '\'' => {
                if next == Some('\\') {
                    let mut j = i + 3;
                    while j < c.len() && c[j] != '\'' {
                        j += 1;
                    }
                    blank(&mut m, i + 1, j.min(c.len()));
                    i = j + 1;
                } else if c.get(i + 2) == Some(&'\'') && next != Some('\'') {
                    blank(&mut m, i + 1, i + 2);
                    i += 3;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    let masked = m
        .iter()
        .map(|ch| if ch.is_ascii() { *ch } else { '?' })
        .collect();
    Ok(Lexed {
        chars: c,
        masked,
        lits,
    })
}

fn is_id(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// 識別子として丸ごと現れる位置（部分文字列では照合しない）。
fn find_words(m: &str, w: &str) -> Vec<usize> {
    let b = m.as_bytes();
    m.match_indices(w)
        .map(|(i, _)| i)
        .filter(|&i| (i == 0 || !is_id(b[i - 1])) && b.get(i + w.len()).is_none_or(|n| !is_id(*n)))
        .collect()
}

fn match_close(m: &str, open: usize) -> Option<usize> {
    let b = m.as_bytes();
    let (o, cl) = match b[open] {
        b'{' => (b'{', b'}'),
        b'[' => (b'[', b']'),
        b'(' => (b'(', b')'),
        _ => return None,
    };
    let mut depth = 0;
    for (k, ch) in b.iter().enumerate().skip(open) {
        if *ch == o {
            depth += 1;
        } else if *ch == cl {
            depth -= 1;
            if depth == 0 {
                return Some(k);
            }
        }
    }
    None
}

fn skip_ws(m: &str, mut i: usize) -> usize {
    while m.as_bytes().get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

fn read_ident(m: &str, i: usize) -> &str {
    let b = m.as_bytes();
    let mut j = i;
    while j < b.len() && is_id(b[j]) {
        j += 1;
    }
    &m[i..j]
}

/// `#[cfg(test)]` の直後の項目の終わりと、別ファイルの試験の mod の相対名（`mod name;`、
/// または `mod name { mod x; }` の `name/x`）。`mod` 以外は検査不能。
fn cfg_test_item_end(m: &str, from: usize) -> Result<(usize, Vec<String>), String> {
    let mut i = skip_ws(m, from);
    while m[i..].starts_with("#[") {
        let close = match_close(m, i + 1).ok_or("属性が閉じない")?;
        i = skip_ws(m, close + 1);
    }
    if read_ident(m, i) == "pub" {
        i = skip_ws(m, i + 3);
        if m[i..].starts_with('(') {
            i = skip_ws(m, match_close(m, i).ok_or("可視性が閉じない")? + 1);
        }
    }
    if read_ident(m, i) != "mod" {
        // mod 以外の項目（use・fn・impl・const 等）は、括弧の外の最初の `;` か `{...}` までを取り除く。
        let b = m.as_bytes();
        let mut depth = 0i32;
        let mut k = i;
        while k < b.len() {
            match b[k] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b';' if depth == 0 => return Ok((k + 1, Vec::new())),
                b'{' if depth == 0 => {
                    let close = match_close(m, k).ok_or("項目の波括弧が閉じない")?;
                    return Ok((close + 1, Vec::new()));
                }
                _ => {}
            }
            k += 1;
        }
        return Err("`#[cfg(test)]` の項目の終わりが無い（検査不能）".into());
    }
    i = skip_ws(m, i + 3);
    let name = read_ident(m, i).to_string();
    let rest = &m[i..];
    let stop = rest.find([';', '{']).ok_or("mod の終わりが無い")?;
    if rest.as_bytes()[stop] == b';' {
        Ok((i + stop + 1, vec![name]))
    } else {
        let close = match_close(m, i + stop).ok_or("mod の波括弧が閉じない")?;
        let inner = &m[i + stop + 1..close];
        let nested = find_words(inner, "mod")
            .into_iter()
            .filter_map(|at| {
                let n = read_ident(inner, skip_ws(inner, at + 3));
                let after = skip_ws(inner, skip_ws(inner, at + 3) + n.len());
                (!n.is_empty() && inner[after..].starts_with(';')).then(|| format!("{name}/{n}"))
            })
            .collect();
        Ok((close + 1, nested))
    }
}

const CFG_TEST: &str = "#[cfg(test)]";

/// 試験専用の別ファイルの mod の相対名（読めない形は無視する。除外の判定用）。
fn test_mod_decls(lx: &Lexed) -> Vec<String> {
    lx.masked
        .match_indices(CFG_TEST)
        .filter_map(|(i, _)| cfg_test_item_end(&lx.masked, i + CFG_TEST.len()).ok())
        .flat_map(|(_, names)| names)
        .collect()
}

struct Prod {
    chars: Vec<char>,
    masked: String,
    lits: Vec<Lit>,
}

impl Prod {
    fn line(&self, pos: usize) -> usize {
        self.chars[..pos].iter().filter(|c| **c == '\n').count() + 1
    }
    fn line_prefix(&self, pos: usize) -> String {
        let start = self.chars[..pos]
            .iter()
            .rposition(|c| *c == '\n')
            .map_or(0, |p| p + 1);
        self.chars[start..pos].iter().collect()
    }
}

/// `#[cfg(test)]` の項目を取り除いた本番部を作る。
fn production(src: &str) -> Result<Prod, String> {
    let lx = lex(src)?;
    let mut m = lx.masked.clone().into_bytes();
    let mut removed = Vec::new();
    let mut i = 0;
    while let Some(off) = lx.masked[i..].find(CFG_TEST) {
        let start = i + off;
        let (end, _) = cfg_test_item_end(&lx.masked, start + CFG_TEST.len())?;
        for b in &mut m[start..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
        removed.push((start, end));
        i = end;
    }
    let lits = lx
        .lits
        .into_iter()
        .filter(|l| !removed.iter().any(|(a, b)| l.pos >= *a && l.pos < *b))
        .collect();
    Ok(Prod {
        chars: lx.chars,
        masked: String::from_utf8(m).unwrap(),
        lits,
    })
}

/// 記号・`_`・CamelCase の境で語に分け、小文字にする。`InvalidRPOrigin` は invalid・rp・origin。
fn words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for chunk in s.split(|c: char| !c.is_alphanumeric()) {
        let cs: Vec<char> = chunk.chars().collect();
        let mut cur = String::new();
        for (k, ch) in cs.iter().enumerate() {
            let boundary = k > 0
                && ch.is_uppercase()
                && (cs[k - 1].is_lowercase()
                    || cs[k - 1].is_ascii_digit()
                    || cs.get(k + 1).is_some_and(|n| n.is_lowercase()));
            if boundary && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            cur.extend(ch.to_lowercase());
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    out
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|_| panic!("{dir:?} を読めない")) {
        let file = entry.unwrap().path();
        if file.is_dir() {
            rs_files(&file, out);
        } else if file.extension().is_some_and(|e| e == "rs") {
            out.push(file);
        }
    }
}

// ---- 判定の関数の集合 ----

// PoC-11 の手順 7（`scan-fns.py`）の語。名前（小文字）の部分一致。
const JUDGE_WORDS: [&str; 30] = [
    "approve",
    "deny",
    "decide",
    "lookup",
    "revoke",
    "rotate",
    "consume",
    "login",
    "register",
    "reauth",
    "finish",
    "verify",
    "authenticate",
    "authoriz",
    "grant",
    "recover",
    "invite",
    "introspect",
    "check_",
    "issue",
    "exchange",
    "refresh",
    "enroll",
    "complete",
    "redeem",
    "activate",
    "disable",
    "delete",
    "mark_",
    "set_role",
];
const FREE_WORDS: [&str; 15] = [
    "reason",
    "text",
    "message",
    "note",
    "comment",
    "description",
    "prompt",
    "question",
    "answer",
    "label",
    "env",
    "body",
    "content",
    "summary",
    "justification",
];
// 連鎖の固定一覧（J2。名前の規則への追加で、可視性によらず入れる）。
const PURE_JUDGES: [&str; 2] = ["judge_conditions", "judge_confirmation"];
const CHAIN_FNS: [&str; 8] = [
    "judge_human_approval",
    "run_admin_operation",
    "run_admin_operation_recorded",
    "after_authorization",
    "approval_input",
    "accept_admin_body",
    "accept_ops_attest",
    "confirm",
];
const MAX_DEPTH: usize = 8;
// 文字列を運ぶ葉。
const STRING_LEAVES: [&str; 10] = [
    "str", "String", "Cow", "OsStr", "OsString", "Path", "PathBuf", "char", "Value", "CString",
];
const KEYWORDS: [&str; 14] = [
    "mut", "dyn", "impl", "where", "for", "const", "fn", "unsafe", "extern", "crate", "self",
    "super", "as", "ref",
];

#[derive(Default)]
struct Def {
    /// 欄・列挙子の中身の型の文字列。別名は 1 件の本体。
    types: Vec<String>,
    generics: BTreeMap<String, String>,
    /// 型引数の既定型（省略した使い方で入る型）。
    /// 型引数（寿命を除く）の位置ごとの既定型。
    defaults: Defaults,
}

type Defs = BTreeMap<String, Vec<Def>>;
/// 型引数の（名前, 既定型）の並び。
type Defaults = Vec<(String, Option<String>)>;

struct Src {
    file: String,
    prod: Prod,
}

struct ImplBlock {
    open: usize,
    close: usize,
    ty: String,
    generics: BTreeMap<String, String>,
}

#[derive(Clone)]
struct ArgRow {
    name: String,
    raw: bool,
    carriers: BTreeSet<String>,
    reached: BTreeSet<String>,
}

#[derive(Clone)]
struct FnRow {
    file: String,
    line: usize,
    name: String,
    args: Vec<ArgRow>,
}

#[derive(Default)]
struct Obs {
    files: usize,
    j1: Vec<FnRow>,
    j2: Vec<FnRow>,
    unresolved: BTreeSet<String>,
    defs: Defs,
}

fn match_angle(m: &str, open: usize) -> Option<usize> {
    let b = m.as_bytes();
    let mut depth = 0;
    for (k, ch) in b.iter().enumerate().skip(open) {
        match ch {
            b'<' => depth += 1,
            b'>' if k > 0 && b[k - 1] == b'-' => {}
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

/// 最上位のコンマで分ける（`()`・`[]`・`{}`・`<>` の中は分けない。`->` は括弧に数えない）。
fn split_top(t: &str) -> Vec<String> {
    let b = t.as_bytes();
    let (mut depth, mut start) = (0i32, 0);
    let mut out = Vec::new();
    for (k, ch) in b.iter().enumerate() {
        match ch {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b'>' if k > 0 && b[k - 1] == b'-' => {}
            b')' | b']' | b'}' | b'>' => depth -= 1,
            b',' if depth == 0 => {
                out.push(t[start..k].trim().to_string());
                start = k + 1;
            }
            _ => {}
        }
    }
    out.push(t[start..].trim().to_string());
    out.retain(|s| !s.is_empty());
    out
}

fn first_colon(t: &str) -> Option<usize> {
    let b = t.as_bytes();
    (0..b.len())
        .find(|&k| b[k] == b':' && b.get(k + 1) != Some(&b':') && (k == 0 || b[k - 1] != b':'))
}

fn parse_generics(inner: &str) -> BTreeMap<String, String> {
    let mut g = BTreeMap::new();
    for p in split_top(inner) {
        let p = p.trim_start_matches("const ").trim();
        if p.starts_with('\'') {
            continue;
        }
        let name = read_ident(p, 0).to_string();
        if name.is_empty() {
            continue;
        }
        let bound = first_colon(p).map_or(String::new(), |c| p[c + 1..].to_string());
        g.insert(name, bound);
    }
    g
}

/// 総称型の宣言の既定型（`T = String` の右辺）の並びを返す。型引数を省いた使い方はこの型になる。
fn parse_defaults(inner: &str) -> Defaults {
    let mut out = Vec::new();
    for p in split_top(inner) {
        if p.starts_with('\'') {
            continue;
        }
        let b = p.as_bytes();
        let name = read_ident(p.trim_start_matches("const ").trim(), 0).to_string();
        let before = out.len();
        let mut depth = 0i32;
        for (k, ch) in b.iter().enumerate() {
            match ch {
                b'(' | b'[' | b'{' | b'<' => depth += 1,
                b'>' if k > 0 && b[k - 1] == b'-' => {}
                b')' | b']' | b'}' | b'>' => depth -= 1,
                b'=' if depth == 0 => {
                    out.push((name.clone(), Some(p[k + 1..].trim().to_string())));
                    break;
                }
                _ => {}
            }
        }
        if out.len() == before {
            out.push((name, None));
        }
    }
    out
}

/// `ty` の中の `id<...>` のうち明示された型引数（寿命を除く）が最も少ないものの並びを返す（省略は空）。
fn explicit_args(ty: &str, id: &str) -> Vec<String> {
    find_words(ty, id)
        .into_iter()
        .map(|at| {
            let i = skip_ws(ty, at + id.len());
            if ty[i..].starts_with('<')
                && let Some(c) = match_angle(ty, i)
            {
                split_top(&ty[i + 1..c])
                    .iter()
                    .filter(|a| !a.starts_with('\''))
                    .map(|a| a.trim().to_string())
                    .collect()
            } else {
                Vec::new()
            }
        })
        .min_by_key(Vec::len)
        .unwrap_or_default()
}

/// `t` の語 `name` を `to` へ置き換える。
fn replace_word(t: &str, name: &str, to: &str) -> String {
    let mut out = String::new();
    let mut last = 0;
    for at in find_words(t, name) {
        out.push_str(&t[last..at]);
        out.push_str(to);
        last = at + name.len();
    }
    out.push_str(&t[last..]);
    out
}

/// `where` 節の `T: 境界` を総称型の境界へ足す。
fn add_where_bounds(generics: &mut BTreeMap<String, String>, seg: &str) {
    let Some(w) = find_words(seg, "where").first().copied() else {
        return;
    };
    for p in split_top(&seg[w + 5..]) {
        let Some(k) = first_colon(&p) else { continue };
        let name = p[..k].trim().to_string();
        if let Some(b) = generics.get_mut(&name) {
            b.push('+');
            b.push_str(&p[k + 1..]);
        }
    }
}

fn strip_attrs_vis(s: &str) -> String {
    let mut s = s.trim();
    while s.starts_with("#[") {
        match match_close(s, 1) {
            Some(c) => s = s[c + 1..].trim_start(),
            None => break,
        }
    }
    if read_ident(s, 0) == "pub" {
        s = s[3..].trim_start();
        if s.starts_with('(')
            && let Some(c) = match_close(s, 0)
        {
            s = s[c + 1..].trim_start();
        }
    }
    s.to_string()
}

fn named_fields(inner: &str) -> Vec<String> {
    split_top(inner)
        .iter()
        .filter_map(|f| {
            let f = strip_attrs_vis(f);
            first_colon(&f).map(|c| f[c + 1..].trim().to_string())
        })
        .collect()
}

fn tuple_fields(inner: &str) -> Vec<String> {
    split_top(inner)
        .iter()
        .map(|f| strip_attrs_vis(f))
        .collect()
}

fn at_item_start(p: &Prod, pos: usize) -> bool {
    let pre = p.line_prefix(pos);
    let pre = pre.trim();
    pre.is_empty() || pre == "pub" || (pre.starts_with("pub(") && pre.ends_with(')'))
}

fn collect_defs(p: &Prod, defs: &mut Defs) {
    let m = &p.masked;
    let generics_at = |after: usize| -> (BTreeMap<String, String>, Defaults, usize) {
        let i = skip_ws(m, after);
        if m[i..].starts_with('<')
            && let Some(c) = match_angle(m, i)
        {
            return (
                parse_generics(&m[i + 1..c]),
                parse_defaults(&m[i + 1..c]),
                c + 1,
            );
        }
        (BTreeMap::new(), Vec::new(), i)
    };
    for kw in ["struct", "enum", "type"] {
        for at in find_words(m, kw) {
            if !at_item_start(p, at) {
                continue;
            }
            let ns = skip_ws(m, at + kw.len());
            let name = read_ident(m, ns).to_string();
            if name.is_empty() {
                continue;
            }
            let (generics, defaults, rest) = generics_at(ns + name.len());
            let mut def = Def {
                generics,
                defaults,
                ..Def::default()
            };
            if kw == "type" {
                let r = skip_ws(m, rest);
                if !m[r..].starts_with('=') {
                    continue;
                }
                let Some(end) = m[r..].find(';') else {
                    continue;
                };
                def.types.push(m[r + 1..r + end].trim().to_string());
            } else {
                let Some(stop) = m[rest..].find(['{', '(', ';']) else {
                    continue;
                };
                let open = rest + stop;
                match m.as_bytes()[open] {
                    b';' => {}
                    b'(' => {
                        let Some(c) = match_close(m, open) else {
                            continue;
                        };
                        def.types = tuple_fields(&m[open + 1..c]);
                    }
                    _ => {
                        let Some(c) = match_close(m, open) else {
                            continue;
                        };
                        let inner = &m[open + 1..c];
                        if kw == "struct" {
                            def.types = named_fields(inner);
                        } else {
                            for v in split_top(inner) {
                                let v = strip_attrs_vis(&v);
                                let vn = read_ident(&v, 0).len();
                                let rest_v = v[vn..].trim_start();
                                if rest_v.starts_with('(') {
                                    if let Some(c) = match_close(rest_v, 0) {
                                        def.types.extend(tuple_fields(&rest_v[1..c]));
                                    }
                                } else if rest_v.starts_with('{')
                                    && let Some(c) = match_close(rest_v, 0)
                                {
                                    def.types.extend(named_fields(&rest_v[1..c]));
                                }
                            }
                        }
                    }
                }
            }
            defs.entry(name).or_default().push(def);
        }
    }
}

fn impl_blocks(p: &Prod) -> Vec<ImplBlock> {
    let m = &p.masked;
    let mut out = Vec::new();
    for at in find_words(m, "impl") {
        let prev = m[..at].trim_end();
        let ok =
            prev.is_empty() || prev.ends_with([';', '}', '{', ']']) || prev.ends_with("unsafe");
        if !ok {
            continue;
        }
        let mut j = skip_ws(m, at + 4);
        let mut generics = BTreeMap::new();
        if m[j..].starts_with('<')
            && let Some(c) = match_angle(m, j)
        {
            generics = parse_generics(&m[j + 1..c]);
            j = c + 1;
        }
        let Some(stop) = m[j..].find(['{', ';']) else {
            continue;
        };
        if m.as_bytes()[j + stop] != b'{' {
            continue;
        }
        let Some(close) = match_close(m, j + stop) else {
            continue;
        };
        let mut header = m[j..j + stop].to_string();
        add_where_bounds(&mut generics, &header);
        if let Some(w) = find_words(&header, "where").first() {
            header.truncate(*w);
        }
        let ty = match find_words(&header, "for").first() {
            Some(f) => header[f + 3..].trim().to_string(),
            None => header.trim().to_string(),
        };
        out.push(ImplBlock {
            open: j + stop,
            close,
            ty,
            generics,
        });
    }
    out
}

fn is_visible(m: &str, fn_at: usize) -> bool {
    let mut pre = m[..fn_at].trim_end();
    loop {
        let mut changed = false;
        for q in ["async", "const", "unsafe"] {
            if pre.ends_with(q) && !pre[..pre.len() - q.len()].ends_with(|c: char| is_id(c as u8)) {
                pre = pre[..pre.len() - q.len()].trim_end();
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    if pre.ends_with(')') {
        let Some(open) = pre.rfind("pub(") else {
            return false;
        };
        return match_close(pre, open + 3) == Some(pre.len() - 1);
    }
    pre.ends_with("pub") && !pre[..pre.len() - 3].ends_with(|c: char| is_id(c as u8))
}

struct Sig {
    line: usize,
    name: String,
    visible: bool,
    recv: bool,
    params: Vec<(String, String)>,
    generics: BTreeMap<String, String>,
    impl_idx: Option<usize>,
}

fn fn_sigs(p: &Prod, impls: &[ImplBlock]) -> Vec<Sig> {
    let m = &p.masked;
    let mut out = Vec::new();
    for at in find_words(m, "fn") {
        let ns = skip_ws(m, at + 2);
        let name = read_ident(m, ns).to_string();
        if name.is_empty() {
            continue;
        }
        let mut i = skip_ws(m, ns + name.len());
        let mut generics = BTreeMap::new();
        if m[i..].starts_with('<') {
            let Some(c) = match_angle(m, i) else { continue };
            generics = parse_generics(&m[i + 1..c]);
            i = skip_ws(m, c + 1);
        }
        if !m[i..].starts_with('(') {
            continue;
        }
        let Some(c) = match_close(m, i) else { continue };
        let tail_end = m[c + 1..].find(['{', ';']).map_or(m.len(), |e| c + 1 + e);
        add_where_bounds(&mut generics, &m[c + 1..tail_end]);
        let mut params = Vec::new();
        let mut recv = false;
        for raw in split_top(&m[i + 1..c]) {
            let s = strip_attrs_vis(&raw);
            let head = s.split(':').next().unwrap_or("").trim();
            if head == "self" || head.ends_with(" self") || head.ends_with("&self") {
                recv = true;
                continue;
            }
            match first_colon(&s) {
                Some(k) => params.push((s[..k].trim().to_string(), s[k + 1..].trim().to_string())),
                None => params.push((s.clone(), String::new())),
            }
        }
        let impl_idx = impls
            .iter()
            .enumerate()
            .filter(|(_, b)| at > b.open && at < b.close)
            .map(|(k, _)| k)
            .next_back();
        out.push(Sig {
            line: p.line(at),
            name,
            visible: is_visible(m, at),
            recv,
            params,
            generics,
            impl_idx,
        });
    }
    out
}

// ---- 型をたどる ----

// 値を持たない構造・標準の型と trait（引数のあるものは中身を別にたどる）。
const STRUCTURAL: [&str; 63] = [
    "Option",
    "Result",
    "Vec",
    "Box",
    "Arc",
    "Rc",
    "Cell",
    "RefCell",
    "Mutex",
    "RwLock",
    "HashMap",
    "BTreeMap",
    "HashSet",
    "BTreeSet",
    "VecDeque",
    "PhantomData",
    "Pin",
    "Ref",
    "Fn",
    "FnMut",
    "FnOnce",
    "AsyncFnOnce",
    "Send",
    "Sync",
    "Sized",
    "Copy",
    "Clone",
    "Debug",
    "Display",
    "Into",
    "From",
    "AsRef",
    "Default",
    "Iterator",
    "IntoIterator",
    "Future",
    "bool",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "isize",
    "f32",
    "f64",
    "Duration",
    "SystemTime",
    "Instant",
    "Ordering",
    "Infallible",
    "Error",
    "PartialEq",
    "Eq",
    "Hash",
    "Ord",
    "PartialOrd",
    "Unpin",
];

// 外部 crate・std の名前の分類（`(名前, 運ぶか, 理由)`）。中身が見えない型は理由に書く。
const EXTERNAL: [(&str, bool, &str); 71] = [
    (
        "PrincipalStateStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "ClientSecretVerifyPort",
        false,
        "crate の中だけの port の trait。値を欄に持たない。引数は秘密値の型で、答えは 3 列挙（SECR-8）",
    ),
    (
        "RefreshRequestEnvironment",
        false,
        "試験の準備の口の trait。引数は模擬の答えの列挙と合成値だけで、実装は試験の型が持つ",
    ),
    (
        "RefreshRevocationEnvironment",
        false,
        "試験の準備の口の trait。引数は模擬の答えの列挙と合成値だけで、実装は試験の型が持つ",
    ),
    (
        "IdentityLinkStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "SessionRecoveryScopeSeed",
        false,
        "試験の準備の口の trait。引数はセッション ID だけで、実装は試験の型が持つ",
    ),
    (
        "SessionValueHashSource",
        false,
        "試験の準備の口の trait。引数は提示するセッション値だけで、実装は試験の型が持つ",
    ),
    (
        "InvitationIssuerSeed",
        false,
        "試験の準備の口の trait。引数は本人の ID だけで、実装は試験の型が持つ",
    ),
    (
        "RecoveryFlowStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "TombstoneLedger",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "LedgerApplicationStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "AdminOperationEffect",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "ApiKeyStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "AttemptGate",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "AuthEventSink",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "CredentialStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "ReinviteIssueEffect",
        false,
        "crate の中だけの port の trait。確認の注記は引数で受ける口で、値を欄に持たない。注記は監査の保存にだけ使う（HAPR-9）",
    ),
    (
        "InvitationIssueEffect",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "RecoveryCodeStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "SessionStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "BrowserBindingPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "Clock",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "CodeExchangePort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "PluginCompletePort",
        false,
        "crate の中だけの port の trait。秘密・認可コード・CodeVerifier は完了の入力で受ける口で、値を欄に持たない。公開した後は Plugin の側が実装を持つ",
    ),
    (
        "PluginBeginPort",
        false,
        "crate の中だけの port の trait。開始の値は引数で受ける口で、値を欄に持たない。公開した後は Plugin の側が実装を持つ",
    ),
    (
        "PendingSealPort",
        false,
        "公開の port の trait。平文と暗号文は引数で受ける口で、値を欄に持たない。実装は組込み先が持つ",
    ),
    (
        "PendingStartStore",
        false,
        "公開の port の trait。データを運ばず、実装は組込み先が持つ",
    ),
    (
        "FlowCipherPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "ConnectionStatusLookup",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "DeviceRequestStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "EnrollmentStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "Es256SignPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "Es256VerifyPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "FlowStateStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "HostAuthorizer",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "IdTokenVerifyPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "InvitationStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "JwksFetch",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "JwsVerifyPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "NonceDigestPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "OutboundHttp",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "RefreshReuseReadBack",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "RegistrationStateLookup",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "RegistrationVerifyPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "NonceMacPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "ReplayStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "Rng",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "RevocationStore",
        false,
        "port の trait。失効の記録を引数で受けるが、自由文は運ばない。実装は組込み先・別 crate が持つ",
    ),
    (
        "Rs256SignPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "Rs256VerifyPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "SecretProvider",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "Sha256Port",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "StateKeyPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "Stores",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "ThinJwsVerifyPort",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "TokenStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "VerificationClock",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "WebauthnStateStore",
        false,
        "port の trait。データを運ばず、実装は組込み先・別 crate が持つ",
    ),
    (
        "NonZeroUsize",
        false,
        "数値・定数・関連型。文字列を運ばない",
    ),
    (
        "EC_COORD_LEN",
        false,
        "数値・定数・関連型。文字列を運ばない",
    ),
    ("AtomicU64", false, "数値・定数・関連型。文字列を運ばない"),
    ("Waker", false, "std の起床の口。文字列を運ばない"),
    ("ID_BYTES", false, "数値・定数・関連型。文字列を運ばない"),
    ("Output", false, "数値・定数・関連型。文字列を運ばない"),
    (
        "AgentRegistrationId",
        true,
        "マクロ生成の不透明な ID・値（バイト列か SecretString を包む）。マクロの中身は見えないので数える側に置く",
    ),
    (
        "AuditAuthnEventId",
        true,
        "マクロ生成の不透明な ID・値（バイト列か SecretString を包む）。マクロの中身は見えないので数える側に置く",
    ),
    (
        "AuditClientId",
        true,
        "マクロ生成の不透明な ID・値（バイト列か SecretString を包む）。マクロの中身は見えないので数える側に置く",
    ),
    (
        "AuditSectorAuthnEventId",
        true,
        "マクロ生成の不透明な ID・値（バイト列か SecretString を包む）。マクロの中身は見えないので数える側に置く",
    ),
    (
        "AuditSid",
        true,
        "マクロ生成の不透明な ID・値（バイト列か SecretString を包む）。マクロの中身は見えないので数える側に置く",
    ),
    (
        "RefreshSeed",
        true,
        "マクロ生成の不透明な ID・値（バイト列か SecretString を包む）。マクロの中身は見えないので数える側に置く",
    ),
    ("IpAddr", false, "std の型。IP の値だけで文字列を運ばない"),
];

/// 型を絞らない境界。これだけの総称型は文字列を保持し得る。
const WEAK_BOUNDS: [&str; 16] = [
    "Clone",
    "Copy",
    "Debug",
    // `String` は `Display`・`ToString` を満たすので、これらも文字列を除かない（HAPR-9）。
    "Display",
    "ToString",
    "Send",
    "Sync",
    "Sized",
    "Eq",
    "PartialEq",
    "Ord",
    "PartialOrd",
    "Hash",
    "Default",
    "Unpin",
    "static",
];

/// 境界から文字列を除けない総称型のうち、人が型の使い方を確かめて通すもの（関数名・総称型・理由）。
/// 値としての文字列の入口ではなく、store・認可の口・結果の型を運ぶだけの総称に限る（HAPR-9）。
const GENERIC_PASSTHROUGH: [(&str, &str, &str); 6] = [
    (
        "check_before_lookup",
        "T",
        "閉包の戻り値の型。引数としては入らない",
    ),
    (
        "race_consume_once",
        "S",
        "借りた store を閉包へ渡すだけ。値の入口ではない",
    ),
    (
        "race_consume_attempts",
        "S",
        "借りた store を閉包へ渡すだけ。値の入口ではない",
    ),
    (
        "revoke_after_authorization",
        "H",
        "認可の口の型引数。値は持たない",
    ),
    (
        "revoke_after_authorization",
        "S",
        "セッション store の型引数。値は持たない",
    ),
    (
        "revoke_api_key_with_session",
        "H",
        "認可の口の型引数。値は持たない",
    ),
];

fn external(name: &str) -> Option<bool> {
    EXTERNAL.iter().find(|e| e.0 == name).map(|e| e.1)
}

struct Cx<'a> {
    defs: &'a Defs,
    generics: BTreeMap<String, String>,
    self_ty: Option<String>,
}

#[derive(Default)]
struct Out {
    carriers: BTreeSet<String>,
    reached: BTreeSet<String>,
    unresolved: BTreeSet<String>,
}

fn idents(t: &str) -> Vec<String> {
    let c: Vec<char> = t.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '\'' {
            i += 1;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
        } else if c[i].is_alphabetic() || c[i] == '_' {
            let s = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            let id: String = c[s..i].iter().collect();
            let mut k = i;
            while k < c.len() && c[k].is_whitespace() {
                k += 1;
            }
            if !(c.get(k) == Some(&':') && c.get(k + 1) == Some(&':')) {
                out.push(id);
            }
        } else if c[i].is_ascii_digit() {
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// 型の文字列にある `impl`・`dyn` の境界の並び（その語の直後から、括弧の外の `,`・閉じ括弧・`=` まで）を返す。
fn impl_bounds(ty: &str) -> Vec<String> {
    let c: Vec<char> = ty.chars().collect();
    let mut out = Vec::new();
    let mut ats: Vec<usize> = find_words(ty, "impl");
    ats.extend(find_words(ty, "dyn"));
    for at in ats {
        let mut i = ty[..at].chars().count() + if ty[at..].starts_with("dyn") { 3 } else { 4 };
        let mut nest = 0i32;
        let mut b = String::new();
        while i < c.len() {
            match c[i] {
                '<' | '(' | '[' => nest += 1,
                '>' | ')' | ']' => {
                    if nest == 0 {
                        break;
                    }
                    nest -= 1;
                }
                ',' | '=' if nest == 0 => break,
                _ => {}
            }
            b.push(c[i]);
            i += 1;
        }
        out.push(b);
    }
    out
}

/// 型の文字列に生の文字列の葉が直接あるかを返す。使っている利用者定義の型は `out` に記録する。
fn walk(ty: &str, cx: &Cx, depth: usize, seen: &mut BTreeSet<String>, out: &mut Out) -> bool {
    if depth > MAX_DEPTH {
        out.unresolved.insert("<depth>".into());
        return false;
    }
    let squashed: String = ty.chars().filter(|c| !c.is_whitespace()).collect();
    let mut direct = squashed.contains("[u8]") || squashed.contains("Vec<u8>");
    // HAPR-9: `F::Output` のような総称型の関連型は境界まで解けないので検査不能にする。
    for g in cx.generics.keys() {
        let pat = format!("{g}::");
        let b = squashed.as_bytes();
        let mut from = 0;
        while let Some(p) = squashed[from..].find(&pat) {
            let at = from + p;
            if at == 0 || !is_id(b[at - 1]) {
                out.unresolved.insert(format!("{g}::<関連型>"));
            }
            from = at + pat.len();
        }
    }
    // HAPR-9: `impl Trait`・`dyn Trait` にも総称型と同じ境界検査を掛ける（欄・別名の中も含め、深さによらない）。
    for bound in impl_bounds(ty) {
        let narrowing = idents(&bound)
            .iter()
            .any(|b| !KEYWORDS.contains(&b.as_str()) && !WEAK_BOUNDS.contains(&b.as_str()));
        if !narrowing {
            out.unresolved
                .insert(format!("<impl/dyn {}>", bound.trim()));
        }
    }
    for id in idents(ty) {
        let id = id.as_str();
        if KEYWORDS.contains(&id) || id == "u8" && direct {
            continue;
        }
        if id == "Self" {
            if let Some(s) = &cx.self_ty
                && walk(
                    &s.clone(),
                    &Cx {
                        self_ty: None,
                        ..clone_cx(cx)
                    },
                    // HAPR-9: 展開後の総称型引数も関数の引数の型の直下として検査するので、深さを増やさない（`Self` は 1 段しか展開しない）。
                    depth,
                    seen,
                    out,
                )
            {
                direct = true;
            }
            continue;
        }
        if let Some(def) = cx.defs.get(id) {
            out.reached.insert(id.to_string());
            // HAPR-9: 同じ型でも具体化した型引数が違えば別の訪問にする（既定型の走査を落とさない）。
            let args = explicit_args(ty, id);
            if !seen.insert(format!("{id}<{}>", args.join(","))) {
                continue;
            }
            for d in def {
                let inner = Cx {
                    defs: cx.defs,
                    generics: d.generics.clone(),
                    self_ty: None,
                };
                for t in &d.types {
                    if walk(t, &inner, depth + 1, seen, out) {
                        out.carriers.insert(id.to_string());
                    }
                }
                // HAPR-9: 型引数を省いた使い方は既定型になるので、既定型も同じ走査に掛ける（解けない既定型は検査不能になる）。
                // 明示した型引数と先行する既定型を型パラメーターへ代入してから既定型を辿る（`U = T` の `T` を呼び出し側の文脈で解かない）。
                let mut vals: Vec<(String, String)> = Vec::new();
                for (k, (name, dflt)) in d.defaults.iter().enumerate() {
                    let val = if let Some(a) = args.get(k) {
                        a.clone()
                    } else if let Some(t) = dflt {
                        let mut t = t.clone();
                        for (n, v) in &vals {
                            t = replace_word(&t, n, v);
                        }
                        if walk(&t, cx, depth + 1, seen, out) {
                            out.carriers.insert(id.to_string());
                        }
                        t
                    } else {
                        String::new()
                    };
                    vals.push((name.clone(), val));
                }
            }
            continue;
        }
        if STRING_LEAVES.contains(&id) {
            direct = true;
        } else if let Some(bound) = cx.generics.get(id) {
            // HAPR-9: 境界が無い・文字列を除けない境界だけの総称型は文字列を保持し得るので検査不能にする（関数の引数の型の直下だけ。型定義の中の総称は使う側が決める）。
            let narrowing = idents(bound)
                .iter()
                .any(|b| !KEYWORDS.contains(&b.as_str()) && !WEAK_BOUNDS.contains(&b.as_str()));
            if !narrowing && depth == 0 {
                out.unresolved.insert(format!("<{id}>"));
            }
            if seen.insert(format!("<{id}>{bound}")) && walk(bound, cx, depth + 1, seen, out) {
                direct = true;
            }
        } else if STRUCTURAL.contains(&id) {
        } else if let Some(carries) = external(id) {
            if carries {
                out.carriers.insert(id.to_string());
            }
        } else {
            out.unresolved.insert(id.to_string());
        }
    }
    direct
}

fn clone_cx<'a>(cx: &Cx<'a>) -> Cx<'a> {
    Cx {
        defs: cx.defs,
        generics: cx.generics.clone(),
        self_ty: cx.self_ty.clone(),
    }
}

fn arg_row(func: &str, name: &str, ty: &str, cx: &Cx, unresolved: &mut BTreeSet<String>) -> ArgRow {
    let mut out = Out::default();
    let mut seen = BTreeSet::new();
    let raw = walk(ty, cx, 0, &mut seen, &mut out);
    unresolved.extend(out.unresolved.into_iter().filter(|u| {
        !GENERIC_PASSTHROUGH
            .iter()
            .any(|g| g.0 == func && *u == format!("<{}>", g.1))
    }));
    ArgRow {
        name: name.to_string(),
        raw,
        carriers: out.carriers,
        reached: out.reached,
    }
}

fn analyze(srcs: &[(String, String)]) -> Result<Obs, String> {
    let mut parsed = Vec::new();
    for (file, src) in srcs {
        let prod = production(src).map_err(|e| format!("{file}: 検査不能: {e}"))?;
        parsed.push(Src {
            file: file.clone(),
            prod,
        });
    }
    let mut defs = Defs::new();
    for s in &parsed {
        collect_defs(&s.prod, &mut defs);
    }
    let mut obs = Obs {
        files: parsed.len(),
        ..Obs::default()
    };
    let defs = defs;
    for s in &parsed {
        let impls = impl_blocks(&s.prod);
        for sig in fn_sigs(&s.prod, &impls) {
            let lower = sig.name.to_lowercase();
            let j1 = sig.visible && JUDGE_WORDS.iter().any(|w| lower.contains(w));
            let j2 =
                PURE_JUDGES.contains(&sig.name.as_str()) || CHAIN_FNS.contains(&sig.name.as_str());
            if !j1 && !j2 {
                continue;
            }
            let imp = sig.impl_idx.map(|k| &impls[k]);
            let mut generics = imp.map(|b| b.generics.clone()).unwrap_or_default();
            generics.extend(sig.generics.clone());
            let cx = Cx {
                defs: &defs,
                generics,
                self_ty: imp.map(|b| b.ty.clone()),
            };
            let mut args: Vec<ArgRow> = sig
                .params
                .iter()
                .map(|(n, t)| arg_row(&sig.name, n, t, &cx, &mut obs.unresolved))
                .collect();
            if sig.recv
                && j2
                && let Some(t) = &cx.self_ty
            {
                args.push(arg_row(&sig.name, "self", t, &cx, &mut obs.unresolved));
            }
            let row = FnRow {
                file: s.file.clone(),
                line: sig.line,
                name: sig.name.clone(),
                args,
            };
            if j1 {
                obs.j1.push(row.clone());
            }
            if j2 {
                obs.j2.push(row);
            }
        }
    }
    obs.defs = defs;
    Ok(obs)
}

// ---- 実ソース ----

fn real_sources() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for dir in PROD_SRC {
        rs_files(Path::new(dir), &mut files);
    }
    files.sort();
    let mut loaded = Vec::new();
    let mut excluded: BTreeSet<PathBuf> = BTreeSet::new();
    for f in &files {
        let src = fs::read_to_string(f).unwrap_or_else(|_| panic!("{f:?} を読めない"));
        let lx = lex(&src).unwrap_or_else(|e| panic!("{}: 検査不能: {e}", f.display()));
        let stem = f.file_stem().unwrap().to_string_lossy().to_string();
        let parent = f.parent().unwrap();
        let base = if matches!(stem.as_str(), "mod" | "lib" | "main") {
            parent.to_path_buf()
        } else {
            parent.join(&stem)
        };
        for name in test_mod_decls(&lx) {
            excluded.insert(base.join(format!("{name}.rs")));
            excluded.insert(base.join(&name).join("mod.rs"));
            excluded.insert(base.join(&name));
        }
        loaded.push((f.clone(), src));
    }
    loaded
        .into_iter()
        .filter(|(f, _)| !excluded.iter().any(|e| f.starts_with(e)))
        .map(|(f, s)| (f.display().to_string(), s))
        .collect()
}

// ---- R3・R4: 語の走査 ----

// PoC-8 の S3 の語。
const LLM_WORDS_POC: [&str; 8] = [
    "llm",
    "openai",
    "anthropic",
    "claude",
    "gpt",
    "completion",
    "completions",
    "prompt",
];
// 足した語（厳しくする向きの Claude の案）。
const LLM_WORDS_ADDED: [&str; 11] = [
    "ai",
    "chatgpt",
    "gemini",
    "ollama",
    "mistral",
    "cohere",
    "bedrock",
    "vertexai",
    "huggingface",
    "langchain",
    "copilot",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    rule: &'static str,
    file: String,
    line: usize,
    word: String,
    kind: &'static str,
    name: String,
    /// リテラルの開始位置。同じ行の同じ語のリテラルも出現ごとに数えるため（HAPR-8）。
    pos: usize,
}

fn is_llm_word(w: &str) -> bool {
    LLM_WORDS_POC.contains(&w) || LLM_WORDS_ADDED.contains(&w)
}

/// R4: 自動承認の語。語の並びで照合する。
fn auto_approval_word(t: &[String]) -> Option<String> {
    for (k, w) in t.iter().enumerate() {
        let next = t.get(k + 1).map(String::as_str).unwrap_or("");
        let next2 = t.get(k + 2).map(String::as_str).unwrap_or("");
        if w == "bypass" {
            return Some("bypass".into());
        }
        if w == "auto"
            && ["approv", "accept", "grant"]
                .iter()
                .any(|p| next.starts_with(p))
        {
            return Some("auto-approval".into());
        }
        if w == "skip" && next.starts_with("auth") {
            return Some("skip-auth".into());
        }
        if w.starts_with("approv")
            && next == "by"
            && ["ai", "llm", "bot", "model", "machine"].contains(&next2)
        {
            return Some("approved-by-machine".into());
        }
        let compact = w.as_str();
        if ["autoapprov", "autoaccept", "autogrant", "skipauth"]
            .iter()
            .any(|p| compact.starts_with(p))
        {
            return Some("auto-approval".into());
        }
    }
    None
}

fn word_hits(srcs: &[(String, String)]) -> Result<Vec<Hit>, String> {
    let mut hits = BTreeSet::new();
    for (file, src) in srcs {
        let p = production(src).map_err(|e| format!("{file}: 検査不能: {e}"))?;
        let m = p.masked.as_bytes();
        let mut i = 0;
        while i < m.len() {
            if is_id(m[i]) && !m[i].is_ascii_digit() {
                let s = i;
                while i < m.len() && is_id(m[i]) {
                    i += 1;
                }
                let ident = &p.masked[s..i];
                collect(
                    &mut hits,
                    file,
                    p.line(p.masked[..s].chars().count()),
                    "ident",
                    ident,
                    ident,
                    0,
                );
            } else {
                i += 1;
            }
        }
        for l in &p.lits {
            // リテラルの `name` は置いた行（[`LLM_WORD_LIT_LINES`] の照合に使う）。
            let line = p.line(l.pos);
            let text = src.lines().nth(line - 1).unwrap_or_default().trim();
            collect(&mut hits, file, line, "lit", &l.decoded, text, l.pos);
        }
    }
    Ok(hits.into_iter().collect())
}

fn collect(
    hits: &mut BTreeSet<Hit>,
    file: &str,
    line: usize,
    kind: &'static str,
    text: &str,
    name: &str,
    pos: usize,
) {
    let t = words(text);
    for w in &t {
        if is_llm_word(w) {
            hits.insert(Hit {
                rule: "R3",
                file: file.to_string(),
                line,
                word: w.clone(),
                kind,
                name: name.to_string(),
                pos,
            });
        }
    }
    if let Some(w) = auto_approval_word(&t) {
        hits.insert(Hit {
            rule: "R4",
            file: file.to_string(),
            line,
            word: w,
            kind,
            name: name.to_string(),
            pos,
        });
    }
}

// ---- 固定の表（観測した状態の分類。緩めて通さない） ----

// 分類の語。
const CLASSES: [&str; 8] = [
    "ID", "SECRET", "PUBLIC", "STRUCT", "DISPLAY", "ATTEST", "TOKEN", "OPAQUE",
];
// 文字列を運ぶ葉を直接持つ型（`(型, 分類, 理由)`）。分類は主題の目安で、Claude の案。
const CARRIER_CLASSES: [(&str, &str, &str); 89] = [
    ("AccessTokenJti", "ID", "失効の対象を引く不透明な識別子"),
    (
        "AuthorizationSettings",
        "PUBLIC",
        "認可の登録の設定（issuer・client ID・redirect URI・scope・`state` の Cookie の有効時間・時計のずれの許容幅）。戻りの処理では、暗号の関連データと読み戻した値の確かめに使う。利用者が自由に書く文や秘密値を受けない",
    ),
    (
        "ActorId",
        "ID",
        "本人・操作者の ID。空だけを拒み、字種・長さは検査しない",
    ),
    ("AgentRegistrationId", "ID", "マクロ生成の不透明な ID"),
    (
        "ApiKeyName",
        "DISPLAY",
        "API キーの名前。人が付ける表示用の名前で、判定には使わない",
    ),
    (
        "ApiKeyPrefix",
        "PUBLIC",
        "英小文字・数字の 1 文字以上と形を検査する設定値",
    ),
    (
        "ApiKeyScope",
        "PUBLIC",
        "scope の集合。空の要素を拒む設定・要求の値",
    ),
    (
        "AuthCodeScope",
        "PUBLIC",
        "RFC 6749 3.3 の scope-token の字種を検査する空でない集合で、人が書く文ではない（OCL-11）",
    ),
    (
        "AssertionIssuer",
        "PUBLIC",
        "issuer の値。空だけを拒み、正規化しない",
    ),
    (
        "AttestationId",
        "ATTEST",
        "人の確認の注記の識別子。注記を運ぶので除外できない",
    ),
    (
        "AudienceVerified",
        "STRUCT",
        "検証の途中の値（前段の検証済みの構造体を運ぶ）",
    ),
    ("AuditAuthnEventId", "ID", "マクロ生成の不透明な ID"),
    ("AuditClientId", "ID", "マクロ生成の不透明な ID"),
    ("AuditSectorAuthnEventId", "ID", "マクロ生成の不透明な ID"),
    ("AuditSid", "ID", "マクロ生成の不透明な ID"),
    (
        "AuthCodeGrantId",
        "ID",
        "不透明な識別子。`Debug` は値を出さない",
    ),
    (
        "ClaimSet",
        "SECRET",
        "検証中のクレームの集合。ペイロードを運ぶため秘密として扱い、Debug は値を出さない",
    ),
    (
        "ClaimValue",
        "SECRET",
        "検証中のクレームの値。ペイロードを運ぶため秘密として扱う",
    ),
    ("ClientId", "ID", "登録済みクライアントの識別子"),
    (
        "ClientName",
        "DISPLAY",
        "クライアントの表示名。判定は形の検査だけで、内容を意味として読まない",
    ),
    (
        "ClientRegistration",
        "STRUCT",
        "登録の値の束。検査を通ったことを表さない",
    ),
    ("CodeChallenge", "PUBLIC", "S256 の公開して送る値"),
    (
        "CompactProof",
        "STRUCT",
        "DPoP の proof の中間の値。署名は未検証",
    ),
    (
        "ConnectionAlg",
        "PUBLIC",
        "署名方式の値。許可する値だけを受ける",
    ),
    ("ConnectionClientId", "ID", "接続先のクライアント ID"),
    ("ConnectionId", "ID", "接続の識別子"),
    (
        "Contact",
        "ID",
        "本人の連絡先。形を検査し、比較用キーの一致と電話番号の形だけを見る",
    ),
    ("CredentialId", "ID", "認証手段の不透明な識別子"),
    (
        "CsrfGatePolicy",
        "PUBLIC",
        "許可 origin と除外 path の設定値。完全一致の比較だけで、自由文の判定に使わない（CSRF-1）",
    ),
    (
        "CsrfGateRequest",
        "STRUCT",
        "メソッド・path・Sec-Fetch-Site・Origin・Sec-Fetch-Mode・Sec-Fetch-Dest の値の束。完全一致の比較だけで、自由文の判定に使わない（CSRF-1）",
    ),
    (
        "DecodedJws",
        "SECRET",
        "解析済みの JWS の部品。トークン由来の値で、Debug は値を出さない",
    ),
    ("DeviceRequestId", "ID", "不透明な識別子"),
    (
        "ExternalSubject",
        "ID",
        "外部の利用者の不透明な識別子。`Debug` は値を出さない",
    ),
    (
        "HeldKeys",
        "PUBLIC",
        "接続から取得した公開鍵の kid の一覧。自由文も秘密値も持たない",
    ),
    (
        "Destination",
        "PUBLIC",
        "登録した宛先。秘密値も自由文も持たない",
    ),
    ("ExpectedAudience", "PUBLIC", "登録の設定の aud。空を拒む"),
    (
        "ExpectedAuthorizationRequest",
        "SECRET",
        "認可要求の URL の照合の期待値の束（登録の値と要求ごとの秘密値）。バイト列の完全一致だけに使う",
    ),
    (
        "ExpectedIssuer",
        "PUBLIC",
        "登録の設定の iss。https で始まる値だけを受ける",
    ),
    ("FlowId", "ID", "フローの識別子。生成は呼び出し元"),
    (
        "HeaderChecked",
        "SECRET",
        "ヘッダ検査済みの JWS の部品。トークン由来の値で、Debug は値を出さない",
    ),
    (
        "JwkEntry",
        "PUBLIC",
        "型付きの公開鍵の識別と属性。kid・alg・use・kty の適合だけを持つ",
    ),
    (
        "JwksDocument",
        "PUBLIC",
        "公開鍵の集合。`Debug` は中身を出さない",
    ),
    (
        "JwksUri",
        "PUBLIC",
        "接続の登録の `jwks_uri`。https の URL の形だけを受け、完全一致の比較に使う。`Debug` は値を出さない",
    ),
    (
        "LogoutTokenClaims",
        "TOKEN",
        "Logout Token のクレームの組。5 つの欄を持ち、署名の対象のバイト列に直列化するだけで、自由文を判定に使わない。`Debug` は値を出さない",
    ),
    (
        "Material",
        "PUBLIC",
        "検証用の公開鍵の材料（点・modulus・exponent）。判定は方式の列挙子で行い、文字列の中身では行わない",
    ),
    (
        "OAuthEvidence",
        "STRUCT",
        "アクセストークンの発行先と userinfo の識別子の観測値。本体の照合だけに使う",
    ),
    (
        "OidcEvidence",
        "STRUCT",
        "ID トークンの iss・aud・azp・alg・nonce の観測値。本体の照合だけに使う",
    ),
    ("PluginId", "ID", "Plugin の識別子"),
    ("PrincipalId", "ID", "本人の不透明な識別子"),
    (
        "PrincipalScopeFixture",
        "STRUCT",
        "契約テストの準備用の値の束（試験用の本番部）",
    ),
    (
        "ProofClaims",
        "STRUCT",
        "DPoP のクレームの値の束。署名は未検証",
    ),
    ("ProofRequest", "STRUCT", "1 つの要求の文脈"),
    ("ProofSite", "STRUCT", "proof が提示された場所"),
    (
        "RecoveryCodeId",
        "ID",
        "復旧コードの識別部の不透明なバイト列",
    ),
    ("RecoveryRequestId", "ID", "復旧の要求の不透明な識別子"),
    (
        "RedirectUri",
        "PUBLIC",
        "登録された redirect URI。完全一致で比べる",
    ),
    ("RefreshJti", "ID", "refresh を引く不透明な識別子"),
    ("RefreshSeed", "SECRET", "マクロ生成の秘密値の型"),
    (
        "RegisteredClient",
        "DISPLAY",
        "承認画面の要約の登録済みクライアントの申告値。表示専用",
    ),
    (
        "Issuer",
        "PUBLIC",
        "設定で受けて形を検査した自社の発行者の URL。userinfo・`?`・`#` を持てない（`DPOL-48`）",
    ),
    (
        "InvitationHandle",
        "ID",
        "招待の一覧と取り消しが指す不透明な識別子。16 バイトの正準な base64url だけを受け、`Debug` は値を出さない",
    ),
    ("RegistrationEntry", "STRUCT", "登録の項目の束"),
    (
        "RegistrationValue",
        "STRUCT",
        "項目の値。型は項目ごとに決まり、合わなければ拒否する",
    ),
    ("RequestPath", "PUBLIC", "要求の path だけを運ぶ"),
    (
        "ResourceId",
        "ID",
        "対象の内部 ID。空だけを拒み、字種・長さは検査しない",
    ),
    (
        "Rs256SigningKey",
        "SECRET",
        "署名鍵。検査を通った鍵だけを持つ",
    ),
    (
        "SamlEvidence",
        "STRUCT",
        "Plugin の観測値の束。照合前で、本体はまだ値を読まない",
    ),
    (
        "SecretString",
        "SECRET",
        "秘密値の型。`Debug` は値を出さない",
    ),
    ("SectorId", "ID", "sector の識別子"),
    (
        "SessionHandle",
        "ID",
        "個別失効の対象を指す不透明な識別子。16 バイトの正準な base64url だけを受け、`Debug` は値を出さない",
    ),
    (
        "SessionLineageId",
        "ID",
        "認証セッションの系譜の不透明な識別子",
    ),
    (
        "SignatureChecked",
        "TOKEN",
        "署名の段を通った印。未解析のペイロードの部を持つが、判定は設定との完全一致で、自由文は使わない。`Debug` は値を出さない",
    ),
    (
        "StartRequest",
        "STRUCT",
        "デバイス認可の開始の検査済みの引数の束。値は秘密値の型で持つ",
    ),
    (
        "SigningKeyId",
        "ID",
        "署名鍵の識別子。`Debug` は値を出さない",
    ),
    (
        "StateCookieName",
        "ID",
        "`state` のダイジェストから導く Cookie の名前。人が書く文ではない",
    ),
    (
        "TokenEndpoint",
        "PUBLIC",
        "接続の登録のトークンエンドポイント。https の URL の形だけを受け、許可リストの完全一致の照合に使う。`Debug` は値を出さない",
    ),
    ("VerificationKey", "PUBLIC", "検証に使う公開鍵"),
    (
        "VerifiedSignature",
        "SECRET",
        "検証済みのペイロードを秘密値の型で持つ",
    ),
    (
        "AdminReinviteBody",
        "ATTEST",
        "管理者の再招待の本文。注記の ID を運ぶので除外できない",
    ),
    (
        "OpsAttestInput",
        "ATTEST",
        "運用の再招待の入力。注記の ID を運ぶので除外できない",
    ),
    (
        "WebauthnStateId",
        "ID",
        "WebAuthn の state の不透明な識別子。空だけを拒み、字種・長さは検査しない",
    ),
    (
        "MappedStrength",
        "PUBLIC",
        "接続の設定が持つ自社の認証強度の値。空だけを拒む不透明な値で、`Debug` は値を出さない",
    ),
    (
        "OidcStrengthTable",
        "PUBLIC",
        "接続の設定の対応表。外部の値は完全一致の照合だけに使い、`Debug` は値を出さない",
    ),
    (
        "SignedOidcClaims",
        "PUBLIC",
        "署名を検証した `amr`・`acr` の値。表との完全一致の照合だけに使い、`Debug` は値を出さない",
    ),
    (
        "SamlStrengthTable",
        "PUBLIC",
        "接続の設定の対応表。外部の値は完全一致の照合だけに使い、`Debug` は値を出さない",
    ),
    (
        "SamlAuthnContext",
        "PUBLIC",
        "署名の内の認証コンテキストの値。表との完全一致の照合だけに使い、`Debug` は値を出さない",
    ),
    (
        "OidcConnectionConfig",
        "PUBLIC",
        "OIDC の接続の登録の値（issuer・client ID・宛先・方式の名前）。有無の確かめ・URL の形・宛先の許可リストの照合・方式の名前の完全一致に使う。`issuer` は表記をそろえて自社の発行者と比べ、discovery の URL の組み立てにも使う。`Debug` は値を出さない",
    ),
    (
        "OAuthConnectionConfig",
        "PUBLIC",
        "OAuth 2.0 の接続の登録の値（client ID・宛先・方式の名前・識別子の名前空間）。有無・URL の形・名前空間の形・完全一致の照合に使う。名前空間は表記をそろえて自社の発行者と比べる。`Debug` は値を出さない",
    ),
    (
        "SamlConnectionConfig",
        "PUBLIC",
        "SAML の接続の登録の値（識別子・検証鍵・URL）。有無の確かめと署名方式の完全一致に使う。IdP のエンティティ ID は表記をそろえて自社の発行者と比べる。`Debug` は値を出さない",
    ),
];
// 生の文字列・バイト列の引数（`(関数, 引数名, 分類, 理由)`。関数単位で許可する。D-2026-12-12-14）。
const RAW_ARG_NAMES: [(&str, &str, &str, &str); 35] = [
    (
        "authenticate_client_secret_basic",
        "client_id",
        "ID",
        "提示されたクライアントの識別子（OCL-18）。登録との完全一致の検索にだけ使う",
    ),
    (
        "refresh_request",
        "implementation",
        "PUBLIC",
        "契約テストの報告に出す実装の名前（`&'static str`。試験の入口で、判定に使わない）",
    ),
    (
        "refresh_request_report",
        "implementation",
        "PUBLIC",
        "契約テストの報告に出す実装の名前（`&'static str`。試験の入口で、判定に使わない）",
    ),
    (
        "refresh_revocation",
        "implementation",
        "PUBLIC",
        "契約テストの報告に出す実装の名前（`&'static str`。試験の入口で、判定に使わない）",
    ),
    (
        "refresh_revocation_report",
        "implementation",
        "PUBLIC",
        "契約テストの報告に出す実装の名前（`&'static str`。試験の入口で、判定に使わない）",
    ),
    (
        "check_response",
        "observed",
        "SECRET",
        "応答ヘッダの名前と値の組（`Set-Cookie` が混ざりうる）。要求値との一致だけを見て、外へ出さない",
    ),
    (
        "from_registered_sector",
        "value",
        "ID",
        "pairwise の sector の鍵（TASK-707 1/8）。空だけ拒み、保存の鍵になる",
    ),
    (
        "client_id_deemed",
        "value",
        "ID",
        "`client_id` を sector とみなす鍵（TASK-707 1/8）。空だけ拒み、保存の鍵になる",
    ),
    (
        "verify_compact",
        "token",
        "SECRET",
        "JWS の compact の生の値（資格情報。ヘッダの `alg`・`kid` を引き、署名を口に渡す）",
    ),
    (
        "check_compact",
        "token",
        "SECRET",
        "JWS の compact の生の値（資格情報。ヘッダの `alg` だけを許可リストと照合する）",
    ),
    (
        "check_start_request",
        "content_type",
        "PUBLIC",
        "Content-Type の値。形だけ検査する（DGRT-30）",
    ),
    (
        "check_start_request",
        "body",
        "PUBLIC",
        "form の生の本文。形だけ検査する（DGRT-30）",
    ),
    (
        "check_sub_format",
        "sub",
        "PUBLIC",
        "`sub` の値。形だけ検査する",
    ),
    (
        "verify_api_key_recorded",
        "raw",
        "SECRET",
        "API キーの生の値（資格情報。形だけ検査する）",
    ),
    (
        "verify_api_key",
        "raw",
        "SECRET",
        "API キーの生の値（資格情報。形だけ検査する）",
    ),
    (
        "check_before_lookup",
        "raw",
        "SECRET",
        "API キーの生の値（資格情報。形だけ検査する）",
    ),
    (
        "check_registered",
        "requested",
        "PUBLIC",
        "要求された scope の並び",
    ),
    (
        "grant_scope",
        "requested",
        "PUBLIC",
        "要求された scope の並び",
    ),
    (
        "check_cnf_jkt",
        "cnf_jkt",
        "PUBLIC",
        "DPoP の鍵の thumbprint（公開鍵から導く値）",
    ),
    ("check_header_count", "values", "PUBLIC", "ヘッダの値の並び"),
    (
        "verify_nonce",
        "presented",
        "OPAQUE",
        "提示された DPoP の nonce。期待する値との一致だけを見る（AGCR-25）",
    ),
    (
        "check_compact_jwt",
        "value",
        "TOKEN",
        "compact JWT のバイト列",
    ),
    (
        "check_htu",
        "trusted_public_url",
        "PUBLIC",
        "組込み先が渡す公開 URL の設定値",
    ),
    ("check_htm", "request_method", "PUBLIC", "HTTP のメソッド名"),
    (
        "check_authorization_pkce",
        "params",
        "PUBLIC",
        "PKCE の要求のパラメーターの組",
    ),
    ("issue_compact", "payload", "TOKEN", "署名の対象のバイト列"),
    ("issue_for_alg", "payload", "TOKEN", "署名の対象のバイト列"),
    (
        "issue_for_client",
        "payload",
        "TOKEN",
        "署名の対象のバイト列",
    ),
    (
        "consume_state_text",
        "text",
        "OPAQUE",
        "passkey の state の不透明な値（人が書く文ではない）",
    ),
    (
        "consume_login_state",
        "text",
        "OPAQUE",
        "passkey の state の不透明な値（人が書く文ではない）",
    ),
    (
        "consume_finish_state",
        "text",
        "OPAQUE",
        "passkey の state の不透明な値（人が書く文ではない）",
    ),
    (
        "development_for_issuer",
        "iss",
        "PUBLIC",
        "発行者の URL。host が localhost かだけを見る（DPOL-32）",
    ),
    (
        "with_issuer",
        "value",
        "PUBLIC",
        "接続の設定に入れる提供元の発行者の URL。登録の検査が形と一致だけを見る（PLG-42）",
    ),
    (
        "with_authorization_endpoint",
        "value",
        "PUBLIC",
        "接続の設定に入れる提供元の URL。登録の検査が形だけを見る（PLG-42）",
    ),
    (
        "with_provider_issuer",
        "value",
        "PUBLIC",
        "設定に入れる自社の発行者の URL。`validate` が形だけを見る（DPOL-48）",
    ),
];
// 自由文らしい名前の引数（R1。`(関数, 引数, 分類, 理由)`）。分類「自由文」は 0 件を求める。
const FREE_CANDIDATES: [(&str, &str, &str, &str); 6] = [
    (
        "check_start_request",
        "content_type",
        "PUBLIC",
        "Content-Type の値で、人が書く文ではない",
    ),
    (
        "check_start_request",
        "body",
        "PUBLIC",
        "form の生の本文で、人が書く文ではない",
    ),
    (
        "consume_login_state",
        "text",
        "OPAQUE",
        "passkey の state の不透明な値",
    ),
    (
        "consume_finish_state",
        "text",
        "OPAQUE",
        "passkey の state の不透明な値",
    ),
    (
        "consume_state_text",
        "text",
        "OPAQUE",
        "passkey の state の不透明な値",
    ),
    (
        "issue_state",
        "body",
        "OPAQUE",
        "state を包む秘密値の型で、人が書く文ではない",
    ),
];
// 表示専用の自由文の型（`HAPR-9` の操作の欄。実行の前に固定する）。判定の入力に届かないことを確かめる。
const DISPLAY_ONLY: [(&str, &str); 5] = [
    ("DeclaredEnvironment", "申告の環境の文字列。画面に出す値"),
    ("RecordedScopes", "記録した scope の表示"),
    ("RegisteredClient", "登録済みクライアントの申告値"),
    ("ClientName", "クライアントの表示名"),
    ("ApiKeyName", "API キーの名前"),
];
// 除外の表。形（字種と長さの両方）を検査する不透明な ID の型だけを置ける。今は 0 件。
const OPAQUE_ID_EXCLUSIONS: [(&str, &str); 0] = [];
// 注記を運ぶ型は除外できない。
const ATTESTATION_TYPES: [&str; 7] = [
    "ReinviteAttestation",
    "AttestationId",
    "ReinviteConfirmation",
    "AdminReinviteBody",
    "OpsAttestInput",
    "AuditConfirmation",
    "AuditConfirmationId",
];
// 連鎖（J2）の観測した形（`関数|引数|運ぶ型`。`<raw>` は生の文字列）。増減とも見直す。
const CHAIN_OBSERVED: [&str; 14] = [
    "accept_admin_body|body|AdminReinviteBody",
    "accept_ops_attest|input|OpsAttestInput",
    "after_authorization|actor|ActorId",
    "after_authorization|mark|ActorId",
    "after_authorization|mark|ResourceId",
    "after_authorization|resource|ResourceId",
    "approval_input|self|AttestationId",
    "confirm|attestation_id|<raw>",
    "judge_human_approval|mark|ActorId",
    "judge_human_approval|mark|ResourceId",
    "run_admin_operation|actor|ActorId",
    "run_admin_operation|resource|ResourceId",
    "run_admin_operation_recorded|actor|ActorId",
    "run_admin_operation_recorded|resource|ResourceId",
];
// `prompt`・`completion` の正当な使い方。識別子は `(語, 識別子, 理由)`、リテラルは `(ファイルの末尾, 語, 件数の上限, 理由)`。
// 前者は OIDC の `prompt` パラメーターと保留の認可の画面の区分、後者はログイン・復旧の完了。LLM の API ではない。
const LLM_WORD_ALLOW_IDENT: [(&str, &str, &str); 11] = [
    (
        "prompt",
        "PendingAuthzPrompt",
        "保留の認可の画面の区分（OIDC の `prompt`）",
    ),
    (
        "prompt",
        "prompt",
        "OIDC の `prompt` パラメーター・保留の認可の値",
    ),
    ("prompt", "prompt_login", "OIDC の `prompt=login`"),
    ("completion", "RecoveryCompletion", "復旧の完了の記録"),
    ("completion", "completion", "復旧・ログインの完了"),
    ("completion", "completion_at", "復旧の完了の時刻"),
    (
        "completion",
        "completion_n",
        "復旧の完了の番号（契約テストの本番部）",
    ),
    (
        "completion",
        "completion_target",
        "外部ログインの完了先の検査",
    ),
    (
        "completion",
        "verify_completion_target",
        "外部ログインの完了先の検査",
    ),
    (
        "completion",
        "CompletionTargetVerified",
        "外部ログインの完了先の検査の結果",
    ),
    (
        "completion",
        "ExternalLoginCompletionRejected",
        "外部ログインの完了の拒否の区分",
    ),
];
const LLM_WORD_ALLOW_LIT: [(&str, &str, usize, &str); 11] = [
    (
        "db-tests/src/contract/plugin/inspect.rs",
        "prompt",
        1,
        "OIDC の `prompt` の値の検査",
    ),
    (
        "db-tests/src/contract/recovery_flow.rs",
        "completion",
        12,
        "復旧の完了の試験の記述",
    ),
    (
        "db-tests/src/contract/recovery_flow/race.rs",
        "completion",
        4,
        "復旧の完了の試験の記述",
    ),
    (
        "plugin-oidc/src/reauth.rs",
        "prompt",
        2,
        "OIDC の `prompt` の値",
    ),
    (
        "src/auth_event_sink.rs",
        "completion",
        2,
        "外部ログインの完了の拒否の区分",
    ),
    (
        "src/db_contract/pending_authz.rs",
        "prompt",
        2,
        "保留の認可の区分",
    ),
    (
        "src/db_contract/recovery_flow.rs",
        "completion",
        2,
        "復旧の完了の記述",
    ),
    (
        "src/external_login/complete_error.rs",
        "completion",
        6,
        "完了の誤りの区分",
    ),
    (
        "src/external_login/completion_target.rs",
        "completion",
        4,
        "完了先の検査",
    ),
    (
        "src/external_login/connection_status.rs",
        "completion",
        2,
        "接続の状態の記述",
    ),
    (
        "src/external_login/reauth_check.rs",
        "completion",
        2,
        "再認証の確認の記述",
    ),
];

/// 件数の上限に加えて、置く行まで照合するリテラル `(ファイルの末尾, 語, 行（前後の空白を除く）)`。
/// 同じファイルの別の用途に置き換えて、同じ件数で通ることを防ぐ。
const LLM_WORD_LIT_LINES: [(&str, &str, &str); 1] = [(
    "db-tests/src/contract/plugin/inspect.rs",
    "prompt",
    "if lists(&after, \"prompt\", \"login\") {",
)];

// ---- 規則と合否 ----

fn rel(file: &str) -> String {
    file.trim_start_matches("../").to_string()
}

fn arg_has_free_name(n: &str) -> bool {
    let l = n.to_lowercase();
    FREE_WORDS.iter().any(|w| l.contains(w))
}

fn r1_violations(obs: &Obs) -> Vec<String> {
    let mut v = Vec::new();
    for r in &obs.j1 {
        for a in &r.args {
            if (a.raw || !a.carriers.is_empty()) && arg_has_free_name(&a.name) {
                match FREE_CANDIDATES
                    .iter()
                    .find(|c| c.0 == r.name && c.1 == a.name)
                {
                    None => v.push(format!(
                        "R1 {}:{} 関数 {} の引数 {} は自由文らしい名前の文字列で、表に無い",
                        rel(&r.file),
                        r.line,
                        r.name,
                        a.name
                    )),
                    Some(c) if c.2 == "FREE" => v.push(format!(
                        "R1 {}:{} 関数 {} の引数 {} は自由文に分類されている",
                        rel(&r.file),
                        r.line,
                        r.name,
                        a.name
                    )),
                    Some(_) => {}
                }
            }
        }
    }
    v
}

fn r2a_violations(obs: &Obs) -> Vec<String> {
    let mut v = Vec::new();
    for name in PURE_JUDGES {
        let rows: Vec<&FnRow> = obs.j2.iter().filter(|r| r.name == name).collect();
        if rows.is_empty() {
            v.push(format!("R2a 純粋な判定 {name} が見つからない"));
        }
        for r in rows {
            for a in &r.args {
                if a.raw || !a.carriers.is_empty() {
                    v.push(format!(
                        "R2a {}:{} {} の引数 {} は文字列を運ぶ（型 {:?}・生 {}）",
                        rel(&r.file),
                        r.line,
                        r.name,
                        a.name,
                        a.carriers,
                        a.raw
                    ));
                }
                for d in DISPLAY_ONLY {
                    if a.reached.contains(d.0) {
                        v.push(format!(
                            "R2a {}:{} {} の引数 {} は表示専用の型 {} に届く",
                            rel(&r.file),
                            r.line,
                            r.name,
                            a.name,
                            d.0
                        ));
                    }
                }
            }
        }
    }
    v
}

fn chain_observed(obs: &Obs) -> BTreeSet<String> {
    let mut o = BTreeSet::new();
    for r in obs
        .j2
        .iter()
        .filter(|r| !PURE_JUDGES.contains(&r.name.as_str()))
    {
        for a in &r.args {
            if a.raw {
                o.insert(format!("{}|{}|<raw>", r.name, a.name));
            }
            for c in &a.carriers {
                o.insert(format!("{}|{}|{c}", r.name, a.name));
            }
        }
    }
    o
}

fn r2b_violations(obs: &Obs) -> Vec<String> {
    let mut v = Vec::new();
    for n in CHAIN_FNS {
        if !obs.j2.iter().any(|r| r.name == n) {
            v.push(format!("R2b 連鎖の関数 {n} が見つからない"));
        }
    }
    let got = chain_observed(obs);
    let want: BTreeSet<String> = CHAIN_OBSERVED.iter().map(|s| s.to_string()).collect();
    for x in got.difference(&want) {
        v.push(format!("R2b 連鎖に新しく文字列を運ぶ引数: {x}"));
    }
    for x in want.difference(&got) {
        v.push(format!("R2b 連鎖から固定の表の引数が消えた: {x}"));
    }
    v
}

fn r2c_violations(obs: &Obs) -> Vec<String> {
    let mut v = Vec::new();
    for u in &obs.unresolved {
        v.push(format!("R2c 型 {u} を解けない（検査不能）"));
    }
    for r in &obs.j1 {
        for a in &r.args {
            for c in &a.carriers {
                if !CARRIER_CLASSES.iter().any(|t| t.0 == c) {
                    v.push(format!(
                        "R2c {}:{} 関数 {} の引数 {} が運ぶ型 {c} が表に無い",
                        rel(&r.file),
                        r.line,
                        r.name,
                        a.name
                    ));
                }
            }
            if a.raw && !RAW_ARG_NAMES.iter().any(|t| t.0 == r.name && t.1 == a.name) {
                v.push(format!(
                    "R2c {}:{} 関数 {} の生の文字列の引数 {} が表に無い",
                    rel(&r.file),
                    r.line,
                    r.name,
                    a.name
                ));
            }
        }
    }
    v
}

fn display_violations(obs: &Obs) -> Vec<String> {
    DISPLAY_ONLY
        .iter()
        .filter(|d| !obs.defs.contains_key(d.0))
        .map(|d| format!("表示専用の表の型 {} が定義に見つからない", d.0))
        .collect()
}

/// 除外の表の検証。形を検査する不透明な ID の型だけを置ける。注記を運ぶ型・表に無い型・理由の無い行は拒む。
fn exclusion_violations(ex: &[(&str, &str)]) -> Vec<String> {
    let mut v = Vec::new();
    for (t, why) in ex {
        if ATTESTATION_TYPES.contains(t) {
            v.push(format!("除外 {t} は注記を運ぶ型で除外できない"));
        }
        if why.trim().is_empty() {
            v.push(format!("除外 {t} に理由が無い"));
        }
        if !CARRIER_CLASSES.iter().any(|c| c.0 == *t && c.1 == "ID") {
            v.push(format!("除外 {t} は分類 ID の型として表に無い"));
        }
    }
    v
}

fn table_violations() -> Vec<String> {
    let mut v = Vec::new();
    for (t, c, why) in CARRIER_CLASSES {
        if !CLASSES.contains(&c) || why.is_empty() {
            v.push(format!("表 {t}: 分類か理由が不正"));
        }
    }
    for (_f, t, c, why) in RAW_ARG_NAMES {
        if !CLASSES.contains(&c) || why.is_empty() {
            v.push(format!("表 {t}: 分類か理由が不正"));
        }
    }
    for (f, a, c, why) in FREE_CANDIDATES {
        if c == "FREE" || !CLASSES.contains(&c) || why.is_empty() {
            v.push(format!("R1 の表 {f} {a}: 分類が自由文か不正"));
        }
    }
    v
}

fn word_violations(hits: &[Hit]) -> Vec<String> {
    let mut v = Vec::new();
    let mut lit_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for h in hits {
        if h.rule == "R4" {
            v.push(format!(
                "R4 {}:{} 自動承認の語 {}（{}）",
                rel(&h.file),
                h.line,
                h.word,
                h.kind
            ));
            continue;
        }
        if h.kind == "ident" {
            if !LLM_WORD_ALLOW_IDENT
                .iter()
                .any(|a| a.0 == h.word && a.1 == h.name)
            {
                v.push(format!(
                    "R3 {}:{} LLM・AI の語 {}（識別子 {}）が許可の表に無い",
                    rel(&h.file),
                    h.line,
                    h.word,
                    h.name
                ));
            }
        } else {
            if LLM_WORD_LIT_LINES
                .iter()
                .any(|a| rel(&h.file) == a.0 && a.1 == h.word && a.2 != h.name)
            {
                v.push(format!(
                    "R3 {}:{} LLM・AI の語 {} のリテラルが、許可した行に無い",
                    rel(&h.file),
                    h.line,
                    h.word
                ));
            }
            *lit_counts
                .entry((rel(&h.file), h.word.clone()))
                .or_default() += 1;
        }
    }
    for ((file, word), n) in lit_counts {
        let ok = LLM_WORD_ALLOW_LIT
            .iter()
            .any(|a| file == a.0 && a.1 == word && n <= a.2);
        if !ok {
            v.push(format!(
                "R3 {file}: LLM・AI の語 {word} のリテラルが {n} 件で、許可の表に無いか上限を超える"
            ));
        }
    }
    v
}

fn all_violations(obs: &Obs) -> Vec<String> {
    let mut v = table_violations();
    v.extend(r1_violations(obs));
    v.extend(r2a_violations(obs));
    v.extend(r2b_violations(obs));
    v.extend(r2c_violations(obs));
    v.extend(display_violations(obs));
    v.extend(exclusion_violations(&OPAQUE_ID_EXCLUSIONS));
    v
}

// ---- 実ソースの試験 ----

#[test]
fn hapr_9_names_and_types_on_real_sources() {
    let obs = analyze(&real_sources()).unwrap_or_else(|e| panic!("{e}"));
    let v = all_violations(&obs);
    assert!(v.is_empty(), "{} 件:\n{}", v.len(), v.join("\n"));
}

#[test]
fn hapr_8_llm_and_auto_approval_words_on_real_sources() {
    let hits = word_hits(&real_sources()).unwrap_or_else(|e| panic!("{e}"));
    let v = word_violations(&hits);
    assert!(v.is_empty(), "{} 件:\n{}", v.len(), v.join("\n"));
    assert!(
        !hits
            .iter()
            .any(|h| h.rule == "R3" && LLM_WORDS_ADDED.contains(&h.word.as_str())),
        "足した語は本番に 0 件のはず"
    );
}

#[test]
fn scan_floors_and_prod_dirs_match() {
    let obs = analyze(&real_sources()).unwrap();
    assert!(obs.files >= 190, "走査したファイルが少ない: {}", obs.files);
    assert!(obs.j1.len() >= 120, "判定の関数が少ない: {}", obs.j1.len());
    assert!(obs.unresolved.is_empty());
    for n in PURE_JUDGES.iter().chain(CHAIN_FNS.iter()) {
        assert!(obs.j2.iter().any(|r| r.name == *n), "{n} が見つからない");
    }
    let sh = fs::read_to_string("../../scripts/check-crypto-primitives.sh").expect("読める");
    let line = sh
        .lines()
        .find(|l| l.starts_with("PROD_DIRS=("))
        .expect("PROD_DIRS");
    let dirs: Vec<String> = line["PROD_DIRS=(".len()..]
        .trim_end_matches(')')
        .split_whitespace()
        .map(|d| {
            if d == "core" {
                "src".to_string()
            } else {
                format!("../{d}/src")
            }
        })
        .collect();
    assert_eq!(dirs, PROD_SRC.to_vec());
}

#[test]
fn display_only_and_exclusions_are_fixed_before_running() {
    // 注記を運ぶ型と表示専用の型は交わらない。除外の表は注記の型を持てない。
    for t in ATTESTATION_TYPES {
        assert!(!DISPLAY_ONLY.iter().any(|d| d.0 == t));
    }
    for c in CARRIER_CLASSES.iter().filter(|c| c.1 == "ATTEST") {
        assert!(
            ATTESTATION_TYPES.contains(&c.0),
            "{} は注記の型の一覧に無い",
            c.0
        );
    }
}

// ---- 対照 ----

fn syn(src: &str) -> Obs {
    analyze(&[("syn.rs".to_string(), src.to_string())]).expect("合成のソースは読める")
}

fn has(v: &[String], rule: &str) -> bool {
    v.iter().any(|s| s.starts_with(rule))
}

#[test]
fn synthetic_positive_controls() {
    // R1: 自由文らしい名前の文字列。
    let o = syn("pub fn verify_x(comment: &str) -> bool { true }");
    assert!(has(&r1_violations(&o), "R1"));
    // R2a: 純粋な判定に文字列。包んだ型・別名・列挙子の中も数える。
    for src in [
        "pub fn judge_conditions(note: &str) -> bool { true }",
        "pub struct In { pub note: String }\nconst fn judge_conditions(i: In) -> bool { true }",
        "pub struct W(String);\npub struct In { pub w: Option<W> }\nconst fn judge_conditions(i: In) -> bool { true }",
        "type Alias = Vec<u8>;\nconst fn judge_conditions(i: Alias) -> bool { true }",
        "pub enum E { A(String), B }\nconst fn judge_conditions(i: E) -> bool { true }",
        "const fn judge_conditions<T: AsRef<str>>(i: T) -> bool { true }",
        "const fn judge_conditions(i: &impl AsRef<str>) -> bool { true }",
        // 具体化した `Self` を引数にする（HAPR-9）。
        "pub struct G<T>(T);\nimpl G<String> { const fn judge_conditions(a: Self) -> bool { true } }",
        "pub struct W<T = String>(T);\nconst fn judge_conditions(i: W) -> bool { true }",
    ] {
        let o = syn(src);
        assert!(has(&r2a_violations(&o), "R2a"), "検知されない: {src}");
    }
    // 境界なし・Clone 境界・既定型 String の総称型は検査不能（HAPR-9）。
    for src in [
        "const fn judge_conditions<T>(i: T) -> bool { true }",
        "const fn judge_conditions<T: Clone>(i: T) -> bool { true }",
        "const fn judge_conditions<T = String>(i: T) -> bool { true }",
        "const fn judge_conditions<T: std::fmt::Display>(i: T) -> bool { true }",
        "const fn judge_conditions<T: ToString>(i: T) -> bool { true }",
        "const fn judge_conditions(i: impl std::fmt::Display) -> bool { true }",
        "const fn judge_conditions(i: impl Clone) -> bool { true }",
        "const fn judge_conditions(i: &impl Clone) -> bool { true }",
        "const fn judge_conditions(i: Option<impl Clone + Send>) -> bool { true }",
        "const fn judge_conditions(i: &dyn std::fmt::Display) -> bool { true }",
        "const fn judge_conditions(i: Box<dyn std::fmt::Display>) -> bool { true }",
        "const fn judge_conditions(i: &dyn Clone) -> bool { true }",
        // 構造体の欄・型別名の中の dyn も検査する（HAPR-9）。
        "pub struct W { pub b: Box<dyn std::fmt::Display> }\nconst fn judge_conditions(i: W) -> bool { true }",
        "type A = Box<dyn std::fmt::Display>;\nconst fn judge_conditions(i: A) -> bool { true }",
        "pub struct W { pub b: Box<dyn std::fmt::Display> }\nconst fn judge_conditions(i: Option<W>) -> bool { true }",
        // 既定型が文字列のラッパーを型引数を省いて渡す（HAPR-9）。
        "pub struct W<T = Mystery>(T);\nconst fn judge_conditions(i: W) -> bool { true }",
    ] {
        let o = syn(src);
        assert!(
            r2c_violations(&o).iter().any(|s| s.contains("検査不能")),
            "検知されない: {src}"
        );
    }
    // 総称型の impl の中の `Self` 引数は展開後も未解決の型引数を検査不能にする（HAPR-9）。
    for src in [
        "pub struct W<T>(T);\nimpl<T> W<T> { pub const fn judge_conditions(a: Self) -> bool { true } }",
        "pub struct W<T>(T);\nimpl<T: Clone> W<T> { pub const fn judge_conditions(a: Self) -> bool { true } }",
    ] {
        let o = syn(src);
        assert!(
            r2c_violations(&o).iter().any(|s| s.contains("検査不能")),
            "検知されない: {src}"
        );
    }
    // 同じ型の異なる具体化は別に走査する（先の欄が W<u32>、後の欄が既定型 String の W。HAPR-9）。
    for src in [
        "pub struct W<T = String>(T);\npub struct In { pub a: W<u32>, pub b: W }\nconst fn judge_conditions(i: In) -> bool { true }",
        "pub struct W<T = String>(T);\nconst fn judge_conditions(a: W<u32>, b: W) -> bool { true }",
    ] {
        let o = syn(src);
        assert!(has(&r2a_violations(&o), "R2a"), "検知されない: {src}");
    }
    // 明示した型引数には既定型を当てない（HAPR-9）。
    let w = "pub struct W<T = String>(T);\n";
    let o = syn(&format!("{w}pub const fn verify_w(i: W<u32>) {{}}"));
    assert!(r2c_violations(&o).is_empty(), "{:?}", r2c_violations(&o));
    let o = syn(&format!("{w}pub const fn verify_w(i: W) {{}}"));
    assert!(!r2c_violations(&o).is_empty(), "既定型の文字列が通る");
    // 先行する型引数を既定型へ代入する（`U = T`。HAPR-9）。
    let w2 = "pub struct W<T, U = T>(T, U);\n";
    let o = syn(&format!("{w2}pub const fn verify_w(i: W<u32>) {{}}"));
    assert!(r2c_violations(&o).is_empty(), "{:?}", r2c_violations(&o));
    let o = syn(&format!("{w2}pub const fn verify_w(i: W<String>) {{}}"));
    assert!(!r2c_violations(&o).is_empty(), "文字列が通る");
    assert!(GENERIC_PASSTHROUGH.iter().all(|g| !g.2.is_empty()));
    // 各エントリは実際に当たる（当たらない行は外す）。
    for (func, g, _) in GENERIC_PASSTHROUGH {
        // 公開関数にして J1 の走査対象へ登録されることを確かめる（HAPR-9）。
        let src = format!("pub const fn {func}<{g}>(i: {g}) -> bool {{ true }}");
        let o = syn(&src);
        assert!(o.j1.iter().any(|r| r.name == func), "走査対象外: {func}");
        assert!(r2c_violations(&o).is_empty(), "除外が効かない: {func}");
        // 許可の無い名前なら同じ形が検査不能になる。
        let src = format!("pub const fn judge_conditions<{g}>(i: {g}) -> bool {{ true }}");
        assert!(
            r2c_violations(&syn(&src))
                .iter()
                .any(|s| s.contains("検査不能")),
            "許可なしで拒否されない: {func}"
        );
    }
    // 関連型は境界まで解けないので検査不能にする（HAPR-9）。
    let o = syn("const fn judge_conditions<F: Fn() -> String>(f: F::Output) -> bool { true }");
    assert!(r2c_violations(&o).iter().any(|s| s.contains("検査不能")));
    // 同じ行の同じ語のリテラルも出現ごとに数える（HAPR-8）。
    let h = word_hits(&[(
        "syn.rs".into(),
        "fn f() { let a = (\"llm\", \"llm\"); }".into(),
    )])
    .unwrap();
    assert_eq!(h.iter().filter(|x| x.kind == "lit").count(), 2);
    // raw C 文字列の中身は文字列として読む（edition 2024）。
    let h = word_hits(&[("syn.rs".into(), "fn f() { let a = cr\"openai\"; }".into())]).unwrap();
    assert!(h.iter().any(|x| x.kind == "lit" && x.word == "openai"));
    // 受け手の型の中身も数える（`self`）。
    let o = syn("pub struct S { pub t: String }\nimpl S { fn approval_input(&self) -> u8 { 0 } }");
    assert!(chain_observed(&o).contains("approval_input|self|S"));
    // R2c: 表に無い型・生の引数・解けない型。
    let o = syn("pub struct Novel(String);\npub fn verify_y(n: Novel) {}");
    assert!(has(&r2c_violations(&o), "R2c"));
    let o = syn("pub fn verify_z(zzz_unknown: Mystery) {}");
    assert!(r2c_violations(&o).iter().any(|s| s.contains("検査不能")));
    // 除外の検証: 注記を運ぶ型・表に無い型・理由なし。
    assert!(!exclusion_violations(&[("AttestationId", "x")]).is_empty());
    assert!(!exclusion_violations(&[("ActorId", "")]).is_empty());
    assert!(!exclusion_violations(&[("NoSuchType", "x")]).is_empty());
    // 表示専用の型が純粋な判定の入力に届く。
    let o = syn(
        "pub struct ClientName(String);\nconst fn judge_confirmation(c: ClientName) -> u8 { 0 }",
    );
    assert!(r2a_violations(&o).iter().any(|s| s.contains("表示専用")));
    // R3・R4。
    let h = word_hits(&[(
        "syn.rs".into(),
        "pub fn openai_client() { let u = \"https://api.openai.com/v1\"; }".into(),
    )])
    .unwrap();
    assert!(
        h.iter().any(|x| x.rule == "R3" && x.kind == "ident") && h.iter().any(|x| x.kind == "lit")
    );
    assert!(has(&word_violations(&h), "R3"));
    for src in [
        "fn auto_approve() {}",
        "enum E { ApprovedByAi }",
        "fn f() { let a = \"skip-auth\"; }",
        "fn bypass() {}",
        "struct AutoGrantBot;",
    ] {
        let h = word_hits(&[("syn.rs".into(), src.into())]).unwrap();
        assert!(has(&word_violations(&h), "R4"), "検知されない: {src}");
    }
    let h = word_hits(&[("syn.rs".into(), "struct OpenAI;".into())]).unwrap();
    assert!(has(&word_violations(&h), "R3"));
}

#[test]
fn synthetic_negative_controls() {
    // コメント・部分文字列・試験部は数えない。許可の表の識別子は通る。
    let srcs = [
        "// openai llm auto_approve\nfn f() {}",
        "fn enrollment() {}",
        "fn prompt_login() {}",
        "#[cfg(test)]\nmod t { fn openai() {} }",
        "fn auto_scale() {}",
    ];
    for src in srcs {
        let h = word_hits(&[("syn.rs".into(), src.into())]).unwrap();
        assert!(word_violations(&h).is_empty(), "誤検知: {src}");
    }
    // 読み取りの形: `&self`・複数行の署名・総称の `->`・数値だけの引数。
    let o = syn(
        "pub struct S;\nimpl S {\n pub fn verify_a(\n  &self,\n  n: u32,\n  f: impl Fn(u8) -> bool,\n ) -> Result<(), ()> { Ok(()) }\n}",
    );
    assert!(r1_violations(&o).is_empty() && r2c_violations(&o).is_empty());
    let row =
        o.j1.iter()
            .find(|r| r.name == "verify_a")
            .expect("見つかる");
    assert_eq!(row.args.len(), 2);
    // 試験部の関数は数えない。
    let o = syn("#[cfg(test)]\nmod t { pub fn verify_b(comment: &str) {} }");
    assert!(o.j1.is_empty());
    // 数値の判定は違反でない。
    let o = syn(
        "const fn judge_conditions(a: u32, b: bool) -> bool { b }\nconst fn judge_confirmation(a: u8) -> u8 { a }",
    );
    assert!(r2a_violations(&o).is_empty());
    // 読めない形は検査不能で失敗にする。
    assert!(analyze(&[("syn.rs".into(), "#[cfg(test)]\nfn broken(".into())]).is_err());
}

fn mutate(srcs: &mut [(String, String)], file_end: &str, from: &str, to: &str) {
    let (_, s) = srcs
        .iter_mut()
        .find(|(f, _)| f.ends_with(file_end))
        .expect("ファイルがある");
    assert!(s.contains(from), "変異の位置が無い: {from}");
    *s = s.replacen(from, to, 1);
}

#[test]
fn real_source_mutations_are_detected() {
    let base = real_sources();
    // 1: judge_conditions に生の文字列の引数。
    let mut s = base.clone();
    mutate(
        &mut s,
        "host_authorizer/human_approval.rs",
        "fn judge_conditions(",
        "fn judge_conditions(note: &str, ",
    );
    assert!(has(&r2a_violations(&analyze(&s).unwrap()), "R2a"));
    // 2: 判定の入力に包んだ文字列の欄。
    let mut s = base.clone();
    mutate(
        &mut s,
        "host_authorizer/human_approval.rs",
        "struct HumanApprovalInput {",
        "struct HumanApprovalInput {\n    pub(crate) note: String,",
    );
    assert!(has(&r2a_violations(&analyze(&s).unwrap()), "R2a"));
    // 3: 連鎖に新しく文字列を運ぶ引数。
    let mut s = base.clone();

    mutate(
        &mut s,
        "host_authorizer/human_approval.rs",
        "pub(crate) fn judge_human_approval(",
        "pub(crate) fn judge_human_approval(memo: &str, ",
    );
    assert!(has(&r2b_violations(&analyze(&s).unwrap()), "R2b"));
    // 4: 本番に LLM の語。
    let mut s = base;
    s.push(("src/injected.rs".into(), "pub fn call_llm() {}".into()));
    assert!(has(&word_violations(&word_hits(&s).unwrap()), "R3"));
}

#[test]
fn a_literal_bound_to_a_line_is_rejected_elsewhere() {
    let hits = |line: &str| {
        let file = "../db-tests/src/contract/plugin/inspect.rs".to_string();
        let src = format!("fn f() {{\n    {line}\n}}\n");
        word_violations(&word_hits(&[(file, src)]).unwrap())
    };
    assert!(hits("if lists(&after, \"prompt\", \"login\") {}").len() == 1);
    assert!(hits("if lists(&after, \"prompt\", \"login\") {\n    }").is_empty());
    assert!(has(&hits("send(\"prompt\");"), "R3"));
}
