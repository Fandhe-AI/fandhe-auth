//! 失敗の表示の面に理由を示す文言が出ないことの走査（#5817・`TASK-773` の 7/10。参照: `UISF-4`・`UISF-31`・`UISF-32`・`UISF-34`・`THRT-25`・`SECR-11`）。
//!
//! 読み方: 本体は画面を持たない（`LIB-1`）。走査するのは、表示の面へ出うる本番コード、つまり
//! 識別子 `UniformFailure` を使う本番部の文字列リテラルと出口。理由の語は理由の型の列挙子名から導く。
//! 規則: W1 理由の語のリテラル、W2 非 ASCII のリテラル（文言の本文は本体に無い）、
//! W3 `Debug` の固定（型名 1 つだけ）、W4 文字列の出口（`Display`・`ToString`・文字列を返す `fn`）。
//! 例外は 2 つだけ: `LoginFailureReason::audit_label`（監査の記録の口。`D-2026-11-30-5`・`D-2026-12-01-3`）と、
//! 行が `reason = "` で始まる lint の理由。
//!
//! 範囲外: `UISF-29`（移管済み）、`UISF-30`（`approval_confirmation` の試験）、`UISF-26`・表示比較（`docs/records/task-773-display-compare.md`）、
//! 応答時間（`docs/records/task-773-response-time.md`）、本番の結線（#5810・#6236）、組込み先の画面。
//!
//! 限界: 文字列の照合で、マクロ生成と `include_str!` は見えない。`UniformFailure` を使うファイルだけが対象。
//! 〔仮想〕の確認で、`UISF-4` などを満たした根拠でも確定でもない（`ACPT-7`）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。
//! 失敗の文言にはファイル・規則・行番号だけを出し、リテラルの本文は出さない。

use std::collections::BTreeSet;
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
const REQUIRED_TARGETS: [&str; 5] = [
    "src/uniform_failure.rs",
    "src/first_enrollment.rs",
    "src/invitation.rs",
    "src/invitation/binding.rs",
    "src/invitation/finish.rs",
];
// 書いた時点の実測の下限。空振りで通らない床で、緩めない。
const MIN_REASON_TYPES: usize = 5;
const MIN_FORBIDDEN_PHRASES: usize = 20;
const MIN_LITERALS: usize = 20;
const MIN_DEBUG_IMPLS: usize = 7;
const EXTRA_GUARDED: [&str; 6] = [
    "UniformFailure",
    "FailureMessageKey",
    "RegisterFinishRejection",
    "RegisterFinishError",
    "RegistrationBindingFailure",
    "RegistrationResponseRejection",
];
// `UISF-4` が名指す内部の理由の形と、`PKEY-14` の監査の語（語の並び）。
const FIXED_PHRASES: [&str; 3] = ["invalid rp origin", "login start", "state kind"];

struct Lit {
    pos: usize,
    text: String,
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
                    || (c[i - 1] == 'b' && (i < 2 || !ident(c[i - 2])))) =>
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
                    decoded: raw.clone(),
                    text: raw,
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
                lits.push(Lit {
                    pos: i,
                    text,
                    decoded,
                });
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
        return Err("`#[cfg(test)]` の直後が mod ではない（検査不能）".into());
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

fn contains_phrase(tokens: &[String], phrase: &[String]) -> bool {
    !phrase.is_empty() && tokens.windows(phrase.len()).any(|w| w == phrase)
}

fn is_status_code(t: &str) -> bool {
    t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit()) && matches!(t.as_bytes()[0], b'1'..=b'5')
}

fn strip_attrs(body: &str) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < body.len() {
        if body[i..].starts_with("#[") {
            i = match_close(body, i + 1).map_or(body.len(), |c| c + 1);
        } else {
            out.push(body.as_bytes()[i] as char);
            i += 1;
        }
    }
    out
}

/// 名前が `FailureReason`・`RejectReason` で終わる列挙と、その列挙子名。
fn reason_enums(p: &Prod) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for at in find_words(&p.masked, "enum") {
        let name = read_ident(&p.masked, skip_ws(&p.masked, at + 4)).to_string();
        if !(name.ends_with("FailureReason") || name.ends_with("RejectReason")) {
            continue;
        }
        let Some(open) = p.masked[at..].find('{').map(|o| at + o) else {
            continue;
        };
        let Some(close) = match_close(&p.masked, open) else {
            continue;
        };
        let body = strip_attrs(&p.masked[open + 1..close]);
        let (mut depth, mut seg, mut variants) = (0, String::new(), Vec::new());
        for ch in body.chars().chain([',']) {
            match ch {
                '(' | '{' | '[' => depth += 1,
                ')' | '}' | ']' => depth -= 1,
                _ => {}
            }
            if ch == ',' && depth == 0 {
                let v = seg.trim();
                if !v.is_empty() {
                    variants.push(read_ident(v, 0).to_string());
                }
                seg.clear();
            } else {
                seg.push(ch);
            }
        }
        out.push((name, variants));
    }
    out
}

struct Universe {
    reason_types: BTreeSet<String>,
    guarded: BTreeSet<String>,
    phrases: Vec<Vec<String>>,
}

impl Universe {
    fn from_prods(prods: &[&Prod]) -> Self {
        let mut reason_types = BTreeSet::new();
        let mut phrases: BTreeSet<Vec<String>> = BTreeSet::new();
        for p in prods {
            for (name, variants) in reason_enums(p) {
                reason_types.insert(name);
                phrases.extend(variants.iter().map(|v| words(v)));
            }
        }
        phrases.extend(FIXED_PHRASES.iter().map(|s| words(s)));
        let mut guarded = reason_types.clone();
        guarded.extend(EXTRA_GUARDED.iter().map(|s| (*s).to_string()));
        Self {
            reason_types,
            guarded,
            phrases: phrases.into_iter().collect(),
        }
    }
}

/// 型の文字列から `&`・ライフタイム・`mut` と総称の引数を除き、`::` の末尾の識別子を返す。
fn last_segment(t: &str) -> &str {
    let mut t = t.trim_start();
    loop {
        let before = t;
        t = t.trim_start_matches('&').trim_start();
        if t.starts_with('\'') {
            t = t[1..].trim_start_matches(is_id_char).trim_start();
        }
        t = t.strip_prefix("mut ").unwrap_or(t).trim_start();
        if t == before {
            break;
        }
    }
    let t = t.split(['<', ' ']).next().unwrap_or("");
    t.rsplit("::").next().unwrap_or("")
}

fn is_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

struct Impl {
    trait_text: Option<String>,
    target: String,
    body: (usize, usize),
}

fn impls(p: &Prod) -> Vec<Impl> {
    let m = &p.masked;
    let mut out = Vec::new();
    for at in find_words(m, "impl") {
        let Some(open) = m[at..].find(['{', ';']).map(|o| at + o) else {
            continue;
        };
        if m.as_bytes()[open] != b'{' {
            continue;
        }
        let Some(close) = match_close(m, open) else {
            continue;
        };
        let header = m[at + 4..open]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let header = header.split(" where ").next().unwrap().to_string();
        let mut h = header.trim_start();
        if h.starts_with('<') {
            let mut depth = 0;
            let mut end = h.len();
            for (k, ch) in h.char_indices() {
                match ch {
                    '<' => depth += 1,
                    '>' => {
                        depth -= 1;
                        if depth == 0 {
                            end = k + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            h = h[end..].trim_start();
        }
        let (trait_text, target_text) = match h.rsplit_once(" for ") {
            Some((t, x)) => (Some(t.replace(' ', "")), x.trim().to_string()),
            None => (None, h.trim().to_string()),
        };
        let target = last_segment(&target_text).to_string();
        out.push(Impl {
            trait_text,
            target,
            body: (open, close),
        });
    }
    out
}

fn fns_returning_text(p: &Prod, body: (usize, usize)) -> Vec<(String, usize)> {
    let m = &p.masked;
    let mut out = Vec::new();
    for at in find_words(&m[body.0..body.1], "fn") {
        let at = body.0 + at;
        let name = read_ident(m, skip_ws(m, at + 2)).to_string();
        let end = m[at..].find(['{', ';']).map_or(m.len(), |o| at + o);
        if let Some((_, ret)) = m[at..end].split_once("->") {
            let tokens: Vec<&str> = ret.split(|c: char| !is_id(c as u8)).collect();
            if tokens
                .iter()
                .any(|t| matches!(*t, "str" | "String" | "Cow"))
            {
                out.push((name, at));
            }
        }
    }
    out
}

/// `LoginFailureReason::audit_label` の本体の範囲（監査の記録の口。`D-2026-11-30-5` の (3)(b)(c)）。
fn audit_label_range(p: &Prod, all: &[Impl]) -> Option<(usize, usize)> {
    let im = all
        .iter()
        .find(|i| i.trait_text.is_none() && i.target == "LoginFailureReason")?;
    let at = find_words(&p.masked[im.body.0..im.body.1], "audit_label")
        .into_iter()
        .map(|a| im.body.0 + a)
        .find(|&a| {
            let before = p.masked[..a].trim_end();
            before.ends_with("fn") && !before[..before.len() - 2].ends_with(is_id_char)
        })?;
    let open = p.masked[at..].find('{').map(|o| at + o)?;
    Some((open, match_close(&p.masked, open)?))
}

/// `#[...]`・`#![...]` の括弧の内側の範囲。
fn attr_ranges(p: &Prod) -> Vec<(usize, usize)> {
    let m = &p.masked;
    let mut out = Vec::new();
    for (i, _) in m.match_indices('#') {
        let rest = m[i + 1..].trim_start_matches('!');
        let open = m.len() - rest.len();
        if rest.starts_with('[')
            && let Some(close) = match_close(m, open)
        {
            out.push((open, close));
        }
    }
    out
}

fn is_exempt(p: &Prod, l: &Lit, label: Option<(usize, usize)>, attrs: &[(usize, usize)]) -> bool {
    label.is_some_and(|(a, b)| l.pos > a && l.pos < b)
        || (p.line_prefix(l.pos).trim() == "reason ="
            && attrs.iter().any(|(a, b)| l.pos > *a && l.pos < *b))
}

struct Report {
    violations: Vec<String>,
    literals: usize,
    debug_impl_types: BTreeSet<String>,
}

fn check(file: &str, p: &Prod, u: &Universe) -> Report {
    let all = impls(p);
    let label = audit_label_range(p, &all);
    let attrs = attr_ranges(p);
    let mut v = Vec::new();
    let mut literals = 0;
    let mut debug_impl_types = BTreeSet::new();
    for l in &p.lits {
        if is_exempt(p, l, label, &attrs) {
            continue;
        }
        literals += 1;
        let line = p.line(l.pos);
        let tokens = words(&l.decoded);
        if u.phrases.iter().any(|ph| contains_phrase(&tokens, ph))
            || tokens.iter().any(|t| is_status_code(t))
        {
            v.push(format!("{file}:{line}: W1 理由を示す語のリテラル"));
        }
        if !l.text.is_ascii() || l.text.contains("\\u{") {
            v.push(format!("{file}:{line}: W2 非 ASCII のリテラル"));
        }
    }
    for at in find_words(&p.masked, "derive") {
        let Some(close) = p.masked[at..].find(']').map(|o| at + o) else {
            continue;
        };
        if find_words(&p.masked[at..close], "Debug").is_empty() {
            continue;
        }
        let item = ["struct", "enum"]
            .iter()
            .flat_map(|k| find_words(&p.masked, k).into_iter().filter(|i| *i > close))
            .min();
        if let Some(i) = item {
            let kw_len = if p.masked[i..].starts_with("enum") {
                4
            } else {
                6
            };
            let name = read_ident(&p.masked, skip_ws(&p.masked, i + kw_len));
            if u.guarded.contains(name) {
                v.push(format!(
                    "{file}:{}: W3 derive(Debug) は使わない",
                    p.line(at)
                ));
            }
        }
    }
    for im in &all {
        let line = p.line(im.body.0);
        let tt = im.trait_text.as_deref().unwrap_or("");
        if u.guarded.contains(&im.target) && tt.ends_with("Debug") && !tt.contains("Debug<") {
            debug_impl_types.insert(im.target.clone());
            let own: Vec<&Lit> = p
                .lits
                .iter()
                .filter(|l| l.pos > im.body.0 && l.pos < im.body.1)
                .collect();
            if own.len() != 1 || own[0].text != im.target || !only_write_str(&p.masked, im.body) {
                v.push(format!(
                    "{file}:{line}: W3 Debug の出力が型名だけの 1 リテラルではない"
                ));
            }
        }
        let text_out = matches!(im.target.as_str(), "String" | "str" | "Cow");
        let mentions_guarded = u.guarded.iter().any(|g| !find_words(tt, g).is_empty());
        if text_out && mentions_guarded && im.trait_text.is_some() {
            v.push(format!("{file}:{line}: W4 理由の型から文字列への変換"));
        }
        if u.guarded.contains(&im.target)
            && [
                "Display",
                "ToString",
                "AsRef<str>",
                "AsRef<String>",
                "Into<String>",
                "Into<&",
                "Borrow<str>",
            ]
            .iter()
            .any(|t| tt.contains(t))
        {
            v.push(format!("{file}:{line}: W4 文字列の出口の trait"));
        }
        if u.guarded.contains(&im.target) {
            for (name, at) in fns_returning_text(p, im.body) {
                let exempt = im.target == "LoginFailureReason"
                    && im.trait_text.is_none()
                    && name == "audit_label";
                if !exempt {
                    v.push(format!("{file}:{}: W4 文字列を返す fn", p.line(at)));
                }
            }
        }
    }
    Report {
        violations: v,
        literals,
        debug_impl_types,
    }
}

/// impl の本体が `fn fmt` 1 つだけで、その中身が `<識別子>.write_str(<リテラル>)` の 1 式だけか。
/// 列挙子の値・監査ラベルなど、固定出力以外を足す実装を落とす（THRT-25・SECR-11）。
fn only_write_str(m: &str, body: (usize, usize)) -> bool {
    let inner = &m[body.0 + 1..body.1];
    let Some(f) = find_words(inner, "fn").first().copied() else {
        return false;
    };
    if !inner[..f].trim().is_empty() {
        return false;
    }
    let Some(open) = inner[f..].find('{').map(|o| f + o) else {
        return false;
    };
    let Some(close) = match_close(inner, open) else {
        return false;
    };
    if !inner[close + 1..].trim().is_empty() {
        return false;
    }
    let stmt: String = inner[open + 1..close]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let stmt = stmt.trim_end_matches(';');
    match stmt.split_once(".write_str(\"") {
        Some((recv, rest)) => !recv.is_empty() && recv.bytes().all(is_id) && rest == "\")",
        None => false,
    }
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

struct Target {
    file: String,
    prod: Prod,
}

/// `UniformFailure` を識別子として使う本番ファイル（`#[cfg(test)] mod x;` の試験ファイルを除く）。
fn targets() -> Vec<Target> {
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
        loaded.push((f.clone(), src, lx));
    }
    let mut out = Vec::new();
    for (f, src, lx) in loaded {
        if excluded.iter().any(|e| f.starts_with(e))
            || find_words(&lx.masked, "UniformFailure").is_empty()
        {
            continue;
        }
        let prod = production(&src).unwrap_or_else(|e| panic!("{}: 検査不能: {e}", f.display()));
        if find_words(&prod.masked, "UniformFailure").is_empty() {
            continue;
        }
        out.push(Target {
            file: f.display().to_string(),
            prod,
        });
    }
    out
}

fn universe_of(t: &[Target]) -> Universe {
    Universe::from_prods(&t.iter().map(|x| &x.prod).collect::<Vec<_>>())
}

fn real_source(file: &str) -> String {
    fs::read_to_string(file).unwrap_or_else(|_| panic!("{file} を読めない"))
}

/// 合成の 1 ファイルを、そのファイル自身から導いた理由の型で検査する。
fn synthetic(src: &str) -> Vec<String> {
    let p = production(src).expect("合成のソースは読める");
    let u = Universe::from_prods(&[&p]);
    check("synthetic.rs", &p, &u).violations
}

fn rules(v: &[String]) -> Vec<&'static str> {
    v.iter()
        .filter_map(|s| match s.split(": ").nth(1)?.split(' ').next()? {
            "W1" => Some("W1"),
            "W2" => Some("W2"),
            "W3" => Some("W3"),
            "W4" => Some("W4"),
            _ => None,
        })
        .collect()
}

#[test]
fn uisf_4_no_reason_words_in_failure_display_sources() {
    let t = targets();
    let u = universe_of(&t);
    let bad: Vec<String> = t
        .iter()
        .flat_map(|x| check(&x.file, &x.prod, &u).violations)
        .collect();
    assert!(
        bad.is_empty(),
        "失敗の表示の面に理由の文言が出うる箇所: {bad:#?}"
    );
}

#[test]
fn uisf_4_scan_floors() {
    let t = targets();
    let u = universe_of(&t);
    for need in REQUIRED_TARGETS {
        assert!(
            t.iter().any(|x| x.file == need),
            "必須の対象が走査に入っていない: {need}"
        );
    }
    assert!(
        u.reason_types.len() >= MIN_REASON_TYPES,
        "理由の型が少ない: {}",
        u.reason_types.len()
    );
    assert!(
        u.phrases.len() >= MIN_FORBIDDEN_PHRASES,
        "禁止の語が少ない: {}",
        u.phrases.len()
    );
    let reports: Vec<Report> = t.iter().map(|x| check(&x.file, &x.prod, &u)).collect();
    let lits: usize = reports.iter().map(|r| r.literals).sum();
    assert!(lits >= MIN_LITERALS, "走査したリテラルが少ない: {lits}");
    let dbg: BTreeSet<String> = reports
        .into_iter()
        .flat_map(|r| r.debug_impl_types)
        .collect();
    assert!(
        dbg.len() >= MIN_DEBUG_IMPLS,
        "Debug の実装を見つけた型が少ない: {dbg:?}"
    );
}

#[test]
fn w1_synthetic_reason_words_are_detected() {
    let base = "enum XFailureReason { CodeRejected, UnknownHandle }\n";
    let hit = |lit: &str| {
        rules(&synthetic(&format!(
            "{base}fn f() -> u8 {{ g(\"{lit}\") }}"
        )))
    };
    assert_eq!(hit("code rejected"), ["W1"]);
    assert_eq!(hit("unknown_handle"), ["W1"]);
    assert_eq!(hit("CodeRejected"), ["W1"]);
    assert_eq!(hit("HTTP 401"), ["W1"]);
    assert_eq!(hit("login_start"), ["W1"]);
    // エスケープされた語（`\x63` = c、`\u{65}` = e）も復号して照合する。
    assert_eq!(hit("\\x63ode rejected"), ["W1"]);
    assert_eq!(hit("code r\\u{65}jected"), ["W1", "W2"]);
    assert_eq!(hit("unknown\\x5fhandle"), ["W1"]);
    // 語境界の陰性対照: `rejected` と `reject` は別の語。
    assert!(hit("InviteRejectReason").is_empty());
    assert!(hit("login_failed").is_empty());
}

// PKEY-14: 列挙子名に無い監査の語 `state_kind` は固定の語の並びで拾う。
#[test]
fn w1_synthetic_state_kind_word_is_detected() {
    let src = "enum XFailureReason { CodeRejected }\nfn f() -> u8 { g(\"state_kind\") }";
    assert_eq!(rules(&synthetic(src)), ["W1"]);
}

#[test]
fn w1_synthetic_exempt_contexts_are_not_detected() {
    let base = "enum XFailureReason { CodeRejected }\n";
    let in_test = format!("{base}#[cfg(test)]\nmod t {{ fn f() {{ g(\"code rejected\"); }} }}\n");
    assert!(synthetic(&in_test).is_empty());
    let in_comment = format!("{base}// \"code rejected\"\n/// \"code rejected\"\nfn f() {{}}\n");
    assert!(synthetic(&in_comment).is_empty());
    let in_reason = format!("{base}#[expect(\n    reason = \"code rejected\"\n)]\nfn f() {{}}\n");
    assert!(synthetic(&in_reason).is_empty());
    let label = "enum LoginFailureReason { CodeRejected }\nimpl LoginFailureReason {\n    fn audit_label(&self) -> &'static str { \"auth_rejected:code_rejected\" }\n}\n";
    assert!(synthetic(label).is_empty());
    // audit_label でも別の型なら例外にならない。
    let other = label.replace("impl LoginFailureReason", "impl YFailureReason");
    let other = format!("{other}enum YFailureReason {{ CodeRejected }}\n");
    assert_eq!(rules(&synthetic(&other)), ["W1", "W4"]);
}

#[test]
fn w2_synthetic_non_ascii_literal_is_detected() {
    assert_eq!(
        rules(&synthetic("fn f() { g(\"ログインに失敗しました\"); }")),
        ["W2"]
    );
    assert_eq!(rules(&synthetic("fn f() { g(r#\"期限切れ\"#); }")), ["W2"]);
}

#[test]
fn w3_synthetic_debug_must_be_the_type_name_only() {
    let ok = "struct UniformFailure;\nimpl fmt::Debug for UniformFailure {\n fn fmt(&self, f: &mut F) -> R { f.write_str(\"UniformFailure\") }\n}\n";
    assert!(synthetic(ok).is_empty());
    let leaky = ok.replace("\"UniformFailure\"", "\"UniformFailure(expired)\"");
    assert_eq!(rules(&synthetic(&leaky)), ["W3"]);
    let two = ok.replace(
        "f.write_str(\"UniformFailure\")",
        "f.write_str(\"UniformFailure\"); f.write_str(\"x\")",
    );
    assert_eq!(rules(&synthetic(&two)), ["W3"]);
    let extra = ok.replace(
        "f.write_str(\"UniformFailure\")",
        "f.write_str(\"UniformFailure\")?; f.write_char(self.0)",
    );
    assert_eq!(rules(&synthetic(&extra)), ["W3"]);
    let derived = "#[derive(Clone, Debug)]\nenum XFailureReason { A }\n";
    assert_eq!(rules(&synthetic(derived)), ["W3"]);
}

#[test]
fn w4_synthetic_text_outputs_are_detected() {
    let en = "enum RecoveryFailureReason { CodeRejected }\n";
    let display =
        format!("{en}impl fmt::Display for RecoveryFailureReason {{ fn fmt(&self) {{}} }}\n");
    assert_eq!(rules(&synthetic(&display)), ["W4"]);
    let label = format!(
        "{en}impl RecoveryFailureReason {{\n    fn label(&self) -> &'static str {{ \"x\" }}\n}}\n"
    );
    assert_eq!(rules(&synthetic(&label)), ["W4"]);
    let owned =
        format!("{en}impl RecoveryFailureReason {{ fn label(&self) -> String {{ todo!() }} }}\n");
    assert_eq!(rules(&synthetic(&owned)), ["W4"]);
    let from = format!(
        "{en}impl From<RecoveryFailureReason> for String {{ fn from(_: RecoveryFailureReason) -> String {{ todo!() }} }}\n"
    );
    assert_eq!(rules(&synthetic(&from)), ["W4"]);
    let to_string = format!(
        "{en}impl ToString for RecoveryFailureReason {{ fn to_string(&self) -> String {{ todo!() }} }}\n"
    );
    assert!(rules(&synthetic(&to_string)).contains(&"W4"));
    let fine = format!("{en}impl RecoveryFailureReason {{ fn is_a(&self) -> bool {{ true }} }}\n");
    assert!(synthetic(&fine).is_empty());
}

#[test]
fn w4_synthetic_path_and_reference_targets_are_detected() {
    let en = "enum RecoveryFailureReason { CodeRejected }\n";
    let from = format!(
        "{en}impl<'a> From<RecoveryFailureReason> for &'a str {{ fn from(_: RecoveryFailureReason) -> &'a str {{ todo!() }} }}\n"
    );
    assert_eq!(rules(&synthetic(&from)), ["W4"]);
    let path = format!(
        "{en}impl From<RecoveryFailureReason> for std::string::String {{ fn from(_: RecoveryFailureReason) -> String {{ todo!() }} }}\n"
    );
    assert_eq!(rules(&synthetic(&path)), ["W4"]);
    let dbg = "struct UniformFailure;\nimpl std::fmt::Debug for &UniformFailure {\n fn fmt(&self, f: &mut F) -> R { f.write_str(\"x\") }\n}\n";
    assert!(rules(&synthetic(dbg)).contains(&"W3"));
}

#[test]
fn w1_synthetic_exempt_is_limited_to_definition_and_attribute() {
    let base = "enum LoginFailureReason { CodeRejected }\n";
    let call_first = format!(
        "{base}fn g() {{ x.audit_label(); }}\nimpl LoginFailureReason {{\n    fn other(&self) -> u8 {{ f(\"code rejected\") }}\n    fn audit_label(&self) -> u8 {{ 0 }}\n}}\n"
    );
    assert_eq!(rules(&synthetic(&call_first)), ["W1"]);
    let assign = format!("{base}fn f() {{\n    reason =\n    \"code rejected\";\n}}\n");
    assert_eq!(rules(&synthetic(&assign)), ["W1"]);
}

#[test]
fn real_source_mutations_are_detected() {
    let t = targets();
    let u = universe_of(&t);
    let file = "src/uniform_failure.rs";
    let orig = real_source(file);
    let run = |mutated: &str| {
        let p = production(mutated).expect("変異後も読める");
        check(file, &p, &u).violations
    };
    assert!(run(&orig).is_empty());
    let leaky = orig.replacen(
        "f.write_str(\"UniformFailure\")",
        "f.write_str(\"UniformFailure: unknown_handle\")",
        1,
    );
    assert_ne!(leaky, orig, "変異が当たっていない");
    let got = run(&leaky);
    assert!(
        rules(&got).contains(&"W1") && rules(&got).contains(&"W3"),
        "{got:?}"
    );
    let moved = orig.replacen("fn audit_label", "fn label", 1);
    assert_ne!(moved, orig, "変異が当たっていない");
    let got = run(&moved);
    assert!(
        rules(&got).contains(&"W1") && rules(&got).contains(&"W4"),
        "{got:?}"
    );
}

#[test]
#[should_panic(expected = "検査不能")]
fn unreadable_cfg_test_item_fails_closed() {
    let _ =
        production("#[cfg(test)]\nfn helper() {}\n").unwrap_or_else(|e| panic!("検査不能: {e}"));
}

#[test]
fn lexer_handles_literals_and_braces() {
    let src = "fn f() { let a = '{'; let b = '\"'; let c: &'static str = \"}\\\"{\"; // \"x\"\n}\n#[cfg(test)]\nmod t { fn g() { \"}\" } }\nfn h() { \"kept\" }\n";
    let p = production(src).expect("読める");
    let texts: Vec<&str> = p.lits.iter().map(|l| l.text.as_str()).collect();
    assert_eq!(texts, ["}\\\"{", "kept"]);
}
