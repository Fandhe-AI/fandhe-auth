//! 走査用の字句処理。コメントを空白に置き換え（改行は残して行番号を保つ）、必要なら文字列の中身も空白にする。

pub fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn string_end(b: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    b.len()
}

fn raw_string_end(b: &[u8], j: usize) -> Option<usize> {
    let mut k = j;
    while b.get(k) == Some(&b'#') {
        k += 1;
    }
    if b.get(k) != Some(&b'"') {
        return None;
    }
    let hashes = k - j;
    let mut m = k + 1;
    while m < b.len() {
        if b[m] == b'"' && b[m + 1..].iter().take_while(|&&c| c == b'#').count() >= hashes {
            return Some(m + 1 + hashes);
        }
        m += 1;
    }
    Some(b.len())
}

/// `'` で始まる文字リテラルの直後の位置。ライフタイムなら `None`。
fn char_end(src: &str, i: usize) -> Option<usize> {
    let b = src.as_bytes();
    if *b.get(i + 1)? == b'\\' {
        let end = (i + 14).min(b.len());
        return (i + 3..end).find(|&j| b[j] == b'\'').map(|j| j + 1);
    }
    let e = i + 1 + src[i + 1..].chars().next()?.len_utf8();
    (b.get(e) == Some(&b'\'')).then_some(e + 1)
}

fn blank(out: &mut [u8], from: usize, to: usize) {
    for byte in &mut out[from..to] {
        if *byte != b'\n' {
            *byte = b' ';
        }
    }
}

/// コメントを空白にする。`strings` が真なら文字列・raw 文字列の中身も空白にする（引用符は通常の文字列だけ残す）。
pub fn mask(src: &str, strings: bool) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let s = i;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                blank(&mut out, s, i);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let s = i;
                let mut depth = 0usize;
                while i < b.len() {
                    let pair = (b[i], b.get(i + 1).copied());
                    if pair == (b'/', Some(b'*')) {
                        depth += 1;
                        i += 2;
                    } else if pair == (b'*', Some(b'/')) {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                blank(&mut out, s, i.min(b.len()));
            }
            b'"' => {
                let e = string_end(b, i);
                if strings {
                    blank(&mut out, i + 1, e.saturating_sub(1).max(i + 1));
                }
                i = e;
            }
            b'\'' => i = char_end(src, i).unwrap_or(i + 1),
            c if is_ident(c) => {
                let s = i;
                while i < b.len() && is_ident(b[i]) {
                    i += 1;
                }
                if matches!(&b[s..i], b"r" | b"br" | b"cr")
                    && let Some(e) = raw_string_end(b, i)
                {
                    if strings {
                        blank(&mut out, i, e);
                    }
                    i = e;
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).expect("置き換えは ASCII の空白だけ")
}

pub fn line_of(s: &str, off: usize) -> usize {
    s.as_bytes()[..off.min(s.len())]
        .iter()
        .filter(|&&c| c == b'\n')
        .count()
        + 1
}

pub fn compact(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub struct Ident {
    pub text: String,
    pub start: usize,
    pub end: usize,
}

/// 識別子（数字で始まる連なりは数値として除く）。
pub fn idents(code: &str) -> Vec<Ident> {
    let b = code.as_bytes();
    let mut v = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if is_ident(b[i]) {
            let s = i;
            while i < b.len() && is_ident(b[i]) {
                i += 1;
            }
            if !b[s].is_ascii_digit() {
                v.push(Ident {
                    text: code[s..i].to_owned(),
                    start: s,
                    end: i,
                });
            }
        } else {
            i += 1;
        }
    }
    v
}

/// `open` にある開き括弧に対応する閉じ括弧の位置。
pub fn match_close(code: &str, open: usize) -> Option<usize> {
    let b = code.as_bytes();
    let (o, c) = match b.get(open)? {
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        b'{' => (b'{', b'}'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (k, &x) in b.iter().enumerate().skip(open) {
        if x == o {
            depth += 1;
        } else if x == c {
            depth -= 1;
            if depth == 0 {
                return Some(k);
            }
        }
    }
    None
}

fn match_open_back(code: &str, close: usize) -> Option<usize> {
    let b = code.as_bytes();
    let mut depth = 0usize;
    for k in (0..=close).rev() {
        if b[k] == b']' {
            depth += 1;
        } else if b[k] == b'[' {
            depth -= 1;
            if depth == 0 {
                return Some(k);
            }
        }
    }
    None
}

/// 全ての属性（`#[..]`・`#![..]`）の（開始位置, 空白を除いた中身）。
pub fn all_attrs(code: &str) -> Vec<(usize, String)> {
    let b = code.as_bytes();
    let mut v = Vec::new();
    for i in 0..b.len() {
        if b[i] != b'#' {
            continue;
        }
        let mut j = i + 1;
        while j < b.len() && (b[j].is_ascii_whitespace() || b[j] == b'!') {
            j += 1;
        }
        if b.get(j) == Some(&b'[')
            && let Some(e) = match_close(code, j)
        {
            v.push((i, compact(&code[j + 1..e])));
        }
    }
    v
}

/// `pos` の直前に連なる属性（近い順）と、その先頭の位置。
pub fn attrs_before(code: &str, pos: usize) -> (Vec<String>, usize) {
    let b = code.as_bytes();
    let mut end = pos;
    let mut out = Vec::new();
    loop {
        let mut e = end;
        while e > 0 && b[e - 1].is_ascii_whitespace() {
            e -= 1;
        }
        if e == 0 || b[e - 1] != b']' {
            break;
        }
        let Some(open) = match_open_back(code, e - 1) else {
            break;
        };
        let mut h = open;
        while h > 0 && b[h - 1].is_ascii_whitespace() {
            h -= 1;
        }
        if h == 0 || b[h - 1] != b'#' {
            break;
        }
        out.push(compact(&code[open + 1..e - 1]));
        end = h - 1;
    }
    (out, end)
}

/// `pos`（`mod`・`struct` 等の語頭）の直前に `pub`・`pub(..)` があれば、その先頭の位置。
pub fn vis_start(code: &str, pos: usize) -> Option<usize> {
    let head = code[..pos].trim_end();
    // 語頭のバイト位置（非 ASCII の語境界でも `len_utf8` の合計で求める）。
    let word_start = |s: &str| {
        s.len()
            - s.chars()
                .rev()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .map(char::len_utf8)
                .sum::<usize>()
    };
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    if head.ends_with(')') {
        let open = head.rfind('(')?;
        let before = head[..open].trim_end();
        let s = before.len().checked_sub(3)?;
        return (before.get(s..) == Some("pub")
            && !before[..s].chars().next_back().is_some_and(is_word))
        .then_some(s);
    }
    let ws = word_start(head);
    (&head[ws..] == "pub").then_some(ws)
}
