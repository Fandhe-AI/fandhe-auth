//! 文字列の中身を字句に残す前処理。共有の `lex` は中身を捨てるので、その前に文字列リテラルを
//! 識別子 `zlit_<行>_<中身の 16 進>` へ置き換える。コメントと文字リテラルはそのまま残す。

const PREFIX: &str = "zlit_";

/// 置き換えた字句の行と中身。置き換えた字句でなければ `None`。
pub fn decode(token: &str) -> Option<(usize, String)> {
    let (line, hex) = token.strip_prefix(PREFIX)?.split_once('_')?;
    let bytes: Option<Vec<u8>> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok())
        .collect();
    Some((
        line.parse().ok()?,
        String::from_utf8_lossy(&bytes?).into_owned(),
    ))
}

fn encode(line: usize, value: &[u8]) -> String {
    let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
    format!(" {PREFIX}{line}_{hex} ")
}

/// エスケープを復号する。`i` は `\` の次。読んだ次の位置を返す。
fn escape(c: &[char], mut i: usize, out: &mut Vec<u8>) -> Result<usize, String> {
    let bad = || "読めないエスケープがある".to_owned();
    let hex = |s: &[char]| u32::from_str_radix(&s.iter().collect::<String>(), 16).ok();
    let simple = match c.get(i).ok_or_else(bad)? {
        'n' => b'\n',
        'r' => b'\r',
        't' => b'\t',
        '0' => 0,
        '\\' => b'\\',
        '\'' => b'\'',
        '"' => b'"',
        'x' => {
            let v = c.get(i + 1..i + 3).and_then(hex).ok_or_else(bad)?;
            out.push(u8::try_from(v).map_err(|_| bad())?);
            return Ok(i + 3);
        }
        'u' => {
            if c.get(i + 1) != Some(&'{') {
                return Err(bad());
            }
            let len = c[i + 2..].iter().position(|x| *x == '}').ok_or_else(bad)?;
            let digits: Vec<char> = c[i + 2..i + 2 + len]
                .iter()
                .copied()
                .filter(|x| *x != '_')
                .collect();
            let v = hex(&digits).and_then(char::from_u32).ok_or_else(bad)?;
            out.extend_from_slice(v.to_string().as_bytes());
            return Ok(i + 3 + len);
        }
        // 行継続。改行と続く空白は中身に入らない。
        '\n' | '\r' => {
            while c
                .get(i)
                .is_some_and(|x| matches!(x, ' ' | '\t' | '\n' | '\r'))
            {
                i += 1;
            }
            return Ok(i);
        }
        _ => return Err(bad()),
    };
    out.push(simple);
    Ok(i + 1)
}

/// 文字列リテラルを置き換えたソース。閉じない形と、元から接頭辞を含むソースは `Err`。
pub fn keep(src: &str) -> Result<String, String> {
    if src.contains(PREFIX) {
        return Err(format!("ソースに `{PREFIX}` がある"));
    }
    let c: Vec<char> = src.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut out = String::new();
    let mut i = 0;
    let (mut line, mut counted) = (1, 0);
    while i < c.len() {
        line += c[counted..i].iter().filter(|x| **x == '\n').count();
        counted = i;
        let start = i;
        let ch = c[i];
        if ch == '/' && at(i + 1) == '/' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && at(i + 1) == '*' {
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
        } else if ch == '"' {
            let mut value = Vec::new();
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    i = escape(&c, i + 1, &mut value)?;
                } else {
                    value.extend_from_slice(c[i].to_string().as_bytes());
                    i += 1;
                }
            }
            if i >= c.len() {
                return Err("文字列が閉じない".into());
            }
            i += 1;
            out.push_str(&encode(line, &value));
            continue;
        } else if ch == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            i += if at(i + 1) == '\\' { 3 } else { 2 };
            while i < c.len() && c[i] != '\'' {
                i += 1;
            }
            if i >= c.len() {
                return Err("文字が閉じない".into());
            }
            i += 1;
        } else if ident(ch) {
            while ident(at(i)) {
                i += 1;
            }
            let word: String = c[start..i].iter().collect();
            let mut hashes = 0;
            while at(i + hashes) == '#' {
                hashes += 1;
            }
            if matches!(word.as_str(), "r" | "br" | "cr") && at(i + hashes) == '"' {
                i += hashes + 1;
                let body = i;
                while i < c.len() && !(c[i] == '"' && (1..=hashes).all(|k| at(i + k) == '#')) {
                    i += 1;
                }
                if i >= c.len() {
                    return Err("raw 文字列が閉じない".into());
                }
                let value: String = c[body..i].iter().collect();
                i += hashes + 1;
                out.push_str(&encode(line, value.as_bytes()));
                continue;
            }
        } else {
            i += 1;
        }
        out.extend(&c[start..i]);
    }
    Ok(out)
}

#[test]
fn string_literals_are_kept_with_decoded_values() {
    let values = |src: &str| -> Vec<(usize, String)> {
        let tokens = super::lex::tokens(&keep(src).expect("前処理")).expect("字句");
        tokens.iter().filter_map(|t| decode(t)).collect()
    };
    let one = |line: usize, v: &str| vec![(line, v.to_owned())];
    for (src, want) in [
        (r#"let a = "x\n\t\\\"y";"#, "x\n\t\\\"y"),
        (r####"let a = r#"q"\u{2f}"#;"####, r#"q"\u{2f}"#),
        (r#"let a = b"\x41\0";"#, "A\0"),
        (r##"let a = br"\x";"##, r"\x"),
        (r#"let a = c"z";"#, "z"),
        (r#"let a = "\u{2_f}\x2f";"#, "//"),
        ("let a = \"ab\\\n    cd\";", "abcd"),
    ] {
        assert_eq!(values(src), one(1, want), "{src}");
    }
    // 行はリテラルの始まり。コメント・文字・ライフタイム・raw 識別子は数えない。
    assert_eq!(values("\n/* \"a\n\" */\n\"b\nc\""), one(4, "b\nc"));
    assert!(values("// \"a\"\n'\"'; '\\''; fn f<'a>(r#type: &'a u8) {}").is_empty());
    assert!(keep("\"a").is_err());
    assert!(keep("\"\\q\"").is_err());
    assert!(keep("let zlit_1_ = 0;").is_err());
}
