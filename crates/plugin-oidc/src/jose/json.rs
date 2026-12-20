//! 厳格な最小の JSON 読み取り器（JWS のヘッダ・JWKS・ID トークンのペイロード用。`PLG-8`・`PLG-9`）。
//!
//! 写し元は core の `dpop` の同名の module（非公開）。統合するかは人の確認待ち（`TASK-83`）。
//! RFC 8259 の文法で、最上位が object であること・後ろにゴミが無いこと・重複キー・対にならないサロゲート・
//! 制御文字を拒否する。再帰せず、明示のスタックで反復する。

/// 最上位のメンバー。`key` はエスケープを解いた名前、`raw` は値の JSON テキスト（前後の空白を含まない）。
pub(crate) struct TopMember<'a> {
    pub(crate) key: String,
    pub(crate) raw: &'a str,
}

/// `text` が単一の JSON object なら `true`。
#[cfg(test)]
pub(crate) fn is_single_object(text: &str) -> bool {
    top_level_members(text).is_some()
}

/// 単一の JSON object の最上位のメンバーを順に返す。object でない・文法の誤り・重複キーは `None`。
pub(crate) fn top_level_members(text: &str) -> Option<Vec<TopMember<'_>>> {
    let mut p = Parser {
        text,
        s: text.as_bytes(),
        pos: 0,
    };
    p.run()
}

/// `raw` が JSON の配列なら、各要素の字句（前後の空白を含まない）を返す。配列でない・文法の誤りは `None`。
/// 文法は object の中に包んで同じ走査で確かめ、要素の切り出しは確かめ済みの字句に対してだけ行う。
pub(crate) fn array_elements(raw: &str) -> Option<Vec<&str>> {
    let wrapped = format!("{{\"a\":{raw}}}");
    if top_level_members(&wrapped)?.len() != 1 {
        return None;
    }
    let t = raw.trim_matches([' ', '\t', '\n', '\r']);
    let inner = t.strip_prefix('[')?.strip_suffix(']')?;
    let b = inner.as_bytes();
    let mut out = Vec::new();
    let (mut depth, mut start, mut i, mut in_str) = (0usize, 0usize, 0usize, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            match c {
                b'\\' => i += 1,
                b'"' => in_str = false,
                _ => {}
            }
        } else {
            match c {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    out.push(inner.get(start..i)?.trim_matches([' ', '\t', '\n', '\r']));
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    let last = inner.get(start..)?.trim_matches([' ', '\t', '\n', '\r']);
    if !(last.is_empty() && out.is_empty()) {
        out.push(last);
    }
    Some(out)
}

/// `raw` が JSON の文字列ちょうど 1 個なら、エスケープを解いた値を返す。
pub(crate) fn decode_string(raw: &str) -> Option<String> {
    let mut p = Parser {
        text: raw,
        s: raw.as_bytes(),
        pos: 0,
    };
    let mut out = Vec::new();
    p.string(Some(&mut out))?;
    if p.pos != p.s.len() {
        return None;
    }
    String::from_utf8(out).ok()
}

/// `raw` が JSON の整数の字句（`-?(0|[1-9][0-9]*)`）ちょうど 1 個で `i64` に収まるなら、その値を返す。
/// 小数・指数・`+`・先頭ゼロ・前後の空白・`i64` を超える値は `None`（受理を絞る向き。`exp` 等の NumericDate 用）。
/// 写し元は core の `dpop` の `parse_integer`（非公開）。統合するかは人の確認待ち（`TASK-83`）。
pub(crate) fn decode_integer(raw: &str) -> Option<i64> {
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    let b = digits.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) || (b[0] == b'0' && b.len() > 1) {
        return None;
    }
    raw.parse::<i64>().ok()
}

struct Parser<'a> {
    text: &'a str,
    s: &'a [u8],
    pos: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Value,
    ValueOrArrayEnd,
    KeyOrObjectEnd,
    Key,
    After,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, b: u8) -> Option<()> {
        (self.peek() == Some(b)).then(|| self.pos += 1)
    }

    fn run(&mut self) -> Option<Vec<TopMember<'a>>> {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return None;
        }
        // true は object、false は array。
        let mut stack: Vec<bool> = Vec::new();
        let mut members: Vec<TopMember<'a>> = Vec::new();
        let mut pending: Option<(String, usize)> = None;
        let mut state = State::Value;
        loop {
            self.skip_ws();
            if state == State::Value
                && stack.len() == 1
                && let Some((_, start)) = pending.as_mut()
            {
                *start = self.pos;
            }
            match state {
                State::Value => match self.peek()? {
                    b'{' => {
                        self.pos += 1;
                        stack.push(true);
                        state = State::KeyOrObjectEnd;
                    }
                    b'[' => {
                        self.pos += 1;
                        stack.push(false);
                        state = State::ValueOrArrayEnd;
                    }
                    b'"' => {
                        self.string(None)?;
                        state = State::After;
                    }
                    b'-' | b'0'..=b'9' => {
                        self.number()?;
                        state = State::After;
                    }
                    b't' => {
                        self.literal(b"true")?;
                        state = State::After;
                    }
                    b'f' => {
                        self.literal(b"false")?;
                        state = State::After;
                    }
                    b'n' => {
                        self.literal(b"null")?;
                        state = State::After;
                    }
                    _ => return None,
                },
                State::ValueOrArrayEnd => {
                    if self.peek()? == b']' {
                        self.pos += 1;
                        stack.pop();
                        state = State::After;
                    } else {
                        state = State::Value;
                    }
                }
                State::KeyOrObjectEnd => {
                    if self.peek()? == b'}' {
                        self.pos += 1;
                        stack.pop();
                        state = State::After;
                    } else {
                        state = State::Key;
                    }
                }
                State::Key => {
                    let mut key = Vec::new();
                    let top_level = stack.len() == 1;
                    self.string(top_level.then_some(&mut key))?;
                    self.skip_ws();
                    self.eat(b':')?;
                    if top_level {
                        let key = String::from_utf8(key).ok()?;
                        if members.iter().any(|m| m.key == key) {
                            return None;
                        }
                        pending = Some((key, 0));
                    }
                    state = State::Value;
                }
                State::After => match stack.last().copied() {
                    None => return self.peek().is_none().then_some(members),
                    Some(true) => match self.peek()? {
                        b',' | b'}' => {
                            let close = self.peek() == Some(b'}');
                            if stack.len() == 1 {
                                let (key, start) = pending.take()?;
                                let raw = self
                                    .text
                                    .get(start..self.pos)?
                                    .trim_end_matches([' ', '\t', '\n', '\r']);
                                members.push(TopMember { key, raw });
                            }
                            self.pos += 1;
                            if close {
                                stack.pop();
                            } else {
                                state = State::Key;
                            }
                        }
                        _ => return None,
                    },
                    Some(false) => match self.peek()? {
                        b',' => {
                            self.pos += 1;
                            state = State::Value;
                        }
                        b']' => {
                            self.pos += 1;
                            stack.pop();
                        }
                        _ => return None,
                    },
                },
            }
        }
    }

    fn literal(&mut self, word: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(word.len())?;
        (self.s.get(self.pos..end)? == word).then(|| self.pos = end)
    }

    fn digits(&mut self) -> Option<()> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        (self.pos > start).then_some(())
    }

    fn number(&mut self) -> Option<()> {
        self.eat(b'-');
        if self.peek()? == b'0' {
            self.pos += 1;
        } else {
            self.digits()?;
        }
        if self.eat(b'.').is_some() {
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            self.digits()?;
        }
        Some(())
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..4 {
            let d = match self.peek()? {
                c @ b'0'..=b'9' => c - b'0',
                c @ b'a'..=b'f' => c - b'a' + 10,
                c @ b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            v = v * 16 + u32::from(d);
            self.pos += 1;
        }
        Some(v)
    }

    /// 開き引用符の位置から文字列を読む。`out` があれば、エスケープを解いた UTF-8 を入れる。
    fn string(&mut self, mut out: Option<&mut Vec<u8>>) -> Option<()> {
        self.eat(b'"')?;
        loop {
            let b = self.peek()?;
            self.pos += 1;
            let ch: char = match b {
                b'"' => return Some(()),
                0..=0x1f => return None,
                b'\\' => {
                    let e = self.peek()?;
                    self.pos += 1;
                    match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode_escape()?,
                        _ => return None,
                    }
                }
                _ => {
                    // 入力は有効な UTF-8 なので、そのまま写す。
                    if let Some(o) = out.as_deref_mut() {
                        o.push(b);
                    }
                    continue;
                }
            };
            if let Some(o) = out.as_deref_mut() {
                let mut buf = [0u8; 4];
                o.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }

    fn unicode_escape(&mut self) -> Option<char> {
        let hi = self.hex4()?;
        match hi {
            0xd800..=0xdbff => {
                self.eat(b'\\')?;
                self.eat(b'u')?;
                let lo = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&lo) {
                    return None;
                }
                char::from_u32(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00))
            }
            0xdc00..=0xdfff => None,
            _ => char::from_u32(hi),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        array_elements, decode_integer, decode_string, is_single_object, top_level_members,
    };

    #[test]
    fn plg_8_accepts_single_objects() {
        for ok in [
            "{}",
            " {\"a\":1} ",
            "{\"a\":[1,-2.5e+3,true,false,null,{\"b\":\"x\"}]}",
            "{\"a\":\"\\ud83d\\ude00\\u0000\\n\"}",
            "{\"é\":\"é\"}",
        ] {
            assert!(is_single_object(ok), "{ok}");
        }
    }

    #[test]
    fn plg_8_rejects_non_objects_and_malformed_text() {
        for bad in [
            "",
            "[]",
            "1",
            "null",
            "{",
            "{\"a\":1,}",
            "{\"a\":1}x",
            "{\"a\":1}{}",
            "{\"a\":01}",
            "{\"a\":\"\\ud800\"}",
            "{\"a\":\"\\udc00\"}",
            "{\"a\":\"\\q\"}",
            "{\"a\":\"\u{1}\"}",
            "\u{feff}{}",
            "{\"a\":1,\"a\":2}",
            "{\"a\":1,\"\\u0061\":2}",
            "{\"a\":[1,]}",
        ] {
            assert!(!is_single_object(bad), "{bad:?}");
        }
    }

    #[test]
    fn plg_8b_top_level_members_are_raw_value_texts() {
        let t =
            "{ \"a\" : 1 ,\"b\":[1,{\"x\":2}, \"}\"] ,\"\\u0063\" : \"q,}\" ,\"d\":{\"a\":9}\n}";
        let m = top_level_members(t).unwrap();
        let got: Vec<(&str, &str)> = m.iter().map(|x| (x.key.as_str(), x.raw)).collect();
        assert_eq!(
            got,
            [
                ("a", "1"),
                ("b", "[1,{\"x\":2}, \"}\"]"),
                ("c", "\"q,}\""),
                ("d", "{\"a\":9}")
            ]
        );
        assert!(top_level_members("{}").unwrap().is_empty());
        assert!(top_level_members("[]").is_none());
        assert!(top_level_members("{\"a\":1,\"a\":2}").is_none());
    }

    #[test]
    fn plg_8b_decode_string_accepts_only_one_string() {
        assert_eq!(decode_string("\"a\\u0041\"").as_deref(), Some("aA"));
        assert_eq!(decode_string("\"\"").as_deref(), Some(""));
        for bad in [
            "",
            "1",
            "\"a\"x",
            "\"a\" ",
            "\"a",
            "null",
            "[\"a\"]",
            "\"a\"\"b\"",
        ] {
            assert!(decode_string(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn plg_8c_array_elements_split_only_top_level() {
        assert_eq!(array_elements("[]"), Some(vec![]));
        assert_eq!(
            array_elements(" [ {\"a\":[1,2]} , \"x,]\" ,3 ] "),
            Some(vec!["{\"a\":[1,2]}", "\"x,]\"", "3"])
        );
        for bad in ["", "{}", "[1,]", "[1", "1]", "[\"a\":1]", "[] []", "[1,,2]"] {
            assert!(array_elements(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn plg_9_decode_integer_accepts_only_integer_lexemes() {
        for (raw, want) in [
            ("0", 0),
            ("1", 1),
            ("-1", -1),
            ("-0", 0),
            ("1700000000", 1_700_000_000),
            ("9223372036854775807", i64::MAX),
            ("-9223372036854775808", i64::MIN),
        ] {
            assert_eq!(decode_integer(raw), Some(want), "{raw}");
        }
        for bad in [
            "01",
            "+1",
            "1.0",
            "1.5",
            "1e9",
            "1E9",
            "-",
            "",
            " 1",
            "1 ",
            "\"1\"",
            "null",
            "true",
            "[]",
            "{}",
            "[1]",
            "--1",
            "9223372036854775808",
            "-9223372036854775809",
        ] {
            assert_eq!(decode_integer(bad), None, "{bad}");
        }
    }
}
