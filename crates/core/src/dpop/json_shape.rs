//! UTF-8 の JSON テキストが「単一の object」かの判定（AGCR-12）と、最上位のメンバーの取り出し（AGCR-13）。
//!
//! RFC 8259 の文法で、最上位が object であること、後ろに続くゴミが無いことを確かめる。D2 の判定と D3 の取り出しは
//! 同じ 1 本の走査で、受理の範囲がずれない。取り出すのは最上位のメンバーの名前と値の字句だけで、入れ子の中は集めない。
//! 最上位のメンバー名の重複は、エスケープを解いたうえで比べて拒否する（RFC 7515 4 節・RFC 7519 4 節が許す安全側の拒否）。
//! 対にならないサロゲートの `\u` と文字列中の制御文字も拒否する。再帰せず、明示のスタックで反復する。

// jws_verify のヘッダの段と、受理の範囲（D2・D3 の走査）を揃えるため crate 内へ広げた。
/// 最上位のメンバー。`key` はエスケープを解いた名前、`raw` は値の JSON テキスト（前後の空白を含まない）。
pub(crate) struct TopMember<'a> {
    pub(crate) key: String,
    pub(crate) raw: &'a str,
}

/// `text` が単一の JSON object なら `true`。
pub(super) fn is_single_object(text: &str) -> bool {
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

/// `raw` が JSON の文字列だけの配列ちょうど 1 個なら、エスケープを解いた要素を返す。
/// 要素が文字列でない・入れ子・末尾のカンマ・後ろのゴミは `None`。空の配列は `Some` の空。
pub(crate) fn decode_string_array(raw: &str) -> Option<Vec<String>> {
    let mut p = Parser {
        text: raw,
        s: raw.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    p.eat(b'[')?;
    p.skip_ws();
    let mut items = Vec::new();
    if p.peek() == Some(b']') {
        p.pos += 1;
    } else {
        loop {
            p.skip_ws();
            let mut out = Vec::new();
            p.string(Some(&mut out))?;
            items.push(String::from_utf8(out).ok()?);
            p.skip_ws();
            match p.peek()? {
                b',' => p.pos += 1,
                b']' => {
                    p.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
    }
    p.skip_ws();
    if p.pos != p.s.len() {
        return None;
    }
    Some(items)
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
    use super::{decode_string, decode_string_array, is_single_object, top_level_members};

    #[test]
    fn agcr_12_accepts_single_objects() {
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
    fn agcr_12_rejects_non_objects_and_malformed_text() {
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
    fn agcr_13_top_level_members_are_raw_value_texts() {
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
    fn agcr_13_decode_string_accepts_only_one_string() {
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
    fn sign_5_decode_string_array_accepts_only_string_arrays() {
        assert_eq!(decode_string_array("[]"), Some(vec![]));
        assert_eq!(decode_string_array(" [ ] "), Some(vec![]));
        assert_eq!(decode_string_array(r#"["a"]"#), Some(vec!["a".into()]));
        assert_eq!(
            decode_string_array(r#"[ "a" , "b" ]"#),
            Some(vec!["a".into(), "b".into()])
        );
        assert_eq!(decode_string_array(r#"["\u0061"]"#), Some(vec!["a".into()]));
        for bad in [
            r#"["a",]"#,
            r#"[,"a"]"#,
            "[1]",
            r#"[["a"]]"#,
            r#"["a"] x"#,
            r#""a""#,
            "[",
            r#"["a""#,
            r#"["a" "b"]"#,
            r#"["\ud800"]"#,
            "[\"a\nb\"]",
            "",
        ] {
            assert_eq!(decode_string_array(bad), None, "{bad:?}");
        }
    }
}
