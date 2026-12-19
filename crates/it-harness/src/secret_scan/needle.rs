//! 針（秘密値の変種）の生成と照合（TASK-500 3/6。AAUD-30・AAUD-31）。
//!
//! 針は 16 進の `SecretString` で持ち、生のバイト列は照合の関数の中だけに一時的に置く。
//! 8 バイト未満の値は針にせず、検査不能として数える（緩めない）。

use std::collections::HashMap;
use std::fmt;

use fandhe_auth_secret::SecretString;

use super::encode;
use crate::scan_registry::{RegistryKind, ValueRegistry};

/// 針の最小の長さ（バイト）。索引の鍵の長さでもある。
pub(super) const MIN_LEN: usize = 8;

/// 報告の形（4 形）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Form {
    Raw,
    Base64,
    Base64Url,
    Hex,
}

impl Form {
    /// 全ての形。
    pub const ALL: [Form; 4] = [Form::Raw, Form::Base64, Form::Base64Url, Form::Hex];
}

/// 針の細目。`Primary` が主の針で、他は細目。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Detail {
    Primary,
    /// 値を文字列として復号したバイト。
    Decoded,
    /// 先頭に未知のバイトが 1・2 個付いた場合の部分。
    Shifted(u8),
    /// 10 進の並び。
    Decimal,
}

pub(super) struct Needle {
    pub kind: RegistryKind,
    pub stage: String,
    pub form: Form,
    pub detail: Detail,
    hex: SecretString,
}

impl fmt::Debug for Needle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Needle(<redacted>)")
    }
}

impl Needle {
    /// 針の生バイト。照合の間だけ通常の `Vec` で持つ（試験専用 crate のため zeroize はしない。
    /// 持ち続ける値は `hex` の `SecretString` 側）。
    pub(super) fn bytes(&self) -> Vec<u8> {
        encode::hex_decode(self.hex.expose().as_bytes()).unwrap_or_default()
    }
}

pub(super) struct Built {
    pub needles: Vec<Needle>,
    /// 短くて針にしなかった値の種類ごとの件数。
    pub short: Vec<(RegistryKind, usize)>,
    /// 復号した値が短く、作らなかった針の数。
    pub skipped: usize,
}

fn push_unique(c: &mut Vec<(Form, Detail, Vec<u8>)>, f: Form, d: Detail, b: Vec<u8>) {
    if !c.iter().any(|(f2, _, b2)| *f2 == f && *b2 == b) {
        c.push((f, d, b));
    }
}

pub(super) fn build(reg: &ValueRegistry) -> Built {
    let mut out = Built {
        needles: Vec::new(),
        short: Vec::new(),
        skipped: 0,
    };
    for e in reg.entries() {
        let Some(v) = encode::hex_decode(e.hex_value().expose().as_bytes()) else {
            continue;
        };
        if v.len() < MIN_LEN {
            match out.short.iter_mut().find(|(k, _)| *k == e.kind()) {
                Some((_, n)) => *n += 1,
                None => out.short.push((e.kind(), 1)),
            }
            continue;
        }
        let mut c: Vec<(Form, Detail, Vec<u8>)> = Vec::new();
        push_unique(&mut c, Form::Raw, Detail::Primary, v.clone());
        push_unique(&mut c, Form::Raw, Detail::Decimal, encode::decimal(&v, ","));
        push_unique(
            &mut c,
            Form::Raw,
            Detail::Decimal,
            encode::decimal(&v, ", "),
        );
        for (form, url) in [(Form::Base64, false), (Form::Base64Url, true)] {
            push_unique(&mut c, form, Detail::Primary, encode::b64(&v, url));
            for s in [1u8, 2] {
                let sh = encode::b64_shifted(&v, url, usize::from(s));
                push_unique(&mut c, form, Detail::Shifted(s), sh);
            }
        }
        push_unique(&mut c, Form::Hex, Detail::Primary, encode::hex(&v, false));
        push_unique(&mut c, Form::Hex, Detail::Primary, encode::hex(&v, true));
        if std::str::from_utf8(&v).is_ok() {
            let decoded = [
                (Form::Base64, encode::b64_decode(&v, false)),
                (Form::Base64Url, encode::b64_decode(&v, true)),
                (Form::Hex, encode::hex_decode(&v)),
            ];
            for (form, d) in decoded {
                match d {
                    Some(d) if d.len() >= MIN_LEN => push_unique(&mut c, form, Detail::Decoded, d),
                    Some(_) => out.skipped += 1,
                    None => {}
                }
            }
        }
        for (form, detail, b) in c {
            out.needles.push(Needle {
                kind: e.kind(),
                stage: e.stage().as_str().to_owned(),
                form,
                detail,
                hex: SecretString::new(
                    String::from_utf8(encode::hex(&b, false)).unwrap_or_default(),
                ),
            });
        }
    }
    out
}

/// 針ごとの一致の件数と、一致が始まる行の数。
#[derive(Clone, Copy, Default)]
pub(super) struct Hits {
    pub matches: usize,
    pub lines: usize,
}

fn key(b: &[u8]) -> u64 {
    use std::hash::{DefaultHasher, Hasher};
    let mut h = DefaultHasher::new();
    h.write(&b[..MIN_LEN]);
    h.finish()
}

/// 先頭 8 バイトのハッシュを鍵にした索引。針は 16 進の `SecretString` のまま持ち、
/// 生バイトは `scan` の間だけ局所に戻す（SECR-30・SECR-33）。
pub(super) struct Index {
    needles: Vec<SecretString>,
    map: HashMap<u64, Vec<usize>>,
}

impl fmt::Debug for Index {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Index(<redacted>)")
    }
}

impl Index {
    /// `skip_newlines` が真なら、改行を含む針は索引に入れない（改行を除いた写し用）。
    pub(super) fn new(needles: &[Needle], skip_newlines: bool) -> Self {
        let mut map: HashMap<u64, Vec<usize>> = HashMap::new();
        for (i, n) in needles.iter().enumerate() {
            let b = n.bytes();
            if b.len() < MIN_LEN || (skip_newlines && b.iter().any(|&x| x == b'\n' || x == b'\r')) {
                continue;
            }
            map.entry(key(&b)).or_default().push(i);
        }
        Self {
            needles: needles
                .iter()
                .map(|n| SecretString::new(n.hex.expose()))
                .collect(),
            map,
        }
    }

    /// 重なる一致も開始位置ごとに数える。
    pub(super) fn scan(&self, text: &[u8]) -> Vec<Hits> {
        let needles: Vec<Vec<u8>> = self
            .needles
            .iter()
            .map(|h| encode::hex_decode(h.expose().as_bytes()).unwrap_or_default())
            .collect();
        let mut hits = vec![Hits::default(); self.needles.len()];
        let mut last_line: Vec<Option<usize>> = vec![None; self.needles.len()];
        let mut line = 0usize;
        for i in 0..text.len() {
            if i > 0 && text[i - 1] == b'\n' {
                line += 1;
            }
            if i + MIN_LEN > text.len() {
                continue;
            }
            let Some(c) = self.map.get(&key(&text[i..i + MIN_LEN])) else {
                continue;
            };
            for &n in c {
                if text[i..].starts_with(&needles[n]) {
                    hits[n].matches += 1;
                    if last_line[n] != Some(line) {
                        last_line[n] = Some(line);
                        hits[n].lines += 1;
                    }
                }
            }
        }
        hits
    }
}

/// JWT の形 `eyJ[A-Za-z0-9_-]*\.eyJ`。語の途中・末尾でも数え、後ろの `.` は求めない。
pub(super) fn jwt_hits(text: &[u8]) -> Hits {
    let class = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut h = Hits::default();
    let mut last_line = None;
    let mut line = 0usize;
    let mut counted_to = 0usize;
    let mut i = 0usize;
    while i + 3 <= text.len() {
        if text[i..].starts_with(b"eyJ") {
            let mut j = i + 3;
            while j < text.len() && class(text[j]) {
                j += 1;
            }
            // `line` は i までの改行の数に合わせる。
            line += text[counted_to..i].iter().filter(|&&b| b == b'\n').count();
            counted_to = i;
            if text[j..].starts_with(b".eyJ") {
                h.matches += 1;
                if last_line != Some(line) {
                    last_line = Some(line);
                    h.lines += 1;
                }
                i = j + 1;
            } else {
                i = j.max(i + 1);
            }
        } else {
            i += 1;
        }
    }
    h
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    // SECR-30: Needle・Index の Debug は値を出さない固定の文字列。
    #[test]
    fn debug_hides_values() {
        // SECR-23: 値は実行時の乱数から作り、固定値を置かない。
        let mut raw = [0u8; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw).unwrap();
        let hex: String = raw.iter().map(|x| format!("{x:02x}")).collect();
        let n = Needle {
            kind: RegistryKind::SessionValue,
            stage: "s".to_owned(),
            form: Form::Raw,
            detail: Detail::Primary,
            hex: SecretString::new(&hex),
        };
        let shown = format!("{n:?}");
        assert!(shown == "Needle(<redacted>)" && !shown.contains(&hex));
        let idx = Index::new(&[n], false);
        let shown = format!("{idx:?}");
        assert!(shown == "Index(<redacted>)" && !shown.contains(&hex));
    }
}
