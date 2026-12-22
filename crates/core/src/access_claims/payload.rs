//! 本人トークンのクレームを JSON のペイロードへ直列化する（CLM-1・CLM-2・CLM-3。#452）。
//! 署名への接続は持たない。この部品があっても CLM-1 を満たしたことにはならない（ACPT-7）。

use super::{AccessTokenClaims, ClaimValue};
use fandhe_auth_secret::SecretString;
use std::fmt::Write as _;

/// RFC 8259 の 7 節の規則で文字列を引用符つきで書く。名前と値の両方に使う（注入の防止）。
pub(crate) fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_value(out: &mut String, v: ClaimValue<'_>) {
    match v {
        ClaimValue::Str(s) => write_json_string(out, s),
        ClaimValue::Int(n) => {
            let _ = write!(out, "{n}");
        }
        ClaimValue::StrList(list) => {
            out.push('[');
            for (i, s) in list.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(out, s);
            }
            out.push(']');
        }
    }
}

impl AccessTokenClaims {
    /// 13 のクレームを `claim_names()` の順で 1 つの JSON オブジェクトにする。空白は入れない。
    /// - 戻り値: トークンの中身なので `SecretString`（SECR-23）。署名側は `expose()` を渡す想定で、本段では接続しない。
    /// - `aud` は常に配列で出す。
    // TODO(#445): `aud` を文字列か配列のどちらで出すかは人が決める。今の配列は仮置き。
    pub(crate) fn to_json_payload(&self) -> SecretString {
        let mut out = String::from("{");
        let members = self.members();
        let additional = self.additional_members();
        let all = members.into_iter().chain(additional);
        for (i, (name, value)) in all.enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_json_string(&mut out, name);
            out.push(':');
            write_value(&mut out, value);
        }
        out.push('}');
        SecretString::new(out)
    }
}

#[cfg(test)]
mod tests;
