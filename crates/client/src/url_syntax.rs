//! URL の文字・`%XX`・host・port の規則（client の中ではここだけに置く）。
//! 写しの元は core の `url_syntax`（client は core に依存できない。`LIB-16`）。
//! 変えるときは、core と両方の対照表（`shared_cases.txt`）を同じ変更でそろえる。

#[cfg(test)]
mod tests;

/// URL に現れてよい文字。`\` はブラウザが `/` と読み、authority の区切りがずれるので拒む。
pub(crate) fn char_ok(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'\\' | b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

/// ドット区切りの各ラベルが英数字とハイフンだけの空でない host（末尾のドットは認めない）。
pub(crate) fn host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// 全ての `%` の後に 2 桁の 16 進数が続く（RFC 3986 の 2.1）。
pub(crate) fn percent_encoding_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().all(|(i, &c)| {
        c != b'%'
            || b.get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}

/// port。数字だけで 1〜65535（先頭ゼロは認める）。
pub(crate) fn port_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.trim_start_matches('0').len() <= 5
        && s.parse::<u16>().is_ok_and(|p| p != 0)
}
