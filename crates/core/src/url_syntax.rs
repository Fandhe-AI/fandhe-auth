//! URL の最小限の構文検査の共有部品（`dpop::htu`・`client_registry::backchannel_logout` が使う）。
//! 名前解決も接続もしない（`HOST-7`）。

/// URL に現れてよい文字（ASCII の可視文字から URL で使えない記号を除く）。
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

/// 全ての `%` の後に 2 桁の 16 進数が続く（パーセントエンコーディングの構文。RFC 3986 の 2.1）。
pub(crate) fn percent_encoding_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().all(|(i, &c)| {
        c != b'%'
            || b.get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}
