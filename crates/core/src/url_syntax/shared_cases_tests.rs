//! client と同一の対照表（`shared_cases.txt`）と突き合わせる。表の同一性は `tests/url_syntax_table_sync.rs`。

use super::{char_ok, host_ok, percent_encoding_ok, port_ok};

const TABLE: &str = include_str!("shared_cases.txt");
const ROWS: usize = 40;

/// `00-20 22` の形の 16 進の範囲を、拒むバイトの一覧にする。
fn rejected_bytes(spec: &str) -> Vec<u8> {
    let hex = |s: &str| u8::from_str_radix(s, 16).unwrap_or_else(|_| panic!("bad hex: {s}"));
    spec.split(' ')
        .flat_map(|r| {
            let (from, to) = r.split_once('-').unwrap_or((r, r));
            hex(from)..=hex(to)
        })
        .collect()
}

#[test]
fn rules_match_the_shared_table() {
    let (mut rows, mut char_rows) = (0, 0);
    for line in TABLE.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        rows += 1;
        let mut cols = line.splitn(3, ' ');
        let (Some(rule), Some(want), Some(value)) = (cols.next(), cols.next(), cols.next()) else {
            panic!("bad row: {line}");
        };
        if rule == "char" {
            assert_eq!(want, "reject", "{line}");
            char_rows += 1;
            let rejected = rejected_bytes(value);
            for b in 0..=u8::MAX {
                assert_eq!(char_ok(b), !rejected.contains(&b), "byte {b:#04x}");
            }
            continue;
        }
        let want = match want {
            "accept" => true,
            "reject" => false,
            _ => panic!("bad expectation: {line}"),
        };
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or_else(|| panic!("unquoted value: {line}"));
        let got = match rule {
            "percent" => percent_encoding_ok(value),
            "host" => host_ok(value),
            "port" => port_ok(value),
            _ => panic!("unknown rule: {line}"),
        };
        assert_eq!(got, want, "{line}");
    }
    assert_eq!((rows, char_rows), (ROWS, 1));
}
