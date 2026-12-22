//! client と同一の対照表（`shared_cases.txt`）と突き合わせる。表の同一性は `tests/url_syntax_table_sync.rs`。

use super::encode;

const TABLE: &str = include_str!("shared_cases.txt");

#[test]
fn encode_matches_the_shared_table() {
    let mut rows = 0;
    for line in TABLE.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hex, want) = line
            .split_once(' ')
            .unwrap_or_else(|| panic!("bad row: {line}"));
        assert!(hex.len().is_multiple_of(2), "odd hex: {line}");
        let input: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect();
        assert_eq!(encode(&input), want, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 9);
}
