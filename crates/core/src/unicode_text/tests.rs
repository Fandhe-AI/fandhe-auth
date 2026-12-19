//! `unicode_text` の試験（`OCL-63`）。期待はリテラルで持ち、外部 crate（試験専用）とも突き合わせる。

use super::tables::{CCC, COMPOSE, DECOMP, REJECTED, UNICODE_VERSION, WHITE_SPACE};
use super::{has_surrounding_white_space, is_nfc, is_rejected_code_point};

#[test]
fn version_is_pinned_and_matches_the_reference_crate() {
    assert_eq!(UNICODE_VERSION, (18, 0, 0));
    assert_eq!(unicode_normalization::UNICODE_VERSION, (18, 0, 0));
}

#[test]
fn table_sizes_match_the_published_data() {
    let count = |r: &[(u32, u32)]| r.iter().map(|&(a, b)| (b - a + 1) as usize).sum::<usize>();
    assert_eq!((count(REJECTED), REJECTED.len()), (4273, 27));
    assert_eq!((count(WHITE_SPACE), WHITE_SPACE.len()), (25, 10));
    assert_eq!(DECOMP.len(), 2081);
    assert_eq!(COMPOSE.len(), 961);
    assert_eq!(CCC.len(), 422);
}

#[test]
fn tables_are_sorted() {
    assert!(REJECTED.windows(2).all(|w| w[0].1 < w[1].0));
    assert!(WHITE_SPACE.windows(2).all(|w| w[0].1 < w[1].0));
    assert!(CCC.windows(2).all(|w| w[0].1 < w[1].0));
    assert!(DECOMP.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(
        COMPOSE
            .windows(2)
            .all(|w| (w[0].0, w[0].1) < (w[1].0, w[1].1))
    );
}

#[test]
fn rejected_matches_icu_for_all_scalar_values() {
    use icu_properties::props::{BinaryProperty, DefaultIgnorableCodePoint, GeneralCategory};
    use icu_properties::{CodePointMapData, CodePointSetData};
    let di = CodePointSetData::new::<DefaultIgnorableCodePoint>();
    let gc = CodePointMapData::<GeneralCategory>::new();
    let _ = DefaultIgnorableCodePoint::NAME;
    for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        let want = di.contains(c)
            || matches!(
                gc.get(c),
                GeneralCategory::Control
                    | GeneralCategory::Format
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            );
        assert_eq!(is_rejected_code_point(c), want, "U+{:04X}", u32::from(c));
    }
}

#[test]
fn white_space_matches_icu_for_all_scalar_values() {
    use icu_properties::CodePointSetData;
    use icu_properties::props::WhiteSpace;
    let ws = CodePointSetData::new::<WhiteSpace>();
    for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        let s = c.to_string();
        assert_eq!(
            has_surrounding_white_space(&s),
            ws.contains(c),
            "U+{:04X}",
            u32::from(c)
        );
    }
}

#[test]
fn nfc_matches_the_reference_crate() {
    use unicode_normalization::is_nfc as reference;
    for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        let s = c.to_string();
        assert_eq!(is_nfc(&s), reference(&s), "U+{:04X}", u32::from(c));
    }
    // 表に現れる文字と、代表の結合文字・Hangul の字母との組。
    let marks = [
        '\u{0300}', '\u{0301}', '\u{0307}', '\u{0323}', '\u{3099}', '\u{1161}', '\u{11A8}',
        '\u{0334}',
    ];
    let mut bases: Vec<char> = DECOMP
        .iter()
        .filter_map(|&(cp, _, _)| char::from_u32(cp))
        .collect();
    bases.extend(
        COMPOSE
            .iter()
            .flat_map(|&(a, b, _)| [a, b])
            .filter_map(char::from_u32),
    );
    bases.extend(['\u{1100}', '\u{1161}', '\u{AC00}', '\u{AC01}', 'a', 'q']);
    bases.sort_unstable();
    bases.dedup();
    for &b in &bases {
        for &m in &marks {
            for s in [
                format!("{b}{m}"),
                format!("{b}{m}{m}"),
                format!("{b}\u{0323}{m}"),
                format!("{b}{m}\u{0323}"),
            ] {
                assert_eq!(
                    is_nfc(&s),
                    reference(&s),
                    "{:?}",
                    s.escape_unicode().to_string()
                );
            }
        }
    }
}

#[test]
fn literal_expectations() {
    assert!(is_rejected_code_point('\u{FE0F}'));
    assert!(!is_rejected_code_point('\u{2800}'));
    assert!(!is_rejected_code_point('a'));
    assert!(has_surrounding_white_space("\u{3000}a"));
    assert!(!has_surrounding_white_space("a b"));
    assert!(!has_surrounding_white_space(""));
    assert!(!is_nfc("e\u{0301}"));
    assert!(is_nfc("\u{00E9}"));
}
