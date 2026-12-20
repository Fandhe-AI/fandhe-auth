//! DGRT-30: form の解析の単体試験。

use super::*;

#[test]
fn decodes_plus_and_percent() {
    let m = parse_form(b"a=x%20y+z&b=%41").unwrap();
    assert_eq!(m["a"].expose(), "x y z");
    assert_eq!(m["b"].expose(), "A");
}

#[test]
fn skips_empty_pairs_and_missing_equals() {
    let m = parse_form(b"&&a&b=1&").unwrap();
    assert_eq!(m["a"].expose(), "");
    assert_eq!(m["b"].expose(), "1");
}

#[test]
fn rejects_bad_percent() {
    for body in [&b"a=%"[..], b"a=%2", b"a=%zz", b"%=1", b"a=%FF"] {
        assert_eq!(
            parse_form(body).err(),
            Some(FormDefect::Malformed),
            "{body:?}"
        );
    }
}

#[test]
fn rejects_duplicates_after_decoding() {
    for body in [&b"a=1&a=1"[..], b"a=&a=1", b"a%5Fb=1&a_b=2", b"a&a"] {
        assert_eq!(
            parse_form(body).err(),
            Some(FormDefect::Duplicate),
            "{body:?}"
        );
    }
}

#[test]
fn similar_names_are_not_duplicates() {
    assert!(parse_form(b"client_idx=a&client_id=b").is_ok());
}

#[test]
fn rejects_empty_names() {
    for body in [&b"=x"[..], b"client_id=a&=x", b"a=1&="] {
        assert_eq!(
            parse_form(body).err(),
            Some(FormDefect::Malformed),
            "{body:?}"
        );
    }
}
