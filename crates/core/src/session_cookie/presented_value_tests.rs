//! 認証 Cookie の読み取りの単体試験（`SESS-4`・`SESS-5`・`TASK-214`）。
//!
//! 値は実行時に作り、比較の失敗の出力に値を出さない。結果は〔モック〕。

use fandhe_auth_secret::SecretString;

use super::response_tests::random_value;
use super::{SameSite, SessionCookieAttributes};

const NAME: &str = "__Host-sid";

fn cookie() -> SessionCookieAttributes {
    SessionCookieAttributes::new(NAME, SameSite::Lax).expect("valid name and Lax")
}

fn read(lines: &[&[u8]]) -> Option<String> {
    cookie()
        .read_session_value(lines.iter().copied())
        .map(|p| p.secret().expose().to_owned())
}

fn pair(value: &str) -> String {
    format!("{NAME}={value}")
}

#[test]
fn single_cookie_is_read() {
    let v = random_value();
    let p = pair(&v);
    for lines in [
        vec![p.clone()],
        vec![format!("{p}; a=1; b=2")],
        vec![format!("a=1; {p}; b=2")],
        vec![format!("a=1; b=2; {p}")],
        vec!["a=1".to_owned(), p.clone()],
        vec![p.clone(), "a=1".to_owned()],
    ] {
        let lines: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
        assert!(read(&lines) == Some(v.clone()), "one cookie is read");
    }
}

// 値の中の `=` は切らない。
#[test]
fn value_keeps_equals_signs() {
    let v = format!("{}==", random_value());
    assert!(read(&[pair(&v).as_bytes()]) == Some(v), "value is whole");
}

// SESS-5: 発行した値をそのまま読み戻す。
#[test]
fn issued_value_reads_back() {
    let v = random_value();
    let header = cookie()
        .build(SecretString::new(v.clone()))
        .expect("valid value")
        .into_secret();
    let sent = header.expose().split(';').next().expect("name and value");
    assert!(read(&[sent.as_bytes()]) == Some(v), "round trip");
}

// SESS-4: 同名が 2 件なら、値が有効でも読まない。
#[test]
fn duplicate_name_is_rejected_on_one_or_two_lines() {
    let v = random_value();
    let valid = pair(&v);
    for second in [
        valid.clone(),
        pair(&random_value()),
        pair(""),
        pair("a b"),
        NAME.to_owned(),
        format!(" {NAME} ={v}"),
        format!("\t{NAME}\t={v}"),
        format!("{NAME} ={v}"),
    ] {
        for (a, b) in [(&valid, &second), (&second, &valid)] {
            let one = format!("{a}; {b}");
            assert!(read(&[one.as_bytes()]).is_none(), "same line");
            assert!(read(&[a.as_bytes(), b.as_bytes()]).is_none(), "two lines");
        }
    }
    let three = format!("{valid}; {valid}; {valid}");
    assert!(read(&[three.as_bytes()]).is_none(), "three");
}

#[test]
fn absent_cookie_is_none() {
    assert!(read(&[]).is_none());
    for line in ["", ";", " ; ; ", "a=1", "="] {
        assert!(read(&[line.as_bytes()]).is_none(), "{line:?}");
    }
}

#[test]
fn similar_names_are_not_duplicates() {
    let v = random_value();
    let other = random_value();
    for similar in ["__Host-sidx", "__host-sid", "__Host-SID", "sid"] {
        let line = format!("{similar}={other}; {}", pair(&v));
        assert!(read(&[line.as_bytes()]) == Some(v.clone()), "{similar}");
        assert!(read(&[format!("{similar}={other}").as_bytes()]).is_none());
    }
}

#[test]
fn other_cookies_do_not_affect_the_result() {
    let v = random_value();
    let mut line = b"a=1; a=2; b=\xff\xfe; \xff=1; ".to_vec();
    line.extend_from_slice(pair(&v).as_bytes());
    assert!(read(&[&line]) == Some(v), "unrelated bytes ignored");
}

#[test]
fn single_malformed_cookie_is_none() {
    let v = random_value();
    let mut bad: Vec<String> = vec![
        NAME.to_owned(),
        pair(""),
        pair(&format!("\"{v}\"")),
        format!("{NAME} ={v}"),
    ];
    for c in [" ", ",", "\t", "\"", "\\", "\r", "\n", "\0", "\x7f", "é"] {
        bad.push(pair(&format!("{v}{c}{v}")));
        bad.push(pair(&format!("{v}{c}")));
        bad.push(pair(&format!("{c}{v}")));
    }
    for line in &bad {
        assert!(read(&[line.as_bytes()]).is_none(), "malformed");
    }
    let mut non_utf8 = pair(&v).into_bytes();
    non_utf8.push(0xff);
    assert!(read(&[&non_utf8]).is_none(), "non-ascii byte");
}

// 名前の前に許すのは OWS（SP・HTAB）だけ。
#[test]
fn only_ows_is_allowed_before_the_name() {
    let v = random_value();
    let p = pair(&v);
    for lead in [" ", "\t", " \t "] {
        let line = format!("{lead}{p}");
        assert!(read(&[line.as_bytes()]) == Some(v.clone()), "{lead:?}");
    }
    for lead in ["\r", "\n", "\x0c", " \r\n", "\n\t"] {
        let line = format!("{lead}{p}");
        assert!(read(&[line.as_bytes()]).is_none(), "{lead:?}");
        // 読まない形でも同名の件数には数える。
        assert!(read(&[p.as_bytes(), line.as_bytes()]).is_none(), "{lead:?}");
    }
}

// SECR-11・SECR-23
#[test]
fn debug_of_the_result_does_not_carry_the_value() {
    let v = random_value();
    let line = pair(&v);
    let got = cookie().read_session_value([line.as_bytes()]);
    assert!(got.is_some());
    assert!(!format!("{got:?}").contains(&v), "no value in debug");
}
