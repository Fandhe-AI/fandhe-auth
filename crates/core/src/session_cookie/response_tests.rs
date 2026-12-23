//! 発行と消去の値、試験用の受付の応答、`Set-Cookie` を付ける箇所の数の検査（`SESS-1`・`SESS-5`）。
//!
//! 期待は実装の定数を参照せず独立に書く。値を含む比較は失敗の出力に値を出さない形にする。
//! 結果は〔仮想〕。字句の計数は発見的で、人のレビュー（`TASK-83`）の代わりにならない。

use std::collections::HashSet;

use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

use super::cookie_receiver::{Action, ROUTES, Receiver};
use super::set_cookie_value::SetCookieValueError;
use super::{SameSite, SessionCookieAttributes};

const NAME: &str = "__Host-sid";
const ISSUE_ATTRIBUTES: [&str; 4] = ["HttpOnly", "Path=/", "SameSite=Lax", "Secure"];
const CLEAR_ATTRIBUTES: [&str; 5] = ["HttpOnly", "Max-Age=0", "Path=/", "SameSite=Lax", "Secure"];

fn cookie() -> SessionCookieAttributes {
    SessionCookieAttributes::new(NAME, SameSite::Lax).expect("valid name and Lax")
}

/// 試験用のセッション値。固定の値を直書きせず、呼ぶたびに作る。
pub(super) fn random_value() -> String {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).expect("system rng");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// ヘッダ値を「名前の一致する Cookie の値」と、並べ替えた属性に分ける。
fn split_cookie(header_value: &str) -> Option<(&str, Vec<&str>)> {
    let mut parts = header_value.split(';').map(str::trim);
    let value = parts.next()?.strip_prefix(NAME)?.strip_prefix('=')?;
    let mut attributes: Vec<&str> = parts.collect();
    attributes.sort_unstable();
    Some((value, attributes))
}

fn set_cookie_lines(head: &str) -> Vec<&str> {
    head.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, value)| value.trim())
        .collect()
}

/// `Set-Cookie` がちょうど 1 本で、発行の形か。
fn is_single_issue(head: &str) -> bool {
    matches!(set_cookie_lines(head).as_slice(), [line]
        if split_cookie(line).is_some_and(|(v, a)| !v.is_empty() && a == ISSUE_ATTRIBUTES))
}

/// `Set-Cookie` がちょうど 1 本で、消去の形か。
fn is_single_clear(head: &str) -> bool {
    matches!(set_cookie_lines(head).as_slice(), [line]
        if split_cookie(line).is_some_and(|(v, a)| v.is_empty() && a == CLEAR_ATTRIBUTES))
}

// SESS-1
#[test]
fn build_carries_the_value_and_exactly_the_four_attributes() {
    let expected = random_value();
    let header = cookie()
        .build(SecretString::new(expected.clone()))
        .expect("valid value")
        .into_secret();
    let (value, attributes) = split_cookie(header.expose()).expect("cookie name");
    assert!(value == expected, "value is carried as given");
    assert!(attributes == ISSUE_ATTRIBUTES, "attributes differ");
}

// SESS-5: 発行との差は `Max-Age=0` だけ。
#[test]
fn clear_is_the_issue_attributes_plus_max_age_zero() {
    let header = cookie().clear().into_secret();
    let (value, attributes) = split_cookie(header.expose()).expect("cookie name");
    assert!(value.is_empty());
    assert!(attributes == CLEAR_ATTRIBUTES);
    let added: Vec<&str> = attributes
        .into_iter()
        .filter(|a| !ISSUE_ATTRIBUTES.contains(a))
        .collect();
    assert_eq!(added, ["Max-Age=0"]);
}

// SESS-1: 空と cookie-octet 以外は発行しない。
#[test]
fn build_rejects_empty_and_non_cookie_octets() {
    assert!(matches!(
        cookie().build(SecretString::new(String::new())),
        Err(SetCookieValueError::Empty)
    ));
    let ok = random_value();
    for bad in [
        "\r", "\n", ";", ",", " ", "\t", "\"", "\\", "\0", "\x7f", "é",
    ] {
        for value in [
            format!("{ok}{bad}{ok}"),
            format!("{ok}{bad}"),
            format!("{bad}{ok}"),
        ] {
            assert!(
                matches!(
                    cookie().build(SecretString::new(value)),
                    Err(SetCookieValueError::Syntax)
                ),
                "{bad:?}"
            );
        }
    }
}

// SECR-11・SECR-23
#[test]
fn debug_output_does_not_carry_the_value() {
    let marker = random_value();
    let built = cookie()
        .build(SecretString::new(marker.clone()))
        .expect("valid value");
    assert!(!format!("{built:?}").contains(&marker));
    assert!(!format!("{:?}", cookie().clear()).contains(NAME));
    let error = cookie()
        .build(SecretString::new(format!("{marker};")))
        .expect_err("separator");
    assert!(!format!("{error:?}").contains(&marker));
}

// SESS-1・SESS-5: 全経路を流し、付いた経路と本数・形を確かめる。
#[test]
fn every_route_sets_at_most_one_expected_cookie() {
    let receiver = Receiver::new(cookie());
    let (mut issued, mut cleared) = (Vec::new(), Vec::new());
    for (path, action) in ROUTES {
        let response = receiver.handle(path);
        let head = response.head();
        let lines = set_cookie_lines(head.expose()).len();
        let in_vec = response
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
            .count();
        assert_eq!(lines, in_vec, "{path}");
        match action {
            Action::Issue => assert!(is_single_issue(head.expose()), "{path}"),
            Action::Clear => assert!(is_single_clear(head.expose()), "{path}"),
            Action::Plain(status) => {
                assert_eq!(response.status, status, "{path}");
                assert_eq!(lines, 0, "{path}");
            }
        }
        if is_single_issue(head.expose()) {
            issued.push(path);
        }
        if is_single_clear(head.expose()) {
            cleared.push(path);
        }
    }
    assert_eq!(
        issued,
        [
            "/login/complete",
            "/reauth/complete",
            "/register/complete",
            "/recovery/complete"
        ]
    );
    assert_eq!(cleared, ["/logout"]);
    let unknown = receiver.handle("/unknown");
    assert_eq!(unknown.status, 404);
    assert!(unknown.headers.is_empty());
}

// SESS-1: 組み立てに失敗した発行は Cookie を付けない。
#[test]
fn failed_build_sets_no_cookie() {
    let bad = format!("{};{}", random_value(), random_value());
    let response = Receiver::new(cookie()).issue_response(SecretString::new(bad));
    assert_eq!(response.status, 500);
    assert!(response.headers.is_empty());
}

// SESS-1・SESS-5: 対照。検査関数が本数・欠け・追加を不合格にする。
#[test]
fn checkers_reject_broken_responses() {
    let head = |lines: &[&str]| {
        let mut head = "HTTP/1.1 200\r\n".to_owned();
        for line in lines {
            head.push_str(&format!("Set-Cookie: {line}\r\n"));
        }
        head + "\r\n"
    };
    let value = random_value();
    let pair = format!("{NAME}={value}");
    let issue = format!("{pair}; Path=/; Secure; HttpOnly; SameSite=Lax");
    let clear = "__Host-sid=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0";
    assert!(is_single_issue(&head(&[&issue])));
    assert!(is_single_clear(&head(&[clear])));
    for bad in [
        head(&[]),
        head(&[&issue, &issue]),
        head(&[&format!("{pair}; Path=/; Secure; SameSite=Lax")]),
        head(&[&format!("{issue}; Domain=a.test")]),
    ] {
        assert!(!is_single_issue(&bad));
    }
    for bad in [
        head(&[clear, clear]),
        head(&["__Host-sid=; Path=/; Secure; HttpOnly; SameSite=Lax"]),
        head(&["__Host-sid=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0; Domain=a.test"]),
    ] {
        assert!(!is_single_clear(&bad));
    }
}

/// (検査した件数, 違反の件数)。状態コードの不一致か `check` の不合格を違反 1 件と数え、飛ばさない。
fn count_violations(
    responses: &[(u16, SecretString)],
    status: u16,
    check: fn(&str) -> bool,
) -> (usize, usize) {
    let violations = responses
        .iter()
        .filter(|(got, head)| *got != status || !check(head.expose()))
        .count();
    (responses.len(), violations)
}

// SESS-1・SESS-5: ログインとログアウトの応答を各 100 回検査する。〔仮想〕
#[test]
fn login_and_logout_responses_have_no_violation_in_100_each() {
    // 受付は 1 つだけ作る。作り直すと同じ乱数列になり、同じ応答を見るだけになる。
    let receiver = Receiver::new(cookie());
    let (mut logins, mut logouts) = (Vec::new(), Vec::new());
    for _ in 0..100 {
        for (path, responses) in [("/login/complete", &mut logins), ("/logout", &mut logouts)] {
            let response = receiver.handle(path);
            responses.push((response.status, response.head()));
        }
    }
    assert_eq!(count_violations(&logins, 200, is_single_issue), (100, 0));
    assert_eq!(count_violations(&logouts, 204, is_single_clear), (100, 0));
    // 同じ応答の使い回しでないこと。失敗の出力に値を出さない。
    let values: HashSet<&str> = logins
        .iter()
        .flat_map(|(_, head)| set_cookie_lines(head.expose()))
        .filter_map(|line| split_cookie(line).map(|(value, _)| value))
        .collect();
    assert!(values.len() == 100, "login values are not distinct");
}

// SESS-1・SESS-5: 対照。壊れた応答を混ぜると、混ぜた数だけ違反になる。
#[test]
fn violation_count_detects_broken_responses() {
    let value = random_value();
    let issue = format!("{NAME}={value}; Path=/; Secure; HttpOnly; SameSite=Lax");
    let clear = format!("{NAME}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
    let response = |status: u16, lines: &[&str]| {
        let mut head = format!("HTTP/1.1 {status}\r\n");
        for line in lines {
            head.push_str(&format!("Set-Cookie: {line}\r\n"));
        }
        head.push_str("\r\n");
        (status, SecretString::new(head))
    };
    // 発行と消去に共通の壊し方。
    let broken = |status: u16, good: &str| {
        let changed = [
            good.replace("; HttpOnly", ""),
            good.replace("; Secure", ""),
            good.replace("SameSite=Lax", "SameSite=None"),
            format!("{good}; Domain=a.test"),
            good.replace("Path=/", "Path=/a"),
            good.replace("__Host-", ""),
        ];
        let mut responses: Vec<_> = changed
            .iter()
            .map(|line| {
                assert!(line != good, "control did not change the line");
                response(status, &[line])
            })
            .collect();
        responses.push(response(status, &[good, good]));
        responses.push(response(status, &[]));
        responses.push(response(401, &[good]));
        responses
    };

    let mut issued = broken(200, &issue);
    let failed = Receiver::new(cookie()).issue_response(SecretString::new(format!("{value};")));
    assert_eq!(failed.status, 500);
    issued.push((failed.status, failed.head()));
    let mixed = issued.len();
    issued.push(response(200, &[&issue]));
    assert_eq!(mixed, 10);
    assert_eq!(
        count_violations(&issued, 200, is_single_issue),
        (mixed + 1, mixed)
    );

    let mut cleared = broken(204, &clear);
    cleared.push(response(204, &[&clear.replace("; Max-Age=0", "")]));
    cleared.push(response(
        204,
        &[&clear.replace(&format!("{NAME}="), &format!("{NAME}={value}"))],
    ));
    let mixed = cleared.len();
    cleared.push(response(204, &[&clear]));
    assert_eq!(mixed, 11);
    assert_eq!(
        count_violations(&cleared, 204, is_single_clear),
        (mixed + 1, mixed)
    );
}

/// コメント行を除き、空白を除いた本文。
fn code_of(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect()
}

/// (ヘッダを足す箇所, `build` の呼び出し, `clear` の呼び出し)。
fn attach_sites(source: &str) -> (usize, usize, usize) {
    let code = code_of(source);
    let count = |needle: &str| code.matches(needle).count();
    (count("\"Set-Cookie\""), count(".build("), count(".clear("))
}

// SESS-1・SESS-5: 受付が付ける箇所は 2 つ。
#[test]
fn receiver_attaches_in_exactly_two_places() {
    let source = include_str!("cookie_receiver.rs");
    for marker in ["fnissue_response(", "fnclear_response("] {
        assert!(code_of(source).contains(marker), "{marker}");
    }
    assert_eq!(attach_sites(source), (2, 1, 1));
    let three = r#"
        a.push(("Set-Cookie", c.build(v)));
        b.push(("Set-Cookie", c.clear()));
        d.push(("Set-Cookie", raw));
    "#;
    assert_ne!(attach_sites(three), (2, 1, 1));
}

// SESS-1・SESS-5: 値の型を作る公開の入口は `build` と `clear` だけ（可視性の確認の補助）。
// 可視性の書き方によらず、関数の追加と `pub` の追加を不合格にする。
#[test]
fn value_type_has_two_public_constructors() {
    let code = code_of(include_str!("set_cookie_value.rs"));
    let public_fns: Vec<&str> = code
        .split("pub(crate)fn")
        .skip(1)
        .filter_map(|rest| rest.split('(').next())
        .collect();
    assert_eq!(public_fns, ["into_secret", "build", "clear"]);
    let all_fns: Vec<&str> = code
        .split("fn")
        .skip(1)
        .filter_map(|rest| rest.split('(').next())
        .collect();
    assert_eq!(
        all_fns,
        ["fmt", "into_secret", "build", "clear", "assemble"]
    );
    // 型 2 つと上の 3 関数だけ。`pub`・`pub(super)` の入口が増えれば数が変わる。
    assert_eq!(code.matches("pub").count(), 5);
    assert_eq!(code.matches("SetCookieValue(SecretString::new(").count(), 1);
    assert_eq!(code.matches("self.assemble(").count(), 2);
}
