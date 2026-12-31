//! 2 タブの受付と記録の試験（ブラウザなし。生の TCP。`make test` で流れる。TASK-538）。
//!
//! 見るのは受付の応答・成立の判定・記録の組み立てだけで、ブラウザが Cookie を送るか・消すかは確かめない。
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;

use fandhe_auth_e2e_harness::Browser;
use fandhe_auth_secret::SecretString;
use support::same_site_host::{CookieKind, Site, case};
use support::two_tabs_host::{ORDERS, Outcome, ReturnSeen, Role, TwoTabsHost, TwoTabsRecord};

fn http(port: u16, host: &str, method: &str, target: &str, extra: &[&str]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for e in extra {
        req.push_str(e);
        req.push_str("\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

fn host_of(env: &TwoTabsHost, r: Role) -> String {
    env.origin(r).trim_start_matches("http://").to_string()
}

fn get(env: &TwoTabsHost, r: Role, path: &str, extra: &[&str]) -> String {
    http(env.port(r), &host_of(env, r), "GET", path, extra)
}

fn status(r: &str) -> &str {
    r.split("\r\n").next().unwrap_or("")
}

fn headers<'a>(r: &'a str, name: &str) -> Vec<&'a str> {
    r.split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .split("\r\n")
        .filter_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
        .collect()
}

fn location(r: &str) -> &str {
    let [l] = headers(r, "Location")[..] else {
        panic!("expected one Location");
    };
    l
}

/// 認証側のページで待っている 1 件。
struct Started {
    /// `name=value`。
    pair: SecretString,
    continue_path: String,
}

impl Started {
    fn name(&self) -> &str {
        self.pair().split_once('=').expect("pair").0
    }

    fn pair(&self) -> &str {
        self.pair.expose()
    }
}

fn begin(env: &TwoTabsHost) -> Started {
    let started = get(env, Role::Rp, "/start", &[]);
    assert!(status(&started).contains("303"));
    let [line] = headers(&started, "Set-Cookie")[..] else {
        panic!("expected one Set-Cookie");
    };
    let pair = SecretString::new(
        line.strip_suffix(case("issue Lax"))
            .expect("issued attributes differ"),
    );
    let path = location(&started)
        .strip_prefix(&env.origin(Role::Op))
        .expect("goes to op");
    assert!(status(&get(env, Role::Op, path, &[])).contains("200"));
    Started {
        pair,
        continue_path: path.replacen("/authorize", "/continue", 1),
    }
}

/// 認証側を通った戻りの先（`/callback?...`）。
/// `state` を含むので秘密値の型で返す。展開は送信の直前だけ。
fn return_path(env: &TwoTabsHost, s: &Started) -> SecretString {
    let back = get(env, Role::Op, &s.continue_path, &[]);
    SecretString::new(
        location(&back)
            .strip_prefix(&env.origin(Role::Rp))
            .expect("returns to rp"),
    )
}

fn callback(env: &TwoTabsHost, path: &str, pairs: &[&str]) -> String {
    if pairs.is_empty() {
        return get(env, Role::Rp, path, &[]);
    }
    let cookie = format!("Cookie: {}", pairs.join("; "));
    get(env, Role::Rp, path, &[&cookie])
}

fn assert_cleared_only(response: &str, s: &Started) {
    assert!(status(response).contains("200"));
    let clear = format!("{}={}", s.name(), case("clear Lax"));
    assert!(
        headers(response, "Set-Cookie") == [clear.as_str()],
        "did not clear exactly its own cookie"
    );
}

fn assert_rejected(response: &str) {
    assert!(status(response).contains("403"));
    assert!(headers(response, "Set-Cookie").is_empty());
}

/// 2 件を始めて指定の順に戻し、ブラウザがするはずの Cookie の送り方をなぞる。
fn flow(env: &TwoTabsHost, order: [usize; 2]) -> [Started; 2] {
    let tabs = [begin(env), begin(env)];
    assert!(
        tabs[0].name() != tabs[1].name(),
        "the second start reused the cookie name"
    );
    let mut jar: Vec<&str> = tabs.iter().map(Started::pair).collect();
    for i in order {
        let path = return_path(env, &tabs[i]);
        assert_cleared_only(&callback(env, path.expose(), &jar), &tabs[i]);
        jar.retain(|p| *p != tabs[i].pair());
    }
    assert!(jar.is_empty(), "cookies left in the jar");
    assert!(status(&get(env, Role::Rp, "/probe", &[])).contains("200"));
    tabs
}

#[test]
fn csrf49_two_overlapping_starts_both_complete_in_either_order() {
    for order in ORDERS {
        let env = TwoTabsHost::start();
        flow(&env, order);
        let seen = env.outcome();
        assert!(seen.both_complete(order), "{seen:?}");
        assert!(!seen.both_complete([order[1], order[0]]));
    }
}

#[test]
fn csrf49_a_state_does_not_complete_with_the_other_tabs_cookie() {
    let env = TwoTabsHost::start();
    let a = begin(&env);
    let b = begin(&env);
    let path_a = return_path(&env, &a);
    let path_b = return_path(&env, &b);
    assert_rejected(&callback(&env, path_a.expose(), &[b.pair()]));
    assert_rejected(&callback(&env, path_a.expose(), &[]));
    let wrong = format!("{}=0", a.name());
    assert_rejected(&callback(&env, path_a.expose(), &[&wrong]));
    assert_rejected(&callback(&env, path_a.expose(), &[a.pair(), &wrong]));
    assert_rejected(&callback(&env, "/callback?state=0", &[a.pair(), b.pair()]));
    assert_cleared_only(&callback(&env, path_a.expose(), &[a.pair(), b.pair()]), &a);
    assert_cleared_only(&callback(&env, path_b.expose(), &[b.pair()]), &b);
}

#[test]
fn unknown_requests_are_rejected_and_values_are_not_reflected() {
    let env = TwoTabsHost::start();
    begin(&env);
    for path in [
        "/authorize?entry=zzmarker",
        "/continue?entry=zzmarker",
        "/authorize?entry=9",
        "/authorize",
        "/continue?entry=",
    ] {
        let r = get(&env, Role::Op, path, &[]);
        assert!(status(&r).contains("400"), "{path}");
        assert!(headers(&r, "Location").is_empty());
        assert!(!r.contains("zzmarker"));
    }
    let r = get(&env, Role::Rp, "/callback?state=zzmarker", &[]);
    assert_rejected(&r);
    assert!(!r.contains("zzmarker"));
    assert!(r.contains("form-action 'self'\r\n"));
    assert!(!r.contains("<script"));
    assert!(
        status(&http(
            env.port(Role::Rp),
            &host_of(&env, Role::Rp),
            "POST",
            "/start",
            &[]
        ))
        .contains("404")
    );
}

#[test]
fn both_roles_keep_the_unmodified_safety_headers() {
    let env = TwoTabsHost::start();
    for r in [Role::Rp, Role::Op] {
        let res = get(&env, r, "/", &[]);
        assert!(
            headers(&res, "Content-Security-Policy")
                == [
                    "default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
                ],
            "content security policy differs"
        );
        assert!(headers(&res, "Referrer-Policy") == ["no-referrer"]);
        assert!(!res.contains("<form") && !res.contains("<script"));
    }
}

#[test]
fn host_mismatch_and_duplicate_are_rejected_on_both_roles() {
    let env = TwoTabsHost::start();
    for r in [Role::Rp, Role::Op] {
        let p = env.port(r);
        let other = if r == Role::Rp {
            format!("127.0.0.1:{p}")
        } else {
            format!("localhost:{p}")
        };
        assert!(status(&http(p, &other, "GET", "/", &[])).contains("400"));
        let dup = format!("Host: {}", host_of(&env, r));
        assert!(status(&http(p, &host_of(&env, r), "GET", "/", &[&dup])).contains("400"));
    }
}

fn good() -> Outcome {
    let seen = |i, other_attached| ReturnSeen {
        entry: Some(i),
        cookie: CookieKind::Match,
        other_attached,
        cleared: true,
        site: Site::Cross,
    };
    Outcome {
        starts: 2,
        distinct_names: true,
        op: vec![(1, 1), (1, 1)],
        returns: vec![seen(0, true), seen(1, false)],
        remaining: vec![0],
    }
}

#[test]
fn both_complete_rejects_each_broken_observation() {
    assert!(good().both_complete([0, 1]));
    let breaks: [fn(&mut Outcome); 16] = [
        |o| o.starts = 1,
        |o| o.distinct_names = false,
        |o| o.op[1] = (1, 0),
        |o| o.op[0] = (2, 1),
        |o| o.returns.truncate(1),
        |o| o.returns.push(o.returns[0]),
        |o| o.returns.reverse(),
        |o| o.returns[1].cookie = CookieKind::Absent,
        |o| o.returns[0].cleared = false,
        |o| o.returns[0].other_attached = false,
        |o| o.returns[1].other_attached = true,
        |o| o.remaining = vec![1],
        |o| o.remaining.clear(),
        |o| o.returns[1].cleared = false,
        |o| o.returns[1].entry = None,
        |o| o.returns[0].site = Site::SameSiteOnly,
    ];
    for (i, broken) in breaks.iter().enumerate() {
        let mut o = good();
        broken(&mut o);
        assert!(!o.both_complete([0, 1]), "case {i}");
    }
}

#[test]
fn record_counts_missing_and_undriven_runs_as_failed() {
    let mut record = TwoTabsRecord::new(Browser::Chrome, 1);
    assert_eq!(record.failed_runs(), 2);
    record.add([0, 1], true, good());
    assert_eq!(record.failed_runs(), 1);
    let mut reversed = good();
    reversed.returns[0].entry = Some(1);
    reversed.returns[1].entry = Some(0);
    record.add([1, 0], false, reversed.clone());
    assert_eq!(record.failed_runs(), 1);
    record.add([1, 0], true, reversed);
    assert_eq!(record.failed_runs(), 0);
    let text = record.render();
    assert!(text.contains("order_a_then_b: runs=1 driven=1 both_complete=1 other_attached_first=1 other_attached_second=0 remaining_zero=1\n"));
    assert!(text.contains("order_b_then_a: runs=2 driven=1 both_complete=1 "));
    assert!(text.contains("fetch_site_a_then_b: cross_site=2 "));
    assert!(text.contains("completed: false\nfailed_runs: 0\n"));
    record.finish();
}

#[test]
fn record_has_no_cookie_state_request_url_or_port() {
    let env = TwoTabsHost::start();
    let tabs = flow(&env, [0, 1]);
    let mut record = TwoTabsRecord::new(Browser::Chrome, 1);
    record.add([0, 1], true, env.outcome());
    let text = record.render();
    for t in &tabs {
        let (name, value) = t.pair().split_once('=').expect("pair");
        for secret in [name, value] {
            assert!(!text.contains(secret), "record leaks a value");
        }
    }
    for part in [case("prefix"), "state=", "entry=", "http://", "localhost"] {
        assert!(!text.contains(part), "record leaks: {part}");
    }
    for r in [Role::Rp, Role::Op] {
        assert!(
            !text.contains(&env.port(r).to_string()),
            "record leaks a port"
        );
    }
    record.finish();
}
