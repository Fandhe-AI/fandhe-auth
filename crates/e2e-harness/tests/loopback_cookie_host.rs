//! loopback の Cookie の受付と記録の試験（ブラウザなし。`make test` で流れる。TASK-538）。
//!
//! 見るのは受付の応答・有効の条件・記録の組み立てだけで、ブラウザが Cookie を保存するかは確かめない。
//! `::1` には bind せず、IPv6 の形の `Host` は socket を使わずに確かめる。
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;

use fandhe_auth_e2e_harness::Browser;
use fandhe_auth_secret::SecretString;
use support::loopback_cookie_host::{
    CONTROL_NAME, HOST_KINDS, HostKind, LoopbackCookieHost, LoopbackRecord, Responder, Step,
    control_attributes, is_valid,
};
use support::same_site_host::{CookieKind, case};

const PORT: u16 = 40123;

fn ask(r: &Responder, request_line: &str, extra: &[&str]) -> SecretString {
    let mut head = request_line.to_string();
    for e in extra {
        head.push_str("\r\n");
        head.push_str(e);
    }
    r.respond(&head)
}

fn get(r: &Responder, kind: HostKind, path: &str, pairs: &[&str]) -> SecretString {
    let host = format!("Host: {}", kind.authority(PORT));
    let cookie = format!("Cookie: {}", pairs.join("; "));
    let mut extra = vec![host.as_str()];
    if !pairs.is_empty() {
        extra.push(&cookie);
    }
    ask(r, &format!("GET {path} HTTP/1.1"), &extra)
}

fn status(r: &SecretString) -> &str {
    r.expose().split("\r\n").next().unwrap_or("")
}

fn headers<'a>(r: &'a SecretString, name: &str) -> Vec<&'a str> {
    r.expose()
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .split("\r\n")
        .filter_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
        .collect()
}

/// `/start` を呼び、主の Cookie の `name=value` を返す。発行の 2 行が対照表どおりかも確かめる。
fn begin(r: &Responder, kind: HostKind) -> SecretString {
    let res = get(r, kind, "/start", &[]);
    let [main, control] = headers(&res, "Set-Cookie")[..] else {
        panic!("expected two Set-Cookie");
    };
    let pair = main
        .strip_suffix(case("issue Lax"))
        .expect("main attributes differ");
    assert!(pair.starts_with(case("prefix")), "main name differs");
    assert!(
        control == format!("{CONTROL_NAME}=1{}", control_attributes()),
        "control differs"
    );
    SecretString::new(pair)
}

/// 開始・確認・消去・確認を通す。`sends` はブラウザが主の Cookie を送るかの想定。
fn flow(r: &Responder, kind: HostKind, sends: bool) -> SecretString {
    let pair = begin(r, kind);
    let jar: &[&str] = if sends { &[pair.expose()] } else { &[] };
    assert!(status(&get(r, kind, "/probe", jar)).contains("200"));
    let cleared = get(r, kind, "/clear", jar);
    let name = pair.expose().split_once('=').expect("pair").0;
    let clear = format!("{name}={}", case("clear Lax"));
    assert!(
        headers(&cleared, "Set-Cookie") == [clear.as_str()],
        "did not clear the issued name"
    );
    assert!(status(&get(r, kind, "/probe", &[])).contains("200"));
    pair
}

fn probe(main: CookieKind) -> Step {
    Step::Probe {
        main,
        control: false,
    }
}

#[test]
fn control_differs_from_the_issue_row_only_in_path() {
    let control = control_attributes();
    assert_eq!(
        control.replacen("Path=/probe;", "Path=/;", 1),
        case("issue Lax")
    );
    assert!(control.contains("; Path=/probe; Secure; HttpOnly;"));
    assert!(!CONTROL_NAME.starts_with(case("prefix")));
    assert!(CONTROL_NAME.starts_with("__Host-"));
}

#[test]
fn each_host_kind_accepts_only_its_own_single_host() {
    for kind in HOST_KINDS {
        let r = Responder::new(kind, PORT);
        assert!(status(&get(&r, kind, "/", &[])).contains("200"), "{kind:?}");
        for other in HOST_KINDS.into_iter().filter(|k| *k != kind) {
            assert!(status(&get(&r, other, "/", &[])).contains("400"));
        }
        let host = format!("Host: {}", kind.authority(PORT));
        let dup = ask(&r, "GET / HTTP/1.1", &[&host, &host]);
        assert!(status(&dup).contains("400"));
        assert!(status(&ask(&r, "GET / HTTP/1.1", &[])).contains("400"));
        assert!(status(&ask(&r, "POST /start HTTP/1.1", &[&host])).contains("404"));
        assert!(status(&get(&r, kind, "/start?x=1", &[])).contains("404"));
        assert!(r.steps().is_empty());
    }
}

#[test]
fn responses_keep_the_unmodified_safety_headers() {
    let kind = HostKind::Localhost;
    let r = Responder::new(kind, PORT);
    for path in ["/", "/start", "/probe", "/clear"] {
        let res = get(&r, kind, path, &[]);
        assert!(
            headers(&res, "Content-Security-Policy")
                == [
                    "default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
                ],
            "content security policy differs"
        );
        assert!(headers(&res, "Referrer-Policy") == ["no-referrer"]);
        assert!(headers(&res, "Cache-Control") == ["no-store"]);
        assert!(!res.expose().contains("<form") && !res.expose().contains("<script"));
    }
}

#[test]
fn both_a_sent_and_an_unsent_cookie_are_valid_observations() {
    for kind in HOST_KINDS {
        for (sends, first) in [(true, CookieKind::Match), (false, CookieKind::Absent)] {
            let r = Responder::new(kind, PORT);
            flow(&r, kind, sends);
            let steps = r.steps();
            assert_eq!(
                steps,
                [
                    Step::Start,
                    probe(first),
                    Step::Clear,
                    probe(CookieKind::Absent)
                ]
            );
            assert!(is_valid(true, &steps));
            assert!(!is_valid(false, &steps));
        }
    }
}

#[test]
fn missing_repeated_reordered_and_mismatched_requests_are_invalid() {
    let good = vec![
        Step::Start,
        probe(CookieKind::Match),
        Step::Clear,
        probe(CookieKind::Absent),
    ];
    assert!(is_valid(true, &good));
    let breaks: [fn(&mut Vec<Step>); 7] = [
        |s| s.truncate(3),
        |s| s.insert(2, s[1]),
        |s| s.swap(1, 2),
        |s| s.clear(),
        |s| s[1] = probe(CookieKind::Mismatch),
        |s| s[3] = probe(CookieKind::Mismatch),
        |s| {
            s[1] = probe(CookieKind::Absent);
            s[3] = probe(CookieKind::Match);
        },
    ];
    for (i, broken) in breaks.iter().enumerate() {
        let mut s = good.clone();
        broken(&mut s);
        assert!(!is_valid(true, &s), "case {i}");
    }
}

#[test]
fn wrong_or_doubled_value_is_a_mismatch_and_the_control_is_observed() {
    let kind = HostKind::Localhost;
    let r = Responder::new(kind, PORT);
    let pair = begin(&r, kind);
    let name = pair.expose().split_once('=').expect("pair").0;
    let wrong = format!("{name}=0");
    get(&r, kind, "/probe", &[&wrong]);
    get(&r, kind, "/probe", &[pair.expose(), &wrong]);
    let control = format!("{CONTROL_NAME}=1");
    get(&r, kind, "/probe", &[pair.expose(), &control]);
    assert_eq!(
        r.steps()[1..],
        [
            probe(CookieKind::Mismatch),
            probe(CookieKind::Mismatch),
            Step::Probe {
                main: CookieKind::Match,
                control: true
            },
        ]
    );
}

#[test]
fn record_counts_observations_and_invalid_runs() {
    let mut record = LoopbackRecord::new(Browser::Chrome, HostKind::Ipv4Literal, 4);
    assert_eq!(record.invalid_runs(), 4);
    let run = |first, second, control| {
        vec![
            Step::Start,
            Step::Probe {
                main: first,
                control: false,
            },
            Step::Clear,
            Step::Probe {
                main: second,
                control,
            },
        ]
    };
    use CookieKind::{Absent, Match};
    record.add(true, run(Match, Absent, false));
    record.add(true, run(Match, Match, true));
    record.add(true, run(Absent, Absent, false));
    record.add(false, vec![Step::Start]);
    let text = record.render();
    assert!(text.contains(
        "host_kind: ipv4_literal\nruns_per_host: 4\nruns: 4\nstored_and_sent: 2\nnot_sent: 1\ncleared: 1\nremaining_after_clear: 1\ncontrol_sent: 1\ninvalid_runs: 1\ncompleted: false\n"
    ));
    record.finish();
}

#[test]
fn record_has_no_cookie_url_or_port() {
    let kind = HostKind::Localhost;
    let r = Responder::new(kind, PORT);
    let pair = flow(&r, kind, true);
    let mut record = LoopbackRecord::new(Browser::Chrome, kind, 1);
    record.add(true, r.steps());
    let text = record.render();
    let (name, value) = pair.expose().split_once('=').expect("pair");
    for secret in [name, value] {
        assert!(!text.contains(secret), "record leaks a value");
    }
    let port = PORT.to_string();
    for part in [case("prefix"), CONTROL_NAME, "http://", "localhost:", &port] {
        assert!(!text.contains(part), "record leaks: {part}");
    }
    record.finish();
}

#[test]
fn ipv4_bound_hosts_answer_over_tcp_and_record_the_request() {
    for kind in [
        HostKind::Localhost,
        HostKind::SubLocalhost,
        HostKind::Ipv4Literal,
    ] {
        let env = LoopbackCookieHost::start(kind);
        let authority = kind.authority(env.port());
        assert!(env.origin() == format!("http://{authority}"));
        let mut s = TcpStream::connect(("127.0.0.1", env.port())).expect("connect");
        write!(
            s,
            "GET /start HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        )
        .expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("read");
        assert!(status(&SecretString::new(out)).contains("200"), "{kind:?}");
        assert_eq!(env.steps(), [Step::Start]);
    }
}
