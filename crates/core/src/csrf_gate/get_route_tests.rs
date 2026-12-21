//! `CSRF-4` の代わりの経路での試験（`TASK-523` 6/8。`D-2026-12-19-12` の (3)(b)）。状態を変える経路へクエリ付きの `GET` を
//! 100 件ずつ送り、全てが 405 で保存先が変わらないことを確かめる。〔仮想〕で、組込み先の本番の経路と DB での確認は残り。
//! `CSRF-4` の確定の範囲は広げない（`ACPT-7`）。

use super::test_receiver::{
    OTHER_ORIGIN, SELF_ORIGIN, STATE_CHANGING_ROUTES, TestReceiver, routes_accepting,
};

const N: usize = 100;
const SITES: [Option<&str>; 5] = [
    Some("same-origin"),
    Some("none"),
    Some("same-site"),
    Some("cross-site"),
    None,
];
const ORIGINS: [Option<&str>; 3] = [Some(SELF_ORIGIN), Some(OTHER_ORIGIN), None];

fn query(i: usize) -> String {
    match i % 10 {
        0 => format!("name=n{i}"),
        1 => format!("id={i}"),
        2 => format!("credential_id=c{i}"),
        3 => "approve=1".to_owned(),
        4 => "confirm=1".to_owned(),
        5 => "_method=POST".to_owned(),
        6 => "_method=DELETE".to_owned(),
        7 => String::new(),
        8 => format!("id={i}&id={}&name=%E3%81%82", i + 1),
        _ => format!("name={}", "a".repeat(200 + i)),
    }
}

fn get_request(route: &str, i: usize) -> String {
    let mut head = format!(
        "GET {route}?{} HTTP/1.1\r\nHost: auth.example.test\r\n",
        query(i)
    );
    if let Some(site) = SITES[i % SITES.len()] {
        head.push_str(&format!("Sec-Fetch-Site: {site}\r\n"));
    }
    if let Some(origin) = ORIGINS[(i / SITES.len()) % ORIGINS.len()] {
        head.push_str(&format!("Origin: {origin}\r\n"));
    }
    if i.is_multiple_of(2) {
        head.push_str("Cookie: dummy=1\r\n");
    }
    head.push_str("\r\n");
    head
}

/// 405 でなかった件の (番号, 状態)。
fn get_mismatches(receiver: &mut TestReceiver, route: &str, n: usize) -> Vec<(usize, u16)> {
    (0..n)
        .filter_map(|i| {
            let r = receiver.handle(&get_request(route, i));
            (r.status != 405 || r.body_len != 0).then_some((i, r.status))
        })
        .collect()
}

#[test]
fn get_with_query_is_405_on_every_state_changing_route() {
    for route in STATE_CHANGING_ROUTES {
        let mut receiver = TestReceiver::new(routes_accepting("POST"));
        let before = receiver.store().clone();
        let mismatches = get_mismatches(&mut receiver, route, N);
        assert!(mismatches.is_empty(), "{route}: {mismatches:?}");
        assert_eq!(receiver.store(), &before, "{route}");
        assert_eq!(receiver.store().writes, 0, "{route}");
    }
}

#[test]
fn post_same_origin_changes_store_on_every_route() {
    for route in STATE_CHANGING_ROUTES {
        let mut receiver = TestReceiver::new(routes_accepting("POST"));
        let before = receiver.store().clone();
        let head = format!(
            "POST {route} HTTP/1.1\r\nHost: auth.example.test\r\nSec-Fetch-Site: same-origin\r\n\r\n"
        );
        assert_eq!(receiver.handle(&head).status, 204, "{route}");
        assert_ne!(receiver.store(), &before, "{route}");
        assert!(receiver.store().writes > 0, "{route}");
    }
}

#[test]
fn checker_detects_route_accepting_get() {
    for route in STATE_CHANGING_ROUTES {
        let mut receiver = TestReceiver::new(routes_accepting("GET"));
        let before = receiver.store().clone();
        let mismatches = get_mismatches(&mut receiver, route, N);
        assert_eq!(mismatches.len(), N, "{route}");
        assert_ne!(receiver.store(), &before, "{route}");
    }
}

#[test]
fn receiver_splits_target_and_headers() {
    let mut r = TestReceiver::new(routes_accepting("POST"));
    // クエリ・フラグメントは path に入らない。ヘッダ名は大文字小文字を区別しない。
    let ok = "POST /logout?a=1#f HTTP/1.1\r\nsec-fetch-site: same-origin\r\n\r\n";
    assert_eq!(r.handle(ok).status, 204);
    // 同じヘッダの重複は 400。
    let dup = "POST /logout HTTP/1.1\r\nOrigin: https://auth.example.test\r\nORIGIN: https://auth.example.test\r\n\r\n";
    assert_eq!(r.handle(dup).status, 400);
    assert_eq!(r.handle("garbage").status, 400);
    // Gate を通れば未知の経路は 404。
    let unknown = "POST /nope HTTP/1.1\r\nSec-Fetch-Site: same-origin\r\n\r\n";
    assert_eq!(r.handle(unknown).status, 404);
    // 別 origin の POST は 403 で保存先は変わらない。
    let before = r.store().writes;
    let cross = "POST /logout HTTP/1.1\r\nSec-Fetch-Site: cross-site\r\n\r\n";
    assert_eq!(r.handle(cross).status, 403);
    assert_eq!(r.store().writes, before);
}
