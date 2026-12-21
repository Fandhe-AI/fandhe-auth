//! `CSRF-5` の代わりの経路での試験（`TASK-523` 7/8。`D-2026-12-19-12` の (3)(b)）。状態を変える経路へ、`Origin` が不一致の
//! 要求と `Origin` の無い要求を送り、全てが 403（本文なし）で保存先が変わらないことを確かめる。
//! 403 を期待するのは `CSRF-1` の (b)(d)(e) の組だけで、`Sec-Fetch-Site` が `same-origin`・`none` の行（(a)）は通る（`decide_tests` で固定済み）。
//! `Cookie` は有効なセッションの代わりのダミーで、`DVUI-16` の 401 の部分は範囲外。〔仮想〕で、組込み先の本番の経路・Gate の登録・DB での
//! 確認は残り。`CSRF-5` の確定の範囲は広げない（`ACPT-7`）。

use super::CsrfGatePolicy;
use super::test_receiver::{
    EXCLUDED, OTHER_ORIGIN, SELF_ORIGIN, STATE_CHANGING_ROUTES, TestReceiver, routes_accepting,
};

const N: usize = 100;
const METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];
const MISMATCHED_ORIGINS: [&str; 8] = [
    OTHER_ORIGIN,
    "https://auth.example.test:8443",
    "http://auth.example.test",
    "null",
    "https://AUTH.example.test",
    "https://auth.example.test/",
    "https://sub.auth.example.test",
    "",
];

fn request(
    route: &str,
    cookie: bool,
    method: &str,
    site: Option<&str>,
    origin: Option<&str>,
) -> String {
    let mut head = format!("{method} {route} HTTP/1.1\r\nHost: auth.example.test\r\n");
    if let Some(site) = site {
        head.push_str(&format!("Sec-Fetch-Site: {site}\r\n"));
    }
    if let Some(origin) = origin {
        head.push_str(&format!("Origin: {origin}\r\n"));
    }
    if cookie {
        head.push_str("Cookie: dummy=1\r\n");
    }
    head.push_str("\r\n");
    head
}

/// 403（本文なし）でなかった件の (番号, 状態)。要求は `build(i)` が作る。
fn non_403(
    receiver: &mut TestReceiver,
    n: usize,
    build: impl Fn(usize) -> String,
) -> Vec<(usize, u16)> {
    (0..n)
        .filter_map(|i| {
            let r = receiver.handle(&build(i));
            (r.status != 403 || r.body_len != 0).then_some((i, r.status))
        })
        .collect()
}

// 軸は混合基数で直交させる（method: i % 4、Cookie の有無: (i / 4) % 2、Origin: i / 8）。N = 100 で全ての組が現れる。
fn method_cookie(i: usize) -> (&'static str, bool) {
    (
        METHODS[i % METHODS.len()],
        (i / METHODS.len()).is_multiple_of(2),
    )
}

fn mismatched(route: &str, i: usize) -> String {
    let (method, cookie) = method_cookie(i);
    let origin = MISMATCHED_ORIGINS[(i / 8) % MISMATCHED_ORIGINS.len()];
    request(route, cookie, method, None, Some(origin))
}

fn missing(route: &str, i: usize) -> String {
    let (method, cookie) = method_cookie(i);
    request(route, cookie, method, None, None)
}

#[test]
fn mismatched_origin_is_403_on_every_state_changing_route() {
    for route in STATE_CHANGING_ROUTES {
        let mut receiver = TestReceiver::new(routes_accepting("POST"));
        let before = receiver.store().clone();
        let bad = non_403(&mut receiver, N, |i| mismatched(route, i));
        assert!(bad.is_empty(), "{route}: {bad:?}");
        assert_eq!(receiver.store(), &before, "{route}");
        assert_eq!(receiver.store().writes, 0, "{route}");
    }
}

#[test]
fn missing_origin_is_403_on_every_state_changing_route() {
    for route in STATE_CHANGING_ROUTES {
        let mut receiver = TestReceiver::new(routes_accepting("POST"));
        let before = receiver.store().clone();
        let bad = non_403(&mut receiver, N, |i| missing(route, i));
        assert!(bad.is_empty(), "{route}: {bad:?}");
        assert_eq!(receiver.store(), &before, "{route}");
        assert_eq!(receiver.store().writes, 0, "{route}");
    }
    // DVUI-16 (イ) の代わり: Cookie 付き・Origin 無しのデバイスの承認の口の件が含まれる。
    assert!(missing("/device/approve", 0).contains("Cookie:"));
    assert!(!missing("/device/approve", 0).contains("Origin:"));
}

#[test]
fn cross_and_same_site_with_bad_or_missing_origin_is_403() {
    for route in STATE_CHANGING_ROUTES {
        let mut receiver = TestReceiver::new(routes_accepting("POST"));
        let before = receiver.store().clone();
        let bad = non_403(&mut receiver, N, |i| {
            // site: i % 2、method・Cookie: (i / 2) を method_cookie に渡す、Origin: i / 16（周期 48 < N）。
            let site = if i % 2 == 0 {
                "same-site"
            } else {
                "cross-site"
            };
            let (method, cookie) = method_cookie(i / 2);
            let origin = match (i / 16) % 3 {
                0 => None,
                1 => Some(OTHER_ORIGIN),
                _ => Some("null"),
            };
            request(route, cookie, method, Some(site), origin)
        });
        assert!(bad.is_empty(), "{route}: {bad:?}");
        assert_eq!(receiver.store(), &before, "{route}");
    }
}

#[test]
fn state_changing_routes_are_not_in_exclusion_list() {
    let receiver = TestReceiver::new(routes_accepting("POST"));
    for route in STATE_CHANGING_ROUTES {
        assert!(
            !receiver.policy().excluded_paths.iter().any(|p| p == route),
            "{route}"
        );
    }
}

#[test]
fn self_origin_without_fetch_metadata_is_accepted() {
    // 陽性対照（CSRF-1 の (c)）: 経路名の誤りや一律の拒否で、上の試験が空に通らないことを確かめる。
    for route in STATE_CHANGING_ROUTES {
        let mut receiver = TestReceiver::new(routes_accepting("POST"));
        let before = receiver.store().clone();
        let head = request(route, true, "POST", None, Some(SELF_ORIGIN));
        assert_eq!(receiver.handle(&head).status, 204, "{route}");
        assert_ne!(receiver.store(), &before, "{route}");
    }
}

#[test]
fn checker_detects_state_changing_route_in_exclusion_list() {
    // 検出力: 状態を変える経路が除外に入った受付では、ヘッダの無い要求が通り、検査が不一致を報告する。
    for route in STATE_CHANGING_ROUTES {
        let policy = CsrfGatePolicy::new(
            vec![SELF_ORIGIN.to_owned()],
            vec![EXCLUDED.to_owned(), route.to_owned()],
        )
        .expect("valid exclusion entries");
        let mut receiver = TestReceiver::with_policy(routes_accepting("POST"), policy);
        let before = receiver.store().clone();
        let bad = non_403(&mut receiver, N, |i| missing(route, i));
        assert_eq!(bad.len(), N, "{route}");
        assert_ne!(receiver.store(), &before, "{route}");
    }
}

#[test]
fn checker_detects_mismatched_origin_in_allow_list() {
    // 検出力: 不一致の値が許可リストに入った受付では、その Origin の要求が通り、検査が不一致を報告する。
    let route = "/passkeys/delete";
    for origin in [OTHER_ORIGIN, "null"] {
        let policy = CsrfGatePolicy::new(
            vec![SELF_ORIGIN.to_owned(), origin.to_owned()],
            vec![EXCLUDED.to_owned()],
        )
        .expect("valid exclusion entries");
        let mut receiver = TestReceiver::with_policy(routes_accepting("POST"), policy);
        let before = receiver.store().clone();
        let bad = non_403(&mut receiver, 10, |i| {
            request(route, i % 2 == 0, "POST", None, Some(origin))
        });
        assert_eq!(bad.len(), 10, "{origin}");
        assert_ne!(receiver.store(), &before, "{origin}");
    }
}
