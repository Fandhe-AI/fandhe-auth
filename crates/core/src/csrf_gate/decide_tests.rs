//! `CSRF-1` の表の外の入力と `rejection_status` の試験。判定は fail-closed であることを確かめる。

use super::{CsrfGateDecision, CsrfGatePolicy, CsrfGateRequest, decide};
use CsrfGateDecision::{Allow, NotChecked, Reject};

const SELF_ORIGIN: &str = "https://auth.example.test";

fn policy(origins: &[&str]) -> CsrfGatePolicy {
    // 試験でも new を通す（形の検査を通らない設定で流さない）。
    CsrfGatePolicy::new(origins.iter().map(|s| (*s).to_owned()).collect(), vec![])
        .expect("valid exclusion entries")
}

fn run(method: &str, site: Option<&str>, origin: Option<&str>) -> CsrfGateDecision {
    let req = CsrfGateRequest {
        method,
        path: "/x",
        sec_fetch_site: site,
        origin,
        sec_fetch_mode: None,
        sec_fetch_dest: None,
    };
    decide(&policy(&[SELF_ORIGIN]), &req)
}

#[test]
fn irregular_sec_fetch_site_is_rejected_even_with_self_origin() {
    for v in ["Same-Origin", "NONE", "", "same-origin ", "foo"] {
        assert_eq!(run("POST", Some(v), Some(SELF_ORIGIN)), Reject, "{v:?}");
    }
}

#[test]
fn same_origin_is_decided_without_origin() {
    assert_eq!(
        run(
            "POST",
            Some("same-origin"),
            Some("https://evil.example.test")
        ),
        Allow
    );
}

#[test]
fn non_exact_methods_are_checked() {
    for m in ["get", "Get", "head", "options", "POST", "FOO"] {
        assert_eq!(run(m, None, None), Reject, "{m}");
    }
}

#[test]
fn origin_is_not_normalized() {
    for o in [
        "https://auth.example.test/",
        "HTTPS://AUTH.EXAMPLE.TEST",
        "https://auth.example.test:443",
        "",
        "null",
    ] {
        assert_eq!(run("POST", None, Some(o)), Reject, "{o:?}");
    }
}

#[test]
fn second_allowed_origin_matches() {
    let p = policy(&["https://other.example.test", SELF_ORIGIN]);
    let req = CsrfGateRequest {
        method: "POST",
        path: "/x",
        sec_fetch_site: None,
        origin: Some(SELF_ORIGIN),
        sec_fetch_mode: None,
        sec_fetch_dest: None,
    };
    assert_eq!(decide(&p, &req), Allow);
}

#[test]
fn empty_allow_list_rejects_everything() {
    let req = CsrfGateRequest {
        method: "POST",
        path: "/x",
        sec_fetch_site: None,
        origin: Some(SELF_ORIGIN),
        sec_fetch_mode: None,
        sec_fetch_dest: None,
    };
    assert_eq!(decide(&policy(&[]), &req), Reject);
}

#[test]
fn safe_methods_are_not_checked_whatever_the_headers() {
    for m in ["GET", "HEAD", "OPTIONS"] {
        assert_eq!(
            run(m, Some("cross-site"), Some("https://evil.example.test")),
            NotChecked
        );
    }
}

/// `Sec-Fetch-Mode`・`Sec-Fetch-Dest` は除外のパスの判定（CSRF-22）にだけ使い、除外でないパスの許可の判定（CSRF-1）は変えない。
#[test]
fn mode_and_dest_do_not_affect_non_excluded_paths() {
    let p = policy(&[SELF_ORIGIN]);
    for (site, origin, want) in [
        (Some("same-origin"), None, Allow),
        (None, Some(SELF_ORIGIN), Allow),
        (Some("cross-site"), Some(SELF_ORIGIN), Reject),
        (None, None, Reject),
    ] {
        let req = CsrfGateRequest {
            method: "POST",
            path: "/x",
            sec_fetch_site: site,
            origin,
            sec_fetch_mode: Some("cors"),
            sec_fetch_dest: Some("empty"),
        };
        assert_eq!(decide(&p, &req), want, "{site:?} {origin:?}");
    }
}

#[test]
fn rejection_status_is_403_only_for_reject() {
    assert_eq!(Reject.rejection_status(), Some(403));
    assert_eq!(Allow.rejection_status(), None);
    assert_eq!(NotChecked.rejection_status(), None);
}

/// 検出力の対照: 緩んだ 3 つの実装が、表の外のケースで少なくとも 1 件は不一致になる。
#[test]
fn wrong_implementations_are_detected() {
    type F = fn(&str, Option<&str>, Option<&str>) -> CsrfGateDecision;
    let normalizing: F = |m, s, o| match (m, s, o) {
        ("POST", None, Some(o)) if o.trim_end_matches('/').eq_ignore_ascii_case(SELF_ORIGIN) => {
            Allow
        }
        _ => Reject,
    };
    let lower_safe: F = |m, _, _| {
        if m.eq_ignore_ascii_case("get") {
            NotChecked
        } else {
            Reject
        }
    };
    let falls_to_origin: F = |_, s, o| match (s, o) {
        (Some("same-origin" | "none"), _) => Allow,
        (_, Some(SELF_ORIGIN)) => Allow,
        _ => Reject,
    };
    assert_ne!(
        normalizing("POST", None, Some("https://auth.example.test/")),
        run("POST", None, Some("https://auth.example.test/"))
    );
    assert_ne!(lower_safe("get", None, None), run("get", None, None));
    assert_ne!(
        falls_to_origin("POST", Some("same-site"), Some(SELF_ORIGIN)),
        run("POST", Some("same-site"), Some(SELF_ORIGIN))
    );
}
