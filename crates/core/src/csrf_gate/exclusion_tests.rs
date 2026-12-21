//! パス除外の完全一致（`CSRF-20`）の表の外の試験。

use super::{CsrfGateDecision, CsrfGatePolicy, CsrfGatePolicyError, CsrfGateRequest, decide};

fn build(excluded: &[&str]) -> Result<CsrfGatePolicy, CsrfGatePolicyError> {
    CsrfGatePolicy::new(
        vec!["https://auth.example.test".to_owned()],
        excluded.iter().map(|s| (*s).to_owned()).collect(),
    )
}

/// 形の検査を通る項目だけを渡す。表の試験も実際の組み立ての口を通す（`CSRF-20`）。
fn policy(excluded: &[&str]) -> CsrfGatePolicy {
    build(excluded).expect("valid exclusion entries")
}

fn run(excluded: &[&str], method: &str, path: &str) -> CsrfGateDecision {
    run_with(excluded, method, path, Browser::default())
}

/// ブラウザ由来のヘッダ（CSRF-22）の 4 つ。無いものは `None`。
#[derive(Debug, Clone, Copy, Default)]
struct Browser<'a> {
    site: Option<&'a str>,
    origin: Option<&'a str>,
    mode: Option<&'a str>,
    dest: Option<&'a str>,
}

fn run_with(excluded: &[&str], method: &str, path: &str, h: Browser<'_>) -> CsrfGateDecision {
    let req = CsrfGateRequest {
        method,
        path,
        sec_fetch_site: h.site,
        origin: h.origin,
        sec_fetch_mode: h.mode,
        sec_fetch_dest: h.dest,
    };
    decide(&policy(excluded), &req)
}

#[test]
fn exact_excluded_path_is_not_checked_for_unsafe_methods() {
    for m in ["POST", "PUT", "PATCH", "DELETE"] {
        assert_eq!(
            run(&["/token"], m, "/token"),
            CsrfGateDecision::NotChecked,
            "{m}"
        );
    }
}

#[test]
fn non_exact_paths_are_checked() {
    let paths = [
        "/Token",
        "/TOKEN",
        "/token/",
        "/token/x",
        "/tokens",
        "/tokenx",
        "/to",
        "token",
        "//token",
        "/%74oken",
        "/token?x=1",
        "/token#f",
        " /token",
        "/token ",
        "/",
        "",
    ];
    for p in paths {
        assert_eq!(
            run(&["/token"], "POST", p),
            CsrfGateDecision::Reject,
            "{p:?}"
        );
    }
}

#[test]
fn wildcard_like_entries_match_only_literally() {
    let ex = ["/token*", "/api/**"];
    for p in ["/token", "/tokenx", "/x", "/api/a"] {
        assert_eq!(run(&ex, "POST", p), CsrfGateDecision::Reject, "{p}");
    }
    assert_eq!(run(&ex, "POST", "/token*"), CsrfGateDecision::NotChecked);
    // `/` で始まらない `*` だけの項目は、形の検査で作れない。
    assert_eq!(
        build(&["*"]).err(),
        Some(CsrfGatePolicyError::ExcludedPathNotAbsolute)
    );
}

#[test]
fn second_excluded_entry_matches() {
    assert_eq!(
        run(&["/a", "/token"], "POST", "/token"),
        CsrfGateDecision::NotChecked
    );
}

#[test]
fn empty_exclusion_list_checks_every_path() {
    assert_eq!(run(&[], "POST", "/token"), CsrfGateDecision::Reject);
}

#[test]
fn non_excluded_path_still_uses_sec_fetch_site_and_origin() {
    let p = policy(&["/token"]);
    let same = CsrfGateRequest {
        method: "POST",
        path: "/x",
        sec_fetch_site: Some("same-origin"),
        origin: None,
        sec_fetch_mode: None,
        sec_fetch_dest: None,
    };
    assert_eq!(decide(&p, &same), CsrfGateDecision::Allow);
    let origin = CsrfGateRequest {
        method: "POST",
        path: "/x",
        sec_fetch_site: None,
        origin: Some("https://auth.example.test"),
        sec_fetch_mode: None,
        sec_fetch_dest: None,
    };
    assert_eq!(decide(&p, &origin), CsrfGateDecision::Allow);
}

/// CSRF-20・CSRF-7: 形の検査を通らない項目は政策を作れず、除外を黙って広げも捨てもしない。
#[test]
fn malformed_exclusion_entries_are_rejected() {
    let cases = [
        ("", CsrfGatePolicyError::EmptyExcludedPath),
        ("token", CsrfGatePolicyError::ExcludedPathNotAbsolute),
        (
            "https://auth.example.test/token",
            CsrfGatePolicyError::ExcludedPathNotAbsolute,
        ),
        (" /token", CsrfGatePolicyError::ExcludedPathNotAbsolute),
        (
            "/token?x=1",
            CsrfGatePolicyError::ExcludedPathHasQueryOrFragment,
        ),
        (
            "/token#f",
            CsrfGatePolicyError::ExcludedPathHasQueryOrFragment,
        ),
        ("/?", CsrfGatePolicyError::ExcludedPathHasQueryOrFragment),
        ("/", CsrfGatePolicyError::ExcludedPathIsRoot),
        ("//", CsrfGatePolicyError::ExcludedPathHasEmptySegment),
        ("//token", CsrfGatePolicyError::ExcludedPathHasEmptySegment),
        ("/a//b", CsrfGatePolicyError::ExcludedPathHasEmptySegment),
        ("/.", CsrfGatePolicyError::ExcludedPathHasDotSegment),
        ("/..", CsrfGatePolicyError::ExcludedPathHasDotSegment),
        ("/a/./b", CsrfGatePolicyError::ExcludedPathHasDotSegment),
        ("/a/../b", CsrfGatePolicyError::ExcludedPathHasDotSegment),
        ("/%74oken", CsrfGatePolicyError::ExcludedPathHasPercent),
        ("/a%2Fb", CsrfGatePolicyError::ExcludedPathHasPercent),
        (
            "/to ken",
            CsrfGatePolicyError::ExcludedPathHasWhitespaceOrControl,
        ),
        (
            "/token ",
            CsrfGatePolicyError::ExcludedPathHasWhitespaceOrControl,
        ),
        (
            "/to\tken",
            CsrfGatePolicyError::ExcludedPathHasWhitespaceOrControl,
        ),
        (
            "/to\nken",
            CsrfGatePolicyError::ExcludedPathHasWhitespaceOrControl,
        ),
        (
            "/to\0ken",
            CsrfGatePolicyError::ExcludedPathHasWhitespaceOrControl,
        ),
        (
            "/to\u{3000}ken",
            CsrfGatePolicyError::ExcludedPathHasWhitespaceOrControl,
        ),
    ];
    for (entry, expected) in cases {
        assert_eq!(build(&[entry]).err(), Some(expected), "{entry:?}");
        // 1 件でも不正なら、正しい項目が前後にあっても全体を作らない。
        assert_eq!(
            build(&["/ok", entry, "/ok2"]).err(),
            Some(expected),
            "{entry:?}"
        );
    }
}

/// 誤りは項目の値を持たず、`Debug` にも出さない。
#[test]
fn policy_error_debug_does_not_echo_entry() {
    let err = build(&["/secret-looking?x=1"]).expect_err("rejected");
    assert!(!format!("{err:?}").contains("secret-looking"));
}

/// 形の検査は完全一致の判定を変えない。形の正しい項目は、検査の前後で同じ判定になる。
#[test]
fn well_formed_entries_keep_exact_match_semantics() {
    for ok in [
        "/token",
        "/a/b",
        "/token*",
        "/Token",
        "/token/",
        "/.well-known/x",
        "/a..b",
    ] {
        let ex = [ok];
        assert_eq!(run(&ex, "POST", ok), CsrfGateDecision::NotChecked, "{ok}");
        assert_eq!(run(&ex, "POST", "/other"), CsrfGateDecision::Reject, "{ok}");
    }
    assert_eq!(build(&[]).err(), None);
}

/// CSRF-22: 除外のパスへの完全一致でも、ブラウザ由来のヘッダ（`Origin`・`Sec-Fetch-Site`・`Sec-Fetch-Mode`・`Sec-Fetch-Dest`）の
/// どれかが付いていれば、値によらず Reject。どれも無ければ NotChecked（バックチャネルは Origin を要求しない）。
#[test]
fn excluded_path_rejects_any_browser_header_whatever_the_value() {
    // 非除外のパスなら Allow になる値（same-origin・none・自 origin）も、除外のパスでは Reject になる。
    let values = [
        "cross-site",
        "same-site",
        "same-origin",
        "none",
        "cors",
        "navigate",
        "empty",
        "document",
        "null",
        "",
        "https://auth.example.test",
        "https://evil.example.test",
    ];
    for v in values {
        let cases = [
            (
                "origin",
                Browser {
                    origin: Some(v),
                    ..Browser::default()
                },
            ),
            (
                "sec-fetch-site",
                Browser {
                    site: Some(v),
                    ..Browser::default()
                },
            ),
            (
                "sec-fetch-mode",
                Browser {
                    mode: Some(v),
                    ..Browser::default()
                },
            ),
            (
                "sec-fetch-dest",
                Browser {
                    dest: Some(v),
                    ..Browser::default()
                },
            ),
        ];
        for (name, h) in cases {
            for m in ["POST", "PUT", "PATCH", "DELETE"] {
                assert_eq!(
                    run_with(&["/token"], m, "/token", h),
                    CsrfGateDecision::Reject,
                    "{name}={v:?} {m}"
                );
            }
        }
    }
}

#[test]
fn excluded_path_rejects_every_combination_of_browser_headers() {
    let opt = [None, Some("x")];
    for site in opt {
        for origin in opt {
            for mode in opt {
                for dest in opt {
                    let h = Browser {
                        site,
                        origin,
                        mode,
                        dest,
                    };
                    let any =
                        site.is_some() || origin.is_some() || mode.is_some() || dest.is_some();
                    let want = if any {
                        CsrfGateDecision::Reject
                    } else {
                        CsrfGateDecision::NotChecked
                    };
                    assert_eq!(run_with(&["/token"], "POST", "/token", h), want, "{h:?}");
                }
            }
        }
    }
}

/// CSRF-4: 安全なメソッドは除外のパスでも先に NotChecked になり、ブラウザ由来のヘッダがあっても CSRF-22 の拒否は掛からない（現状の固定）。
#[test]
fn safe_methods_on_excluded_path_stay_not_checked() {
    let h = Browser {
        site: Some("cross-site"),
        origin: Some("https://evil.example.test"),
        mode: Some("cors"),
        dest: Some("empty"),
    };
    for m in ["GET", "HEAD", "OPTIONS"] {
        assert_eq!(
            run_with(&["/token"], m, "/token", h),
            CsrfGateDecision::NotChecked,
            "{m}"
        );
    }
}

/// CSRF-22 の拒否は完全一致の除外のパスにだけ掛かり、除外でないパスは Mode・Dest が付いても CSRF-1 の判定のまま。
#[test]
fn browser_headers_on_non_excluded_path_follow_csrf_1() {
    let h = Browser {
        site: Some("same-origin"),
        mode: Some("cors"),
        dest: Some("empty"),
        ..Browser::default()
    };
    assert_eq!(
        run_with(&["/token"], "POST", "/x", h),
        CsrfGateDecision::Allow
    );
}

/// TASK-523: 判定は同期の関数で、引数・戻り値は値だけ（時刻・乱数・I/O の口を受けない）。型で示す補助の検査で、
/// I/O を呼ばないことそのものは人のレビューに置く（本文の文字列の走査はしない）。
#[test]
fn decide_is_a_plain_sync_fn() {
    let _: fn(&CsrfGatePolicy, &CsrfGateRequest<'_>) -> CsrfGateDecision = decide;
}
