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
    let req = CsrfGateRequest {
        method,
        path,
        sec_fetch_site: None,
        origin: None,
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
    };
    assert_eq!(decide(&p, &same), CsrfGateDecision::Allow);
    let origin = CsrfGateRequest {
        method: "POST",
        path: "/x",
        sec_fetch_site: None,
        origin: Some("https://auth.example.test"),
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

/// TASK-523: 判定は同期で I/O を持たない。`csrf_gate.rs` 単一ファイルの文字列走査による補助の検査で、
/// 呼び出し先の定義までは見ない。主たる証拠は関数の型（同期の `fn`）と、人のレビューに置く。
#[test]
fn decide_is_sync_without_io() {
    let _: fn(&CsrfGatePolicy, &CsrfGateRequest<'_>) -> CsrfGateDecision = decide;
    let src = include_str!("../csrf_gate.rs");
    let body = src.split("#[cfg(test)]").next().unwrap_or("");
    let code: String = body
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in [
        "async",
        ".await",
        "std::fs",
        "std::net",
        "std::io",
        "std::env",
        "std::thread",
        "std::time",
        "tokio",
        "File::",
        "println!",
        "eprintln!",
    ] {
        assert!(!code.contains(banned), "{banned}");
    }
}
