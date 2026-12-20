//! パス除外の完全一致（`CSRF-20`）の表の外の試験。

use super::{CsrfGateDecision, CsrfGatePolicy, CsrfGateRequest, decide};

fn policy(excluded: &[&str]) -> CsrfGatePolicy {
    CsrfGatePolicy {
        allowed_origins: vec!["https://auth.example.test".to_owned()],
        excluded_paths: excluded.iter().map(|s| (*s).to_owned()).collect(),
    }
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
    let ex = ["/token*", "*", "/api/**"];
    for p in ["/token", "/tokenx", "/x", "/api/a"] {
        assert_eq!(run(&ex, "POST", p), CsrfGateDecision::Reject, "{p}");
    }
    assert_eq!(run(&ex, "POST", "/token*"), CsrfGateDecision::NotChecked);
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
