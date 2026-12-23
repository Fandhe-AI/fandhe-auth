//! 画面の応答ヘッダの一覧と検査の試験（TASK-772 4/6）。
//! 根拠: CSRF-29・CSRF-31・CSRF-32・UISF-36・SECR-23。期待値は実装の一覧から導かず、試験側のリテラルで持つ。

use fandhe_auth_core::security_headers::{
    ContentSecurityPolicy, HeaderRuleError as E, ScreenHeader as H, ScreenScripting,
    SecurityHeaders, StyleSrcMode,
};

const STD_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const WASM_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

fn rules(screen: ScreenScripting) -> SecurityHeaders {
    SecurityHeaders::new(ContentSecurityPolicy::for_screen(
        screen,
        StyleSrcMode::SelfOnly,
    ))
}

fn screens() -> [(SecurityHeaders, &'static str); 2] {
    [
        (rules(ScreenScripting::Standard), STD_CSP),
        (rules(ScreenScripting::LoadsWebAuthnWasm), WASM_CSP),
    ]
}

fn response(csp: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![
        ("Content-Security-Policy", csp),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
    ]
}

const ALL: [(H, &str); 4] = [
    (H::ContentSecurityPolicy, "Content-Security-Policy"),
    (H::FrameOptions, "X-Frame-Options"),
    (H::ContentTypeOptions, "X-Content-Type-Options"),
    (H::ReferrerPolicy, "Referrer-Policy"),
];

#[test]
fn required_headers_match_literals_in_order() {
    for (h, csp) in screens() {
        let got = h.required_headers();
        let got: Vec<(&str, &str)> = got.iter().map(|(k, v)| (k.name(), v.as_str())).collect();
        assert_eq!(got, response(csp));
        let kinds: Vec<H> = h.required_headers().into_iter().map(|(k, _)| k).collect();
        assert_eq!(kinds, ALL.map(|(k, _)| k));
    }
}

#[test]
fn complete_response_passes_ignoring_name_case_and_other_headers() {
    for (h, csp) in screens() {
        assert_eq!(h.check_response(&response(csp)), Ok(()));
        let mixed = [
            ("set-cookie", "a=1"),
            ("content-security-policy", csp),
            ("x-frame-options", "DENY"),
            ("X-CONTENT-TYPE-OPTIONS", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("Set-Cookie", "b=2"),
        ];
        assert_eq!(h.check_response(&mixed), Ok(()));
    }
}

// UISF-36・CSRF-31: どれか 1 つでも欠けると失敗する
#[test]
fn each_missing_header_fails() {
    for (h, csp) in screens() {
        for (kind, name) in ALL {
            let observed: Vec<_> = response(csp)
                .into_iter()
                .filter(|(n, _)| *n != name)
                .collect();
            assert_eq!(h.check_response(&observed), Err(E::MissingHeader(kind)));
        }
        assert_eq!(
            h.check_response(&[]),
            Err(E::MissingHeader(H::ContentSecurityPolicy))
        );
    }
}

// CSRF-31・CSRF-32: 緩い値・表記の違う値は拒否する
#[test]
fn different_values_fail() {
    let cases = [
        ("X-Frame-Options", "SAMEORIGIN", H::FrameOptions),
        ("X-Frame-Options", "deny", H::FrameOptions),
        ("X-Content-Type-Options", "", H::ContentTypeOptions),
        ("Referrer-Policy", "origin", H::ReferrerPolicy),
    ];
    let h = rules(ScreenScripting::Standard);
    for (name, value, kind) in cases {
        let observed: Vec<_> = response(STD_CSP)
            .into_iter()
            .map(|(n, v)| (n, if n == name { value } else { v }))
            .collect();
        assert_eq!(h.check_response(&observed), Err(E::UnexpectedValue(kind)));
    }
}

#[test]
fn report_only_csp_does_not_count() {
    let h = rules(ScreenScripting::Standard);
    let mut observed = response(STD_CSP);
    observed[0].0 = "Content-Security-Policy-Report-Only";
    assert_eq!(
        h.check_response(&observed),
        Err(E::MissingHeader(H::ContentSecurityPolicy))
    );
}

// 値が同じでも違っても、名前の大文字小文字が違っても重複は拒否する。違反が複数あるときは宣言順で最初のものを返す
#[test]
fn duplicate_headers_fail_and_first_violation_wins() {
    let h = rules(ScreenScripting::Standard);
    for (kind, name) in ALL {
        let mut observed = response(STD_CSP);
        let again = observed.iter().copied().find(|(n, _)| *n == name);
        observed.extend(again);
        assert_eq!(h.check_response(&observed), Err(E::DuplicateHeader(kind)));

        let lower = name.to_ascii_lowercase();
        let mut observed = response(STD_CSP);
        let want = observed.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        observed.extend(want.map(|v| (lower.as_str(), v)));
        assert_eq!(h.check_response(&observed), Err(E::DuplicateHeader(kind)));

        // 別の値を後ろ・前のどちらに足しても重複として拒否する
        for at in [0, response(STD_CSP).len()] {
            let mut observed = response(STD_CSP);
            observed.insert(at, (name, "other"));
            assert_eq!(h.check_response(&observed), Err(E::DuplicateHeader(kind)));
        }
    }
    let mut observed = response(STD_CSP);
    observed.remove(0);
    observed.push(("X-Frame-Options", "DENY"));
    assert_eq!(
        h.check_response(&observed),
        Err(E::MissingHeader(H::ContentSecurityPolicy))
    );
}

// CSRF-29: 画面の種類を取り違えた CSP は通らない
#[test]
fn csp_of_the_other_screen_fails() {
    let want = Err(E::UnexpectedValue(H::ContentSecurityPolicy));
    let std = rules(ScreenScripting::Standard);
    assert_eq!(std.check_response(&response(WASM_CSP)), want);
    let wasm = rules(ScreenScripting::LoadsWebAuthnWasm);
    assert_eq!(wasm.check_response(&response(STD_CSP)), want);
}

#[test]
fn error_display_is_fixed_english_without_observed_values() {
    assert_eq!(
        E::MissingHeader(H::FrameOptions).to_string(),
        "required response header is missing: X-Frame-Options"
    );
    assert_eq!(
        E::DuplicateHeader(H::ReferrerPolicy).to_string(),
        "response header is duplicated: Referrer-Policy"
    );
    let h = rules(ScreenScripting::Standard);
    let mut observed = response(STD_CSP);
    observed[1].1 = "marker-value";
    let got = h.check_response(&observed);
    assert_eq!(got, Err(E::UnexpectedValue(H::FrameOptions)));
    if let Err(e) = got {
        assert_eq!(
            e.to_string(),
            "response header has an unexpected value: X-Frame-Options"
        );
        assert!(!format!("{e:?}").contains("marker-value"));
    }
}

/// `check_response` が、CSP だけを差し替えた応答を拒むこと。
fn rejects_csp(h: &SecurityHeaders, csp: &str, label: &str) {
    let mut observed = response(STD_CSP);
    observed[0].1 = csp;
    assert_eq!(
        h.check_response(&observed),
        Err(E::UnexpectedValue(H::ContentSecurityPolicy)),
        "{label}"
    );
}

// CSRF-28・CSRF-32・CSRF-51: 指令が 1 つ欠けた CSP は拒否する
#[test]
fn csp_missing_one_directive_fails() {
    for ((h, csp), count) in screens().into_iter().zip([6, 7]) {
        let directives: Vec<&str> = csp.split("; ").collect();
        assert_eq!(directives.len(), count);
        for drop in &directives {
            let rest: Vec<&str> = directives.iter().copied().filter(|d| d != drop).collect();
            rejects_csp(&h, &rest.join("; "), drop);
        }
    }
}

// CSRF-28・CSRF-29・UISF-10・UISF-22: 値を緩めた CSP は拒否する
#[test]
fn csp_with_loosened_value_fails() {
    let cases = [
        ("style-src 'self'", "style-src 'self' 'unsafe-inline'"),
        ("script-src 'self'", "script-src *"),
        ("script-src 'self'", "script-src 'self' 'unsafe-inline'"),
        ("script-src 'self'", "script-src 'self' 'unsafe-eval'"),
        ("frame-ancestors 'none'", "frame-ancestors 'self'"),
        ("default-src 'none'", "default-src 'self'"),
        ("form-action 'self'", "form-action *"),
        ("base-uri 'none'", "base-uri 'self'"),
    ];
    for (h, csp) in screens() {
        for (from, to) in cases {
            assert!(csp.contains(from), "{from}");
            rejects_csp(&h, &csp.replace(from, to), to);
        }
    }
}

// CSRF-29・D-2026-12-11-1 の (3)(問1): 承認画面に当てる Standard の規則は connect-src を拒否する
#[test]
fn standard_rejects_added_connect_src() {
    let h = rules(ScreenScripting::Standard);
    rejects_csp(&h, &format!("{STD_CSP}; connect-src 'self'"), "connect-src");
}
