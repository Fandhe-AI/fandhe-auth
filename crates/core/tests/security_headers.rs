//! 画面の応答のヘッダの要求値の語の試験（TASK-772 1/6・2/6・3/6）。
//! 根拠: CSRF-28・CSRF-29・UISF-23・CSRF-31・CSRF-32・CSRF-51・UISF-10・UISF-22・UISF-36。型の制約（Default なし等）は src の module doc の doctest（compile_fail と通る例の対）で確かめる。

use CspDirective as D;
use CspSource as S;
use fandhe_auth_core::security_headers::{
    ContentSecurityPolicy, ContentTypeOptions, CspDirective, CspRuleError, CspSource, FrameOptions,
    ReferrerPolicy, ScreenScripting, SecurityHeaders, StyleSrcMode,
};

type Pairs = Vec<(CspDirective, Vec<CspSource>)>;

/// 期待の必須の組。実装の表から導かず、試験側のリテラルで持つ（TASK-772 2/6）。
fn expected() -> Pairs {
    vec![
        (D::DefaultSrc, vec![S::None]),
        (D::ScriptSrc, vec![S::SelfOrigin]),
        (D::StyleSrc, vec![S::SelfOrigin]),
        (D::FormAction, vec![S::SelfOrigin]),
        (D::FrameAncestors, vec![S::None]),
        (D::BaseUri, vec![S::None]),
    ]
}

/// 期待の wasm の画面の 7 指令。実装の表から導かず、試験側のリテラルで持つ（TASK-772 3/6）。
fn expected_wasm() -> Pairs {
    vec![
        (D::DefaultSrc, vec![S::None]),
        (D::ScriptSrc, vec![S::SelfOrigin, S::WasmUnsafeEval]),
        (D::StyleSrc, vec![S::SelfOrigin]),
        (D::ConnectSrc, vec![S::SelfOrigin]),
        (D::FormAction, vec![S::SelfOrigin]),
        (D::FrameAncestors, vec![S::None]),
        (D::BaseUri, vec![S::None]),
    ]
}

const WASM: ScreenScripting = ScreenScripting::LoadsWebAuthnWasm;
const STD: ScreenScripting = ScreenScripting::Standard;

fn replace(mut p: Pairs, d: CspDirective, v: &[CspSource]) -> Pairs {
    for e in &mut p {
        if e.0 == d {
            e.1 = v.to_vec();
        }
    }
    p
}

#[test]
fn directive_names_match_requirements() {
    assert_eq!(CspDirective::ScriptSrc.name(), "script-src");
    assert_eq!(CspDirective::StyleSrc.name(), "style-src");
    assert_eq!(CspDirective::FormAction.name(), "form-action");
    assert_eq!(CspDirective::FrameAncestors.name(), "frame-ancestors");
    assert_eq!(CspDirective::DefaultSrc.name(), "default-src");
    assert_eq!(CspDirective::BaseUri.name(), "base-uri");
    assert_eq!(CspDirective::ConnectSrc.name(), "connect-src");
}

#[test]
fn source_tokens_match_requirements() {
    assert_eq!(CspSource::None.token(), "'none'");
    assert_eq!(CspSource::SelfOrigin.token(), "'self'");
    assert_eq!(CspSource::WasmUnsafeEval.token(), "'wasm-unsafe-eval'");
}

#[test]
fn auxiliary_header_values_are_fixed() {
    assert_eq!(FrameOptions::Deny.value(), "DENY");
    assert_eq!(FrameOptions::HEADER_NAME, "X-Frame-Options");
    assert_eq!(ContentTypeOptions::Nosniff.value(), "nosniff");
    assert_eq!(ContentTypeOptions::HEADER_NAME, "X-Content-Type-Options");
    assert_eq!(ReferrerPolicy::NoReferrer.value(), "no-referrer");
    assert_eq!(ReferrerPolicy::HEADER_NAME, "Referrer-Policy");
}

// CSRF-28・CSRF-32・CSRF-51・UISF-10・UISF-36: 前提 Standard の画面、操作 standard、期待 6 指令がリテラルと一致
#[test]
fn standard_policy_has_required_directives() {
    let p = ContentSecurityPolicy::standard(StyleSrcMode::SelfOnly);
    assert_eq!(p.directives(), expected().as_slice());
    assert_eq!(
        ContentSecurityPolicy::HEADER_NAME,
        "Content-Security-Policy"
    );
    assert_eq!(
        p.header_value(),
        "default-src 'none'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
}

#[test]
fn from_directives_accepts_standard_and_equals_it() {
    let p = ContentSecurityPolicy::from_directives(expected()).expect("valid");
    assert_eq!(p, ContentSecurityPolicy::standard(StyleSrcMode::SelfOnly));
}

// 必須の指令が欠けると失敗する（UISF-22 を含む）
#[test]
fn missing_each_required_directive_fails() {
    for d in [
        D::DefaultSrc,
        D::ScriptSrc,
        D::StyleSrc,
        D::FormAction,
        D::FrameAncestors,
        D::BaseUri,
    ] {
        let p: Pairs = expected().into_iter().filter(|e| e.0 != d).collect();
        assert_eq!(
            ContentSecurityPolicy::from_directives(p),
            Err(CspRuleError::MissingDirective(d))
        );
    }
}

// UISF-22・CSRF-28: frame-ancestors 'self' は拒否
#[test]
fn frame_ancestors_must_be_none() {
    let p = replace(expected(), D::FrameAncestors, &[S::SelfOrigin]);
    assert_eq!(
        ContentSecurityPolicy::from_directives(p),
        Err(CspRuleError::UnexpectedSources(D::FrameAncestors))
    );
}

// UISF-22・CSRF-28・CSRF-32: 6 指令のどれも、要求値と別の値に替えると拒否される
#[test]
fn each_directive_rejects_a_different_value() {
    for (d, want) in expected() {
        let other: &[CspSource] = if want == [S::None] {
            &[S::SelfOrigin]
        } else {
            &[S::None]
        };
        let p = replace(expected(), d, other);
        assert_eq!(
            ContentSecurityPolicy::from_directives(p),
            Err(CspRuleError::UnexpectedSources(d))
        );
    }
}

// from_directives は指令の順序を問わない（doc の契約）
#[test]
fn from_directives_accepts_reordered_input() {
    let mut p = expected();
    p.reverse();
    let csp = ContentSecurityPolicy::from_directives(p.clone()).expect("valid");
    // 渡された順のまま保持し、等値と header_value は順に依る
    assert_eq!(csp.directives(), p.as_slice());
    let std = ContentSecurityPolicy::standard(StyleSrcMode::SelfOnly);
    assert_ne!(csp, std);
    assert_ne!(csp.header_value(), std.header_value());
}

// CSRF-29: Standard の画面に wasm の許可を足せない
#[test]
fn script_src_rejects_wasm_duplicates_and_empty() {
    let cases: [&[CspSource]; 3] = [
        &[S::SelfOrigin, S::WasmUnsafeEval],
        &[S::SelfOrigin, S::SelfOrigin],
        &[],
    ];
    for v in cases {
        let p = replace(expected(), D::ScriptSrc, v);
        assert_eq!(
            ContentSecurityPolicy::from_directives(p),
            Err(CspRuleError::UnexpectedSources(D::ScriptSrc))
        );
    }
}

// CSRF-29: connect-src は Standard の画面では許さない（wasm の画面の例外は #5806）
#[test]
fn connect_src_is_not_allowed_in_standard() {
    let mut p = expected();
    p.push((D::ConnectSrc, vec![S::SelfOrigin]));
    assert_eq!(
        ContentSecurityPolicy::from_directives(p),
        Err(CspRuleError::DirectiveNotAllowed(D::ConnectSrc))
    );
}

#[test]
fn duplicate_directive_fails() {
    let mut p = expected();
    p.push((D::FrameAncestors, vec![S::None]));
    assert_eq!(
        ContentSecurityPolicy::from_directives(p),
        Err(CspRuleError::DuplicateDirective(D::FrameAncestors))
    );
}

#[test]
fn empty_input_fails() {
    assert_eq!(
        ContentSecurityPolicy::from_directives(Vec::new()),
        Err(CspRuleError::MissingDirective(D::DefaultSrc))
    );
}

#[test]
fn rule_error_display_is_fixed_english() {
    assert_eq!(
        CspRuleError::MissingDirective(D::FrameAncestors).to_string(),
        "required CSP directive is missing: frame-ancestors"
    );
    assert_eq!(
        CspRuleError::DirectiveNotAllowed(D::ConnectSrc).to_string(),
        "CSP directive is not allowed: connect-src"
    );
}

// CSRF-31・CSRF-32: new は検査済みの CSP を保持し、補助ヘッダは固定値
#[test]
fn security_headers_new_keeps_csp_and_fixed_values() {
    let csp = ContentSecurityPolicy::standard(StyleSrcMode::SelfOnly);
    let h = SecurityHeaders::new(csp.clone());
    assert_eq!(h.csp(), &csp);
    assert_eq!(h.frame_options(), FrameOptions::Deny);
    assert_eq!(h.content_type_options(), ContentTypeOptions::Nosniff);
    assert_eq!(h.referrer_policy(), ReferrerPolicy::NoReferrer);
}

// CSRF-29・UISF-10・UISF-36: 前提 wasm を読む画面、操作 for_screen、期待 7 指令がリテラルと一致
#[test]
fn wasm_policy_has_exactly_the_two_exceptions() {
    let p = ContentSecurityPolicy::for_screen(WASM, StyleSrcMode::SelfOnly);
    assert_eq!(p.directives(), expected_wasm().as_slice());
    assert_eq!(
        p.header_value(),
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
}

// CSRF-29: 例外は script-src と connect-src の 2 点だけで、他の 5 指令は Standard と同じ値
#[test]
fn wasm_policy_differs_from_standard_only_in_two_directives() {
    let p = ContentSecurityPolicy::for_screen(WASM, StyleSrcMode::SelfOnly);
    let std = expected();
    for (d, v) in p.directives() {
        if *d == D::ScriptSrc || *d == D::ConnectSrc {
            continue;
        }
        let want = std.iter().find(|e| e.0 == *d).expect("in standard");
        assert_eq!(&want.1, v, "{d:?}");
    }
    assert_eq!(p.directives().len(), std.len() + 1);
}

#[test]
fn standard_paths_agree_and_screen_is_readable() {
    let s = ContentSecurityPolicy::for_screen(STD, StyleSrcMode::SelfOnly);
    assert_eq!(s, ContentSecurityPolicy::standard(StyleSrcMode::SelfOnly));
    assert_eq!(
        ContentSecurityPolicy::from_directives_for_screen(STD, expected()),
        ContentSecurityPolicy::from_directives(expected())
    );
    assert_eq!(s.screen(), STD);
    assert_eq!(
        ContentSecurityPolicy::for_screen(WASM, StyleSrcMode::SelfOnly).screen(),
        WASM
    );
}

#[test]
fn from_directives_for_screen_accepts_wasm_and_equals_for_screen() {
    let p =
        ContentSecurityPolicy::from_directives_for_screen(WASM, expected_wasm()).expect("valid");
    assert_eq!(
        p,
        ContentSecurityPolicy::for_screen(WASM, StyleSrcMode::SelfOnly)
    );
}

// CSRF-29: 他の画面（Standard）に例外を足すと失敗する
#[test]
fn standard_rejects_wasm_exceptions() {
    assert_eq!(
        ContentSecurityPolicy::from_directives_for_screen(STD, expected_wasm()),
        Err(CspRuleError::DirectiveNotAllowed(D::ConnectSrc))
    );
    let only_script = replace(
        expected(),
        D::ScriptSrc,
        &[S::SelfOrigin, S::WasmUnsafeEval],
    );
    assert_eq!(
        ContentSecurityPolicy::from_directives_for_screen(STD, only_script),
        Err(CspRuleError::UnexpectedSources(D::ScriptSrc))
    );
    let mut only_connect = expected();
    only_connect.push((D::ConnectSrc, vec![S::SelfOrigin]));
    assert_eq!(
        ContentSecurityPolicy::from_directives_for_screen(STD, only_connect),
        Err(CspRuleError::DirectiveNotAllowed(D::ConnectSrc))
    );
}

// CSRF-29: wasm の画面でも、片方だけ・値の過不足・並びの違いは通らない
#[test]
fn wasm_requires_both_exceptions_exactly() {
    let no_connect: Pairs = expected_wasm()
        .into_iter()
        .filter(|e| e.0 != D::ConnectSrc)
        .collect();
    assert_eq!(
        ContentSecurityPolicy::from_directives_for_screen(WASM, no_connect),
        Err(CspRuleError::MissingDirective(D::ConnectSrc))
    );
    let script_cases: [&[CspSource]; 3] = [
        &[S::SelfOrigin],
        &[S::WasmUnsafeEval],
        &[S::WasmUnsafeEval, S::SelfOrigin],
    ];
    for v in script_cases {
        let p = replace(expected_wasm(), D::ScriptSrc, v);
        assert_eq!(
            ContentSecurityPolicy::from_directives_for_screen(WASM, p),
            Err(CspRuleError::UnexpectedSources(D::ScriptSrc))
        );
    }
    let connect_cases: [&[CspSource]; 2] = [&[S::None], &[S::SelfOrigin, S::WasmUnsafeEval]];
    for v in connect_cases {
        let p = replace(expected_wasm(), D::ConnectSrc, v);
        assert_eq!(
            ContentSecurityPolicy::from_directives_for_screen(WASM, p),
            Err(CspRuleError::UnexpectedSources(D::ConnectSrc))
        );
    }
}

// CSRF-28・CSRF-51・UISF-22: wasm の画面でも他の規則は緩まない
#[test]
fn wasm_screen_keeps_other_rules_strict() {
    for (d, want) in expected_wasm() {
        let missing: Pairs = expected_wasm().into_iter().filter(|e| e.0 != d).collect();
        assert_eq!(
            ContentSecurityPolicy::from_directives_for_screen(WASM, missing),
            Err(CspRuleError::MissingDirective(d))
        );
        let other: &[CspSource] = if want == [S::None] {
            &[S::SelfOrigin]
        } else {
            &[S::None]
        };
        let p = replace(expected_wasm(), d, other);
        assert_eq!(
            ContentSecurityPolicy::from_directives_for_screen(WASM, p),
            Err(CspRuleError::UnexpectedSources(d))
        );
    }
}

#[test]
fn wasm_duplicate_directive_fails() {
    let mut p = expected_wasm();
    p.push((D::ConnectSrc, vec![S::SelfOrigin]));
    assert_eq!(
        ContentSecurityPolicy::from_directives_for_screen(WASM, p),
        Err(CspRuleError::DuplicateDirective(D::ConnectSrc))
    );
}

// CSRF-29・UISF-23: 例の connect-src 'self' は PoC のパラメータと読む（D-2026-11-29-1 の (3)(c)）。
// Standard の画面にはこの形を当てられない。承認画面は wasm も fetch も使わない（D-2026-12-11-1 の (3)(問1)）。
// 画面と ScreenScripting の対応を選ぶのは組込み先。組込み先が選ぶ対応は CSRF-29 と D-2026-12-11-1 の (3)(問1) を満たさなければならない
// （本体は対応を検査しない）。承認画面に LoadsWebAuthnWasm を当てない。付与の実行は組込み先。
// 承認画面にはスクリプトを置かない（`D-2026-12-22-9` の (3)(e)）。検査は `security_headers_scan` の HS7 で、この試験ではない。
#[test]
fn standard_rejects_poc9_csp_shape() {
    let poc9: Pairs = vec![
        (D::DefaultSrc, vec![S::None]),
        (D::ScriptSrc, vec![S::SelfOrigin]),
        (D::ConnectSrc, vec![S::SelfOrigin]),
        (D::FrameAncestors, vec![S::None]),
    ];
    assert_eq!(
        ContentSecurityPolicy::from_directives_for_screen(STD, poc9),
        Err(CspRuleError::DirectiveNotAllowed(D::ConnectSrc))
    );
    let p = ContentSecurityPolicy::for_screen(STD, StyleSrcMode::SelfOnly);
    for want in [
        (D::DefaultSrc, vec![S::None]),
        (D::ScriptSrc, vec![S::SelfOrigin]),
        (D::FrameAncestors, vec![S::None]),
    ] {
        assert!(p.directives().contains(&want));
    }
}

#[test]
fn security_headers_keeps_wasm_csp() {
    let csp = ContentSecurityPolicy::for_screen(WASM, StyleSrcMode::SelfOnly);
    let h = SecurityHeaders::new(csp.clone());
    assert_eq!(h.csp(), &csp);
    assert_eq!(h.frame_options(), FrameOptions::Deny);
    assert_eq!(h.content_type_options(), ContentTypeOptions::Nosniff);
    assert_eq!(h.referrer_policy(), ReferrerPolicy::NoReferrer);
}
