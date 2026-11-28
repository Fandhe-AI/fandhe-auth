//! 画面の応答のヘッダの要求値の語の試験（TASK-772 1/6）。
//! 根拠: CSRF-28・CSRF-29・CSRF-31・CSRF-32。型の制約（Default なし等）は src の module doc の doctest（compile_fail と通る例の対）で確かめる。

use fandhe_auth_core::security_headers::{
    ContentTypeOptions, CspDirective, CspSource, FrameOptions, ReferrerPolicy,
};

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
