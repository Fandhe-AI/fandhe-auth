//! UISF-4・THRT-25: ログインと再認証の失敗の理由で、本体が外へ出す表示の面が分かれないことを確かめる。
//! 文言の本文・画面は組込み先の試験（UISF-29 は移管済み）。本体は文言を持たない。

use super::LoginFailureReason;
use super::display_test_support::{distinct, surface, surface_with};

const LOGIN_REASONS: [LoginFailureReason; 5] = [
    LoginFailureReason::UnknownHandle,
    LoginFailureReason::PasskeyCancelled,
    LoginFailureReason::CeremonyStateInvalid,
    LoginFailureReason::AssertionInvalid,
    LoginFailureReason::StateKindMismatch,
];

// 網羅の match。列挙子を足して配列を直し忘れるとコンパイルか試験が落ちる。
const fn index(r: LoginFailureReason) -> usize {
    match r {
        LoginFailureReason::UnknownHandle => 0,
        LoginFailureReason::PasskeyCancelled => 1,
        LoginFailureReason::CeremonyStateInvalid => 2,
        LoginFailureReason::AssertionInvalid => 3,
        LoginFailureReason::StateKindMismatch => 4,
    }
}

// UISF-4・THRT-25: 前提 = ログインの全ての理由 / 期待 = 表示の面が 1 種類
#[test]
fn uisf_4_login_display_surface_does_not_split_by_reason() {
    for (i, r) in LOGIN_REASONS.iter().enumerate() {
        assert_eq!(index(*r), i);
    }
    assert_eq!(distinct(LOGIN_REASONS.iter().map(|r| surface(r.fold()))), 1);
}

// UISF-4: 前提 = 再認証で起きうる理由（UnknownHandle を除く 4 つ。LGUI-6・SESS-15 の書き手の読み）
// 期待 = 表示の面が 1 種類で、ログインの面と等しい
#[test]
fn uisf_4_reauth_display_surface_matches_login() {
    let reauth: Vec<_> = LOGIN_REASONS[1..]
        .iter()
        .map(|r| surface(r.fold()))
        .collect();
    assert_eq!(distinct(reauth.iter()), 1);
    assert_eq!(reauth[0], surface(LOGIN_REASONS[0].fold()));
}

// 陰性対照: 理由で割れる射影（試験の中だけ。audit_label を表示に使う道ではない）を渡すと 4 種類（決定済みの 4 つの理由。種類の取り違えは専用の語が決まるまでラベルが state 不正と同じ。#7042）になる。
#[test]
fn uisf_4_surface_comparison_detects_a_reason_dependent_projection() {
    let n = distinct(
        LOGIN_REASONS
            .iter()
            .filter(|r| **r != LoginFailureReason::StateKindMismatch)
            .map(|r| surface_with(r.fold(), Some(r.audit_label()))),
    );
    assert_eq!(n, 4);
}
