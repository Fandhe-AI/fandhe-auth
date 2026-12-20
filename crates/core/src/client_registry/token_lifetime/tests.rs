//! 登録の寿命の反映の試験（`OCL-6`。TASK-298 の #455）。〔モック〕で、`OCL-6` を確定にする根拠にしない。期待はリテラルで持つ。

use super::{LifetimeRefused, issued_window};
use crate::access_claims::AccessTokenClaims;
use crate::access_claims::draft::AccessTokenClaimsDraft;
use crate::client_registry::tests::base;
use crate::client_registry::{ClientRegistration, ClientType, LifetimeSecs};

// 60・300 は試験の値で、要件の値ではない。
fn reg(lifetime: u64, max: u64) -> ClientRegistration {
    let mut r = base("a", ClientType::Public);
    r.token_lifetime_secs = LifetimeSecs(lifetime);
    r.declared_max_lifetime_secs = LifetimeSecs(max);
    r
}

#[test]
fn ocl6_exp_minus_iat_equals_registered_lifetime() {
    for lifetime in [60_u64, 300] {
        let w = issued_window(&reg(lifetime, 3600), 1_700_000_123_456).unwrap();
        assert_eq!(w.iat(), 1_700_000_123);
        assert_eq!(w.exp() - w.iat(), lifetime);
    }
}

#[test]
fn ocl6_lifetimes_do_not_affect_each_other() {
    let regs = [reg(60, 3600), reg(300, 3600), reg(900, 3600)];
    let expected = [60_u64, 300, 900];
    for _ in 0..3 {
        for (r, want) in regs.iter().zip(expected) {
            let w = issued_window(r, 1_700_000_000_000).unwrap();
            assert_eq!(w.exp() - w.iat(), want);
        }
    }
}

// 0.999 秒の境界の確定の試験は TASK-299 の担当。
#[test]
fn iat_is_floored_not_rounded_up() {
    let r = reg(60, 3600);
    assert_eq!(issued_window(&r, 5_999).unwrap().iat(), 5);
    assert_eq!(issued_window(&r, 6_000).unwrap().iat(), 6);
    assert_eq!(issued_window(&r, 0).unwrap().iat(), 0);
}

#[test]
fn overflow_is_refused() {
    let r = reg(u64::MAX, u64::MAX);
    assert_eq!(issued_window(&r, 1_000), Err(LifetimeRefused));
}

#[test]
fn zero_lifetime_is_refused() {
    assert_eq!(
        issued_window(&reg(0, 300), 1_700_000_000_000),
        Err(LifetimeRefused)
    );
}

#[test]
fn negative_time_is_refused() {
    let r = reg(60, 3600);
    assert_eq!(issued_window(&r, -1), Err(LifetimeRefused));
    assert_eq!(issued_window(&r, i64::MIN), Err(LifetimeRefused));
}

#[test]
fn lifetime_above_declared_max_is_refused() {
    assert_eq!(
        issued_window(&reg(301, 300), 1_700_000_000_000),
        Err(LifetimeRefused)
    );
}

#[test]
fn lifetime_equal_to_declared_max_is_accepted() {
    let w = issued_window(&reg(300, 300), 1_700_000_000_000).unwrap();
    assert_eq!(w.exp() - w.iat(), 300);
}

#[test]
fn window_feeds_draft() {
    const AUD: [&str; 1] = ["rs-one"];
    const AMR: [&str; 1] = ["amr-value-q9"];
    let w = issued_window(&reg(300, 3600), 1_700_000_123_456).unwrap();
    let claims = AccessTokenClaims::from_draft(AccessTokenClaimsDraft {
        iss: Some("https://issuer.example.test"),
        sub: Some("subject-value-q1"),
        aud: Some(&AUD),
        iat: Some(w.iat()),
        exp: Some(w.exp()),
        jti: Some("jti-value-q2"),
        sid: Some("sid-value-q3"),
        client_id: Some("client-value-q4"),
        scope: Some("scope-value-q5"),
        auth_time: 1_700_000_050,
        acr: "acr-value-q8",
        amr: &AMR,
        auth_event_id: "event-value-q10",
    })
    .expect("issuance refused");
    assert_eq!(claims.exp() - claims.iat(), 300);
}

#[test]
fn debug_of_refused_is_fixed() {
    assert_eq!(format!("{LifetimeRefused:?}"), "LifetimeRefused");
}
