//! 保留した認可要求の表示の判定の公開 API の試験（`UISF-5`・`UISF-6`・`UISF-2`・`UISF-20` を参照。TASK-774）。

use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, HeldPendingAuthz, PendingAuthzNonce,
    PendingAuthzPrompt, PendingAuthzRequest, PendingAuthzState, PkceS256Challenge, Rejection,
    StoreError,
};
use fandhe_auth_core::pending_authz_display::{
    PendingAuthzDisplay, PendingAuthzView, pending_authz_display,
};
use fandhe_auth_core::return_to::{ReturnTo, ReturnToDecision, validate_return_to};
use fandhe_auth_secret::SecretString;

const EXPIRES: i64 = 2_000;

// UISF-20: 保留の項目を足すとここで止まる。足すときは `login_hint` を受けないことを見直して型を直す。
type NewPendingAuthzRequest = fn(
    AuthCodeClientId,
    AuthCodeRedirectUri,
    PkceS256Challenge,
    AuthCodeScope,
    Option<PendingAuthzNonce>,
    Option<PendingAuthzState>,
    Option<u32>,
    Option<PendingAuthzPrompt>,
) -> PendingAuthzRequest;
const _: NewPendingAuthzRequest = PendingAuthzRequest::new;

/// SECR-23: 秘密値の型に入れる値は固定せず、実行時に組み立てる。`MARK` は漏れを見つける目印。
fn runtime_secret() -> SecretString {
    use std::hash::{BuildHasher, Hasher};
    let tag = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    SecretString::new(format!("MARK-{tag:x}"))
}

fn held(redirect_uri: &str) -> HeldPendingAuthz {
    let request = PendingAuthzRequest::new(
        AuthCodeClientId::new(b"MARK-client".to_vec()).unwrap(),
        AuthCodeRedirectUri::new(redirect_uri.to_owned()).unwrap(),
        PkceS256Challenge::new(&[0; 32]).unwrap(),
        AuthCodeScope::new(["MARK-scope".to_owned()]).unwrap(),
        PendingAuthzNonce::new(runtime_secret()),
        PendingAuthzState::new(runtime_secret()),
        None,
        None,
    );
    HeldPendingAuthz::new(request, 1_000, EXPIRES).unwrap()
}

fn shown(redirect_uri: &str) -> PendingAuthzView {
    match pending_authz_display(Ok(Some(held(redirect_uri))), EXPIRES - 1) {
        PendingAuthzDisplay::Shown(view) => view,
        other => panic!("expected Shown, got {other:?}"),
    }
}

fn rejections() -> [Rejection; 9] {
    [
        Rejection::AlreadyRegistered,
        Rejection::AlreadyConsumed,
        Rejection::Expired,
        Rejection::Reused,
        Rejection::CapacityReached,
        Rejection::AlreadyLinked,
        Rejection::LastLoginMethod,
        Rejection::Collision,
        Rejection::ActorNotAccepted,
    ]
}

// UISF-5: 存在しない・消費済み・期限切れは中身を出さない。
#[test]
fn invalid_pending_request_shows_nothing() {
    let mut cases = vec![
        pending_authz_display(Ok(None), 0),
        pending_authz_display(Ok(Some(held("https://rp.example/cb"))), EXPIRES),
        pending_authz_display(Ok(Some(held("https://rp.example/cb"))), EXPIRES + 1),
        pending_authz_display(Ok(Some(held("https://rp.example/cb"))), i64::MAX),
    ];
    cases.extend(
        rejections().map(|r| pending_authz_display(Err(StoreError::Rejected(r)), EXPIRES - 1)),
    );
    for d in cases {
        assert!(matches!(d, PendingAuthzDisplay::Invalid), "{d:?}");
    }
}

#[test]
fn store_failure_is_not_read_as_valid() {
    for e in [StoreError::Retryable, StoreError::Unknown] {
        let d = pending_authz_display(Err(e), 0);
        assert!(matches!(d, PendingAuthzDisplay::Unavailable), "{d:?}");
    }
}

// 陽性対照: 期限の 1 ミリ秒前は表示する。
#[test]
fn valid_pending_request_is_shown_just_before_expiry() {
    let view = shown("https://rp.example/cb");
    assert_eq!(view.client().as_bytes(), b"MARK-client");
    assert_eq!(view.redirect_uri_html().as_str(), "https://rp.example/cb");
}

// SECR-23: どの結果の `Debug` にも値が出ない。
#[test]
fn debug_output_has_no_values() {
    let uri = "https://MARK-uri.example/cb";
    let results = [
        pending_authz_display(Ok(Some(held(uri))), EXPIRES - 1),
        pending_authz_display(Ok(Some(held(uri))), EXPIRES),
        pending_authz_display(Err(StoreError::Unknown), 0),
    ];
    let view = shown(uri);
    let mut out = format!("{view:?}{view:#?}{:?}", view.redirect_uri_html());
    for d in &results {
        out.push_str(&format!("{d:?}{d:#?}"));
    }
    // バイト列の ID は数の並びでも出ない。
    for mark in ["MARK", "77, 65, 82, 75"] {
        assert!(!out.contains(mark), "{out}");
    }
}

// UISF-2: 攻撃者が選べる値はエスケープして出す。期待は試験側のリテラル。
#[test]
fn redirect_uri_is_escaped() {
    for (raw, expected) in [
        (
            "https://rp.example/<script>a</script>",
            "https://rp.example/&lt;script&gt;a&lt;/script&gt;",
        ),
        (
            "https://rp.example/\" onx='1",
            "https://rp.example/&quot; onx=&#x27;1",
        ),
        (
            "https://rp.example/?a=1&amp;b=&lt;",
            "https://rp.example/?a=1&amp;amp;b=&amp;lt;",
        ),
        ("javascript:alert('x')", "javascript:alert(&#x27;x&#x27;)"),
        ("https://rp.example/é/日本", "https://rp.example/é/日本"),
    ] {
        let out = shown(raw).redirect_uri_html();
        assert_eq!(out.as_str(), expected);
    }
}

// UISF-6: 表示する `redirect_uri` は、戻り先としては通らない。
#[test]
fn displayed_redirect_uri_is_not_a_return_destination() {
    let fallback = ReturnTo::default_destination("/home").unwrap();
    for raw in [
        "https://rp.example/cb",
        "//rp.example/cb",
        "javascript:alert(1)",
    ] {
        // 表示はできる値であること（陽性対照）。
        let _ = shown(raw);
        let decision = validate_return_to(Some(raw), &fallback);
        assert!(matches!(decision, ReturnToDecision::Default(_)), "{raw}");
        assert_eq!(decision.target(), &fallback);
    }
}
