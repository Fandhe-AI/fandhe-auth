//! `AuthEventSink`・`SinkError` を crate の外から見た試験（`HOST-10`・`HOST-12`）。

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError, record_attempt};
use fandhe_auth_core::uniform_failure::UniformFailure;
use std::error::Error;

struct NullSink;

impl AuthEventSink for NullSink {
    async fn record(&self, ev: AuthEvent) -> Result<(), SinkError> {
        let _ = ev;
        Ok(())
    }
}

fn assert_sink<T: AuthEventSink>() {}

fn assert_send<T: Send>(_: &T) {}

fn future_is_send<T: AuthEventSink>(t: &T, ev: AuthEvent) {
    assert_send(&t.record(ev));
}

#[test]
fn external_impl_compiles_and_is_send_sync() {
    assert_sink::<NullSink>();
    let _ = future_is_send::<NullSink>;
}

#[test]
fn sink_error_kinds_are_distinct_copy_and_fixed() {
    let a = SinkError::Retryable;
    let b = a;
    assert_eq!(a, b);
    assert_ne!(SinkError::Retryable, SinkError::Unknown);
    assert_ne!(SinkError::Unknown, SinkError::Timeout);
    assert_ne!(SinkError::Retryable, SinkError::Timeout);
    assert!(!SinkError::Timeout.to_string().is_empty());
}

#[test]
fn sink_error_boxes_without_source() {
    let e: Box<dyn Error + Send + Sync> = Box::new(SinkError::Unknown);
    assert!(e.source().is_none());
}

fn attempt_future_is_send<T: AuthEventSink>(t: &T, ev: AuthEvent) {
    // HOST-12: crate の外から失敗した試行の記録を使える。
    assert_send(&record_attempt(t, ev, UniformFailure::new()));
}

#[test]
fn record_attempt_usable_from_outside() {
    let _ = attempt_future_is_send::<NullSink>;
}

fn classify(ev: &AuthEvent) -> u8 {
    // 外の crate では `{ .. }` と `_` で読む（HOST-13）。
    match ev {
        AuthEvent::Rejected { .. } => 0,
        AuthEvent::ExternalLoginStarted { .. }
        | AuthEvent::ExternalLoginBeginRejected { .. }
        | AuthEvent::ExternalLoginSucceeded { .. }
        | AuthEvent::ExternalLoginCompletionRejected { .. } => 2,
        AuthEvent::ExternalIdentityLinkRejected { .. }
        | AuthEvent::ExternalIdentityUnlinkRejected { .. } => 3,
        AuthEvent::ApiKeyRejected { .. }
        | AuthEvent::TotpRejected { .. }
        | AuthEvent::DeliveredCodeSendRequested { .. }
        | AuthEvent::DeliveredCodeRejected { .. } => 4,
        AuthEvent::AdminActionRejected { .. } => 5,
        _ => 1,
    }
}

fn admin_rejection_words(ev: &AuthEvent) -> Option<(&'static str, &'static str, i64)> {
    // HOST-15: 外の crate は `{ .. }` で欄を受け、操作と理由を静的な語で読む。
    match ev {
        AuthEvent::AdminActionRejected { detail, .. } => {
            Some((detail.operation(), detail.reason_code(), detail.at_ms()))
        }
        _ => None,
    }
}

#[test]
fn auth_event_matchable_from_outside() {
    let _ = classify;
    let _ = admin_rejection_words;
}
