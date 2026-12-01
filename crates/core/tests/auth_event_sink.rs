//! `AuthEventSink`・`SinkError` を crate の外から見た試験（`HOST-10`・`HOST-12`）。

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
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
