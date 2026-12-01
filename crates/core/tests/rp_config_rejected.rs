//! `RpConfigRejected` の公開の型の性質の試験（TASK-197 2/8。`PKEY-40`）。

use fandhe_auth_core::rp_config::RpConfigRejected;

fn assert_error<T: std::error::Error + Send + Sync + 'static>() {}

#[test]
fn is_send_sync_error() {
    assert_error::<RpConfigRejected>();
}
