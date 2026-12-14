//! 契約の誤りの 3 分類を crate の外から作れること（AUDB-5。TASK-586 1/6）。

use fandhe_auth_core::db_contract::StoreError;

/// DB 実装の側の分類を模した関数。
fn classify(k: u8) -> StoreError {
    match k {
        0 => StoreError::Retryable,
        1 => StoreError::Rejected,
        _ => StoreError::Unknown,
    }
}

fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}

#[test]
fn three_kinds_are_constructible_outside_crate() {
    assert_eq!(classify(0), StoreError::Retryable);
    assert_eq!(classify(1), StoreError::Rejected);
    assert_eq!(classify(2), StoreError::Unknown);
    assert_error::<StoreError>();
}
