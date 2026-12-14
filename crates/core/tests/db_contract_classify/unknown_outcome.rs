//! 成否不明を再試行可と区別して扱う呼び出し元の模擬（TASK-586 5/6。AUDB-5・AUDB-28。〔モック〕）。

use crate::sim::{SimFault, classify};
use fandhe_auth_core::db_contract::StoreError;

/// 上限つきの模擬の呼び出し元。`Retryable` だけ繰り返し、それ以外は繰り返さず失敗で返す。
/// 戻り値は（結果、試行回数）。
pub(crate) fn call_with_retry<F: FnMut() -> Result<(), StoreError>>(
    mut op: F,
    max_attempts: u32,
) -> (Result<(), StoreError>, u32) {
    let mut attempts = 0;
    loop {
        attempts += 1;
        match op() {
            Err(StoreError::Retryable) if attempts < max_attempts => continue,
            r => return (r, attempts),
        }
    }
}

fn call_with_policy(fault: SimFault, max_attempts: u32) -> (Result<(), StoreError>, u32) {
    call_with_retry(|| Err(classify(&fault)), max_attempts)
}

#[test]
fn retryable_is_retried() {
    let (r, n) = call_with_policy(SimFault::SerializationConflict, 3);
    assert!(n == 3);
    assert_eq!(r, Err(StoreError::Retryable));
}

#[test]
fn unknown_outcome_is_not_retried_and_not_success() {
    for f in [SimFault::CommitOutcomeLost, SimFault::Unrecognized] {
        let (r, n) = call_with_policy(f, 3);
        assert_eq!(n, 1, "{f:?}");
        assert_eq!(r, Err(StoreError::Unknown), "{f:?}");
    }
}

#[test]
fn unknown_is_distinct_from_retryable() {
    assert_ne!(StoreError::Unknown, StoreError::Retryable);
    assert_ne!(
        StoreError::Unknown.to_string(),
        StoreError::Retryable.to_string()
    );
}
