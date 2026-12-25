//! 契約の誤りの 3 分類と拒否の種類を crate の外から作れること（AUDB-5。TASK-586 1/6・2/6）。

use fandhe_auth_core::db_contract::{Rejection, StoreError};

/// DB 実装の側の分類を模した関数。
fn classify(k: u8) -> StoreError {
    match k {
        0 => StoreError::Retryable,
        1 => StoreError::Rejected(Rejection::AlreadyRegistered),
        2 => StoreError::Rejected(Rejection::AlreadyConsumed),
        3 => StoreError::Rejected(Rejection::Expired),
        4 => StoreError::Rejected(Rejection::Reused),
        5 => StoreError::Rejected(Rejection::CapacityReached),
        6 => StoreError::Rejected(Rejection::AlreadyLinked),
        7 => StoreError::Rejected(Rejection::LastLoginMethod),
        8 => StoreError::Rejected(Rejection::Collision),
        9 => StoreError::Rejected(Rejection::ActorNotAccepted),
        _ => StoreError::Unknown,
    }
}

fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
fn assert_plain<T: Copy + Send + Sync + 'static>() {}

#[test]
fn three_kinds_are_constructible_outside_crate() {
    assert_eq!(classify(0), StoreError::Retryable);
    assert_eq!(classify(10), StoreError::Unknown);
    assert_error::<StoreError>();
    assert_plain::<Rejection>();
}

#[test]
fn rejection_kinds_are_readable_outside_crate() {
    let want = [
        Rejection::AlreadyRegistered,
        Rejection::AlreadyConsumed,
        Rejection::Expired,
        Rejection::Reused,
        Rejection::CapacityReached,
        Rejection::AlreadyLinked,
        Rejection::LastLoginMethod,
        Rejection::Collision,
        Rejection::ActorNotAccepted,
    ];
    for (i, w) in want.into_iter().enumerate() {
        let e = classify(u8::try_from(i + 1).unwrap());
        let StoreError::Rejected(k) = e else {
            panic!("not a rejection: {e}");
        };
        assert_eq!(k, w);
    }
}
