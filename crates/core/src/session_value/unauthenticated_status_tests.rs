//! 「認証なし」に当てる状態コードの判定表の試験（`SESS-5`・`SESS-27`・`SESS-44`・`THRT-25`）。

use super::{SessionAuthError, SessionRouteKind};
use crate::db_contract::{Rejection, StoreError};

const ROUTES: [SessionRouteKind; 2] = [SessionRouteKind::Api, SessionRouteKind::Page];
const STORE_ERRORS: [StoreError; 3] = [
    StoreError::Retryable,
    StoreError::Unknown,
    StoreError::Rejected(Rejection::AlreadyConsumed),
];

#[test]
fn unauthenticated_requests_get_the_status_of_the_route() {
    for error in [SessionAuthError::Missing, SessionAuthError::Invalid] {
        let got = ROUTES.map(|route| error.unauthenticated_status(route));
        assert!(got == [Some(401), Some(303)], "{error:?}");
    }
}

// 保存先の失敗は「認証なし」にも成功にも丸めない（`AVLB-22`）。
#[test]
fn store_failures_get_no_status() {
    for error in STORE_ERRORS {
        for route in ROUTES {
            let got = SessionAuthError::Store(error).unauthenticated_status(route);
            assert!(got.is_none(), "{error:?} {route:?}");
        }
    }
}

#[test]
fn no_combination_returns_a_success_status() {
    let errors = [SessionAuthError::Missing, SessionAuthError::Invalid]
        .into_iter()
        .chain(STORE_ERRORS.map(SessionAuthError::Store));
    for error in errors {
        for route in ROUTES {
            let status = error.unauthenticated_status(route);
            assert!(
                !status.is_some_and(|s| (200..300).contains(&s)),
                "{error:?} {route:?}"
            );
        }
    }
}
