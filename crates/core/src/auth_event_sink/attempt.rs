//! 失敗した試行の記録の失敗を、外向きの結果と別に呼び出し元へ返す型（`TASK-724` 3/10。`HOST-12`）。
//!
//! - 状態を変えない操作（拒否で終わる試行）の経路。外向きの結果は送出の前に確定し、記録の成否で変えない（`THRT-25`）。
//! - 記録の失敗は [`SinkError`] の種別のまま返す。握りつぶさず、畳まない。
//! - 再送・タイマー・ログ・操作別の拒否／継続の表は持たない（組込み先の担当。`DPOL-1`・`Q-2026-10-30-18`）。
//! - 状態を変える操作は [`crate::db_contract::Recorded`] で、記録を書けないとき操作ごと失敗する（fail-closed）。
//! - 名前・置き場・対象の集合は提案で人の確認待ち。`HOST-12` を満たしたことにはならない（`ACPT-7`）。

use std::future::Future;

use super::{AuthEvent, AuthEventSink, SinkError};
use crate::host_authorizer::AdminActionDenied;
use crate::host_authorizer::admin_operation::AdminOperationRefused;
use crate::uniform_failure::UniformFailure;

mod sealed {
    pub trait Sealed {}
}

/// 操作を進める権限を持たない結果。crate の外から実装できない。
///
/// 許可の印や成功の値を [`AttemptOutcome`] に載せられず、記録の失敗を理由に権限を増やす継続を型で作れない（`HOST-12`）。
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::AttemptOutcome;
/// use fandhe_auth_core::host_authorizer::HostAuthorized;
/// fn f(_: AttemptOutcome<HostAuthorized<'static>>) {}
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::RefusedOutcome;
/// struct Mine;
/// impl RefusedOutcome for Mine {}
/// ```
///
/// 陽性対照。
///
/// ```
/// use fandhe_auth_core::auth_event_sink::AttemptOutcome;
/// use fandhe_auth_core::host_authorizer::AdminActionDenied;
/// fn f(_: AttemptOutcome<AdminActionDenied>) {}
/// ```
pub trait RefusedOutcome: sealed::Sealed {}

impl sealed::Sealed for UniformFailure {}
impl RefusedOutcome for UniformFailure {}
impl sealed::Sealed for AdminActionDenied {}
impl RefusedOutcome for AdminActionDenied {}
impl sealed::Sealed for AdminOperationRefused {}
impl RefusedOutcome for AdminOperationRefused {}

/// 拒否の結果 `R` と、記録の成否の組。
///
/// 記録の失敗を利用者への応答に出さない（`THRT-25`）。結果だけ・成否だけを取り出す口は置かない。
/// 秘密値を含みうる `R` の `Debug` を避けるため `Debug` は実装しない（`SECR-23`）。
///
/// 欄から直接作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::AttemptOutcome;
/// use fandhe_auth_core::uniform_failure::UniformFailure;
/// let _ = AttemptOutcome { refused: UniformFailure::new(), recorded: Ok(()) };
/// ```
#[must_use]
pub struct AttemptOutcome<R: RefusedOutcome> {
    refused: R,
    recorded: Result<(), SinkError>,
}

impl<R: RefusedOutcome> AttemptOutcome<R> {
    /// 外向きの結果と、記録の成否に分ける。成否の `Err` は呼び出し元（組込み先）の扱いに委ねる。
    pub fn into_parts(self) -> (R, Result<(), SinkError>) {
        (self.refused, self.recorded)
    }
}

/// 拒否で終わる試行を 1 回だけ記録し、`refused` を成否によらずそのまま返す。
///
/// 送出の future が解決しない間は `Pending` のまま。期限は組込み先が持ち [`SinkError::Timeout`] で返す。
pub async fn record_attempt<S: AuthEventSink, R: RefusedOutcome + Send>(
    sink: &S,
    ev: AuthEvent,
    refused: R,
) -> AttemptOutcome<R> {
    settle(refused, sink.record(ev)).await
}

async fn settle<R: RefusedOutcome>(
    refused: R,
    send: impl Future<Output = Result<(), SinkError>>,
) -> AttemptOutcome<R> {
    let recorded = send.await;
    AttemptOutcome { refused, recorded }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_authorizer::{
        ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
        authorize_admin_action,
    };
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    struct Fixed(Result<Decision, AuthorizeError>);

    impl HostAuthorizer for Fixed {
        fn authorize(
            &self,
            _: &ActorId,
            _: AdminAction,
            _: &ResourceId,
        ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
            let r = self.0;
            async move { r }
        }
    }

    /// 拒否の全理由の値。
    fn denied_all() -> Vec<AdminActionDenied> {
        let a = ActorId::new("actor-1").unwrap();
        let r = ResourceId::new("res-1").unwrap();
        [
            Ok(Decision::Deny),
            Err(AuthorizeError::Unavailable),
            Err(AuthorizeError::Timeout),
            Err(AuthorizeError::Failed),
        ]
        .into_iter()
        .map(|x| {
            run(authorize_admin_action(
                &Fixed(x),
                &a,
                AdminAction::Suspend,
                &r,
            ))
            .unwrap_err()
        })
        .collect()
    }

    fn all_errors() -> [SinkError; 3] {
        // 列挙子が増えたら match が落ち、表の見直しを強いる。
        let all = [SinkError::Retryable, SinkError::Unknown, SinkError::Timeout];
        for e in all {
            match e {
                SinkError::Retryable | SinkError::Unknown | SinkError::Timeout => {}
            }
        }
        all
    }

    fn results() -> Vec<Result<(), SinkError>> {
        let mut v = vec![Ok(())];
        v.extend(all_errors().map(Err));
        v
    }

    type Pair = (AdminActionDenied, Result<(), SinkError>);

    /// 外向きの結果の不変と、記録の結果の保存を破る件数。正しい実装では 0。
    fn violations(f: impl Fn(AdminActionDenied, Result<(), SinkError>) -> Pair) -> usize {
        let mut bad = 0;
        for d in denied_all() {
            for res in results() {
                let (out, rec) = f(d, res);
                if rec != res || out.reason() != d.reason() {
                    bad += 1;
                }
            }
        }
        bad
    }

    fn real(d: AdminActionDenied, res: Result<(), SinkError>) -> Pair {
        run(settle(d, std::future::ready(res))).into_parts()
    }

    #[test]
    fn host_12_every_sink_error_kind_is_returned_as_is() {
        assert_eq!(violations(real), 0);
        for e in all_errors() {
            let (_, rec) =
                run(settle(UniformFailure::new(), std::future::ready(Err(e)))).into_parts();
            assert_eq!(rec, Err(e));
        }
    }

    #[test]
    fn host_12_outward_form_is_same_for_success_and_failure() {
        for d in denied_all() {
            let (ok, _) = real(d, Ok(()));
            for e in all_errors() {
                let (ng, _) = real(d, Err(e));
                assert_eq!(ok.to_string(), ng.to_string());
                assert_eq!(format!("{ok:?}"), format!("{ng:?}"));
                assert_eq!(ok.reason(), ng.reason());
            }
        }
    }

    #[test]
    fn host_12_checker_rejects_broken_forms() {
        // 失敗を成功に変える。
        assert!(violations(|d, r| (d, r.or(Ok(())))) > 0);
        // 種別を 1 つに畳む。
        assert!(violations(|d, r| (d, r.map_err(|_| SinkError::Unknown))) > 0);
        // 失敗時に拒否の結果を別の値へ差し替える。
        let first = denied_all()[0];
        assert!(violations(|d, r| (if r.is_err() { first } else { d }, r)) > 0);
    }

    struct Gate(std::cell::Cell<bool>);

    impl Future for &Gate {
        type Output = Result<(), SinkError>;
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
            if self.0.get() {
                Poll::Ready(Err(SinkError::Timeout))
            } else {
                Poll::Pending
            }
        }
    }

    #[test]
    fn host_12_pending_until_send_resolves() {
        let gate = Gate(std::cell::Cell::new(false));
        let mut f = pin!(settle(UniformFailure::new(), &gate));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(f.as_mut().poll(&mut cx).is_pending());
        gate.0.set(true);
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(o) => assert_eq!(o.into_parts().1, Err(SinkError::Timeout)),
            Poll::Pending => panic!("still pending"),
        }
    }

    #[test]
    fn host_12_record_attempt_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        fn check<S: AuthEventSink>(s: &S, ev: AuthEvent, d: AdminActionDenied) {
            assert_send(&record_attempt(s, ev, d));
        }
        let _ = check::<NoSink>;
    }

    struct NoSink;
    impl AuthEventSink for NoSink {
        async fn record(&self, ev: AuthEvent) -> Result<(), SinkError> {
            let _ = ev;
            Ok(())
        }
    }
}
