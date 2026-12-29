//! 認可の失敗を拒否に倒す判定の外からの試験（TASK-725 2/6。HOST-15）。
//! 管理操作は模擬で、実行の回数が 0 であることを確かめる（〔モック〕）。

use core::future::{Future, pending};
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
    authorize_admin_action,
};

const ACTIONS: [AdminAction; 11] = [
    AdminAction::Invite,
    AdminAction::Reinvite,
    AdminAction::Suspend,
    AdminAction::IssueApiKey,
    AdminAction::RevokeApiKey,
    AdminAction::Resume,
    AdminAction::Delete,
    AdminAction::DelegateApiKeyScope,
    AdminAction::InviteAdministrator,
    AdminAction::RevokeInvitation,
    AdminAction::ListInvitations,
];

struct Host {
    result: Result<Decision, AuthorizeError>,
    calls: AtomicUsize,
}

impl Host {
    fn new(result: Result<Decision, AuthorizeError>) -> Self {
        Self {
            result,
            calls: AtomicUsize::new(0),
        }
    }
}

impl HostAuthorizer for Host {
    fn authorize(
        &self,
        _: &ActorId,
        _: AdminAction,
        _: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let r = self.result;
        async move { r }
    }
}

struct Never;

impl HostAuthorizer for Never {
    fn authorize(
        &self,
        _: &ActorId,
        _: AdminAction,
        _: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        pending()
    }
}

fn poll_once<T>(f: &mut core::pin::Pin<&mut impl Future<Output = T>>) -> Poll<T> {
    f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

/// 模擬の管理操作。印を得た後にだけ回数を増やす。
async fn guarded_op<H: HostAuthorizer>(
    h: &H,
    a: &ActorId,
    act: AdminAction,
    r: &ResourceId,
    executed: &AtomicUsize,
) -> Result<(), ()> {
    let _mark = authorize_admin_action(h, a, act, r).await.map_err(|_| ())?;
    executed.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

fn ids() -> (ActorId, ResourceId) {
    (ActorId::new("a").unwrap(), ResourceId::new("r").unwrap())
}

#[test]
fn host_15_failures_never_execute_the_operation() {
    let (a, r) = ids();
    let executed = AtomicUsize::new(0);
    let failures = [
        Ok(Decision::Deny),
        Err(AuthorizeError::Unavailable),
        Err(AuthorizeError::Timeout),
        Err(AuthorizeError::Failed),
    ];
    for act in ACTIONS {
        for f in failures {
            let h = Host::new(f);
            let mut fut = pin!(guarded_op(&h, &a, act, &r, &executed));
            assert_eq!(poll_once(&mut fut), Poll::Ready(Err(())));
            assert_eq!(h.calls.load(Ordering::SeqCst), 1);
        }
    }
    assert_eq!(executed.load(Ordering::SeqCst), 0);
}

#[test]
fn host_15_allow_executes_exactly_once_positive_control() {
    let (a, r) = ids();
    for act in ACTIONS {
        let executed = AtomicUsize::new(0);
        let h = Host::new(Ok(Decision::Allow));
        let mut fut = pin!(guarded_op(&h, &a, act, &r, &executed));
        assert_eq!(poll_once(&mut fut), Poll::Ready(Ok(())));
        assert_eq!(executed.load(Ordering::SeqCst), 1);
        assert_eq!(h.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn host_15_no_response_stays_pending_and_never_executes() {
    let (a, r) = ids();
    let executed = AtomicUsize::new(0);
    {
        let mut fut = pin!(guarded_op(&Never, &a, AdminAction::Suspend, &r, &executed));
        for _ in 0..3 {
            assert!(poll_once(&mut fut).is_pending());
        }
    }
    assert_eq!(executed.load(Ordering::SeqCst), 0);
}
