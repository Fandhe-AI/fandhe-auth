//! 認可の結果を「進める」か「拒否」に畳む判定（TASK-725 2/6。HOST-15）。
//!
//! 進める印 [`HostAuthorized`] が出るのは `Ok(Decision::Allow)` のときだけで、`Deny`・応答なし・打ち切り・誤りは
//! 外向きに区別できない 1 種類の [`AdminActionDenied`] になる（fail-closed）。名前・形は〔提案〕で、人の確認待ち（ACPT-7）。
//! 期限は組込み先が持ち `Timeout` で返す（`D-2026-11-21-8`）。本体にタイマー・ランタイムは足さない（DPOL-1）。

use core::fmt;

use super::{ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId};

/// 拒否の内部の理由。外向きには出さない（HOST-15・SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminDenyReason {
    Denied,
    Unavailable,
    Timeout,
    Failed,
}

/// 管理操作を拒否した 1 種類の値。理由によらず `Display`・`Debug` は同じ文字列で、比較・生成の道を持たない。
///
/// 欄が非公開のため `#[non_exhaustive]` は付けない（`LIB-22`）。
///
/// ```compile_fail
/// use fandhe_auth_core::host_authorizer::AdminActionDenied;
/// let _ = AdminActionDenied::default();
/// ```
/// ```compile_fail
/// use fandhe_auth_core::host_authorizer::AdminActionDenied;
/// fn f(a: AdminActionDenied, b: AdminActionDenied) -> bool { a == b }
/// ```
/// ```compile_fail
/// use fandhe_auth_core::host_authorizer::AdminActionDenied;
/// fn f(a: &AdminActionDenied) { let _ = a.reason(); }
/// ```
/// ```compile_fail
/// use fandhe_auth_core::host_authorizer::decide::AdminDenyReason;
/// ```
/// 陽性対照:
/// ```
/// use fandhe_auth_core::host_authorizer::AdminActionDenied;
/// fn f(a: &AdminActionDenied) -> String { a.to_string() }
/// ```
#[derive(Clone, Copy)]
pub struct AdminActionDenied {
    reason: AdminDenyReason,
}

impl AdminActionDenied {
    pub(crate) fn reason(&self) -> AdminDenyReason {
        self.reason
    }

    /// 自己対象の拒否の外向きの値。監査の理由は呼ぶ側が `self_target` として持ち、この値の理由からは作らない。
    pub(super) fn self_target() -> Self {
        Self {
            reason: AdminDenyReason::Denied,
        }
    }
}

impl fmt::Display for AdminActionDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("admin action not permitted")
    }
}

impl fmt::Debug for AdminActionDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminActionDenied")
    }
}

impl std::error::Error for AdminActionDenied {}

/// 組込み先の認可を通った印。人の承認を代えない（HOST-16）。外から作れず、複製できない。
/// 人の承認の条件の判定は `human_approval` が持つ。
///
/// 許可を得た本人・操作・対象を持ち、別の操作・対象へ使い回せない。
///
/// ```compile_fail
/// use fandhe_auth_core::host_authorizer::HostAuthorized;
/// let _ = HostAuthorized { actor: todo!(), action: todo!(), resource: todo!() };
/// ```
#[must_use]
pub struct HostAuthorized<'a> {
    actor: &'a ActorId,
    action: AdminAction,
    resource: &'a ResourceId,
}

impl<'a> HostAuthorized<'a> {
    /// 許可を得た本人。
    pub fn actor(&self) -> &'a ActorId {
        self.actor
    }

    /// 許可を得た操作。
    pub fn action(&self) -> AdminAction {
        self.action
    }

    /// 許可を得た対象。
    pub fn resource(&self) -> &'a ResourceId {
        self.resource
    }
}

impl fmt::Debug for HostAuthorized<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HostAuthorized")
    }
}

/// 組込み先に認可を 1 回問い、`Ok(Allow)` のときだけ印を返す。それ以外は全て [`AdminActionDenied`]（HOST-15）。
/// 監査へ送らず自己対象も見ないので crate 内に限る。公開の口は `authorize_admin_action_recorded`。
///
/// ```compile_fail
/// use fandhe_auth_core::host_authorizer::authorize_admin_action;
/// ```
/// 陽性対照:
/// ```
/// use fandhe_auth_core::host_authorizer::authorize_admin_action_recorded;
/// ```
///
/// 組込み先の future が解決しない間はこの関数も `Pending` のままで、途中で捨てても印は出ない。
/// `HostAuthorizer::authorize` を直接呼ぶ誤用は型で止められず、管理操作が印を引数に要求する形で塞ぐ（HOST-14）。
pub(crate) async fn authorize_admin_action<'a, H: HostAuthorizer>(
    host: &H,
    actor: &'a ActorId,
    action: AdminAction,
    resource: &'a ResourceId,
) -> Result<HostAuthorized<'a>, AdminActionDenied> {
    // wildcard を使わず、列挙子の追加時に見直しを強いる。
    let reason = match host.authorize(actor, action, resource).await {
        Ok(Decision::Allow) => {
            return Ok(HostAuthorized {
                actor,
                action,
                resource,
            });
        }
        Ok(Decision::Deny) => AdminDenyReason::Denied,
        Err(AuthorizeError::Unavailable) => AdminDenyReason::Unavailable,
        Err(AuthorizeError::Timeout) => AdminDenyReason::Timeout,
        Err(AuthorizeError::Failed) => AdminDenyReason::Failed,
    };
    Err(AdminActionDenied { reason })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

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

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    macro_rules! assert_not_impl {
        ($t:ty: $($bound:tt)+) => {
            const _: fn() = || {
                trait AmbiguousIfImpl<A> {
                    fn some_item() {}
                }
                impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
                impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
                let _ = <$t as AmbiguousIfImpl<_>>::some_item;
            };
        };
    }

    assert_not_impl!(AdminActionDenied: PartialEq);
    assert_not_impl!(AdminActionDenied: Eq);
    assert_not_impl!(AdminActionDenied: core::hash::Hash);
    assert_not_impl!(AdminActionDenied: Default);
    assert_not_impl!(AdminActionDenied: From<AdminDenyReason>);
    assert_not_impl!(AdminActionDenied: From<AuthorizeError>);
    assert_not_impl!(AdminActionDenied: core::str::FromStr);
    assert_not_impl!(HostAuthorized<'static>: Clone);
    assert_not_impl!(HostAuthorized<'static>: Copy);
    assert_not_impl!(HostAuthorized<'static>: Default);

    fn ids() -> (ActorId, ResourceId) {
        (
            ActorId::new("actor-1").unwrap(),
            ResourceId::new("res-1").unwrap(),
        )
    }

    const ALL_ERR: [AuthorizeError; 3] = [
        AuthorizeError::Unavailable,
        AuthorizeError::Timeout,
        AuthorizeError::Failed,
    ];

    #[test]
    fn host_15_only_ok_allow_yields_mark() {
        let (a, r) = ids();
        let cases = [
            (Ok(Decision::Allow), None),
            (Ok(Decision::Deny), Some(AdminDenyReason::Denied)),
            (
                Err(AuthorizeError::Unavailable),
                Some(AdminDenyReason::Unavailable),
            ),
            (Err(AuthorizeError::Timeout), Some(AdminDenyReason::Timeout)),
            (Err(AuthorizeError::Failed), Some(AdminDenyReason::Failed)),
        ];
        let mut allowed = 0;
        for (input, want) in cases {
            let h = Fixed(input);
            match run(authorize_admin_action(&h, &a, AdminAction::Suspend, &r)) {
                Ok(_) => {
                    allowed += 1;
                    assert!(want.is_none());
                }
                Err(e) => assert_eq!(Some(e.reason()), want),
            }
        }
        assert_eq!(allowed, 1);
    }

    #[test]
    fn host_15_every_error_variant_is_covered() {
        // 列挙子が増えたら index の match が落ち、表の見直しを強いる。
        fn index(e: AuthorizeError) -> usize {
            match e {
                AuthorizeError::Unavailable => 0,
                AuthorizeError::Timeout => 1,
                AuthorizeError::Failed => 2,
            }
        }
        let (a, r) = ids();
        let mut seen = [false; ALL_ERR.len()];
        for e in ALL_ERR {
            seen[index(e)] = true;
            assert!(
                run(authorize_admin_action(
                    &Fixed(Err(e)),
                    &a,
                    AdminAction::Invite,
                    &r
                ))
                .is_err()
            );
        }
        assert!(seen.iter().all(|s| *s));
    }

    #[test]
    fn host_15_outward_form_is_identical_for_every_reason() {
        let (a, r) = ids();
        let inputs = [
            Ok(Decision::Deny),
            Err(AuthorizeError::Unavailable),
            Err(AuthorizeError::Timeout),
            Err(AuthorizeError::Failed),
        ];
        let mut texts = Vec::new();
        for i in inputs {
            let e = run(authorize_admin_action(
                &Fixed(i),
                &a,
                AdminAction::Reinvite,
                &r,
            ))
            .err()
            .unwrap();
            assert!(std::error::Error::source(&e).is_none());
            texts.push((e.to_string(), format!("{e:?}")));
        }
        assert!(texts.windows(2).all(|w| w[0] == w[1]));
        let (d, g) = &texts[0];
        for s in [d, g] {
            for banned in [
                "Host",
                "Timeout",
                "Unavailable",
                "Failed",
                "actor-1",
                "res-1",
            ] {
                assert!(!s.contains(banned));
            }
        }
    }

    #[test]
    fn mark_carries_granted_actor_action_resource() {
        let (a, r) = ids();
        for action in [
            AdminAction::Invite,
            AdminAction::Reinvite,
            AdminAction::Suspend,
            AdminAction::IssueApiKey,
            AdminAction::RevokeApiKey,
            AdminAction::Resume,
            AdminAction::Delete,
            AdminAction::DelegateApiKeyScope,
            AdminAction::DeleteOwnPrincipal,
        ] {
            let m = run(authorize_admin_action(
                &Fixed(Ok(Decision::Allow)),
                &a,
                action,
                &r,
            ))
            .unwrap();
            assert_eq!(m.actor(), &a);
            assert_eq!(m.action(), action);
            assert_eq!(m.resource(), &r);
            assert_eq!(format!("{m:?}"), "HostAuthorized");
        }
    }

    #[test]
    fn future_and_error_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_ss<T: Send + Sync + 'static + std::error::Error>() {}
        let (a, r) = ids();
        let h = Fixed(Ok(Decision::Allow));
        assert_send(&authorize_admin_action(&h, &a, AdminAction::Invite, &r));
        assert_ss::<AdminActionDenied>();
    }
}
