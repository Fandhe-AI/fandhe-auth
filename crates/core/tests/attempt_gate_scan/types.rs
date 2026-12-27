//! 外の crate から見た型の否定の試験（`TASK-815` 5/8。`HOST-26`）。走査の死角（マクロが作る総称の実装）を補う。
//! 列挙した型だけを見るもので、実装が 0 件であることの証明ではない。

use core::future::Future;
use core::pin::pin;
use core::str::FromStr;
use core::task::{Context, Poll, Waker};
use std::sync::Arc;

use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::db_contract::PrincipalId;

/// `$t` が `$bound` を実装するとコンパイルが通らない。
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

/// 陽性対照の口。常に拒否する。
struct Probe;

impl AttemptGate for Probe {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        AttemptDecision::Deny
    }
}

const _: fn() = || {
    fn implements<T: AttemptGate>() {}
    implements::<Probe>();
};

assert_not_impl!((): AttemptGate);
assert_not_impl!(bool: AttemptGate);
assert_not_impl!(AttemptDecision: AttemptGate);
assert_not_impl!(AttemptKind: AttemptGate);
assert_not_impl!(&'static Probe: AttemptGate);
assert_not_impl!(Box<Probe>: AttemptGate);
assert_not_impl!(Arc<Probe>: AttemptGate);
assert_not_impl!(Option<Probe>: AttemptGate);
assert_not_impl!(fn(AttemptKind) -> AttemptDecision: AttemptGate);

assert_not_impl!(AttemptDecision: Default);
assert_not_impl!(AttemptDecision: From<bool>);
assert_not_impl!(AttemptDecision: From<()>);
assert_not_impl!(AttemptDecision: FromStr);
assert_not_impl!(AttemptDecision: serde::Deserialize<'static>);

#[test]
fn host26_probe_gate_only_denies() {
    let mut f = pin!(Probe.admit(AttemptKind::Invitation, None));
    let got = f.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert_eq!(got, Poll::Ready(AttemptDecision::Deny));
}
