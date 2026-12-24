//! 契約テスト（`contract_tests`・`scope_contract_tests`）が共有する試験の部品。試験ビルドだけ。

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use super::fake::FixedReply;
use super::{OutboundError, OutboundResponse};

/// 違反の集合。要素は違反の種別と場合の名前だけ。
pub(super) type Violations<W> = BTreeSet<(W, &'static str)>;
pub(super) type Outcome = Result<OutboundResponse, OutboundError>;

pub(super) const OK: FixedReply = FixedReply {
    status: 200,
    headers: &[],
    body: "ok",
};

const POLLS: usize = 8;

/// 有限回だけ poll する。解決しなければ `None`。
pub(super) fn poll_n<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..POLLS {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}
