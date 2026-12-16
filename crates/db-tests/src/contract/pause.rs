//! 止めの合図の共通部（試験専用。std だけで作り、ランタイムに依存しない。LIB-2）。
//!
//! 実装側が条件を読み終えて [`PauseGate::arrive`] を呼び、[`PauseGate::released`] で待つ。
//! 試験側は到達を待って割り込み、[`PauseGate::release`] で解放する。

use std::future::Future;
use std::sync::Mutex;
use std::task::{Poll, Waker};

#[derive(Default)]
struct PauseState {
    arrived: bool,
    released: bool,
    finished: bool,
    /// 状態が変わったときに起こす待ち手（ビジーループを避ける）。
    waiters: Vec<Waker>,
}

pub(crate) struct PauseGate {
    state: Mutex<PauseState>,
}

impl PauseGate {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::default(),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut PauseState) -> T) -> T {
        f(&mut self.state.lock().expect("pause state"))
    }

    /// 状態を変えて待ち手を全員起こす。
    fn change(&self, f: impl FnOnce(&mut PauseState)) {
        let wakers = self.with(|s| {
            f(s);
            std::mem::take(&mut s.waiters)
        });
        for w in wakers {
            w.wake();
        }
    }

    pub(crate) fn arrive(&self) {
        self.change(|s| s.arrived = true);
    }

    pub(crate) fn released(&self) -> impl Future<Output = ()> + Send + '_ {
        std::future::poll_fn(move |cx| {
            self.with(|s| {
                if s.released {
                    Poll::Ready(())
                } else {
                    s.waiters.push(cx.waker().clone());
                    Poll::Pending
                }
            })
        })
    }

    /// 到達したら `true`、到達しないまま終わったら `false`（ハングさせない）。
    pub(crate) async fn arrived_or_finished(&self) -> bool {
        std::future::poll_fn(move |cx| {
            self.with(|s| {
                if s.arrived {
                    Poll::Ready(true)
                } else if s.finished {
                    Poll::Ready(false)
                } else {
                    s.waiters.push(cx.waker().clone());
                    Poll::Pending
                }
            })
        })
        .await
    }

    pub(crate) fn release(&self) {
        self.change(|s| s.released = true);
    }

    pub(crate) fn finish(&self) {
        self.change(|s| s.finished = true);
    }
}
