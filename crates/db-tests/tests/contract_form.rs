//! TASK-584 5/8: 「契約の操作を呼んで結果を確かめる」形が働くことの試験。
//!
//! ここで定義する契約は試験の中だけの例で、core の契約ではない。操作の名前は推測で置いていない。
//! 壊れた実装は `tests/` の中だけに置き、公開 API に出さない（DPOL-30〜32）。

use fandhe_auth_db_tests::runner::{Case, CaseFuture, run_all, run_cases};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

trait OnceStore: Send + Sync {
    /// 初回だけ true を返す例の操作。
    fn consume_once(&self) -> impl Future<Output = bool> + Send;
}

/// 一度だけ `Pending` を返してから進む future。
struct YieldOnce(bool);
impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

struct Correct(AtomicBool);
impl OnceStore for Correct {
    async fn consume_once(&self) -> bool {
        YieldOnce(false).await;
        !self.0.swap(true, Ordering::SeqCst)
    }
}

struct Broken;
impl OnceStore for Broken {
    async fn consume_once(&self) -> bool {
        true
    }
}

fn second_consume_fails<S: OnceStore>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        if !s.consume_once().await {
            return Err("first consume was rejected".to_string());
        }
        if s.consume_once().await {
            return Err("second consume succeeded".to_string());
        }
        Ok(())
    })
}

fn cases<S: OnceStore>() -> Vec<Case<S>> {
    vec![Case {
        id: "example-1",
        run: second_consume_fails::<S>,
    }]
}

fn block_on<F: Future>(fut: F) -> (F::Output, usize) {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    let mut pending = 0;
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return (v, pending);
        }
        pending += 1;
    }
}

#[test]
fn correct_passes_and_broken_fails_with_same_case() {
    let (ok, pending) = block_on(run_cases(
        "correct",
        || Correct(AtomicBool::new(false)),
        &cases(),
    ));
    assert_eq!((ok.executed(), ok.failed()), (1, 0));
    assert!(
        pending >= 1,
        "a Pending operation must be driven to the end"
    );
    let (bad, _) = block_on(run_cases("broken", || Broken, &cases()));
    assert_eq!((bad.executed(), bad.failed()), (1, 1));
    assert_eq!(
        bad.outcomes[0].failure.as_deref(),
        Some("second consume succeeded")
    );
}

#[test]
fn run_cases_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let table = cases::<Correct>();
    let fut = run_cases("send", || Correct(AtomicBool::new(false)), &table);
    assert_send(&fut);
}

#[test]
fn run_all_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let table = cases::<Correct>();
    let make = || Correct(AtomicBool::new(false));
    let implementations: [(&'static str, &(dyn Fn() -> Correct + Sync)); 1] = [("send", &make)];
    let fut = run_all(&implementations, &table);
    assert_send(&fut);
}
