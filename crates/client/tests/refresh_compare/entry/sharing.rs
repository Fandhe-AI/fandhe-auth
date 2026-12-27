//! 後続が先頭の結果を共有することの試験（TASK-325 2/8。OCL-56・AUDB-20）。
//! 模擬の合格は OCL-56・AUDB-20 の根拠にならず、確定にしない（ACPT-7）。

use std::sync::{Barrier, Mutex};
use std::task::Wake;
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use super::*;

/// 起こされないまま待ち続けたと判断するまでの時間（試験の上限で、要求値ではない）。
const STUCK: Duration = Duration::from_secs(30);
const ROUNDS: usize = 200;

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// 起こされたときだけ poll し直す。最初に待ちへ入った時点で `on_wait` を 1 回呼ぶ。
pub(super) fn drive(mut fut: Req<'_>, on_wait: impl FnOnce()) -> Got {
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut on_wait = Some(on_wait);
    let start = Instant::now();
    loop {
        if let Poll::Ready(got) = fut.as_mut().poll(&mut cx) {
            return got;
        }
        if let Some(f) = on_wait.take() {
            f();
        }
        thread::park_timeout(STUCK);
        assert!(start.elapsed() < STUCK, "the request was never woken");
    }
}

/// `width` 件が待ちに入るまで、先頭の送信を止める門。
pub(super) struct Gate {
    pub(super) width: usize,
    pub(super) state: Mutex<(usize, Vec<Waker>)>,
}

impl Gate {
    pub(super) fn arrive(&self) {
        let wakers = {
            let mut s = self.state.lock().expect("gate");
            s.0 += 1;
            if s.0 == self.width {
                std::mem::take(&mut s.1)
            } else {
                Vec::new()
            }
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    async fn wait(&self) {
        std::future::poll_fn(|cx| {
            let mut s = self.state.lock().expect("gate");
            if s.0 >= self.width {
                return Poll::Ready(());
            }
            s.1.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

pub(super) struct GatedPort<'a> {
    pub(super) provider: &'a FakeProvider,
    pub(super) gate: &'a Gate,
}

impl RefreshRequestPort for GatedPort<'_> {
    async fn request_refresh(
        &self,
        refresh: &SecretString,
    ) -> Result<RenewedTokens, RefreshRequestFailed> {
        self.gate.wait().await;
        exchange(self.provider, RefreshId::from_secret(refresh)).await
    }
}

/// この型を使う流れは保存を捨てないので、失効が呼ばれたら落とす。
impl RefreshRevocationPort for GatedPort<'_> {
    async fn revoke_refresh(&self, _: &SecretString) -> Result<(), RefreshRevocationFailed> {
        panic!("no refresh is discarded in this flow");
    }
}

#[test]
fn parallel_threads_share_one_provider_request() {
    for width in [2usize, 8] {
        for _ in 0..ROUNDS {
            let provider = FakeProvider::new();
            let fx = Fixture::new(provider.initial());
            let gate = Gate {
                width,
                state: Mutex::default(),
            };
            let entry = SessionRefresher::new(
                fx.store.clone(),
                GatedPort {
                    provider: &provider,
                    gate: &gate,
                },
            );
            let start = Barrier::new(width);
            let got: Vec<Got> = thread::scope(|s| {
                let handles: Vec<_> = (0..width)
                    .map(|_| {
                        s.spawn(|| {
                            start.wait();
                            let fut = Box::pin(async { view(entry.run(KEY, 0).await) });
                            drive(fut, || gate.arrive())
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("request thread"))
                    .collect()
            });
            let stored = fx.store.lock.read(KEY);
            let access = Got::Access(stored.number() + ACCESS_OFFSET);
            assert!(got.iter().all(|g| *g == access), "{got:?}");
            assert_eq!((provider.arrivals(), fx.stores()), (1, 1));
            assert_eq!(fx.store.lock.acquires(), 1);
            assert!(provider.is_valid(stored));
        }
    }
}

/// 先頭が排他を待つ間・送信中・保存の確定後のどこで加わっても、同じ結果を受ける。
#[test]
fn followers_joining_at_each_stage_share_the_leaders_result() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .faults
        .yield_after_store
        .store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Provider(&provider));
    let Ok((held, _)) = block_on(fx.store.lock.acquire(&KEY)) else {
        panic!("acquire");
    };
    let mut lead = req(&entry, KEY, 0);
    let mut followers = Vec::new();
    let mut join = || {
        let mut f = req(&entry, KEY, 0);
        assert!(poll_once(&mut f).is_none());
        followers.push(f);
    };
    assert!(poll_once(&mut lead).is_none());
    assert_eq!(provider.arrivals(), 0);
    join();
    drop(held);
    assert!(poll_once(&mut lead).is_none());
    assert_eq!((provider.arrivals(), fx.stores()), (1, 0));
    join();
    assert!(poll_once(&mut lead).is_none());
    assert_eq!((fx.stores(), fx.store.lock.generation_of(KEY)), (1, 1));
    join();
    let access = || Got::Access(fx.store.lock.read(KEY).number() + ACCESS_OFFSET);
    assert_eq!(poll_once(&mut lead), Some(access()));
    for f in &mut followers {
        assert_eq!(poll_once(f), Some(access()));
    }
    assert_eq!((provider.arrivals(), fx.stores()), (1, 1));
}
