//! 契約どおりで、譲る位置と操作が効く時点だけが違う模擬（TASK-325）。どのケースにも通る。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::record::{MockError, RefreshId};
use super::subject::{FaultGuard, Subject};
use super::{Probe, block_on, yield_once};

enum Request {
    Begin(u32, u64),
    Store(u32, u64, RefreshId),
    Release(u32, u64, SendMark),
}

enum Reply {
    Begin(StoredRefresh),
    Store(StoreRenewed),
    Release,
}

/// 保存先に送ったがまだ返していない要求。届いた順に効く。
#[derive(Default)]
struct PacedQueue {
    queue: VecDeque<(u64, Request)>,
    replies: HashMap<u64, Reply>,
    next: u64,
}

/// 操作の前後で譲る回数と、保存先が poll と無関係に進むか。
#[derive(Clone, Copy, Debug)]
pub(super) struct Shape {
    pub(super) before: usize,
    pub(super) after: usize,
    pub(super) server: bool,
}

pub(super) struct PacedStore {
    inner: Subject,
    shape: Shape,
    server: Arc<Mutex<PacedQueue>>,
}

async fn pause(times: usize) {
    for _ in 0..times {
        yield_once().await;
    }
}

impl PacedStore {
    pub(super) fn new(shape: Shape, first: RefreshId, second: RefreshId) -> Self {
        PacedStore {
            inner: Subject::new(None, first, second),
            shape,
            server: Arc::default(),
        }
    }

    fn server(&self) -> MutexGuard<'_, PacedQueue> {
        self.server.lock().expect("server queue")
    }

    fn execute(&self, request: Request) -> Reply {
        match request {
            Request::Begin(key, observed) => Reply::Begin(
                block_on(self.inner.begin_refresh(&key, observed)).expect("mock begin"),
            ),
            Request::Store(key, observed, refresh) => {
                let tokens = RenewedTokens::new(refresh.to_secret(), refresh.to_secret());
                Reply::Store(
                    block_on(self.inner.store_renewed(&key, observed, &tokens))
                        .expect("mock store"),
                )
            }
            Request::Release(key, observed, mark) => {
                block_on(self.inner.release_mark(&key, observed, mark)).expect("mock release");
                Reply::Release
            }
        }
    }

    /// 届いている要求を全部効かせる。
    fn drain(&self) {
        loop {
            let next = self.server().queue.pop_front();
            let Some((id, request)) = next else { return };
            let reply = self.execute(request);
            self.server().replies.insert(id, reply);
        }
    }

    async fn request(&self, request: Request) -> Reply {
        pause(self.shape.before).await;
        let reply = if self.shape.server {
            // 先に届いていた要求を効かせてから、自分の要求を送る。
            self.drain();
            let id = {
                let mut server = self.server();
                server.next += 1;
                let id = server.next;
                server.queue.push_back((id, request));
                id
            };
            yield_once().await;
            self.drain();
            self.server().replies.remove(&id).expect("a reply")
        } else {
            self.execute(request)
        };
        pause(self.shape.after).await;
        reply
    }
}

impl Probe for PacedStore {
    fn revoke(&self, key: u32) {
        self.drain();
        self.inner.revoke(key);
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.drain();
        self.inner.login_again(key, refresh);
    }

    fn pass_time(&self) {
        self.inner.pass_time();
    }

    fn second_instance(&self) -> Self {
        PacedStore {
            inner: self.inner.second_instance(),
            shape: self.shape,
            server: Arc::clone(&self.server),
        }
    }

    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        self.inner.snapshot(key)
    }
}

impl SessionLock<u32> for PacedStore {
    type Guard = FaultGuard;
    type Error = MockError;

    fn generation(&self, key: &u32) -> impl Future<Output = Result<u64, MockError>> {
        self.inner.generation(key)
    }

    fn acquire(&self, key: &u32) -> impl Future<Output = Result<(FaultGuard, u64), MockError>> {
        self.inner.acquire(key)
    }
}

impl SessionTokenStore<u32> for PacedStore {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        match self.request(Request::Begin(*key, observed)).await {
            Reply::Begin(result) => Ok(result),
            _ => Err(MockError),
        }
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        match self.request(Request::Release(*key, observed, mark)).await {
            Reply::Release => Ok(()),
            _ => Err(MockError),
        }
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let refresh = RefreshId::from_secret(tokens.refresh_token());
        match self.request(Request::Store(*key, observed, refresh)).await {
            Reply::Store(result) => Ok(result),
            _ => Err(MockError),
        }
    }
}
