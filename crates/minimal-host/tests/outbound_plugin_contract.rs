//! Plugin に渡す口の契約テストを、crate の外で定義した型に当てる（`HOST-7`・`HOST-24`・`LIB-13`）。
//!
//! 変異と対照は `src/outbound/plugin_contract_tests.rs`。〔モック〕の試験で、確定に数えない（`ACPT-7`）。

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundRequest, OutboundResponse,
};
use fandhe_auth_minimal_host::{
    TestPluginOutboundClient, TestUnscopedOutboundClient, assert_plugin_outbound_contract,
};

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        thread::park();
    }
}

/// 組込み先の役。入口は crate の外で定義した型を受ける。
struct Adapter<H>(H);

impl<H: OutboundHttp> OutboundHttp for Adapter<H> {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.0.send(req).await
    }
}

#[test]
fn adapters_defined_outside_the_crate_pass() {
    block_on(assert_plugin_outbound_contract(|settings| {
        (
            Adapter(TestUnscopedOutboundClient::new(settings).expect("unscoped")),
            Adapter(TestPluginOutboundClient::new(settings).expect("plugin")),
        )
    }));
}
