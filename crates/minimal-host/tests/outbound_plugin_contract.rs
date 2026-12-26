//! Plugin に渡す口の契約テストを、crate の外で定義した型に当てる（`HOST-7`・`HOST-24`・`LIB-13`）。
//!
//! 変異と対照は `src/outbound/plugin_contract_tests.rs`。代理の変数を入れた子プロセスで流す手順の見本も兼ねる。
//!〔モック〕の試験で、確定に数えない（`ACPT-7`）。

use std::future::Future;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener};
use std::pin::pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::outbound_http::{
    OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest, OutboundResponse,
};
use fandhe_auth_minimal_host::{
    OUTBOUND_PROXY_VARIABLES, PLUGIN_OUTBOUND_CONTRACT_URL, PluginOutboundCase,
    PluginOutboundSettings, PluginOutboundViolation, TestPluginOutboundClient,
    TestUnscopedOutboundClient, assert_plugin_outbound_contract, run_plugin_outbound_contract,
};

/// 子が最後まで走った印（0 件の実行を合格にしない）。
const DONE: &str = "contract-child-done";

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

fn make(
    settings: &PluginOutboundSettings,
) -> (
    Adapter<TestUnscopedOutboundClient>,
    Adapter<TestPluginOutboundClient>,
) {
    let id = ConnectionId::new("a").expect("id");
    let allowlist = OutboundAllowlist::new(id, [PLUGIN_OUTBOUND_CONTRACT_URL]).expect("allowlist");
    (
        Adapter(TestUnscopedOutboundClient::new(settings).expect("unscoped")),
        Adapter(TestPluginOutboundClient::new(settings, allowlist).expect("plugin")),
    )
}

/// 子の中の契約テストが後で待ち受ける、いま空いている port。OS が自動で割り当てる範囲の外から選び、
/// 並行の試験に先に取られないようにする（取られると `ProxyNotExercised` になる）。
fn port_for_the_child() -> u16 {
    let bind = |port| TcpListener::bind((Ipv4Addr::LOCALHOST, port));
    (0..100)
        .find_map(|_| {
            // 自動の割り当ての値は、毎回違う候補を選ぶためだけに使う。
            let seed = bind(0).ok()?.local_addr().ok()?.port();
            let port = 10_000 + seed % 20_000;
            bind(port).is_ok().then_some(port)
        })
        .expect("a free port")
}

#[test]
fn adapters_defined_outside_the_crate_pass() {
    let proxy = format!("http://{}:{}", Ipv4Addr::LOCALHOST, port_for_the_child());
    let mut child = Command::new(std::env::current_exe().expect("current exe"))
        .args([
            "child_behind_a_proxy",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env_clear()
        .envs(OUTBOUND_PROXY_VARIABLES.map(|name| (name, proxy.as_str())))
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn child");
    let mut output = String::new();
    child
        .stdout
        .take()
        .expect("child stdout")
        .read_to_string(&mut output)
        .expect("read");
    assert!(child.wait().expect("wait").success(), "{output}");
    assert!(output.contains(DONE), "child did not reach the end");
}

#[test]
#[ignore = "run only as a child process of adapters_defined_outside_the_crate_pass"]
fn child_behind_a_proxy() {
    block_on(assert_plugin_outbound_contract(make));
    println!("{DONE}");
}

#[test]
fn a_run_without_the_proxy_variables_is_not_a_pass() {
    let report = block_on(run_plugin_outbound_contract(make));
    assert_eq!(
        report.failures(),
        [(
            PluginOutboundCase::EnvironmentProxy,
            PluginOutboundViolation::ProxyNotExercised
        )]
    );
}
