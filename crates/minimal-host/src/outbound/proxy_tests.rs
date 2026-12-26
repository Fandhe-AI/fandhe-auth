//! 環境の代理の設定を使わないことの確かめ（`OutboundHttp` の義務 5）。〔モック〕。
//!
//! 環境変数の書き換えは `unsafe` なので、代理の変数を入れた子プロセス（この試験バイナリ自身）で流す。
//! OS の代理の設定（システム設定・PAC）は見えない。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};

use super::cert::TestCa;
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::plugin::{RawPluginOutboundClient, TestUnscopedOutboundClient};
use super::plugin_contract::{
    HOST, OUTBOUND_PROXY_VARIABLES, PluginOutboundCase as Case,
    PluginOutboundViolation as Violation, assert_plugin_outbound_contract, proxy_trap,
    run_plugin_outbound_contract,
};
use super::plugin_contract_tests::block_on;
use super::{OutboundSettings, TestOutboundClient};

/// 子が最後まで走った印（0 件の実行を合格にしない）。
const DONE: &str = "proxy-child-done";
const CHILD_LIMIT: Duration = Duration::from_secs(120);

/// 子が後で待ち受ける、いま空いている port。OS が自動で割り当てる範囲の外から選び、
/// 並行の試験（port 0 の待ち受けと、外へ向く接続の送り元）に先に取られないようにする。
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

/// `child` の試験だけを、代理の変数と `extra` を入れた子プロセスで流す。
fn run_child(child: &str, extra: &[(&str, &str)]) {
    let url = format!("http://{}:{}", Ipv4Addr::LOCALHOST, port_for_the_child());
    let mut command = Command::new(std::env::current_exe().expect("current exe"));
    command
        .args([
            &format!("outbound::proxy_tests::{child}"),
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .envs(OUTBOUND_PROXY_VARIABLES.map(|name| (name, url.as_str())))
        .envs(extra.iter().copied())
        .stdout(Stdio::piped())
        // 子が落ちたときの違反の一覧を残す。
        .stderr(Stdio::inherit());
    let mut process = command.spawn().expect("spawn child");
    let until = Instant::now() + CHILD_LIMIT;
    let status = loop {
        if let Some(status) = process.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() >= until {
            let _ = process.kill();
            let _ = process.wait();
            panic!("child did not finish");
        }
        thread::sleep(Duration::from_millis(20));
    };
    let mut output = String::new();
    process
        .stdout
        .take()
        .expect("child stdout")
        .read_to_string(&mut output)
        .expect("read");
    assert!(status.success(), "child failed");
    assert!(output.contains(DONE), "child did not reach the end");
}

#[test]
fn environment_proxy_is_not_used() {
    run_child("child_with_the_test_clients", &[]);
}

/// 変異が落ちることは子の中で確かめる。
#[test]
fn following_the_environment_proxy_is_detected() {
    run_child("child_following_the_proxy", &[]);
}

/// 対象外の指定が残る子では、代理に従う変異も接続しないので、合格に数えない。
#[test]
fn a_child_with_a_proxy_exclusion_is_not_a_pass() {
    for exclusion in [("NO_PROXY", "*"), ("no_proxy", "")] {
        run_child("child_with_a_proxy_exclusion", &[exclusion]);
    }
}

#[test]
#[ignore = "run only as a child process of environment_proxy_is_not_used"]
fn child_with_the_test_clients() {
    block_on(assert_plugin_outbound_contract(|settings| {
        (
            TestUnscopedOutboundClient::new(settings).expect("unscoped"),
            RawPluginOutboundClient::new(settings).expect("plugin"),
        )
    }));
    let trap = proxy_trap().expect("proxy variables");
    let ca = TestCa::generate("proxy test ca").expect("ca");
    let peer = Peer::start(&ca, HOST, Behavior::Answer(OK_RESPONSE.to_vec())).expect("peer");
    let settings =
        OutboundSettings::new(vec![ca.der().to_vec()]).with_address(HOST, peer.address());
    let client = TestOutboundClient::new(&settings).expect("client");
    let url = format!("https://{HOST}:{}/", peer.address().port());
    let request = OutboundRequest::new(OutboundMethod::Get, url);
    assert_eq!(block_on(client.send(request)).map(|r| r.status()), Ok(200));
    assert!(trap.accept().is_err(), "the proxy was contacted");
    println!("{DONE}");
}

/// 変異: 環境の代理へ名前を渡してから、直接の接続に切り替える（応答だけでは見分けられない）。
struct FollowsProxy(RawPluginOutboundClient);

impl OutboundHttp for FollowsProxy {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let address = std::env::var("HTTPS_PROXY").ok();
        if let Some(address) = address.as_deref().and_then(|a| a.strip_prefix("http://"))
            && let Ok(mut stream) = TcpStream::connect(address)
        {
            // 失敗は、下の直接の接続に任せる。
            let _ = write!(stream, "CONNECT {HOST}:443 HTTP/1.1\r\n\r\n");
        }
        self.0.send(req).await
    }
}

#[test]
#[ignore = "run only as a child process of following_the_environment_proxy_is_detected"]
fn child_following_the_proxy() {
    let report = block_on(run_plugin_outbound_contract(|settings| {
        (
            TestUnscopedOutboundClient::new(settings).expect("unscoped"),
            FollowsProxy(RawPluginOutboundClient::new(settings).expect("plugin")),
        )
    }));
    assert_eq!(
        report.failures(),
        [(Case::EnvironmentProxy, Violation::EnvironmentProxyUsed)]
    );
    println!("{DONE}");
}

#[test]
#[ignore = "run only as a child process of a_child_with_a_proxy_exclusion_is_not_a_pass"]
fn child_with_a_proxy_exclusion() {
    let report = block_on(run_plugin_outbound_contract(|settings| {
        (
            TestUnscopedOutboundClient::new(settings).expect("unscoped"),
            RawPluginOutboundClient::new(settings).expect("plugin"),
        )
    }));
    assert_eq!(
        report.failures(),
        [(Case::EnvironmentProxy, Violation::ProxyNotExercised)]
    );
    println!("{DONE}");
}
