//! 環境の代理の設定を使わないことの確かめ（`OutboundHttp` の義務 5）。〔モック〕。
//!
//! 環境変数の書き換えは `unsafe` なので、代理の変数を入れた子プロセス（この試験バイナリ自身）で流す。
//! OS の代理の設定（システム設定・PAC）は見えない。

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};

use super::cert::TestCa;
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::plugin::{TestPluginOutboundClient, TestUnscopedOutboundClient};
use super::plugin_contract::{HOST, assert_plugin_outbound_contract};
use super::plugin_contract_tests::block_on;
use super::{OutboundSettings, TestOutboundClient};

const VARIABLES: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];
/// 子が最後まで走った印（0 件の実行を合格にしない）。
const DONE: &str = "proxy-child-done";
const CHILD_LIMIT: Duration = Duration::from_secs(60);
const END: &str = "END";

/// 代理の役。受けた接続の最初の行を残す。
struct Proxy {
    address: SocketAddr,
    lines: JoinHandle<Vec<String>>,
}

impl Proxy {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        let lines = thread::spawn(move || {
            let mut lines = Vec::new();
            for stream in listener.incoming() {
                let stream = stream.expect("accept");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("timeout");
                let mut line = String::new();
                let _ = BufReader::new(stream).read_line(&mut line);
                if line.trim_end() == END {
                    break;
                }
                lines.push(line);
            }
            lines
        });
        Self { address, lines }
    }

    /// 終わりの印を送り、それより前に受けた行を返す（受けた順に処理するので取りこぼさない）。
    fn finish(self) -> Vec<String> {
        let mut end = TcpStream::connect(self.address).expect("connect");
        writeln!(end, "{END}").expect("end");
        self.lines.join().expect("proxy")
    }
}

/// `child` の試験だけを、代理の変数を入れた子プロセスで流す。代理が受けた行を返す。
fn run_child(child: &str) -> Vec<String> {
    let proxy = Proxy::start();
    let url = format!("http://{}", proxy.address);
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
        .envs(VARIABLES.map(|name| (name, url.as_str())))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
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
    proxy.finish()
}

fn assert_variables_are_set() {
    for name in VARIABLES {
        assert!(std::env::var_os(name).is_some(), "{name} is not set");
    }
}

#[test]
fn environment_proxy_is_not_used() {
    assert_eq!(run_child("child_with_the_test_clients").len(), 0);
}

/// 対照: 環境の代理に従う実装は、代理に名前を渡す。
#[test]
fn following_the_environment_proxy_is_visible() {
    let lines = run_child("child_following_the_proxy");
    assert_eq!(lines, [format!("CONNECT {HOST}:443 HTTP/1.1\r\n")]);
}

#[test]
#[ignore = "run only as a child process of environment_proxy_is_not_used"]
fn child_with_the_test_clients() {
    assert_variables_are_set();
    block_on(assert_plugin_outbound_contract(|settings| {
        (
            TestUnscopedOutboundClient::new(settings).expect("unscoped"),
            TestPluginOutboundClient::new(settings).expect("plugin"),
        )
    }));
    let ca = TestCa::generate("proxy test ca").expect("ca");
    let peer = Peer::start(&ca, HOST, Behavior::Answer(OK_RESPONSE.to_vec())).expect("peer");
    let settings =
        OutboundSettings::new(vec![ca.der().to_vec()]).with_address(HOST, peer.address());
    let client = TestOutboundClient::new(&settings).expect("client");
    let url = format!("https://{HOST}:{}/", peer.address().port());
    let request = OutboundRequest::new(OutboundMethod::Get, url);
    assert_eq!(block_on(client.send(request)).map(|r| r.status()), Ok(200));
    println!("{DONE}");
}

/// 変異: 環境の代理に従い、名前を解決させる。
struct FollowsProxy;

impl OutboundHttp for FollowsProxy {
    async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let proxy = std::env::var("HTTPS_PROXY").map_err(|_| OutboundError::Unavailable)?;
        let address = proxy
            .strip_prefix("http://")
            .ok_or(OutboundError::Unavailable)?;
        let mut stream = TcpStream::connect(address).map_err(|_| OutboundError::Unavailable)?;
        write!(stream, "CONNECT {HOST}:443 HTTP/1.1\r\n\r\n")
            .map_err(|_| OutboundError::Unavailable)?;
        Err(OutboundError::Unavailable)
    }
}

#[test]
#[ignore = "run only as a child process of following_the_environment_proxy_is_visible"]
fn child_following_the_proxy() {
    assert_variables_are_set();
    let request = OutboundRequest::new(OutboundMethod::Get, format!("https://{HOST}/"));
    assert_eq!(
        block_on(FollowsProxy.send(request)).err(),
        Some(OutboundError::Unavailable)
    );
    println!("{DONE}");
}
