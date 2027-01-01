//! 試験専用の外向き HTTP クライアントと、その契約テストの入口（`HOST-7`・`HOST-24`。TASK-401）。
//!
//! 実クライアントの選定と本番の実装は組込み先の担当で（`HOST-7`・`DPOL-46`）、ここは〔モック〕の土台。
//! [`TestOutboundClient`] は許可リストも解決した IP の検査（`HOST-8`）も持たない。`OutboundHttp` を
//! 実装せず Plugin に渡せない形にし、固定したループバックの接続先にだけ送る。
//! Plugin に渡す口は別の型 [`TestPluginOutboundClient`]（`plugin`）で、接続の許可リストと検査を通す。
//! TLS・ソケットを使う契約テストはこの crate に残す。通信を伴わない部分は `fandhe-auth-db-tests` の `outbound_http`。
//! 名前・置き場は仮称で、人が確定する（`ACPT-7`）。

mod cert;
mod client;
#[cfg(test)]
mod client_tests;
mod contract;
#[cfg(test)]
mod contract_tests;
mod dns;
mod peer;
mod plugin;
mod plugin_contract;
#[cfg(test)]
mod plugin_contract_tests;
#[cfg(test)]
pub(crate) mod port_contract_tests;
#[cfg(test)]
mod proxy_tests;
mod stalled_contract;
mod wire;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;

pub use client::{OutboundClientError, TestOutboundClient};
pub use contract::{
    OutboundCase, OutboundReport, OutboundViolation, RedirectTally, assert_outbound_contract,
    run_outbound_contract,
};
pub use plugin::{PluginOutboundSettings, TestPluginOutboundClient, TestUnscopedOutboundClient};
pub use plugin_contract::{
    OUTBOUND_PROXY_VARIABLES, PLUGIN_OUTBOUND_CONTRACT_URL, PluginOutboundCase,
    PluginOutboundReport, PluginOutboundViolation, assert_plugin_outbound_contract,
    run_plugin_outbound_contract,
};
pub use stalled_contract::{
    StalledPeerReport, StalledPeerViolation, assert_stalled_peer_contract,
    run_stalled_peer_contract,
};

/// 打ち切り時間の初期値（`T_http`。`RVPG-48`・`RVPG-49`）。
pub const INITIAL_TIME_LIMIT: Duration = fandhe_auth_core::outbound_http::NOTICE_AND_JWKS_TIMEOUT;

/// クライアントと受け口が使う暗号の提供元。プロセス全体の既定に頼らない。
///
/// 非推奨（耐量子の鍵交換なし）だが、試験専用なので lock 済みの `ring` のままにする（`DPOL-46`）。
#[expect(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 外向きのクライアントへ渡す設定。実装は信頼する CA と打ち切り時間をここからだけ取る。
///
/// 打ち切り時間の上限の境界は `HOST-17` の検査の担当で、ここでは検査しない。
#[derive(Debug, Clone)]
pub struct OutboundSettings {
    trusted_cas: Vec<Vec<u8>>,
    addresses: HashMap<String, SocketAddr>,
    time_limit: Duration,
}

impl OutboundSettings {
    /// `trusted_cas` は DER の CA 証明書。打ち切り時間は [`INITIAL_TIME_LIMIT`]。
    #[must_use]
    pub fn new(trusted_cas: Vec<Vec<u8>>) -> Self {
        Self {
            trusted_cas,
            addresses: HashMap::new(),
            time_limit: INITIAL_TIME_LIMIT,
        }
    }

    /// `host` の接続先を固定する（名前は大文字小文字を区別しない）。表に無い名前は DNS で引かない。
    ///
    /// [`TestOutboundClient`] は、URL の port（省略は 443）が `address` の port と違う要求と、
    /// `address` がループバックでない要求（`Denied`）を送らない。
    /// 1 つの `host` に持てる接続先は 1 つで、後の指定が前の指定を置き換える。
    #[must_use]
    pub fn with_address(mut self, host: &str, address: SocketAddr) -> Self {
        self.addresses.insert(host.to_ascii_lowercase(), address);
        self
    }

    /// 呼び出し 1 回の打ち切り時間を置き換える。
    #[must_use]
    pub fn with_time_limit(mut self, time_limit: Duration) -> Self {
        self.time_limit = time_limit;
        self
    }

    /// 信頼する CA（DER）。
    #[must_use]
    pub fn trusted_cas(&self) -> &[Vec<u8>] {
        &self.trusted_cas
    }

    /// `host` の固定の接続先。
    #[must_use]
    pub fn address_of(&self, host: &str) -> Option<SocketAddr> {
        self.addresses.get(&host.to_ascii_lowercase()).copied()
    }

    /// 呼び出し 1 回の打ち切り時間。
    #[must_use]
    pub fn time_limit(&self) -> Duration {
        self.time_limit
    }
}
