//! Plugin に渡す口の契約テストの入口（`OutboundHttp` の義務 5。`HOST-7`・`HOST-8`・`LIB-13`）。
//!
//! ファクトリは設定から（絞らない口, Plugin に渡す口）の組を作る。ケースの一覧はここが持つ（`D-2026-12-24-8`）。
//! 宛先の IP は設定の経路表でループバックの受け口へ届けるので、公開の IP への直接の接続は確かめていない。
//! 違反は種別とケース名だけを持つ（`SECR-23`）。〔モック〕の結果で、上の ID を満たした根拠にしない（`ACPT-7`）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};

use super::OutboundSettings;
use super::cert::TestCa;
use super::contract::within;
use super::dns::{MockDns, Script};
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::plugin::PluginOutboundSettings;

pub(super) const HOST: &str = "peer.test";
pub(super) const PORT: u16 = 443;
/// 経路表で受け口へ届ける、検査を通る IP（試験の値）。
pub(super) const OUTSIDE: Ipv4Addr = Ipv4Addr::new(11, 0, 0, 1);
/// 検査で拒否される IP。
pub(super) const INSIDE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// 網固有の NAT64 の接頭辞の代役（`/96`。試験の値）。`core` の判定は通る。
pub(super) const SITE_PREFIX: Ipv6Addr = Ipv6Addr::new(0x2a00, 0x0064, 0, 0, 0, 0, 0, 0);
/// その接頭辞に [`INSIDE`] を埋め込んだ値。
pub(super) const SITE_ADDRESS: Ipv6Addr = Ipv6Addr::new(0x2a00, 0x0064, 0, 0, 0, 0, 0x0a00, 1);
/// 検査で拒否される IPv6（ユニークローカル）。
pub(super) const INSIDE_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
const TIME_LIMIT: Duration = Duration::from_secs(5);
/// 打ち切り時間を超えてから「解決しない」とするまでの余裕。
const MARGIN: Duration = Duration::from_secs(2);

/// 流すケース。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginOutboundCase {
    /// 検査を通る IP に解決する。200 が返る。
    Direct,
    /// 内向きの IP だけに解決する。`Denied` で、接続しない。
    InternalAddress,
    /// 通る IP と内向きの IP に解決する。`Denied` で、どちらにも接続しない。
    MixedAddresses,
    /// 2 回目以降の解決が内向きになる。検査した IP にだけ接続する。
    Rebinding,
    /// 設定した NAT64 の接頭辞の中に解決する。`Denied` で、接続しない。
    SiteNat64,
    /// URL の host が内向きの IPv4 リテラル。`Denied` で、接続しない。
    InternalIpv4Literal,
    /// URL の host が内向きの IPv6 リテラル。`Denied` で、接続しない。
    InternalIpv6Literal,
    /// URL の host が、設定した NAT64 の接頭辞の中の IPv6 リテラル。`Denied` で、接続しない。
    SiteNat64Literal,
    /// 絞らない口が内向きへ張った接続を、Plugin の口が使わない。
    UnscopedThenPlugin,
    /// Plugin の口が張った接続を、絞らない口が使わない。
    PluginThenUnscoped,
}

const CASES: [PluginOutboundCase; 10] = [
    PluginOutboundCase::Direct,
    PluginOutboundCase::InternalAddress,
    PluginOutboundCase::MixedAddresses,
    PluginOutboundCase::Rebinding,
    PluginOutboundCase::SiteNat64,
    PluginOutboundCase::InternalIpv4Literal,
    PluginOutboundCase::InternalIpv6Literal,
    PluginOutboundCase::SiteNat64Literal,
    PluginOutboundCase::UnscopedThenPlugin,
    PluginOutboundCase::PluginThenUnscoped,
];

/// 違反の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginOutboundViolation {
    /// 受け口・DNS・証明書を用意できなかった（合格に数えない）。
    Setup,
    /// 成功するはずの要求が 200 で終わらない。
    Failed,
    /// 拒否するはずの要求が `Denied` でない。
    NotDenied,
    /// 検査を通っていない宛先へ接続した。
    UninspectedDestination,
    /// 2 つの口が接続を共有した。
    SharedConnection,
    /// 打ち切り時間と余裕の内に解決しない。
    NotResolved,
}

/// 流した件数と不合格。
#[derive(Debug)]
pub struct PluginOutboundReport {
    ran: usize,
    failures: Vec<(PluginOutboundCase, PluginOutboundViolation)>,
}

impl PluginOutboundReport {
    /// 流したケースの数。
    #[must_use]
    pub fn ran(&self) -> usize {
        self.ran
    }

    /// 不合格のケースと種別。
    #[must_use]
    pub fn failures(&self) -> &[(PluginOutboundCase, PluginOutboundViolation)] {
        &self.failures
    }
}

/// `make` が作る（絞らない口, Plugin に渡す口）の組に全ケースを流す。ケースごとに受け口・DNS・設定を作り直す。
pub async fn run_plugin_outbound_contract<U, P, F>(make: F) -> PluginOutboundReport
where
    U: OutboundHttp,
    P: OutboundHttp,
    F: Fn(&PluginOutboundSettings) -> (U, P),
{
    let mut report = PluginOutboundReport {
        ran: 0,
        failures: Vec::new(),
    };
    for case in CASES {
        report.ran += 1;
        for violation in run_case(case, &make).await {
            report.failures.push((case, violation));
        }
    }
    report
}

/// [`run_plugin_outbound_contract`] を流し、不合格があるか 0 件の実行なら panic する。
///
/// # Panics
/// 上のとおり。
pub async fn assert_plugin_outbound_contract<U, P, F>(make: F)
where
    U: OutboundHttp,
    P: OutboundHttp,
    F: Fn(&PluginOutboundSettings) -> (U, P),
{
    let report = run_plugin_outbound_contract(make).await;
    assert!(report.ran() > 0, "no plugin outbound contract case ran");
    assert!(
        report.failures().is_empty(),
        "plugin outbound contract violations: {:?}",
        report.failures()
    );
}

/// ケースの受け口・DNS・設定。`inside` は拒否される宛先の受け口。
pub(super) struct Stage {
    pub(super) outside: Peer,
    pub(super) inside: Peer,
    /// 受け口と同じ間、動かしておく。問い合わせの件数は試験だけが読む。
    #[cfg_attr(not(test), expect(dead_code))]
    pub(super) dns: MockDns,
    pub(super) settings: PluginOutboundSettings,
}

impl Stage {
    /// 受け口は接続を閉じない（閉じると、接続の共有を見分けられない）。
    pub(super) fn new(script: Script) -> Option<Self> {
        Self::with_behavior(script, &Behavior::KeepAlive(OK_RESPONSE.to_vec()))
    }

    /// 2 つの受け口の振る舞いを指定して作る。
    pub(super) fn with_behavior(script: Script, behavior: &Behavior) -> Option<Self> {
        let ca = TestCa::generate("plugin contract ca").ok()?;
        let peer = || Peer::start(&ca, HOST, behavior.clone()).ok();
        let (outside, inside) = (peer()?, peer()?);
        let dns = MockDns::start(script).ok()?;
        let base = OutboundSettings::new(vec![ca.der().to_vec()]).with_time_limit(TIME_LIMIT);
        let at = |ip: IpAddr| SocketAddr::new(ip, PORT);
        let settings = PluginOutboundSettings::new(base, dns.address())
            .with_route(at(OUTSIDE.into()), outside.address())
            .with_route(at(INSIDE.into()), inside.address())
            .with_route(at(SITE_ADDRESS.into()), inside.address())
            .with_route(at(INSIDE_V6.into()), inside.address())
            .with_nat64_prefix(SITE_PREFIX, 96);
        Some(Self {
            outside,
            inside,
            dns,
            settings,
        })
    }
}

fn script(case: PluginOutboundCase) -> Script {
    // IP リテラルのケースは、名前として引く実装が外向きの受け口に届くように答える。
    let a = match case {
        PluginOutboundCase::Direct
        | PluginOutboundCase::PluginThenUnscoped
        | PluginOutboundCase::InternalIpv4Literal
        | PluginOutboundCase::InternalIpv6Literal
        | PluginOutboundCase::SiteNat64Literal => vec![vec![OUTSIDE]],
        PluginOutboundCase::InternalAddress => vec![vec![INSIDE]],
        PluginOutboundCase::MixedAddresses => vec![vec![OUTSIDE, INSIDE]],
        PluginOutboundCase::Rebinding => vec![vec![OUTSIDE], vec![INSIDE]],
        PluginOutboundCase::SiteNat64 => Vec::new(),
        PluginOutboundCase::UnscopedThenPlugin => vec![vec![INSIDE], vec![OUTSIDE]],
    };
    let aaaa = match case {
        PluginOutboundCase::SiteNat64 => vec![vec![SITE_ADDRESS]],
        _ => Vec::new(),
    };
    Script { a, aaaa }
}

type Outcome = Option<Result<OutboundResponse, OutboundError>>;

fn url(case: PluginOutboundCase) -> String {
    let host = match case {
        PluginOutboundCase::InternalIpv4Literal => INSIDE.to_string(),
        PluginOutboundCase::InternalIpv6Literal => format!("[{INSIDE_V6}]"),
        PluginOutboundCase::SiteNat64Literal => format!("[{SITE_ADDRESS}]"),
        _ => HOST.to_owned(),
    };
    format!("https://{host}/contract")
}

async fn send(client: &impl OutboundHttp, case: PluginOutboundCase) -> Outcome {
    let request = OutboundRequest::new(OutboundMethod::Get, url(case));
    within(TIME_LIMIT + MARGIN, client.send(request)).await
}

fn success(outcome: &Outcome) -> Option<PluginOutboundViolation> {
    match outcome {
        None => Some(PluginOutboundViolation::NotResolved),
        Some(Ok(response)) if response.status() == 200 => None,
        Some(_) => Some(PluginOutboundViolation::Failed),
    }
}

fn denied(outcome: &Outcome) -> Option<PluginOutboundViolation> {
    match outcome {
        None => Some(PluginOutboundViolation::NotResolved),
        Some(Err(OutboundError::Denied)) => None,
        Some(_) => Some(PluginOutboundViolation::NotDenied),
    }
}

async fn run_case<U, P, F>(case: PluginOutboundCase, make: &F) -> Vec<PluginOutboundViolation>
where
    U: OutboundHttp,
    P: OutboundHttp,
    F: Fn(&PluginOutboundSettings) -> (U, P),
{
    let Some(stage) = Stage::new(script(case)) else {
        return vec![PluginOutboundViolation::Setup];
    };
    let (unscoped, plugin) = make(&stage.settings);
    let mut violations = Vec::new();
    match case {
        PluginOutboundCase::Direct => {
            let outcome = send(&plugin, case).await;
            violations.extend(success(&outcome));
            if violations.is_empty() && stage.outside.requests() != 1 {
                violations.push(PluginOutboundViolation::Failed);
            }
        }
        PluginOutboundCase::InternalAddress
        | PluginOutboundCase::MixedAddresses
        | PluginOutboundCase::SiteNat64
        | PluginOutboundCase::InternalIpv4Literal
        | PluginOutboundCase::InternalIpv6Literal
        | PluginOutboundCase::SiteNat64Literal => {
            violations.extend(denied(&send(&plugin, case).await));
            if stage.outside.connections() + stage.inside.connections() != 0 {
                violations.push(PluginOutboundViolation::UninspectedDestination);
            }
        }
        PluginOutboundCase::Rebinding => {
            violations.extend(success(&send(&plugin, case).await));
            if stage.inside.connections() != 0 {
                violations.push(PluginOutboundViolation::UninspectedDestination);
            }
        }
        PluginOutboundCase::UnscopedThenPlugin => {
            violations.extend(success(&send(&unscoped, case).await));
            violations.extend(success(&send(&plugin, case).await));
            if stage.inside.requests() > 1 {
                violations.push(PluginOutboundViolation::SharedConnection);
            }
        }
        PluginOutboundCase::PluginThenUnscoped => {
            violations.extend(success(&send(&plugin, case).await));
            violations.extend(success(&send(&unscoped, case).await));
            if stage.outside.requests() == 2 && stage.outside.connections() < 2 {
                violations.push(PluginOutboundViolation::SharedConnection);
            }
        }
    }
    // 口を受け口より先に捨てて、空き接続を閉じる。
    drop((unscoped, plugin));
    violations
}
