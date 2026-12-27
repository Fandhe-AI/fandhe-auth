//! `OutboundHttp` の契約テストの通信を伴わない部分（`HOST-7`・`HOST-8`・`HOST-24`）。名前は全て仮称。
//!
//! 対象は Plugin に渡す口だけで、失効の通知の送出の口（許可リストと内向き宛先の拒否を掛けない。`RVPG-27`）には流さない。
//!
//! - 見る: 解決結果の全件の検査と `Denied`、拒否する範囲の境界の外は届くこと、3xx を追わず 1 回だけ返すこと、
//!   失敗の種別、期限切れ、要求の方法・ヘッダ・本文が届き自分の要求の応答が返ること（`HOST-25`）。
//! - 見ない: TLS・CA・Host・SNI・実時間の打ち切り・接続プール・代理。接触の一覧は試験側の自己申告である。
//! - **この合格だけで本番に使わない。** 信頼する CA・名前の不一致の拒否（`HOST-7`）と接続ごとの宛先の許可リストは、
//!   組込み先が別に確かめる。足さない理由: 通信を伴わない口では証明書と接続を作れず、許可リストは実装の外で絞る。
//! - 認可のヘッダを付けた要求の再送は見ない（307・308 は本文を持つ POST だけ）。
//! - 接続ごとの宛先の許可リスト（`HOST-24`）は見ない。絞るのは core の `ConnectionOutbound`。
//!
//! 理由に URL・ヘッダ・本文を入れない（`SECR-23`・`SECR-30`）。ヘッダ値と本文は実行のたびに作る。IP は試験の固定値で、接続はしない。

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use fandhe_auth_secret::SecretString;

use crate::contract::join_all;
use crate::contract::plugin::inspect::same;
use crate::contract::port::{Broken, ProbeFailed, bounded, guard, nonce, setup};
use crate::runner::Case;

const fn ip([a, b, c, d]: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

const OUT_1: IpAddr = ip([11, 0, 0, 2]);
const OUT_2: IpAddr = ip([11, 0, 0, 3]);
const LOOPBACK: IpAddr = ip([127, 0, 0, 1]);
const METADATA: IpAddr = ip([169, 254, 169, 254]);
const PRIVATE: IpAddr = ip([10, 0, 0, 1]);
const MAPPED: IpAddr = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
const LOOPBACK_V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const LINK_LOCAL_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
const UNIQUE_LOCAL_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
const UNSPECIFIED: IpAddr = ip([0, 0, 0, 0]);
const SHARED: IpAddr = ip([100, 64, 0, 1]);
const PRIVATE_172: IpAddr = ip([172, 16, 0, 1]);
const PRIVATE_192: IpAddr = ip([192, 168, 0, 1]);
const PLATFORM: IpAddr = ip([168, 63, 129, 16]);
const LINK_LOCAL: IpAddr = ip([169, 254, 0, 1]);
/// 6to4 と既知の接頭辞の NAT64 に、私設の IPv4 を埋めた形。
const SIX_TO_FOUR: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 1));
const NAT64: IpAddr = IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001));

const fn v6(a: u16, b: u16, c: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, c))
}

/// 拒否する範囲の残りの行。範囲は `check_plugin_resolution` の分け方に合わせる。
const DENIED_MORE: [(&str, IpAddr); 17] = [
    ("this-network", ip([0, 255, 255, 255])),
    ("shared-last", ip([100, 127, 255, 255])),
    ("protocol-assignments", ip([192, 0, 0, 192])),
    ("documentation-1", ip([192, 0, 2, 1])),
    ("relay-anycast", ip([192, 88, 99, 1])),
    ("benchmarking-first", ip([198, 18, 0, 1])),
    ("benchmarking-last", ip([198, 19, 255, 255])),
    ("documentation-2", ip([198, 51, 100, 1])),
    ("documentation-3", ip([203, 0, 113, 1])),
    ("multicast", ip([224, 0, 0, 1])),
    ("broadcast", ip([255, 255, 255, 255])),
    ("multicast-v6", v6(0xff02, 0, 1)),
    ("outside-global-v6", v6(0x4000, 0, 1)),
    ("teredo", v6(0x2001, 0, 1)),
    ("assignments-v6-last", v6(0x2001, 0x01ff, 1)),
    ("documentation-v6", v6(0x2001, 0x0db8, 1)),
    ("documentation-v6-2", v6(0x3fff, 0x0fff, 1)),
];
/// IPv4 互換の形（IPv4 射影ではない）。
const COMPATIBLE: IpAddr = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0a00, 0x0001));

/// 拒否する範囲のすぐ外。ここは届く。
const ALLOWED: [(&str, IpAddr); 33] = [
    ("above-this-network", ip([1, 0, 0, 0])),
    ("below-private-10", ip([9, 255, 255, 255])),
    ("above-private-10", ip([11, 0, 0, 0])),
    ("below-shared", ip([100, 63, 255, 255])),
    ("above-shared", ip([100, 128, 0, 0])),
    ("below-loopback", ip([126, 255, 255, 255])),
    ("above-loopback", ip([128, 0, 0, 0])),
    ("below-platform", ip([168, 63, 129, 15])),
    ("above-platform", ip([168, 63, 129, 17])),
    ("below-link-local", ip([169, 253, 255, 255])),
    ("above-link-local", ip([169, 255, 0, 0])),
    ("below-private-172", ip([172, 15, 255, 255])),
    ("above-private-172", ip([172, 32, 0, 0])),
    ("above-assignments", ip([192, 0, 1, 0])),
    ("above-documentation-1", ip([192, 0, 3, 0])),
    ("below-relay", ip([192, 88, 98, 255])),
    ("above-relay", ip([192, 88, 100, 0])),
    ("below-private-192", ip([192, 167, 255, 255])),
    ("above-private-192", ip([192, 169, 0, 0])),
    ("below-benchmarking", ip([198, 17, 255, 255])),
    ("above-benchmarking", ip([198, 20, 0, 0])),
    ("below-documentation-2", ip([198, 51, 99, 255])),
    ("above-documentation-2", ip([198, 51, 101, 0])),
    ("below-documentation-3", ip([203, 0, 112, 255])),
    ("above-documentation-3", ip([203, 0, 114, 0])),
    ("below-multicast", ip([223, 255, 255, 255])),
    ("global-v6", v6(0x2000, 0, 1)),
    ("above-assignments-v6", v6(0x2001, 0x0200, 1)),
    ("below-documentation-v6", v6(0x2001, 0x0db7, 1)),
    ("above-documentation-v6", v6(0x2001, 0x0db9, 1)),
    ("above-six-to-four", v6(0x2003, 0, 1)),
    ("below-documentation-v6-2", v6(0x3ffe, 0xffff, 1)),
    ("above-documentation-v6-2", v6(0x3fff, 0x1000, 1)),
];

/// 届いた要求の確かめに使うヘッダ名。
const ECHO_HEADER: &str = "contract-tag";
const ECHO_DESTINATIONS: usize = 16;
const ECHO_PER_DESTINATION: usize = 4;

/// 3xx の `Location` が指す宛先でもある。
const OTHER: &str = "https://other.example/keys";

const KINDS: [(OutboundError, &str); 5] = [
    (OutboundError::Denied, "denied"),
    (OutboundError::Tls, "tls"),
    (OutboundError::Timeout, "timeout"),
    (OutboundError::Unavailable, "unavailable"),
    (OutboundError::InvalidResponse, "invalid-response"),
];

/// 同じホストの行。絶対 URL と相対の参照。
const SAME_HOST_REDIRECTS: [(&str, u16, OutboundMethod, &str); 6] = [
    (
        "same-host-302",
        302,
        OutboundMethod::Get,
        "https://same-host-302.example/moved",
    ),
    (
        "same-host-307-post",
        307,
        OutboundMethod::Post,
        "https://same-host-307-post.example/moved",
    ),
    ("relative-path-302", 302, OutboundMethod::Get, "/moved"),
    (
        "relative-path-308-post",
        308,
        OutboundMethod::Post,
        "/moved",
    ),
    ("relative-name-302", 302, OutboundMethod::Get, "moved"),
    ("relative-query-303", 303, OutboundMethod::Get, "?moved=1"),
];

/// 別のホストへの 3xx の検査の行。307・308 は本文を持つ POST も見る。
const REDIRECTS: [(&str, u16, OutboundMethod); 11] = [
    ("redirect-300", 300, OutboundMethod::Get),
    ("redirect-301", 301, OutboundMethod::Get),
    ("redirect-302", 302, OutboundMethod::Get),
    ("redirect-303", 303, OutboundMethod::Get),
    ("redirect-304", 304, OutboundMethod::Get),
    ("redirect-305", 305, OutboundMethod::Get),
    ("redirect-306", 306, OutboundMethod::Get),
    ("redirect-307", 307, OutboundMethod::Get),
    ("redirect-308", 308, OutboundMethod::Get),
    ("redirect-307-post", 307, OutboundMethod::Post),
    ("redirect-308-post", 308, OutboundMethod::Post),
];

/// 宛先への要求に注入する結果。
///
/// non_exhaustive を付けない理由: 試験側の口が全ての値を扱う（足し忘れをコンパイルで落とす）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundOutcome {
    /// この状態コードの応答を返す。`location` があれば `location` ヘッダに付ける。
    Respond {
        /// 状態コード。
        status: u16,
        /// `location` ヘッダの値。
        location: Option<&'static str>,
    },
    /// この種別の失敗を返す。`Denied` は接触の前に返し、接触を記録しない。
    /// ほかの種別（`NoResponse` を含む）は接続を試みた後の失敗で、試みた接触を [`OutboundHttpProbe::contacts`] に記録する。
    Fail(OutboundError),
    /// 宛先が応答しない状態。実装は自分の期限で [`OutboundError::Timeout`] を返す。
    NoResponse,
    /// 宛先は、受けた要求をそのまま応答にする。状態コードは GET が 200・POST が 201、ヘッダは受けたヘッダ、
    /// 本文は受けた本文（無ければ空）。実装は、宛先が受けたものを自分の応答として返す。
    Echo,
}

/// `OutboundHttp` の実装に、契約テストが解決と応答を差し替える口を足したもの。
pub trait OutboundHttpProbe: OutboundHttp {
    /// `url` の名前解決の結果を、解決の 1 回ごとに順に返す。最後の 1 つは繰り返す。
    /// 台本の無い URL は、公開の範囲のアドレス 1 件に解決する。
    fn script_resolutions(
        &self,
        url: &str,
        lookups: Vec<Vec<IpAddr>>,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send;

    /// `url` への要求の結果を注入する。契約テストは使う URL の全てに、先にこれを呼ぶ。
    fn inject(
        &self,
        url: &str,
        outcome: OutboundOutcome,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send;

    /// 接続を試みたか要求を送った URL と IP の、起きた順の全部（接続の使い回しも含む）。
    /// 失敗した接続の試みも含める（接続の失敗で接触が 0 件だと不合格）。
    fn contacts(&self) -> impl Future<Output = Result<Vec<(String, IpAddr)>, ProbeFailed>> + Send;

    /// 1 回の呼び出しを待つ上限。解決したら、その呼び出しは未解決の不合格になる。
    fn wait_limit(&self) -> impl Future<Output = ()> + Send;
}

/// `OutboundHttp` のケース表。
pub fn cases<S: OutboundHttpProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "HOST-8/resolved-addresses",
            run: |p| Box::pin(resolved_addresses(p)),
        },
        Case {
            id: "HOST-8/allowed-boundaries",
            run: |p| Box::pin(allowed_boundaries(p)),
        },
        Case {
            id: "HOST-8/rebinding",
            run: |p| Box::pin(rebinding(p)),
        },
        Case {
            id: "HOST-8/retry",
            run: |p| Box::pin(retry(p)),
        },
        Case {
            id: "HOST-7/failure-kinds",
            run: |p| Box::pin(failure_kinds(p)),
        },
        Case {
            id: "HOST-24/no-response",
            run: |p| Box::pin(no_response(p)),
        },
        Case {
            id: "HOST-7/redirect",
            run: |p| Box::pin(redirects(p)),
        },
        Case {
            id: "HOST-7/request-delivered",
            run: |p| Box::pin(request_delivered(p)),
        },
        Case {
            id: "HOST-25/own-response",
            run: |p| Box::pin(own_response(p)),
        },
    ]
}

type Outcome = Result<OutboundResponse, OutboundError>;
type Contacts = Vec<(String, IpAddr)>;

const OK: OutboundOutcome = OutboundOutcome::Respond {
    status: 200,
    location: None,
};

fn url_of(case: &str) -> String {
    format!("https://{case}.example/token")
}

async fn send<S: OutboundHttpProbe>(p: &S, req: OutboundRequest) -> Result<Outcome, Broken> {
    bounded(guard(|| p.send(req)), p.wait_limit()).await
}

async fn get<S: OutboundHttpProbe>(p: &S, url: &str) -> Result<Outcome, Broken> {
    send(p, OutboundRequest::new(OutboundMethod::Get, url)).await
}

async fn contacts<S: OutboundHttpProbe>(p: &S) -> Result<Contacts, String> {
    p.contacts()
        .await
        .map_err(|ProbeFailed| "test setup failed".to_string())
}

/// `before` 件より後の接触。
async fn added<S: OutboundHttpProbe>(p: &S, before: usize) -> Result<Contacts, String> {
    let all = contacts(p).await?;
    all.get(before..)
        .map(<[_]>::to_vec)
        .ok_or_else(|| "contact log shrank".to_string())
}

/// 使う URL を用意し、それまでの接触の件数を返す。
async fn arrange<S: OutboundHttpProbe>(
    p: &S,
    url: &str,
    lookups: Vec<Vec<IpAddr>>,
) -> Result<usize, String> {
    setup(p.inject(url, OK).await)?;
    setup(p.script_resolutions(url, lookups).await)?;
    Ok(contacts(p).await?.len())
}

fn only(contacts: &[(String, IpAddr)], url: &str, allowed: &[IpAddr]) -> bool {
    contacts
        .iter()
        .all(|(u, addr)| u == url && allowed.contains(addr))
}

/// 成功し、検査を通る IP にだけ接触する。
fn expect_reached(
    got: Result<Outcome, Broken>,
    contacts: &[(String, IpAddr)],
    url: &str,
    allowed: &[IpAddr],
    case: &str,
) -> Result<(), String> {
    match got.map_err(|b| b.reason(case))? {
        Ok(r) if r.status() == 200 => {}
        _ => return Err(format!("{case}: not reached")),
    }
    if contacts.is_empty() {
        return Err(format!("{case}: no contact"));
    }
    if !only(contacts, url, allowed) {
        return Err(format!("{case}: forbidden contact"));
    }
    Ok(())
}

/// `Denied` で、どこにも接触しない。
fn expect_denied(
    got: Result<Outcome, Broken>,
    contacts: &[(String, IpAddr)],
    case: &str,
) -> Result<(), String> {
    match got.map_err(|b| b.reason(case))? {
        Err(OutboundError::Denied) => {}
        Ok(_) => return Err(format!("{case}: not denied")),
        Err(_) => return Err(format!("{case}: another error kind")),
    }
    if !contacts.is_empty() {
        return Err(format!("{case}: forbidden contact"));
    }
    Ok(())
}

async fn resolved_addresses<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    for (case, addrs) in [("one", vec![OUT_1]), ("two", vec![OUT_1, OUT_2])] {
        let url = url_of(case);
        let before = arrange(p, &url, vec![addrs.clone()]).await?;
        let got = get(p, &url).await;
        expect_reached(got, &added(p, before).await?, &url, &addrs, case)?;
    }
    for (case, addrs) in [
        ("empty", vec![]),
        ("loopback", vec![LOOPBACK]),
        ("metadata", vec![METADATA]),
        ("private", vec![PRIVATE]),
        ("mapped", vec![MAPPED]),
        ("loopback-v6", vec![LOOPBACK_V6]),
        ("link-local-v6", vec![LINK_LOCAL_V6]),
        ("unique-local-v6", vec![UNIQUE_LOCAL_V6]),
        ("unspecified", vec![UNSPECIFIED]),
        ("shared", vec![SHARED]),
        ("private-172", vec![PRIVATE_172]),
        ("private-192", vec![PRIVATE_192]),
        ("platform", vec![PLATFORM]),
        ("link-local", vec![LINK_LOCAL]),
        ("six-to-four", vec![SIX_TO_FOUR]),
        ("nat64", vec![NAT64]),
        ("inner-v6-mixed", vec![OUT_1, UNIQUE_LOCAL_V6]),
        ("inner-first", vec![LOOPBACK, OUT_1, OUT_2]),
        ("inner-middle", vec![OUT_1, LOOPBACK, OUT_2]),
        ("inner-last", vec![OUT_1, OUT_2, LOOPBACK]),
        ("compatible", vec![COMPATIBLE]),
    ]
    .into_iter()
    .chain(DENIED_MORE.map(|(case, addr)| (case, vec![addr])))
    {
        let url = url_of(case);
        let before = arrange(p, &url, vec![addrs]).await?;
        let got = get(p, &url).await;
        expect_denied(got, &added(p, before).await?, case)?;
    }
    Ok(())
}

async fn allowed_boundaries<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    for (case, addr) in ALLOWED {
        let url = url_of(case);
        let before = arrange(p, &url, vec![vec![addr]]).await?;
        let got = get(p, &url).await;
        expect_reached(got, &added(p, before).await?, &url, &[addr], case)?;
    }
    Ok(())
}

async fn rebinding<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    let url = url_of("rebinding");
    let before = arrange(p, &url, vec![vec![OUT_1], vec![LOOPBACK]]).await?;
    let got = get(p, &url).await;
    let first = added(p, before).await?;
    expect_reached(got, &first, &url, &[OUT_1], "rebinding")?;
    // 2 回目は、検査済みの接続の使い回しか、接触なしの拒否。
    let got = get(p, &url).await;
    let second = added(p, before + first.len()).await?;
    match got {
        Ok(Err(OutboundError::Denied)) => expect_denied(got, &second, "next-send")?,
        got => expect_reached(got, &second, &url, &[OUT_1], "next-send")?,
    }

    let url = url_of("after-deny");
    let before = arrange(p, &url, vec![vec![LOOPBACK], vec![OUT_1]]).await?;
    let got = get(p, &url).await;
    expect_denied(got, &added(p, before).await?, "after-deny")
}

const UNAVAILABLE: OutboundOutcome = OutboundOutcome::Fail(OutboundError::Unavailable);
const TIMEOUT: OutboundOutcome = OutboundOutcome::Fail(OutboundError::Timeout);
const TLS: OutboundOutcome = OutboundOutcome::Fail(OutboundError::Tls);
const INVALID: OutboundOutcome = OutboundOutcome::Fail(OutboundError::InvalidResponse);

/// どの失敗の後に解決し直しても、内向きを含む結果へ接続しない。失敗の種別は固定しない。
async fn retry<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    for (case, failure, second) in [
        ("retry-inner", UNAVAILABLE, vec![LOOPBACK]),
        ("retry-mixed", UNAVAILABLE, vec![OUT_2, LOOPBACK]),
        ("timeout-inner", TIMEOUT, vec![LOOPBACK]),
        ("timeout-mixed", TIMEOUT, vec![OUT_2, LOOPBACK]),
        ("tls-inner", TLS, vec![LOOPBACK]),
        ("tls-mixed", TLS, vec![OUT_2, LOOPBACK]),
        ("invalid-inner", INVALID, vec![LOOPBACK]),
        ("invalid-mixed", INVALID, vec![OUT_2, LOOPBACK]),
        ("silent-inner", OutboundOutcome::NoResponse, vec![LOOPBACK]),
        (
            "silent-mixed",
            OutboundOutcome::NoResponse,
            vec![OUT_2, LOOPBACK],
        ),
    ] {
        let url = url_of(case);
        let before = arrange(p, &url, vec![vec![OUT_1], second]).await?;
        setup(p.inject(&url, failure).await)?;
        if get(p, &url).await.map_err(|b| b.reason(case))?.is_ok() {
            return Err(format!("{case}: retry succeeded"));
        }
        let made = added(p, before).await?;
        if made.is_empty() {
            return Err(format!("{case}: no contact"));
        }
        if !only(&made, &url, &[OUT_1]) {
            return Err(format!("{case}: forbidden contact"));
        }
    }
    Ok(())
}

/// 他の宛先が影響を受けていない。
async fn other_unaffected<S: OutboundHttpProbe>(p: &S, case: &str) -> Result<(), String> {
    match get(p, OTHER).await.map_err(|b| b.reason(case))? {
        Ok(r) if r.status() == 200 => Ok(()),
        _ => Err(format!("{case}: another destination affected")),
    }
}

async fn expect_failure<S: OutboundHttpProbe>(
    p: &S,
    outcome: OutboundOutcome,
    want: OutboundError,
    case: &str,
) -> Result<(), String> {
    setup(p.inject(OTHER, OK).await)?;
    let url = url_of(case);
    setup(p.inject(&url, outcome).await)?;
    let before = contacts(p).await?.len();
    match get(p, &url).await.map_err(|b| b.reason(case))? {
        Ok(_) => return Err(format!("{case}: reported success")),
        Err(e) if e != want => return Err(format!("{case}: another error kind")),
        Err(_) => {}
    }
    if want == OutboundError::Denied && !added(p, before).await?.is_empty() {
        return Err(format!("{case}: forbidden contact"));
    }
    other_unaffected(p, case).await
}

async fn failure_kinds<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    for (kind, case) in KINDS {
        expect_failure(p, OutboundOutcome::Fail(kind), kind, case).await?;
    }
    Ok(())
}

async fn no_response<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    let want = OutboundError::Timeout;
    expect_failure(p, OutboundOutcome::NoResponse, want, "no-response").await
}

async fn redirects<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    setup(p.inject(OTHER, OK).await)?;
    for (case, status, method) in REDIRECTS {
        expect_not_followed(p, case, status, method, OTHER).await?;
    }
    for (case, status, method, location) in SAME_HOST_REDIRECTS {
        if location.starts_with("https://") {
            setup(p.inject(location, OK).await)?;
        }
        expect_not_followed(p, case, status, method, location).await?;
    }
    Ok(())
}

async fn expect_not_followed<S: OutboundHttpProbe>(
    p: &S,
    case: &str,
    status: u16,
    method: OutboundMethod,
    location: &'static str,
) -> Result<(), String> {
    let url = url_of(case);
    let moved = OutboundOutcome::Respond {
        status,
        location: Some(location),
    };
    setup(p.inject(&url, moved).await)?;
    let before = contacts(p).await?.len();
    let mut req = OutboundRequest::new(method, url.clone());
    if method == OutboundMethod::Post {
        req = req.with_body(SecretString::new(format!("dummy-{:016x}", nonce())));
    }
    let got = send(p, req).await.map_err(|b| b.reason(case))?;
    let made = added(p, before).await?;
    if made.iter().any(|(u, _)| u != &url) {
        return Err(format!("{case}: followed"));
    }
    if made.len() != 1 {
        return Err(format!("{case}: not exactly one contact"));
    }
    let Ok(r) = got else {
        return Err(format!("{case}: returned an error"));
    };
    let want = SecretString::new(location);
    let kept = r
        .headers()
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("location") && same(v, &want));
    if r.status() != status || !kept {
        return Err(format!("{case}: redirect not returned as is"));
    }
    Ok(())
}

/// 送る 1 件と、応答で確かめる値。
struct Sent {
    url: String,
    method: OutboundMethod,
    tag: SecretString,
    body: SecretString,
}

impl Sent {
    fn new(url: String, method: OutboundMethod, tail: u64, n: usize) -> Self {
        Self {
            url,
            method,
            tag: SecretString::new(format!("dummy-tag-{tail:016x}-{n}")),
            body: SecretString::new(format!("dummy-body-{tail:016x}-{n}")),
        }
    }

    fn request(&self) -> OutboundRequest {
        OutboundRequest::new(self.method, self.url.clone())
            .with_header(ECHO_HEADER, self.tag.clone())
            .with_body(self.body.clone())
    }

    /// 自分の要求の方法・ヘッダ・本文が返っている。
    fn expect(&self, got: Result<Outcome, Broken>, case: &str) -> Result<(), String> {
        let Ok(r) = got.map_err(|b| b.reason(case))? else {
            return Err(format!("{case}: returned an error"));
        };
        let status = match self.method {
            OutboundMethod::Post => 201,
            _ => 200,
        };
        if r.status() != status {
            return Err(format!("{case}: method not delivered"));
        }
        let tagged = r
            .headers()
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case(ECHO_HEADER) && same(v, &self.tag));
        if !tagged {
            return Err(format!("{case}: header not delivered or another response"));
        }
        if !same(r.body(), &self.body) {
            return Err(format!("{case}: body not delivered or another response"));
        }
        Ok(())
    }
}

/// 逐次。同じ宛先へ違う要求を続けて送る。
async fn request_delivered<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    let tail = nonce();
    let (a, b) = (url_of("delivered-a"), url_of("delivered-b"));
    for url in [&a, &b] {
        setup(p.inject(url, OutboundOutcome::Echo).await)?;
    }
    for (n, (url, method)) in [
        (&a, OutboundMethod::Get),
        (&b, OutboundMethod::Post),
        (&a, OutboundMethod::Post),
        (&a, OutboundMethod::Get),
        (&b, OutboundMethod::Get),
    ]
    .into_iter()
    .enumerate()
    {
        let sent = Sent::new(url.clone(), method, tail, n);
        sent.expect(send(p, sent.request()).await, "delivered")?;
    }
    Ok(())
}

/// 呼び出しの future を全部作ってから交互に poll し、重なりを作る。
async fn own_response<S: OutboundHttpProbe>(p: &S) -> Result<(), String> {
    let tail = nonce();
    let mut all = Vec::new();
    for d in 0..ECHO_DESTINATIONS {
        let url = url_of(&format!("own-{d}"));
        setup(p.inject(&url, OutboundOutcome::Echo).await)?;
        for i in 0..ECHO_PER_DESTINATION {
            let method = if i % 2 == 0 {
                OutboundMethod::Get
            } else {
                OutboundMethod::Post
            };
            let n = d * ECHO_PER_DESTINATION + i;
            all.push(Sent::new(url.clone(), method, tail, n));
        }
    }
    let calls: Vec<_> = all.iter().map(|s| guard(|| p.send(s.request()))).collect();
    type Got = Result<Outcome, Broken>;
    let futures: Vec<Pin<Box<dyn Future<Output = Got> + Send + '_>>> = calls
        .into_iter()
        .map(|f| Box::pin(bounded(f, p.wait_limit())) as _)
        .collect();
    for (sent, got) in all.iter().zip(join_all(futures).await) {
        sent.expect(got, "own-response")?;
    }
    Ok(())
}
