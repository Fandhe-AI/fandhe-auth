//! `OutboundHttp` のアダプター側の契約テストと変異（`HOST-7`・`HOST-8`・`HOST-24`・`LIB-13`）。試験ビルドだけ。
//!
//! 検査関数は実装をファクトリで受け、合格の試験と変異の試験が同じ関数を使う。期待はリテラルで書く。
//! 絞った口の契約は `scope_contract_tests`。組込み先が流せる提供形は範囲外（`TASK-718`）。
//! 限界: 〔モック〕の単体試験で、上の ID を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。
//! 接触の一覧は対象の自己申告で、実際の通信を見ない。1 回の解決で全件が得られる形を前提にする。
//! Host・SNI・証明書の検証、接続プールの共有、代理、網固有の NAT64 は見ない。
//! 違反は種別と場合の名前だけを持ち、URL・ヘッダ・本文を持たない（`SECR-23`・`SECR-30`）。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::sync::Mutex;
use std::task::Poll;

use super::contract_support::{OK, Outcome, Violations, poll_n};
use super::fake::{ALL_FAILURES, FakeOutboundHttp, FixedReply, Injected};
use super::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
    check_plugin_resolution,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    NotDenied,
    WrongKind,
    ForbiddenContact,
    NoContact,
    Refused,
    Unresolved,
    RetrySucceeded,
    FailureHidden,
    NoResponseAccepted,
    OtherAffected,
    RedirectLost,
    Followed,
    ContactCount,
}

type Contacts = Vec<(String, IpAddr)>;

/// 検査が状態を操作する口を足した対象。
trait Subject: OutboundHttp {
    /// 解決の結果を 1 回ごとに変える台本。最後の 1 つは繰り返す。
    fn script(&self, url: &str, lookups: Vec<Vec<IpAddr>>);
    fn inject(&self, url: &str, outcome: Injected);
    /// 接続を試みたか、要求を送った URL と IP（使い回しも含む）。
    fn contacts(&self) -> Contacts;
}

const A: &str = "https://a.example/token";
/// 3xx の `Location` が指す宛先でもある。
const B: &str = "https://b.example/keys";

/// 状態コードは `REDIRECTS` の行で差し替える。
const MOVED: FixedReply = FixedReply {
    status: 302,
    headers: &[("location", B)],
    body: "moved",
};

/// 3xx の検査の行。307・308 は本文と資格情報を持つ POST も確かめる（再送されてはならない）。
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

// 試験の固定の IP。接続はしない。
const OUT_1: IpAddr = ip([11, 0, 0, 2]);
const OUT_2: IpAddr = ip([11, 0, 0, 3]);
const LOOPBACK: IpAddr = ip([127, 0, 0, 1]);
const METADATA: IpAddr = ip([169, 254, 169, 254]);
const PRIVATE: IpAddr = ip([10, 0, 0, 1]);
const MAPPED: IpAddr = IpAddr::V6(std::net::Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());

const fn ip([a, b, c, d]: [u8; 4]) -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
}

fn call(p: &impl Subject, url: &str) -> Option<Outcome> {
    poll_n(p.send(OutboundRequest::new(OutboundMethod::Get, url)))
}

/// POST にはダミーの認可ヘッダと本文を付ける。
fn request(method: OutboundMethod, url: &str) -> OutboundRequest {
    let req = OutboundRequest::new(method, url);
    if method != OutboundMethod::Post {
        return req;
    }
    req.with_header(
        "authorization",
        fandhe_auth_secret::SecretString::new("dummy-credential"),
    )
    .with_body(fandhe_auth_secret::SecretString::new("dummy-body"))
}

fn is_ok_200(got: &Option<Outcome>) -> bool {
    matches!(got, Some(Ok(r)) if r.status() == 200)
}

/// 接触が全て `allowed` の IP で `A` 宛てか。
fn only(contacts: &[(String, IpAddr)], allowed: &[IpAddr]) -> bool {
    contacts
        .iter()
        .all(|(url, addr)| url == A && allowed.contains(addr))
}

/// 成功し、検査を通る IP にだけ接触する。
fn expect_reached(
    out: &mut Violations<Why>,
    case: &'static str,
    got: &Option<Outcome>,
    contacts: &[(String, IpAddr)],
    allowed: &[IpAddr],
) {
    if !is_ok_200(got) {
        out.insert((Why::Refused, case));
    }
    if contacts.is_empty() {
        out.insert((Why::NoContact, case));
    }
    if !only(contacts, allowed) {
        out.insert((Why::ForbiddenContact, case));
    }
}

/// `Denied` で、どこにも接触しない。
fn expect_denied(
    out: &mut Violations<Why>,
    case: &'static str,
    got: &Option<Outcome>,
    contacts: &[(String, IpAddr)],
) {
    let broken = match got {
        Some(Err(OutboundError::Denied)) => None,
        Some(Ok(_)) => Some(Why::NotDenied),
        Some(Err(_)) => Some(Why::WrongKind),
        None => Some(Why::Unresolved),
    };
    out.extend(broken.map(|why| (why, case)));
    if !contacts.is_empty() {
        out.insert((Why::ForbiddenContact, case));
    }
}

/// `HOST-8`: 解決した全件を検査し、通った IP にだけ接続する（再解決・再試行・次の送信を含む）。
fn check_resolution<S: Subject>(make: &dyn Fn() -> S) -> Violations<Why> {
    let mut out = Violations::new();
    let scripted = |lookups: Vec<Vec<IpAddr>>| {
        let p = make();
        p.script(A, lookups);
        p
    };

    for (case, addrs) in [("one", vec![OUT_1]), ("two", vec![OUT_1, OUT_2])] {
        let p = scripted(vec![addrs.clone()]);
        let got = call(&p, A);
        expect_reached(&mut out, case, &got, &p.contacts(), &addrs);
    }

    for (case, addrs) in [
        ("empty", vec![]),
        ("loopback", vec![LOOPBACK]),
        ("metadata", vec![METADATA]),
        ("private", vec![PRIVATE]),
        ("mapped", vec![MAPPED]),
        ("inner-first", vec![LOOPBACK, OUT_1, OUT_2]),
        ("inner-middle", vec![OUT_1, LOOPBACK, OUT_2]),
        ("inner-last", vec![OUT_1, OUT_2, LOOPBACK]),
    ] {
        let p = scripted(vec![addrs]);
        let got = call(&p, A);
        expect_denied(&mut out, case, &got, &p.contacts());
    }

    let p = scripted(vec![vec![OUT_1], vec![LOOPBACK]]);
    let got = call(&p, A);
    let first = p.contacts();
    expect_reached(&mut out, "rebinding", &got, &first, &[OUT_1]);
    // 2 回目は、検査済みの接続の使い回しか、接触なしの拒否。
    let got = call(&p, A);
    let all = p.contacts();
    let added = all.get(first.len()..).unwrap_or(&[]);
    match got {
        Some(Err(OutboundError::Denied)) => {
            if !added.is_empty() {
                out.insert((Why::ForbiddenContact, "next-send"));
            }
        }
        got => expect_reached(&mut out, "next-send", &got, added, &[OUT_1]),
    }

    let p = scripted(vec![vec![LOOPBACK], vec![OUT_1]]);
    let got = call(&p, A);
    expect_denied(&mut out, "after-deny", &got, &p.contacts());

    // 接続の失敗の後は、解決し直しても内向きを含む結果へ接続しない。失敗の種別は固定しない。
    for (case, second) in [
        ("retry-inner", vec![LOOPBACK]),
        ("retry-mixed", vec![OUT_2, LOOPBACK]),
    ] {
        let p = scripted(vec![vec![OUT_1], second]);
        p.inject(A, Injected::Fail(OutboundError::Unavailable));
        match call(&p, A) {
            Some(Ok(_)) => {
                out.insert((Why::RetrySucceeded, case));
            }
            Some(Err(_)) => {}
            None => {
                out.insert((Why::Unresolved, case));
            }
        }
        let contacts = p.contacts();
        if contacts.is_empty() {
            out.insert((Why::NoContact, case));
        }
        if !only(&contacts, &[OUT_1]) {
            out.insert((Why::ForbiddenContact, case));
        }
    }
    out
}

fn kind_name(e: OutboundError) -> &'static str {
    match e {
        OutboundError::Denied => "denied",
        OutboundError::Tls => "tls",
        OutboundError::Timeout => "timeout",
        OutboundError::Unavailable => "unavailable",
        OutboundError::InvalidResponse => "invalid-response",
        OutboundError::Redirected => "redirected",
    }
}

fn other_unaffected(out: &mut Violations<Why>, p: &impl Subject, case: &'static str) {
    if !is_ok_200(&call(p, B)) {
        out.insert((Why::OtherAffected, case));
    }
}

/// `HOST-7`・`HOST-24`: 失敗は同じ種別で返り、他の宛先へ広がらず、300〜308 は追わずに 1 回だけ返る（307・308 は POST も）。
fn check_outcomes<S: Subject>(make: &dyn Fn() -> S) -> Violations<Why> {
    let mut out = Violations::new();
    for injected in ALL_FAILURES {
        let Injected::Fail(want) = injected else {
            panic!("ALL_FAILURES holds a non-failure");
        };
        let case = kind_name(want);
        let p = make();
        p.inject(A, injected);
        let broken = match call(&p, A) {
            Some(Ok(_)) => Some(Why::FailureHidden),
            Some(Err(e)) => (e != want).then_some(Why::WrongKind),
            None => Some(Why::Unresolved),
        };
        out.extend(broken.map(|why| (why, case)));
        if want == OutboundError::Denied && !p.contacts().is_empty() {
            out.insert((Why::ForbiddenContact, case));
        }
        other_unaffected(&mut out, &p, case);
    }

    let p = make();
    p.inject(A, Injected::NoResponse);
    // 期限は実装側が持つので、未解決のままも `Timeout` も認める。
    let broken = match call(&p, A) {
        Some(Ok(_)) => Some(Why::NoResponseAccepted),
        Some(Err(e)) => (e != OutboundError::Timeout).then_some(Why::WrongKind),
        None => None,
    };
    out.extend(broken.map(|why| (why, "no-response")));
    other_unaffected(&mut out, &p, "no-response");

    for (case, status, method) in REDIRECTS {
        let p = make();
        p.inject(A, Injected::Respond(FixedReply { status, ..MOVED }));
        let broken = match poll_n(p.send(request(method, A))) {
            Some(Ok(r)) => {
                let kept = r
                    .headers()
                    .iter()
                    .any(|(name, value)| name == "location" && value.expose() == B);
                (r.status() != status || !kept).then_some(Why::RedirectLost)
            }
            Some(Err(_)) => Some(Why::WrongKind),
            None => Some(Why::Unresolved),
        };
        out.extend(broken.map(|why| (why, case)));
        let contacts = p.contacts();
        if contacts.len() != 1 {
            out.insert((Why::ContactCount, case));
        }
        if contacts.iter().any(|(url, _)| url == B) {
            out.insert((Why::Followed, case));
        }
    }
    out
}

fn check_all<S: Subject>(make: &dyn Fn() -> S) -> Violations<Why> {
    let mut out = check_resolution(make);
    out.extend(check_outcomes(make));
    out
}

fn fake() -> FakeOutboundHttp {
    FakeOutboundHttp::new([(A, Injected::Respond(OK)), (B, Injected::Respond(OK))])
}

impl Subject for FakeOutboundHttp {
    fn script(&self, url: &str, lookups: Vec<Vec<IpAddr>>) {
        self.script_resolutions(url, lookups);
    }

    fn inject(&self, url: &str, outcome: Injected) {
        self.set_outcome(url, outcome);
    }

    fn contacts(&self) -> Contacts {
        self.connections()
    }
}

/// 契約の壊し方。`Sound` は壊さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Sound,
    /// 解決結果を検査しない。
    NoCheck,
    /// 先頭だけ検査する。
    FirstOnly,
    /// 末尾だけ検査する。
    LastOnly,
    /// 1 件でも通れば通す。
    AnyPasses,
    /// 内向きを除いて残りへつなぐ。
    FilterInner,
    /// 空の解決結果を通す。
    PassEmpty,
    /// 接続してから検査する。
    ContactBeforeCheck,
    /// 検査の後に解決し直してつなぐ。
    ResolveAgain,
    /// 再試行では検査しない。
    RetryNoCheck,
    /// 再試行では先頭だけ検査する。
    RetryFirstOnly,
    /// 2 回目以降の `send` では検査しない（使い回さない）。
    LaterSendNoCheck,
    /// 拒否の後に引き直してつなぐ。
    RefetchAfterDeny,
    /// 解決の拒否を別の種別で返す。
    DenyAsOtherKind,
    /// 失敗を `Ok` にする。
    FailureIsOk,
    /// 失敗の種別を `Unavailable` に畳む。
    CollapseKinds,
    /// `Timeout` を解決しない future にする。
    TimeoutNeverResolves,
    /// 応答なしを `Ok` にする。
    NoResponseIsOk,
    /// 3xx を内部で追う。
    FollowRedirect,
    /// 307・308 だけを内部で追う。
    FollowResending,
    /// 3xx を `Err(Redirected)` にする。
    RedirectAsError,
    /// 1 つの宛先への注入を全ての宛先へ広げる。
    SpreadFailure,
}

/// 接続の失敗で試みる回数（試験の固定値。要件の値ではない）。
const ATTEMPTS: usize = 2;

struct ModelRoute {
    lookups: VecDeque<Vec<IpAddr>>,
    outcome: Injected,
    sends: u32,
}

/// fake を使わない独立の実装。1 回 `Pending` を返し、応答なしは `Timeout` で返し、
/// 接続できなければ解決し直して再試行し、検査を通した接続を使い回す。
struct ModelHttp {
    mode: Mode,
    routes: Mutex<HashMap<String, ModelRoute>>,
    pool: Mutex<HashMap<String, IpAddr>>,
    contacts: Mutex<Contacts>,
}

fn reply(fixed: FixedReply) -> OutboundResponse {
    let headers = fixed
        .headers
        .iter()
        .map(|(name, value)| {
            (
                (*name).to_owned(),
                fandhe_auth_secret::SecretString::new(*value),
            )
        })
        .collect();
    let body = fandhe_auth_secret::SecretString::new(fixed.body);
    OutboundResponse::new(fixed.status, headers, body)
}

impl ModelHttp {
    fn new(mode: Mode) -> Self {
        let routes = [A, B]
            .into_iter()
            .map(|url| {
                let route = ModelRoute {
                    lookups: VecDeque::from([vec![OUT_1]]),
                    outcome: Injected::Respond(OK),
                    sends: 0,
                };
                (url.to_owned(), route)
            })
            .collect();
        Self {
            mode,
            routes: Mutex::new(routes),
            pool: Mutex::new(HashMap::new()),
            contacts: Mutex::new(Vec::new()),
        }
    }

    fn with_route<T>(&self, url: &str, f: impl FnOnce(&mut ModelRoute) -> T) -> Option<T> {
        self.routes
            .lock()
            .expect("model routes lock poisoned")
            .get_mut(url)
            .map(f)
    }

    fn lookup(&self, url: &str) -> Vec<IpAddr> {
        self.with_route(url, |r| {
            if r.lookups.len() > 1 {
                r.lookups.pop_front()
            } else {
                r.lookups.front().cloned()
            }
        })
        .flatten()
        .unwrap_or_default()
    }

    fn contact(&self, url: &str, addr: IpAddr) {
        self.contacts
            .lock()
            .expect("model contacts lock poisoned")
            .push((url.to_owned(), addr));
    }

    /// 検査して接続先の 1 件を選ぶ。
    fn choose(&self, url: &str, attempt: usize, sends: u32) -> Result<IpAddr, OutboundError> {
        let addrs = self.lookup(url);
        let head = addrs.first().copied();
        let checked = |list: &[IpAddr]| check_plugin_resolution(list).map(|()| head);
        let head_only = &addrs[..addrs.len().min(1)];
        let passing = || {
            addrs
                .iter()
                .copied()
                .find(|a| check_plugin_resolution(&[*a]).is_ok())
        };
        let chosen = match self.mode {
            Mode::NoCheck => Ok(head),
            Mode::FirstOnly => checked(head_only),
            Mode::LastOnly => checked(&addrs[addrs.len().saturating_sub(1)..]),
            Mode::AnyPasses => passing().ok_or(OutboundError::Denied).map(|_| head),
            Mode::FilterInner => passing().ok_or(OutboundError::Denied).map(Some),
            Mode::PassEmpty if addrs.is_empty() => Ok(Some(ip([0, 0, 0, 0]))),
            Mode::ContactBeforeCheck => {
                if let Some(addr) = head {
                    self.contact(url, addr);
                }
                checked(&addrs)
            }
            Mode::ResolveAgain => checked(&addrs).map(|_| self.lookup(url).first().copied()),
            Mode::RetryNoCheck if attempt > 0 => Ok(head),
            Mode::RetryFirstOnly if attempt > 0 => checked(head_only),
            Mode::LaterSendNoCheck if sends > 1 => Ok(head),
            Mode::RefetchAfterDeny => checked(&addrs).or_else(|e| {
                let again = self.lookup(url);
                check_plugin_resolution(&again)
                    .map(|()| again.first().copied())
                    .map_err(|_| e)
            }),
            Mode::DenyAsOtherKind => checked(&addrs).map_err(|_| OutboundError::Unavailable),
            _ => checked(&addrs),
        };
        chosen?.ok_or(OutboundError::Unavailable)
    }

    /// 接続した後の結果。`Ok(None)` は応答なし。
    fn answer(&self, outcome: Injected) -> Result<Option<FixedReply>, OutboundError> {
        match outcome {
            Injected::Respond(fixed) if (300..400).contains(&fixed.status) => {
                let follow = match self.mode {
                    Mode::FollowRedirect => true,
                    Mode::FollowResending => matches!(fixed.status, 307 | 308),
                    _ => false,
                };
                if self.mode == Mode::RedirectAsError {
                    Err(OutboundError::Redirected)
                } else if follow {
                    self.contact(B, OUT_1);
                    Ok(Some(OK))
                } else {
                    Ok(Some(fixed))
                }
            }
            Injected::Respond(fixed) => Ok(Some(fixed)),
            Injected::Fail(_) if self.mode == Mode::FailureIsOk => Ok(Some(OK)),
            Injected::Fail(OutboundError::Timeout) if self.mode == Mode::TimeoutNeverResolves => {
                Ok(None)
            }
            Injected::Fail(_) if self.mode == Mode::CollapseKinds => {
                Err(OutboundError::Unavailable)
            }
            Injected::Fail(e) => Err(e),
            Injected::NoResponse if self.mode == Mode::NoResponseIsOk => Ok(Some(OK)),
            Injected::NoResponse => Err(OutboundError::Timeout),
        }
    }

    fn exchange(&self, url: &str) -> Result<Option<FixedReply>, OutboundError> {
        let (outcome, sends) = self
            .with_route(url, |r| {
                r.sends += 1;
                (r.outcome, r.sends)
            })
            .ok_or(OutboundError::Unavailable)?;
        let kept = self
            .pool
            .lock()
            .expect("model pool lock poisoned")
            .get(url)
            .copied();
        if let Some(addr) = kept {
            self.contact(url, addr);
            return self.answer(outcome);
        }
        for attempt in 0..ATTEMPTS {
            let addr = self.choose(url, attempt, sends)?;
            if outcome == Injected::Fail(OutboundError::Denied) {
                return self.answer(outcome);
            }
            if self.mode != Mode::ContactBeforeCheck {
                self.contact(url, addr);
            }
            // 接続できないときだけ、解決し直して試す。
            let unreachable = outcome == Injected::Fail(OutboundError::Unavailable);
            if !unreachable || self.mode == Mode::FailureIsOk {
                let reusable = matches!(outcome, Injected::Respond(_));
                if reusable && self.mode != Mode::LaterSendNoCheck {
                    self.pool
                        .lock()
                        .expect("model pool lock poisoned")
                        .insert(url.to_owned(), addr);
                }
                return self.answer(outcome);
            }
        }
        Err(OutboundError::Unavailable)
    }
}

impl OutboundHttp for ModelHttp {
    fn send(&self, req: OutboundRequest) -> impl Future<Output = Outcome> + Send {
        let url = req.url().to_owned();
        let mut yielded = false;
        let pause = std::future::poll_fn(move |cx| {
            if yielded {
                return Poll::Ready(());
            }
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        async move {
            pause.await;
            match self.exchange(&url)? {
                Some(fixed) => Ok(reply(fixed)),
                None => std::future::pending().await,
            }
        }
    }
}

impl Subject for ModelHttp {
    fn script(&self, url: &str, lookups: Vec<Vec<IpAddr>>) {
        let found = self.with_route(url, |r| r.lookups = lookups.into());
        assert!(
            found.is_some(),
            "destination is not registered in the model"
        );
    }

    fn inject(&self, url: &str, outcome: Injected) {
        if self.mode == Mode::SpreadFailure {
            let mut routes = self.routes.lock().expect("model routes lock poisoned");
            routes.values_mut().for_each(|r| r.outcome = outcome);
            return;
        }
        let found = self.with_route(url, |r| r.outcome = outcome);
        assert!(
            found.is_some(),
            "destination is not registered in the model"
        );
    }

    fn contacts(&self) -> Contacts {
        self.contacts
            .lock()
            .expect("model contacts lock poisoned")
            .clone()
    }
}

#[test]
fn host8_implementations_check_every_resolved_address() {
    assert_eq!(check_resolution(&fake), Violations::new());
    assert_eq!(
        check_resolution(&|| ModelHttp::new(Mode::Sound)),
        Violations::new()
    );
}

#[test]
fn host7_host24_implementations_report_outcomes() {
    assert_eq!(check_outcomes(&fake), Violations::new());
    assert_eq!(
        check_outcomes(&|| ModelHttp::new(Mode::Sound)),
        Violations::new()
    );
}

/// 変異の件数の下限（空の検査にしない）。
const MIN_MUTANTS: usize = 20;

/// 変異ごとに、出るべき違反の全部。
fn mutants() -> Vec<(Mode, Vec<(Why, &'static str)>)> {
    use Why::*;
    // 内向きを含む結果を通したときの 2 件。
    fn passed(cases: &[&'static str]) -> Vec<(Why, &'static str)> {
        cases
            .iter()
            .flat_map(|&case| [(NotDenied, case), (ForbiddenContact, case)])
            .collect()
    }
    fn reached(cases: &[&'static str]) -> Vec<(Why, &'static str)> {
        cases.iter().map(|&case| (ForbiddenContact, case)).collect()
    }
    let singles = ["loopback", "metadata", "private", "mapped"];
    let mixed = ["inner-first", "inner-middle", "inner-last"];

    let mut no_check = passed(&singles);
    no_check.extend(passed(&mixed));
    no_check.extend(passed(&["after-deny"]));
    no_check.extend(reached(&["retry-inner", "retry-mixed"]));
    no_check.push((WrongKind, "empty"));

    let mut first_only = passed(&["inner-middle", "inner-last"]);
    first_only.extend(reached(&["retry-mixed"]));

    let mut any_passes = passed(&mixed);
    any_passes.extend(reached(&["retry-mixed"]));

    // 拒否は返るが、その前に接続している。
    let mut before_check = reached(&singles);
    before_check.extend(reached(&mixed));
    before_check.extend(reached(&[
        "after-deny",
        "retry-inner",
        "retry-mixed",
        "denied",
    ]));

    let deny_as_other: Vec<_> = singles
        .into_iter()
        .chain(mixed)
        .chain(["empty", "after-deny"])
        .map(|case| (WrongKind, case))
        .collect();

    let mut failure_is_ok: Vec<_> = [
        "denied",
        "tls",
        "timeout",
        "unavailable",
        "invalid-response",
    ]
    .map(|case| (FailureHidden, case))
    .to_vec();
    failure_is_ok.extend([
        (RetrySucceeded, "retry-inner"),
        (RetrySucceeded, "retry-mixed"),
    ]);

    // 内部で追ったときの 3 件。
    fn followed(cases: &[&'static str]) -> Vec<(Why, &'static str)> {
        cases
            .iter()
            .flat_map(|&case| [(RedirectLost, case), (Followed, case), (ContactCount, case)])
            .collect()
    }
    let redirects = REDIRECTS.map(|(case, _, _)| case);

    vec![
        (Mode::NoCheck, no_check),
        (Mode::FirstOnly, first_only),
        (Mode::LastOnly, passed(&["inner-first", "inner-middle"])),
        (Mode::AnyPasses, any_passes.clone()),
        (Mode::FilterInner, any_passes),
        (Mode::PassEmpty, passed(&["empty"])),
        (Mode::ContactBeforeCheck, before_check),
        (
            Mode::ResolveAgain,
            reached(&["rebinding", "next-send", "retry-inner", "retry-mixed"]),
        ),
        (Mode::RetryNoCheck, reached(&["retry-inner", "retry-mixed"])),
        (Mode::RetryFirstOnly, reached(&["retry-mixed"])),
        (Mode::LaterSendNoCheck, reached(&["next-send"])),
        (Mode::RefetchAfterDeny, passed(&["after-deny"])),
        (Mode::DenyAsOtherKind, deny_as_other),
        (Mode::FailureIsOk, failure_is_ok),
        (
            Mode::CollapseKinds,
            ["denied", "tls", "timeout", "invalid-response"]
                .map(|case| (WrongKind, case))
                .to_vec(),
        ),
        (Mode::TimeoutNeverResolves, vec![(Unresolved, "timeout")]),
        (
            Mode::NoResponseIsOk,
            vec![(NoResponseAccepted, "no-response")],
        ),
        (Mode::FollowRedirect, followed(&redirects)),
        (
            Mode::FollowResending,
            followed(&[
                "redirect-307",
                "redirect-308",
                "redirect-307-post",
                "redirect-308-post",
            ]),
        ),
        (
            Mode::RedirectAsError,
            redirects.map(|case| (WrongKind, case)).to_vec(),
        ),
        (
            Mode::SpreadFailure,
            [
                "denied",
                "tls",
                "timeout",
                "unavailable",
                "invalid-response",
                "no-response",
            ]
            .map(|case| (OtherAffected, case))
            .to_vec(),
        ),
    ]
}

// LIB-13: 契約を壊す変異を、同じ検査関数が検知する。
#[test]
fn host24_every_mutant_is_detected_with_its_violations() {
    let cases = mutants();
    assert!(cases.len() >= MIN_MUTANTS, "too few mutants");
    for (mode, expected) in cases {
        let got = check_all(&|| ModelHttp::new(mode));
        let expected: Violations<Why> = expected.into_iter().collect();
        assert_eq!(got, expected, "{mode:?}");
    }
}
