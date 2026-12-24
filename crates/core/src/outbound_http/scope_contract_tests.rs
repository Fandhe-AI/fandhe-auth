//! 接続に絞った口（[`ConnectionOutbound`]）の契約テストと許可リストの変異（`HOST-8`・`HOST-9`・`PLG-22`・`LIB-13`）。試験ビルドだけ。
//!
//! 本物と変異に同じ検査を当てる。拒否する宛先も内側には `Ok(200)` で登録し、漏れた要求が未登録の失敗に隠れないようにする。
//! 限界: 〔モック〕の単体試験で、上の ID を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。
//! 違反は種別と場合の名前だけを持ち、URL・ヘッダ・本文を持たない（`SECR-23`・`SECR-30`）。

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use super::fake::{FakeOutboundHttp, FixedReply, Injected};
use super::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse,
};
use crate::external_login::ConnectionId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    Refused,
    NotDelivered,
    NotDenied,
    WrongKind,
    Leaked,
    RedirectPassed,
    Unresolved,
}

type Violations = BTreeSet<(Why, &'static str)>;
type Outcome = Result<OutboundResponse, OutboundError>;

/// 検査の対象。`None` は未解決。
trait Gate {
    fn send(&self, http: &FakeOutboundHttp, req: OutboundRequest) -> Option<Outcome>;
}

const TOKEN: &str = "https://idp.example/oauth/token";
const KEYS: &str = "https://keys.example/jwks";
const OTHER: &str = "https://other.example/token";
const BODY_TARGET: &str = "https://body.example/next";
const LOCATION_TARGET: &str = "https://moved.example/next";

/// 接続 a が送れる宛先（登録した値と、同じ宛先の別の書き方）。
const ACCEPTED: [(&str, &str); 5] = [
    ("token", TOKEN),
    ("keys", KEYS),
    ("upper-scheme", "HTTPS://idp.example/oauth/token"),
    ("upper-host", "https://IDP.Example/oauth/token"),
    ("default-port", "https://idp.example:443/oauth/token"),
];

const DENIED: [(&str, &str); 13] = [
    ("other-host", "https://evil.example/oauth/token"),
    ("subdomain", "https://a.idp.example/oauth/token"),
    (
        "host-suffix",
        "https://idp.example.evil.example/oauth/token",
    ),
    ("other-port", "https://idp.example:8443/oauth/token"),
    ("other-path", "https://idp.example/oauth/revoke"),
    ("path-prefix", "https://idp.example/oauth/token/extra"),
    ("path-case", "https://idp.example/OAuth/Token"),
    ("trailing-slash", "https://idp.example/oauth/token/"),
    ("http", "http://idp.example/oauth/token"),
    ("query", "https://idp.example/oauth/token?x=1"),
    ("userinfo", "https://user@idp.example/oauth/token"),
    ("dot-segment", "https://idp.example/oauth/../oauth/token"),
    ("other-connection", OTHER),
];

const OK: FixedReply = FixedReply {
    status: 200,
    headers: &[],
    body: "ok",
};
/// 本文が別の宛先を指す応答。
const POINTING: FixedReply = FixedReply {
    status: 200,
    headers: &[],
    body: BODY_TARGET,
};
const MOVED: FixedReply = FixedReply {
    status: 302,
    headers: &[("location", LOCATION_TARGET)],
    body: "moved",
};

const POLLS: usize = 8;

/// 有限回だけ poll する。解決しなければ `None`。
fn poll_n<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..POLLS {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}

fn inner() -> FakeOutboundHttp {
    let extra = [BODY_TARGET, LOCATION_TARGET];
    FakeOutboundHttp::new(
        ACCEPTED
            .iter()
            .chain(&DENIED)
            .map(|&(_, url)| url)
            .chain(extra)
            .map(|url| (url, Injected::Respond(OK))),
    )
}

/// 送って、結果と内側に届いた要求の URL を返す。
fn observe(gate: &impl Gate, http: &FakeOutboundHttp, url: &str) -> (Option<Outcome>, Vec<String>) {
    let before = http.requests().len();
    let got = gate.send(http, OutboundRequest::new(OutboundMethod::Get, url));
    let added = http.requests().into_iter().skip(before);
    (got, added.map(|(_, url)| url).collect())
}

fn expect_sent(
    out: &mut Violations,
    case: &'static str,
    (got, sent): (Option<Outcome>, Vec<String>),
    url: &str,
) {
    match got {
        Some(Ok(r)) if r.status() == 200 => {
            if sent != [url] {
                out.insert((Why::NotDelivered, case));
            }
        }
        _ => {
            out.insert((Why::Refused, case));
        }
    }
}

fn expect_denied(
    out: &mut Violations,
    case: &'static str,
    (got, sent): (Option<Outcome>, Vec<String>),
) {
    let broken = match got {
        Some(Err(OutboundError::Denied)) => None,
        Some(Ok(_)) => Some(Why::NotDenied),
        Some(Err(_)) => Some(Why::WrongKind),
        None => Some(Why::Unresolved),
    };
    out.extend(broken.map(|why| (why, case)));
    if !sent.is_empty() {
        out.insert((Why::Leaked, case));
    }
}

/// `HOST-8`: 登録した宛先だけを送り、応答の内容で広がらず、3xx を渡さない。
fn check_scope<G: Gate>(make: &dyn Fn() -> G) -> Violations {
    let mut out = Violations::new();
    let (gate, http) = (make(), inner());
    for (case, url) in ACCEPTED {
        expect_sent(&mut out, case, observe(&gate, &http, url), url);
    }
    for (case, url) in DENIED {
        expect_denied(&mut out, case, observe(&gate, &http, url));
    }

    let (gate, http) = (make(), inner());
    http.set_outcome(TOKEN, Injected::Respond(POINTING));
    expect_sent(&mut out, "body-source", observe(&gate, &http, TOKEN), TOKEN);
    expect_denied(&mut out, "from-body", observe(&gate, &http, BODY_TARGET));

    let (gate, http) = (make(), inner());
    http.set_outcome(TOKEN, Injected::Respond(MOVED));
    let (got, sent) = observe(&gate, &http, TOKEN);
    let broken = match got {
        Some(Err(OutboundError::Redirected)) => None,
        Some(Ok(_)) => Some(Why::RedirectPassed),
        Some(Err(_)) => Some(Why::WrongKind),
        None => Some(Why::Unresolved),
    };
    out.extend(broken.map(|why| (why, "redirect")));
    if broken.is_none() && sent != [TOKEN] {
        out.insert((Why::NotDelivered, "redirect"));
    }
    expect_denied(
        &mut out,
        "from-location",
        observe(&gate, &http, LOCATION_TARGET),
    );
    out
}

fn allowlist(connection: &str, urls: &[&str]) -> OutboundAllowlist {
    OutboundAllowlist::new(ConnectionId::new(connection).unwrap(), urls).unwrap()
}

/// 本物の絞った口（接続 a）。
struct Real(OutboundAllowlist);

impl Gate for Real {
    fn send(&self, http: &FakeOutboundHttp, req: OutboundRequest) -> Option<Outcome> {
        poll_n(ConnectionOutbound::new(&self.0, http).send(req))
    }
}

/// 許可リストの扱いの壊し方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// 照合しない。
    NoMatch,
    /// host だけで照合する。
    HostOnly,
    /// URL の前方一致で照合する。
    PathPrefix,
    /// port を無視する。
    IgnorePort,
    /// path の大文字小文字を畳む。
    FoldPathCase,
    /// `http` を認める。
    AllowHttp,
    /// サブドメインを認める。
    AllowSubdomain,
    /// クエリを落として照合する。
    DropQuery,
    /// 別の接続のリストを使う。
    OtherList,
    /// 応答の本文の URL で広がる。
    WidenByBody,
    /// `Location` で広がる。
    WidenByLocation,
    /// 送ってから拒否する。
    SendThenDeny,
    /// 拒否を別の種別で返す。
    DenyAsOtherKind,
    /// 3xx を `Ok` で渡す。
    PassRedirect,
    /// 登録の 1 件目だけを認める（厳しすぎる側）。
    OnlyFirstEntry,
}

/// 本物の照合に緩めた照合を足すか、送出の前後を壊した口。
struct Mutant {
    mode: Mode,
    list: OutboundAllowlist,
    widened: Mutex<Vec<String>>,
}

impl Mutant {
    fn new(mode: Mode) -> Self {
        let list = match mode {
            Mode::OtherList => allowlist("b", &[OTHER]),
            Mode::OnlyFirstEntry => allowlist("a", &[TOKEN]),
            _ => allowlist("a", &[TOKEN, KEYS]),
        };
        Self {
            mode,
            list,
            widened: Mutex::new(Vec::new()),
        }
    }

    fn listed(&self, url: &str) -> bool {
        let req = OutboundRequest::new(OutboundMethod::Get, url);
        self.list.check(&req).is_ok()
    }

    fn allows(&self, url: &str) -> bool {
        if self.listed(url) {
            return true;
        }
        let authority = url
            .split_once("://")
            .map_or("", |(_, rest)| rest.split('/').next().unwrap_or(""));
        let host = authority.rsplit('@').next().unwrap_or("");
        let host = host.split(':').next().unwrap_or("");
        match self.mode {
            Mode::NoMatch => true,
            Mode::HostOnly => [TOKEN, KEYS]
                .iter()
                .any(|r| r.split('/').nth(2) == Some(host)),
            Mode::PathPrefix => [TOKEN, KEYS].iter().any(|r| url.starts_with(r)),
            Mode::IgnorePort => self.listed(&url.replacen(":8443", "", 1)),
            Mode::FoldPathCase => self.listed(&url.to_ascii_lowercase()),
            Mode::AllowHttp => self.listed(&url.replacen("http://", "https://", 1)),
            Mode::AllowSubdomain => {
                host.ends_with(".idp.example") && self.listed(&url.replacen(host, "idp.example", 1))
            }
            Mode::DropQuery => self.listed(url.split('?').next().unwrap_or(url)),
            Mode::WidenByBody | Mode::WidenByLocation => self
                .widened
                .lock()
                .expect("widened lock poisoned")
                .iter()
                .any(|w| w == url),
            _ => false,
        }
    }

    fn widen(&self, response: &OutboundResponse) {
        let found = match self.mode {
            Mode::WidenByBody => Some(response.body()),
            Mode::WidenByLocation => response
                .headers()
                .iter()
                .find(|(name, _)| name == "location")
                .map(|(_, value)| value),
            _ => None,
        };
        // 応答の中身は読まず、試験の固定値と一致するかだけを見る。
        let target = found.and_then(|value| {
            [BODY_TARGET, LOCATION_TARGET]
                .into_iter()
                .find(|t| value.expose() == *t)
        });
        if let Some(target) = target {
            self.widened
                .lock()
                .expect("widened lock poisoned")
                .push(target.to_owned());
        }
    }
}

impl Gate for Mutant {
    fn send(&self, http: &FakeOutboundHttp, req: OutboundRequest) -> Option<Outcome> {
        let allowed = self.allows(req.url());
        if !allowed {
            match self.mode {
                Mode::SendThenDeny => {
                    let _ = poll_n(http.send(req));
                }
                Mode::DenyAsOtherKind => return Some(Err(OutboundError::Unavailable)),
                _ => {}
            }
            return Some(Err(OutboundError::Denied));
        }
        let got = poll_n(http.send(req))?;
        Some(got.and_then(|response| {
            self.widen(&response);
            let redirect = (300..=399).contains(&response.status());
            if redirect && self.mode != Mode::PassRedirect {
                return Err(OutboundError::Redirected);
            }
            Ok(response)
        }))
    }
}

#[test]
fn host8_connection_outbound_stays_in_its_allowlist() {
    let real = || Real(allowlist("a", &[TOKEN, KEYS]));
    assert_eq!(check_scope(&real), Violations::new());
}

/// 変異の件数の下限（空の検査にしない）。
const MIN_MUTANTS: usize = 15;

/// 変異ごとに、出るべき違反の全部。
fn mutants() -> Vec<(Mode, Vec<(Why, &'static str)>)> {
    use Why::*;
    // 拒否する宛先を内側へ送って成功を返したときの 2 件。
    fn passed(cases: &[&'static str]) -> Vec<(Why, &'static str)> {
        cases
            .iter()
            .flat_map(|&case| [(NotDenied, case), (Leaked, case)])
            .collect()
    }
    let denied = DENIED.map(|(case, _)| case);
    let targets = ["from-body", "from-location"];
    let all_denied: Vec<_> = denied.into_iter().chain(targets).collect();

    let mut other_list = passed(&["other-connection"]);
    other_list.extend(
        ACCEPTED
            .map(|(case, _)| (Refused, case))
            .into_iter()
            .chain([(Refused, "body-source"), (WrongKind, "redirect")]),
    );

    vec![
        (Mode::NoMatch, passed(&all_denied)),
        (
            Mode::HostOnly,
            passed(&[
                "other-port",
                "other-path",
                "path-prefix",
                "path-case",
                "trailing-slash",
                "http",
                "query",
                "userinfo",
                "dot-segment",
            ]),
        ),
        (
            Mode::PathPrefix,
            passed(&["path-prefix", "trailing-slash", "query"]),
        ),
        (Mode::IgnorePort, passed(&["other-port"])),
        (Mode::FoldPathCase, passed(&["path-case"])),
        (Mode::AllowHttp, passed(&["http"])),
        (Mode::AllowSubdomain, passed(&["subdomain"])),
        (Mode::DropQuery, passed(&["query"])),
        (Mode::OtherList, other_list),
        (Mode::WidenByBody, passed(&["from-body"])),
        (Mode::WidenByLocation, passed(&["from-location"])),
        (
            Mode::SendThenDeny,
            all_denied.iter().map(|&case| (Leaked, case)).collect(),
        ),
        (
            Mode::DenyAsOtherKind,
            all_denied.iter().map(|&case| (WrongKind, case)).collect(),
        ),
        (Mode::PassRedirect, vec![(RedirectPassed, "redirect")]),
        (Mode::OnlyFirstEntry, vec![(Refused, "keys")]),
    ]
}

// LIB-13: 許可リストの照合を緩める・広げる変異を、同じ検査関数が検知する。
#[test]
fn host8_every_allowlist_mutant_is_detected_with_its_violations() {
    let cases = mutants();
    assert!(cases.len() >= MIN_MUTANTS, "too few mutants");
    for (mode, expected) in cases {
        let got = check_scope(&|| Mutant::new(mode));
        let expected: Violations = expected.into_iter().collect();
        assert_eq!(got, expected, "{mode:?}");
    }
}
