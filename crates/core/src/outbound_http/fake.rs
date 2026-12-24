//! `OutboundHttp` の代替アダプター（`TASK-723` 8/10。`HOST-7`・`HOST-8`・`LIB-7`）。
//!
//! 宛先の URL ごとに、応答・`OutboundError` の各種別・応答なしを選んで返す。未登録の宛先は `Unavailable`。
//! 解決結果の全件を `check_plugin_resolution` に通し、3xx は追わず `Ok` のまま返す（検査を省く口は持たない）。
//! 試験ビルドだけの module で、公開 API にも feature にも出さない（`DPOL-28`）。
//! 名前・置き場・未登録と毒されたロックの種別は〔提案〕で人の確認待ち（`ACPT-7`）。〔モック〕の合格を確定に数えない。
//! `FakeOutboundHttp` はヘッダの値と本文を記録せず（`SECR-30`）、`Debug`・`Default`・`Clone` を持たない。
//! `FixedReply`・`Injected` の `Debug` は値と本文を出すので、秘密値を入れない。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::sync::Mutex;

use fandhe_auth_secret::SecretString;

use super::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
    check_plugin_resolution,
};

/// 解決結果の初期値（公開の範囲の 1 件）。
const DEFAULT_ADDR: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(11, 0, 0, 1));

/// 登録しておく応答。秘密値を入れない（返す直前に秘密値の型で包む）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FixedReply {
    pub(crate) status: u16,
    pub(crate) headers: &'static [(&'static str, &'static str)],
    pub(crate) body: &'static str,
}

impl FixedReply {
    fn response(self) -> OutboundResponse {
        let headers = self
            .headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), SecretString::new(*value)))
            .collect();
        OutboundResponse::new(self.status, headers, SecretString::new(self.body))
    }
}

/// 1 つの宛先への要求で返す結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Injected {
    /// 応答を `Ok` で返す（3xx もこれで作る）。
    Respond(FixedReply),
    /// `Err` を返す。
    Fail(OutboundError),
    /// 解決しない future を返す（応答なし）。
    NoResponse,
}

/// 同じ一覧から `ALL_FAILURES` と wildcard なしの match を作る。
/// `OutboundError` に種別を足して一覧に足し忘れると、コンパイルが失敗する。
macro_rules! all_failures {
    (adapter: $($kind:ident),+; scoped_only: $($scoped:ident),+) => {
        /// アダプターが返す失敗の全部。応答なしは解決しないので含めない。
        pub(crate) const ALL_FAILURES: [Injected; [$(OutboundError::$kind),+].len()] =
            [$(Injected::Fail(OutboundError::$kind)),+];
        /// アダプターが返してはいけない種別か（3xx は `Ok` で返す。`HOST-7` の (2)）。
        fn is_scoped_only(e: OutboundError) -> bool {
            match e {
                $(OutboundError::$kind)|+ => false,
                $(OutboundError::$scoped)|+ => true,
            }
        }
    };
}

all_failures!(adapter: Denied, Tls, Timeout, Unavailable, InvalidResponse; scoped_only: Redirected);

/// アダプターが返せない結果の登録を止める。
fn assert_adapter_outcome(outcome: Injected) {
    if let Injected::Fail(e) = outcome {
        assert!(!is_scoped_only(e), "the adapter must not return this kind");
    }
}

/// 宛先ごとの行。
struct Route {
    /// 解決 1 回ごとの結果の列。空にしない。最後の 1 つは残して繰り返す。
    lookups: VecDeque<Vec<IpAddr>>,
    outcome: Injected,
}

/// 宛先の URL ごとに決めた結果を返す代替アダプター。
pub(crate) struct FakeOutboundHttp {
    routes: Mutex<HashMap<String, Route>>,
    requests: Mutex<Vec<(OutboundMethod, String)>>,
    connections: Mutex<Vec<(String, IpAddr)>>,
}

impl FakeOutboundHttp {
    /// 宛先と結果の組を登録する。`Fail(Redirected)` なら panic する。
    pub(crate) fn new(routes: impl IntoIterator<Item = (&'static str, Injected)>) -> Self {
        let routes = routes
            .into_iter()
            .map(|(url, outcome)| {
                assert_adapter_outcome(outcome);
                let lookups = VecDeque::from([vec![DEFAULT_ADDR]]);
                (url.to_owned(), Route { lookups, outcome })
            })
            .collect();
        Self {
            routes: Mutex::new(routes),
            requests: Mutex::new(Vec::new()),
            connections: Mutex::new(Vec::new()),
        }
    }

    /// 登録済みの宛先の結果を切り替える。未登録か `Fail(Redirected)` なら panic する。
    pub(crate) fn set_outcome(&self, url: &str, outcome: Injected) {
        assert_adapter_outcome(outcome);
        self.update(url, |route| route.outcome = outcome);
    }

    /// 登録済みの宛先の名前解決の結果を差し替える。未登録なら panic する。
    pub(crate) fn set_resolution(&self, url: &str, addrs: Vec<IpAddr>) {
        self.update(url, |route| route.lookups = VecDeque::from([addrs]));
    }

    /// 解決の結果を 1 回ごとに変える台本を置く。列が空か、未登録なら panic する。
    pub(crate) fn script_resolutions(&self, url: &str, lookups: Vec<Vec<IpAddr>>) {
        assert!(!lookups.is_empty(), "the resolution script is empty");
        self.update(url, |route| route.lookups = lookups.into());
    }

    fn update(&self, url: &str, change: impl FnOnce(&mut Route)) {
        let found = self
            .routes
            .lock()
            .expect("fake routes lock poisoned")
            .get_mut(url)
            .map(change)
            .is_some();
        // guard を手放してから panic する（ロックを毒さない）。
        assert!(found, "destination is not registered in the fake");
    }

    /// 受け取った方法と URL（呼ばれた順）。
    pub(crate) fn requests(&self) -> Vec<(OutboundMethod, String)> {
        // 毒されたら空を返さない（「送信 0 件」と読まれないため）。
        self.requests
            .lock()
            .expect("fake requests lock poisoned")
            .clone()
    }

    /// 解決の検査を通って接続を試みた URL と IP（試みた順）。
    pub(crate) fn connections(&self) -> Vec<(String, IpAddr)> {
        self.connections
            .lock()
            .expect("fake connections lock poisoned")
            .clone()
    }

    /// 要求を記録して結果を決める。`Ok(None)` は応答なし。
    fn answer(&self, req: &OutboundRequest) -> Result<Option<OutboundResponse>, OutboundError> {
        let poisoned = OutboundError::Unavailable;
        self.requests
            .lock()
            .map_err(|_| poisoned)?
            .push((req.method(), req.url().to_owned()));
        let mut routes = self.routes.lock().map_err(|_| poisoned)?;
        let route = routes
            .get_mut(req.url())
            .ok_or(OutboundError::Unavailable)?;
        // 解決は 1 回の `send` で 1 回だけ。同じ結果を検査と接続に使う。
        let addrs = if route.lookups.len() > 1 {
            route.lookups.pop_front()
        } else {
            route.lookups.front().cloned()
        }
        .ok_or(OutboundError::Denied)?;
        check_plugin_resolution(&addrs)?;
        if route.outcome == Injected::Fail(OutboundError::Denied) {
            return Err(OutboundError::Denied);
        }
        // 接続するのは検査した IP だけで、解決し直さない。
        let addr = *addrs.first().ok_or(OutboundError::Denied)?;
        self.connections
            .lock()
            .map_err(|_| poisoned)?
            .push((req.url().to_owned(), addr));
        match route.outcome {
            Injected::Respond(reply) => Ok(Some(reply.response())),
            Injected::Fail(e) => Err(e),
            Injected::NoResponse => Ok(None),
        }
    }
}

impl OutboundHttp for FakeOutboundHttp {
    /// 結果は呼び出しの時点で決まる（poll の時点ではない）。
    fn send(
        &self,
        req: OutboundRequest,
    ) -> impl Future<Output = Result<OutboundResponse, OutboundError>> + Send {
        let ready = self.answer(&req);
        async move {
            match ready? {
                Some(response) => Ok(response),
                None => std::future::pending().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_login::ConnectionId;
    use crate::outbound_http::{ConnectionOutbound, OutboundAllowlist};
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    const A: &str = "https://a.example/token";
    const B: &str = "https://b.example/keys";

    const OK: FixedReply = FixedReply {
        status: 200,
        headers: &[("content-type", "text/plain")],
        body: "ok",
    };
    const MOVED: FixedReply = FixedReply {
        status: 302,
        headers: &[("location", B)],
        body: "moved",
    };

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    fn stays_pending(f: impl Future) -> bool {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        (0..3).all(|_| f.as_mut().poll(&mut cx).is_pending())
    }

    fn get(url: &str) -> OutboundRequest {
        OutboundRequest::new(OutboundMethod::Get, url)
    }

    fn two() -> FakeOutboundHttp {
        FakeOutboundHttp::new([(A, Injected::Respond(OK)), (B, Injected::Respond(OK))])
    }

    fn outcome_of(p: &impl OutboundHttp, url: &str) -> Result<u16, OutboundError> {
        run(p.send(get(url))).map(|r| r.status())
    }

    #[test]
    fn host7_registered_reply_is_returned_as_is() {
        let p = two();
        let got = run(p.send(get(A))).unwrap();
        assert_eq!(got.status(), 200);
        assert_eq!(got.headers().len(), 1);
        assert_eq!(got.headers()[0].0, "content-type");
        assert!(
            got.headers()[0].1.expose() == "text/plain",
            "header value differs"
        );
        assert!(got.body().expose() == "ok", "body differs");
        assert_eq!(p.requests(), [(OutboundMethod::Get, A.to_owned())]);
        assert_eq!(p.connections(), [(A.to_owned(), DEFAULT_ADDR)]);
    }

    #[test]
    fn host7_every_failure_reaches_caller_and_stays_on_its_destination() {
        let p = two();
        for failure in ALL_FAILURES {
            let Injected::Fail(want) = failure else {
                panic!("ALL_FAILURES holds a non-failure");
            };
            p.set_outcome(A, failure);
            assert_eq!(outcome_of(&p, A), Err(want));
            assert_eq!(outcome_of(&p, B), Ok(200));
            p.set_outcome(A, Injected::Respond(OK));
            assert_eq!(outcome_of(&p, A), Ok(200));
        }
    }

    #[test]
    fn host7_unregistered_destination_is_unavailable() {
        let p = two();
        let url = "https://c.example/token";
        assert_eq!(outcome_of(&p, url), Err(OutboundError::Unavailable));
        assert!(p.connections().is_empty());
    }

    #[test]
    fn host24_no_response_stays_pending() {
        let p = FakeOutboundHttp::new([(A, Injected::NoResponse)]);
        assert!(stays_pending(p.send(get(A))));
    }

    #[test]
    fn host7_redirect_is_returned_once_and_not_followed() {
        let p = FakeOutboundHttp::new([(A, Injected::Respond(MOVED)), (B, Injected::Respond(OK))]);
        assert_eq!(outcome_of(&p, A), Ok(302));
        assert_eq!(p.requests(), [(OutboundMethod::Get, A.to_owned())]);
    }

    #[test]
    fn host8_inner_resolution_is_denied_without_connecting() {
        let outside = IpAddr::from([11, 0, 0, 2]);
        let inside = IpAddr::from([127, 0, 0, 1]);
        let p = two();
        for addrs in [vec![], vec![inside], vec![outside, inside]] {
            p.set_resolution(A, addrs);
            assert_eq!(outcome_of(&p, A), Err(OutboundError::Denied));
        }
        assert!(p.connections().is_empty());
        p.set_resolution(A, vec![outside, DEFAULT_ADDR]);
        assert_eq!(outcome_of(&p, A), Ok(200));
        assert_eq!(p.connections(), [(A.to_owned(), outside)]);
    }

    #[test]
    fn host8_one_send_consumes_one_scripted_lookup() {
        let [first, second] = [[11, 0, 0, 2], [11, 0, 0, 3]].map(IpAddr::from);
        let p = two();
        p.script_resolutions(A, vec![vec![first], vec![second]]);
        assert_eq!(outcome_of(&p, A), Ok(200));
        assert_eq!(p.connections(), [(A.to_owned(), first)]);
        assert_eq!(outcome_of(&p, A), Ok(200));
        assert_eq!(p.connections()[1], (A.to_owned(), second));
    }

    #[test]
    fn host8_last_scripted_lookup_repeats() {
        let inside = IpAddr::from([127, 0, 0, 1]);
        let p = two();
        p.script_resolutions(A, vec![vec![DEFAULT_ADDR], vec![inside]]);
        assert_eq!(outcome_of(&p, A), Ok(200));
        for _ in 0..2 {
            assert_eq!(outcome_of(&p, A), Err(OutboundError::Denied));
        }
        assert_eq!(p.connections().len(), 1);
    }

    #[test]
    #[should_panic(expected = "the resolution script is empty")]
    fn script_resolutions_rejects_empty_script() {
        two().script_resolutions(A, vec![]);
    }

    #[test]
    fn host8_injected_denied_does_not_connect() {
        let p = FakeOutboundHttp::new([(A, Injected::Fail(OutboundError::Denied))]);
        assert_eq!(outcome_of(&p, A), Err(OutboundError::Denied));
        assert!(p.connections().is_empty());
    }

    fn allow_a() -> OutboundAllowlist {
        OutboundAllowlist::new(ConnectionId::new("a").unwrap(), [A]).unwrap()
    }

    #[test]
    fn host8_fits_behind_connection_outbound() {
        let p = two();
        let allowlist = allow_a();
        let scoped = ConnectionOutbound::new(&allowlist, &p);
        assert_eq!(outcome_of(&scoped, A), Ok(200));
        assert_eq!(outcome_of(&scoped, B), Err(OutboundError::Denied));
        assert_eq!(p.requests(), [(OutboundMethod::Get, A.to_owned())]);
        p.set_outcome(A, Injected::Respond(MOVED));
        assert_eq!(outcome_of(&scoped, A), Err(OutboundError::Redirected));
        for failure in ALL_FAILURES {
            let Injected::Fail(want) = failure else {
                panic!("ALL_FAILURES holds a non-failure");
            };
            p.set_outcome(A, failure);
            assert_eq!(outcome_of(&scoped, A), Err(want));
        }
        p.set_outcome(A, Injected::NoResponse);
        assert!(stays_pending(scoped.send(get(A))));
    }

    #[test]
    #[should_panic(expected = "destination is not registered in the fake")]
    fn set_outcome_rejects_unregistered_destination() {
        two().set_outcome("https://c.example/token", Injected::NoResponse);
    }

    #[test]
    #[should_panic(expected = "destination is not registered in the fake")]
    fn set_resolution_rejects_unregistered_destination() {
        two().set_resolution("https://c.example/token", vec![DEFAULT_ADDR]);
    }

    #[test]
    #[should_panic(expected = "the adapter must not return this kind")]
    fn new_rejects_redirected() {
        let _ = FakeOutboundHttp::new([(A, Injected::Fail(OutboundError::Redirected))]);
    }

    #[test]
    #[should_panic(expected = "the adapter must not return this kind")]
    fn set_outcome_rejects_redirected() {
        two().set_outcome(A, Injected::Fail(OutboundError::Redirected));
    }

    #[test]
    fn poisoned_locks_fail_closed() {
        fn poison<T: Send>(m: &Mutex<T>) {
            std::thread::scope(|s| {
                let j = s.spawn(|| {
                    let _g = m.lock().unwrap();
                    panic!("poison");
                });
                assert!(j.join().is_err());
            });
        }
        let p = two();
        poison(&p.requests);
        assert_eq!(outcome_of(&p, A), Err(OutboundError::Unavailable));
        let p = two();
        poison(&p.routes);
        assert_eq!(outcome_of(&p, A), Err(OutboundError::Unavailable));
        let p = two();
        poison(&p.connections);
        assert_eq!(outcome_of(&p, A), Err(OutboundError::Unavailable));
    }

    #[test]
    fn host25_send_sync() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<FakeOutboundHttp>();
        assert_send(&two().send(get(A)));
    }
}
