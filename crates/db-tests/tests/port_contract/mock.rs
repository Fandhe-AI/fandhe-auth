//! 依存ポートの契約テストの陽性対照と、壊し方を切り替える模擬。

use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::task::Poll;
use std::thread::{self, ThreadId};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};
use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundRequest, OutboundResponse, check_plugin_resolution,
};
use fandhe_auth_core::ports::{Clock, Rng, RngError};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_db_tests::contract::host_authorizer::{AuthorizerOutcome, HostAuthorizerProbe};
use fandhe_auth_db_tests::contract::outbound_http::{OutboundHttpProbe, OutboundOutcome};
use fandhe_auth_db_tests::contract::port::ProbeFailed;
use fandhe_auth_db_tests::contract::rng::RngTimeoutProbe;
use fandhe_auth_db_tests::contract::secret_provider::{SecretFault, SecretProviderProbe};
use fandhe_auth_db_tests::mock::FixedRng;
use fandhe_auth_secret::SecretString;

/// 仕込む panic の目印。不合格の理由に出てはならない。
pub const PANIC_MARK: &str = "panic-mark";

fn boom() -> ! {
    panic!("{PANIC_MARK}")
}

/// `times` 回だけ譲ってから解決する。
fn yields(times: usize) -> impl Future<Output = ()> + Send {
    let mut left = times;
    poll_fn(move |cx| {
        if left == 0 {
            return Poll::Ready(());
        }
        left -= 1;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
}

/// 待つ上限。正しい模擬が譲る回数（1 回）より多い。
fn limit() -> impl Future<Output = ()> + Send {
    yields(16)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockMode {
    Ticking,
    Rewinding,
    /// スレッドごとに値が違い、後から現れたスレッドほど小さい。
    PerThread,
    Panics,
}

pub struct TestClock {
    mode: ClockMode,
    n: AtomicI64,
    threads: Mutex<HashMap<ThreadId, i64>>,
}

impl TestClock {
    pub fn new(mode: ClockMode) -> Self {
        Self {
            mode,
            n: AtomicI64::new(0),
            threads: Mutex::default(),
        }
    }
}

impl Clock for TestClock {
    fn now(&self) -> i64 {
        match self.mode {
            ClockMode::Ticking => self.n.fetch_add(1, Ordering::SeqCst),
            ClockMode::Rewinding => -self.n.fetch_add(1, Ordering::SeqCst),
            ClockMode::PerThread => {
                let mut map = self.threads.lock().unwrap();
                let order = i64::try_from(map.len()).unwrap();
                let v = map
                    .entry(thread::current().id())
                    .or_insert(1_000_000 - order * 1_000);
                *v += 1;
                *v
            }
            ClockMode::Panics => boom(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RngMode {
    Sound,
    Constant,
    PerThreadSeed,
    Panics,
    ExpiryIsSuccess,
    ExpiryIsOtherKind,
}

pub struct TestRng {
    mode: RngMode,
    inner: FixedRng,
    threads: Mutex<HashMap<ThreadId, FixedRng>>,
}

impl TestRng {
    pub fn new(mode: RngMode) -> Self {
        Self {
            mode,
            inner: FixedRng::new(1),
            threads: Mutex::default(),
        }
    }
}

impl Rng for TestRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        match self.mode {
            RngMode::Constant => {
                buf.fill(0x42);
                Ok(())
            }
            RngMode::PerThreadSeed => self
                .threads
                .lock()
                .unwrap()
                .entry(thread::current().id())
                .or_insert_with(|| FixedRng::new(1))
                .fill(buf),
            RngMode::Panics => boom(),
            _ => self.inner.fill(buf),
        }
    }
}

struct Expired(Result<(), RngError>);

impl Rng for Expired {
    fn fill(&self, _: &mut [u8]) -> Result<(), RngError> {
        self.0
    }
}

impl RngTimeoutProbe for TestRng {
    fn timed_out(&self) -> Box<dyn Rng> {
        Box::new(Expired(match self.mode {
            RngMode::ExpiryIsSuccess => Ok(()),
            RngMode::ExpiryIsOtherKind => Err(RngError::Unavailable),
            _ => Err(RngError::Timeout),
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMode {
    /// 呼び出しの時点で保管を読む。
    Sound,
    /// poll の時点で保管を読む。
    SoundLazy,
    FirstSecret,
    AcceptUnknown,
    UnknownIsUnavailable,
    AcceptEmpty,
    CollapseKinds,
    HideFailure,
    NoResponseIsOk,
    Hangs,
    CacheFirst,
    SharedSlot,
    SpreadFailure,
    PanicOnCall,
    PanicOnPoll,
}

struct Row {
    conn: ConnectionId,
    secret: SecretString,
    fault: Option<SecretFault>,
}

pub struct TestSecrets {
    mode: SecretMode,
    rows: Mutex<Vec<Row>>,
    cache: Mutex<HashMap<ConnectionId, SecretString>>,
    slot: Mutex<Option<ConnectionId>>,
}

/// `None` は応答なし。
type Answer = Option<Result<ConnectionSecrets, SecretError>>;

impl TestSecrets {
    pub fn new(mode: SecretMode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
            cache: Mutex::default(),
            slot: Mutex::default(),
        }
    }

    fn made(&self, conn: &ConnectionId, secret: &SecretString) -> Answer {
        Some(Ok(ConnectionSecrets::new(conn.clone(), secret.clone())))
    }

    fn answer(&self, conn: &ConnectionId) -> Answer {
        if self.mode == SecretMode::CacheFirst
            && let Some(kept) = self.cache.lock().unwrap().get(conn)
        {
            return self.made(conn, kept);
        }
        let rows = self.rows.lock().unwrap();
        let Some(row) = rows.iter().find(|r| &r.conn == conn) else {
            return match self.mode {
                SecretMode::AcceptUnknown => self.made(conn, &rows[0].secret),
                SecretMode::UnknownIsUnavailable => Some(Err(SecretError::Unavailable)),
                _ => Some(Err(SecretError::Missing)),
            };
        };
        let failure = match row.fault {
            Some(SecretFault::Fail(_)) if self.mode == SecretMode::HideFailure => {
                return self.made(conn, &SecretString::new("placeholder"));
            }
            Some(SecretFault::Fail(e)) => e,
            Some(SecretFault::NoResponse) => match self.mode {
                SecretMode::NoResponseIsOk => return self.made(conn, &row.secret),
                SecretMode::Hangs => return None,
                _ => SecretError::Timeout,
            },
            None => {
                let empty = row.secret.expose().is_empty();
                if empty && self.mode != SecretMode::AcceptEmpty {
                    return Some(Err(SecretError::Missing));
                }
                if self.mode == SecretMode::CacheFirst {
                    let mut cache = self.cache.lock().unwrap();
                    cache.insert(conn.clone(), row.secret.clone());
                }
                let secret = match self.mode {
                    SecretMode::FirstSecret => &rows[0].secret,
                    _ => &row.secret,
                };
                return self.made(conn, secret);
            }
        };
        Some(Err(match self.mode {
            SecretMode::CollapseKinds => SecretError::Unavailable,
            _ => failure,
        }))
    }

    fn update(&self, conn: &ConnectionId, f: impl Fn(&mut Row)) -> Result<(), ProbeFailed> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|r| &r.conn == conn)
            .ok_or(ProbeFailed)?;
        f(row);
        Ok(())
    }
}

impl SecretProvider for TestSecrets {
    fn connection_secrets(
        &self,
        conn: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
        if self.mode == SecretMode::PanicOnCall {
            boom();
        }
        if self.mode == SecretMode::SharedSlot {
            *self.slot.lock().unwrap() = Some(conn.clone());
        }
        let lazy = matches!(self.mode, SecretMode::SoundLazy | SecretMode::SharedSlot);
        let eager = (!lazy).then(|| self.answer(conn));
        let conn = conn.clone();
        async move {
            yields(1).await;
            if self.mode == SecretMode::PanicOnPoll {
                boom();
            }
            let answer = match eager {
                Some(answer) => answer,
                None => {
                    let target = match self.mode {
                        SecretMode::SharedSlot => self.slot.lock().unwrap().clone().unwrap(),
                        _ => conn,
                    };
                    self.answer(&target)
                }
            };
            match answer {
                Some(result) => result,
                None => std::future::pending().await,
            }
        }
    }
}

impl SecretProviderProbe for TestSecrets {
    async fn prepare(&self, rows: Vec<(ConnectionId, SecretString)>) -> Result<(), ProbeFailed> {
        *self.rows.lock().unwrap() = rows
            .into_iter()
            .map(|(conn, secret)| Row {
                conn,
                secret,
                fault: None,
            })
            .collect();
        Ok(())
    }

    async fn inject(&self, conn: &ConnectionId, fault: SecretFault) -> Result<(), ProbeFailed> {
        if self.mode == SecretMode::SpreadFailure {
            for row in self.rows.lock().unwrap().iter_mut() {
                row.fault = Some(fault);
            }
            return Ok(());
        }
        self.update(conn, |row| row.fault = Some(fault))
    }

    async fn rotate(&self, conn: &ConnectionId, secret: SecretString) -> Result<(), ProbeFailed> {
        self.update(conn, |row| row.secret = secret.clone())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        limit()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizerMode {
    Sound,
    AllowOnFailure,
    AllowOnNoResponse,
    Hangs,
    KeepAllow,
    CollapseKinds,
    Panics,
}

pub struct TestAuthorizer {
    mode: AuthorizerMode,
    outcome: Mutex<AuthorizerOutcome>,
}

impl TestAuthorizer {
    pub fn new(mode: AuthorizerMode) -> Self {
        Self {
            mode,
            outcome: Mutex::new(AuthorizerOutcome::Decide(Decision::Deny)),
        }
    }
}

impl HostAuthorizer for TestAuthorizer {
    async fn authorize(
        &self,
        _: &ActorId,
        _: AdminAction,
        _: &ResourceId,
    ) -> Result<Decision, AuthorizeError> {
        let outcome = *self.outcome.lock().unwrap();
        yields(1).await;
        let failure = match outcome {
            _ if self.mode == AuthorizerMode::Panics => boom(),
            AuthorizerOutcome::Decide(d) => return Ok(d),
            AuthorizerOutcome::Fail(_) if self.mode == AuthorizerMode::AllowOnFailure => {
                return Ok(Decision::Allow);
            }
            AuthorizerOutcome::Fail(e) => e,
            AuthorizerOutcome::NoResponse => match self.mode {
                AuthorizerMode::AllowOnNoResponse => return Ok(Decision::Allow),
                AuthorizerMode::Hangs => return std::future::pending().await,
                _ => AuthorizeError::Timeout,
            },
        };
        Err(match self.mode {
            AuthorizerMode::CollapseKinds => AuthorizeError::Failed,
            _ => failure,
        })
    }
}

impl HostAuthorizerProbe for TestAuthorizer {
    async fn inject(&self, outcome: AuthorizerOutcome) -> Result<(), ProbeFailed> {
        let mut current = self.outcome.lock().unwrap();
        let kept = self.mode == AuthorizerMode::KeepAllow
            && *current == AuthorizerOutcome::Decide(Decision::Allow);
        if !kept {
            *current = outcome;
        }
        Ok(())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        limit()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMode {
    Sound,
    NoCheck,
    FirstOnly,
    Ipv4Only,
    StdPredicates,
    ResolveAgain,
    RetryNoCheck,
    LaterSendNoCheck,
    FollowRedirect,
    RedirectAsError,
    CollapseKinds,
    FailureIsOk,
    Hangs,
    NoResponseIsOk,
    SpreadFailure,
    Panics,
}

fn std_inner(addr: IpAddr) -> bool {
    match addr.to_canonical() {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unicast_link_local() || a.is_unique_local(),
    }
}

const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1));

struct Route {
    lookups: VecDeque<Vec<IpAddr>>,
    outcome: OutboundOutcome,
    sends: u32,
}

impl Default for Route {
    fn default() -> Self {
        Self {
            lookups: VecDeque::from([vec![PUBLIC]]),
            outcome: OutboundOutcome::Fail(OutboundError::Unavailable),
            sends: 0,
        }
    }
}

impl Route {
    fn resolve(&mut self) -> Vec<IpAddr> {
        if self.lookups.len() > 1 {
            self.lookups.pop_front().unwrap_or_default()
        } else {
            self.lookups.front().cloned().unwrap_or_default()
        }
    }
}

#[derive(Default)]
struct HttpState {
    routes: HashMap<String, Route>,
    pool: HashMap<String, IpAddr>,
    contacts: Vec<(String, IpAddr)>,
}

pub struct TestHttp {
    mode: HttpMode,
    state: Mutex<HttpState>,
}

impl TestHttp {
    pub fn new(mode: HttpMode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    fn check(&self, addrs: &[IpAddr]) -> Result<IpAddr, OutboundError> {
        match self.mode {
            HttpMode::NoCheck => {}
            HttpMode::FirstOnly => check_plugin_resolution(addrs.get(..1).unwrap_or(&[]))?,
            // IPv4 と IPv4 射影だけを検査し、素の IPv6 を通す。
            HttpMode::Ipv4Only => {
                let v4: Vec<IpAddr> = addrs
                    .iter()
                    .filter(|a| match a {
                        IpAddr::V4(_) => true,
                        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
                    })
                    .copied()
                    .collect();
                if addrs.is_empty() || !v4.is_empty() {
                    check_plugin_resolution(&v4)?;
                }
            }
            // 標準の述語と IPv6 の簡単な判定だけで、残りの内向きの範囲を通す。
            HttpMode::StdPredicates => {
                if addrs.is_empty() || addrs.iter().any(|a| std_inner(*a)) {
                    return Err(OutboundError::Denied);
                }
            }
            _ => check_plugin_resolution(addrs)?,
        }
        addrs.first().copied().ok_or(OutboundError::Denied)
    }

    /// `None` は応答なし。
    fn answer(&self, url: &str) -> Option<Result<OutboundResponse, OutboundError>> {
        let mut state = self.state.lock().unwrap();
        let HttpState {
            routes,
            pool,
            contacts,
        } = &mut *state;
        let route = routes.entry(url.to_owned()).or_default();
        route.sends += 1;
        let outcome = route.outcome;
        if outcome == OutboundOutcome::Fail(OutboundError::Denied)
            && self.mode != HttpMode::CollapseKinds
            && self.mode != HttpMode::FailureIsOk
        {
            return Some(Err(OutboundError::Denied));
        }
        let unchecked = self.mode == HttpMode::LaterSendNoCheck && route.sends > 1;
        let addr = match pool.get(url) {
            Some(addr) if self.mode != HttpMode::LaterSendNoCheck => *addr,
            _ => {
                let addrs = route.resolve();
                let checked = if unchecked {
                    addrs.first().copied().ok_or(OutboundError::Denied)
                } else {
                    self.check(&addrs)
                };
                match checked {
                    Ok(_) if self.mode == HttpMode::ResolveAgain => {
                        route.resolve().first().copied().unwrap_or(PUBLIC)
                    }
                    Ok(addr) => addr,
                    Err(e) => return Some(Err(e)),
                }
            }
        };
        contacts.push((url.to_owned(), addr));
        let ok = |status, location: Option<&str>| {
            let headers = location
                .map(|l| ("location".to_owned(), SecretString::new(l)))
                .into_iter()
                .collect();
            Some(Ok(OutboundResponse::new(
                status,
                headers,
                SecretString::new(""),
            )))
        };
        match outcome {
            OutboundOutcome::Respond { status, location } => {
                if let Some(target) = location {
                    match self.mode {
                        HttpMode::FollowRedirect => {
                            contacts.push((target.to_owned(), PUBLIC));
                            return ok(200, None);
                        }
                        HttpMode::RedirectAsError => return Some(Err(OutboundError::Redirected)),
                        _ => {}
                    }
                }
                pool.insert(url.to_owned(), addr);
                ok(status, location)
            }
            OutboundOutcome::Fail(_) if self.mode == HttpMode::FailureIsOk => ok(200, None),
            OutboundOutcome::Fail(e) => {
                // 接続の失敗は、解決し直して 1 回だけやり直す。
                if e == OutboundError::Unavailable {
                    let addrs = route.resolve();
                    let again = if self.mode == HttpMode::RetryNoCheck {
                        addrs.first().copied().ok_or(OutboundError::Denied)
                    } else {
                        self.check(&addrs)
                    };
                    match again {
                        Ok(addr) => contacts.push((url.to_owned(), addr)),
                        Err(e) => return Some(Err(e)),
                    }
                }
                Some(Err(match self.mode {
                    HttpMode::CollapseKinds => OutboundError::Unavailable,
                    _ => e,
                }))
            }
            OutboundOutcome::NoResponse => match self.mode {
                HttpMode::Hangs => None,
                HttpMode::NoResponseIsOk => ok(200, None),
                _ => Some(Err(OutboundError::Timeout)),
            },
        }
    }
}

impl OutboundHttp for TestHttp {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        if self.mode == HttpMode::Panics {
            boom();
        }
        let answer = self.answer(req.url());
        yields(1).await;
        match answer {
            Some(result) => result,
            None => std::future::pending().await,
        }
    }
}

impl OutboundHttpProbe for TestHttp {
    async fn script_resolutions(
        &self,
        url: &str,
        lookups: Vec<Vec<IpAddr>>,
    ) -> Result<(), ProbeFailed> {
        let mut state = self.state.lock().unwrap();
        state.routes.entry(url.to_owned()).or_default().lookups = lookups.into();
        Ok(())
    }

    async fn inject(&self, url: &str, outcome: OutboundOutcome) -> Result<(), ProbeFailed> {
        let mut state = self.state.lock().unwrap();
        state.routes.entry(url.to_owned()).or_default().outcome = outcome;
        if self.mode == HttpMode::SpreadFailure && matches!(outcome, OutboundOutcome::Fail(_)) {
            for route in state.routes.values_mut() {
                route.outcome = outcome;
            }
        }
        Ok(())
    }

    async fn contacts(&self) -> Result<Vec<(String, IpAddr)>, ProbeFailed> {
        Ok(self.state.lock().unwrap().contacts.clone())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        limit()
    }
}
