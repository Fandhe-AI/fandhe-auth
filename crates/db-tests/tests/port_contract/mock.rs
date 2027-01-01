//! 依存ポートの契約テストの陽性対照と、壊し方を切り替える模擬。

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::task::Poll;
use std::thread::{self, ThreadId};

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};
use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
    check_plugin_resolution,
};
use fandhe_auth_core::ports::{Clock, Rng, RngError};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_db_tests::contract::auth_event_sink::{
    AuthEventSinkProbe, RecordedRejection, SinkOutcome,
};
use fandhe_auth_db_tests::contract::host_authorizer::{
    AuthorizerOutcome, DecisionScope, HostAuthorizerProbe,
};
use fandhe_auth_db_tests::contract::outbound_http::{OutboundHttpProbe, OutboundOutcome};
use fandhe_auth_db_tests::contract::port::ProbeFailed;
use fandhe_auth_db_tests::contract::rng::RngProbe;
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
    /// この回数を読んだ後に、1 回だけ 0 からやり直す。
    ResetsAfter(i64),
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
            ClockMode::ResetsAfter(reads) => {
                let n = self.n.fetch_add(1, Ordering::SeqCst);
                if n < reads { n } else { n - reads }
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
    /// どのインスタンスも同じ種の固定の列を返す。
    FixedSeed,
    /// `mock::FixedRng` に、インスタンスごとに違う種を渡す。
    SeededMock,
    /// 先頭の 64 バイトだけを埋める。
    ShortFill,
    /// 1 回の中で、先頭の 16 バイトを繰り返す。
    RepeatsWithinCall,
    /// 8 の倍数に満たない端を埋めない。
    LeavesTail,
    /// 呼び出しをまたいで、2 つの出力を繰り返す。
    PeriodTwo,
    /// 注入の無いときも失敗する。
    AlwaysFails,
    Panics,
    ExpiryIsSuccess,
    ExpiryIsOtherKind,
    UnavailableIsSuccess,
    UnavailableIsOtherKind,
}

pub struct TestRng {
    mode: RngMode,
    keys: RandomState,
    count: AtomicU64,
    seed: u64,
    fixed: FixedRng,
    fault: Mutex<Option<RngError>>,
    threads: Mutex<HashMap<ThreadId, FixedRng>>,
}

impl TestRng {
    pub fn new(mode: RngMode) -> Self {
        Self::seeded(mode, 1)
    }

    fn seeded(mode: RngMode, seed: u64) -> Self {
        Self {
            mode,
            keys: RandomState::new(),
            count: AtomicU64::new(0),
            seed,
            fixed: FixedRng::new(seed),
            fault: Mutex::default(),
            threads: Mutex::default(),
        }
    }

    /// インスタンスごとに違う列。暗号の乱数ではない。
    fn sound(&self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let n = self.count.fetch_add(1, Ordering::SeqCst);
            let block = self.keys.hash_one(n).to_le_bytes();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

impl Rng for TestRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        match *self.fault.lock().unwrap() {
            Some(RngError::Timeout) if self.mode == RngMode::ExpiryIsSuccess => return Ok(()),
            Some(RngError::Timeout) if self.mode == RngMode::ExpiryIsOtherKind => {
                return Err(RngError::Unavailable);
            }
            Some(RngError::Unavailable) if self.mode == RngMode::UnavailableIsSuccess => {
                return Ok(());
            }
            Some(RngError::Unavailable) if self.mode == RngMode::UnavailableIsOtherKind => {
                return Err(RngError::Timeout);
            }
            Some(e) => return Err(e),
            None => {}
        }
        match self.mode {
            RngMode::Constant => buf.fill(0x42),
            RngMode::PerThreadSeed => {
                return self
                    .threads
                    .lock()
                    .unwrap()
                    .entry(thread::current().id())
                    .or_insert_with(|| FixedRng::new(1))
                    .fill(buf);
            }
            RngMode::FixedSeed | RngMode::SeededMock => return self.fixed.fill(buf),
            RngMode::ShortFill => {
                let len = buf.len().min(64);
                self.sound(&mut buf[..len]);
            }
            RngMode::RepeatsWithinCall => {
                let mut head = [0; 16];
                self.sound(&mut head);
                for chunk in buf.chunks_mut(16) {
                    chunk.copy_from_slice(&head[..chunk.len()]);
                }
            }
            RngMode::LeavesTail => {
                let len = buf.len() / 8 * 8;
                self.sound(&mut buf[..len]);
            }
            RngMode::PeriodTwo => {
                let side = self.count.fetch_add(1, Ordering::SeqCst) % 2;
                for (i, chunk) in buf.chunks_mut(8).enumerate() {
                    // もう一方はビット反転にする。全ての位置が必ず違い、不合格の理由が回ごとに変わらない。
                    let mut block = self.keys.hash_one(i).to_le_bytes();
                    if side == 1 {
                        block = block.map(|b| !b);
                    }
                    chunk.copy_from_slice(&block[..chunk.len()]);
                }
            }
            RngMode::AlwaysFails => return Err(RngError::Unavailable),
            RngMode::Panics => boom(),
            _ => self.sound(buf),
        }
        Ok(())
    }
}

impl RngProbe for TestRng {
    fn inject(&self, fault: RngError) -> Result<(), ProbeFailed> {
        *self.fault.lock().unwrap() = Some(fault);
        Ok(())
    }

    fn another(&self) -> Self {
        match self.mode {
            RngMode::SeededMock => Self::seeded(self.mode, self.seed.wrapping_add(1)),
            _ => Self::new(self.mode),
        }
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
    /// 準備の空は拒むが、空への入れ替えの後は空を返す。
    AcceptRotatedEmpty,
    /// 外した接続は、前に返した値を返し続ける。
    CacheRemoved,
    CollapseKinds,
    HideFailure,
    NoResponseIsOk,
    Hangs,
    CacheFirst,
    SharedSlot,
    SpreadFailure,
    PanicOnCall,
    PanicOnPoll,
    /// 要求した接続でなく、最初の接続の入れ物をそのまま返す。
    FirstContainer,
    /// 未登録の ID は、大文字小文字を無視して引く。
    CaseInsensitive,
    /// 未登録の ID は、前方一致する接続を引く。
    PrefixMatch,
    /// 未登録の ID が登録済みの ID で始まれば、その接続を引く。
    ExtendedMatch,
    /// 未登録の ID は、前後の空白を落として引く。
    TrimsId,
    /// この種別の失敗を仮の秘密の成功にする。
    Hide(SecretError),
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
    rotated: Mutex<Vec<ConnectionId>>,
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
            rotated: Mutex::default(),
        }
    }

    fn made(&self, conn: &ConnectionId, secret: &SecretString) -> Answer {
        Some(Ok(ConnectionSecrets::new(conn.clone(), secret.clone())))
    }

    /// 似た ID の接続を選ぶ変異の照合。
    fn near(&self, asked: &str, registered: &str) -> bool {
        match self.mode {
            SecretMode::CaseInsensitive => registered.eq_ignore_ascii_case(asked),
            SecretMode::PrefixMatch => registered.starts_with(asked),
            SecretMode::ExtendedMatch => asked.starts_with(registered),
            SecretMode::TrimsId => registered == asked.trim(),
            _ => false,
        }
    }

    fn placeholder(&self, conn: &ConnectionId) -> Answer {
        let tail = RandomState::new().hash_one(0_u8);
        self.made(conn, &SecretString::new(format!("dummy-{tail:016x}")))
    }

    fn answer(&self, conn: &ConnectionId) -> Answer {
        if self.mode == SecretMode::CacheFirst
            && let Some(kept) = self.cache.lock().unwrap().get(conn)
        {
            return self.made(conn, kept);
        }
        let rows = self.rows.lock().unwrap();
        let Some(row) = rows.iter().find(|r| &r.conn == conn) else {
            if self.mode == SecretMode::CacheRemoved
                && let Some(kept) = self.cache.lock().unwrap().get(conn)
            {
                return self.made(conn, kept);
            }
            if let Some(near) = rows
                .iter()
                .find(|r| self.near(conn.as_str(), r.conn.as_str()))
            {
                return self.made(conn, &near.secret);
            }
            return match self.mode {
                SecretMode::AcceptUnknown => self.made(conn, &rows[0].secret),
                SecretMode::UnknownIsUnavailable => Some(Err(SecretError::Unavailable)),
                _ => Some(Err(SecretError::Missing)),
            };
        };
        let failure = match row.fault {
            Some(SecretFault::Fail(e))
                if self.mode == SecretMode::HideFailure || self.mode == SecretMode::Hide(e) =>
            {
                return self.placeholder(conn);
            }
            Some(SecretFault::Fail(e)) => e,
            Some(SecretFault::NoResponse) => match self.mode {
                SecretMode::NoResponseIsOk => return self.made(conn, &row.secret),
                SecretMode::Hangs => return None,
                _ => SecretError::Timeout,
            },
            None => {
                let empty = row.secret.expose().is_empty();
                let rotated = self.rotated.lock().unwrap().contains(conn);
                if empty
                    && self.mode != SecretMode::AcceptEmpty
                    && !(rotated && self.mode == SecretMode::AcceptRotatedEmpty)
                {
                    return Some(Err(SecretError::Missing));
                }
                if matches!(self.mode, SecretMode::CacheFirst | SecretMode::CacheRemoved) {
                    let mut cache = self.cache.lock().unwrap();
                    cache.insert(conn.clone(), row.secret.clone());
                }
                if self.mode == SecretMode::FirstContainer {
                    return self.made(&rows[0].conn, &rows[0].secret);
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
        self.rotated.lock().unwrap().push(conn.clone());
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
    /// 引数を見ず、最後に注入した結果を返す。
    IgnoreArguments,
    /// 本人だけを鍵に覚える。
    ActorOnly,
    /// 本人を鍵にしない。
    ActorIgnored,
    /// 操作を鍵にしない。
    ActionIgnored,
    /// 対象を鍵にしない。
    ResourceIgnored,
    /// 管理者の招待を常に許可する。
    InviteAdministratorAllowed,
    /// 招待の取り消しと一覧より前の操作だけを判定し、残りを `_ => Allow` で許可する。
    UnlistedAllowed,
    /// この操作に、一般の招待の判定を流用する。
    TreatedAsInvite(AdminAction),
    /// 呼び出しの引数を共有の欄に置き、poll の時点で読む（並行で別人の結果を返す）。
    SharedSlot,
    /// この種別の失敗を許可にする。
    AllowOn(AuthorizeError),
    /// 期限切れ（応答なしを含む）を拒否の判定にして、種別を失う。
    TimeoutToDeny,
}

type AuthKey = (Option<ActorId>, Option<AdminAction>, Option<ResourceId>);

#[derive(Default)]
struct AuthState {
    rows: HashMap<AuthKey, AuthorizerOutcome>,
    last: Option<AuthorizerOutcome>,
    slot: Option<AuthKey>,
}

pub struct TestAuthorizer {
    mode: AuthorizerMode,
    declared: DecisionScope,
    state: Mutex<AuthState>,
}

impl TestAuthorizer {
    pub fn new(mode: AuthorizerMode) -> Self {
        let all = DecisionScope {
            action: true,
            resource: true,
        };
        Self::declaring(mode, all)
    }

    pub fn declaring(mode: AuthorizerMode, declared: DecisionScope) -> Self {
        Self {
            mode,
            declared,
            state: Mutex::default(),
        }
    }

    fn key(&self, actor: &ActorId, action: AdminAction, resource: &ResourceId) -> AuthKey {
        let only_actor = self.mode == AuthorizerMode::ActorOnly;
        let action = match self.mode {
            AuthorizerMode::TreatedAsInvite(a) if a == action => AdminAction::Invite,
            _ => action,
        };
        let actor = (self.mode != AuthorizerMode::ActorIgnored).then(|| actor.clone());
        let action = (!only_actor && self.mode != AuthorizerMode::ActionIgnored).then_some(action);
        let resource =
            (!only_actor && self.mode != AuthorizerMode::ResourceIgnored).then(|| resource.clone());
        (actor, action, resource)
    }

    /// 注入していない組は拒否。
    fn outcome(&self, key: &AuthKey) -> AuthorizerOutcome {
        let state = self.state.lock().unwrap();
        let found = match self.mode {
            AuthorizerMode::IgnoreArguments => state.last,
            _ => state.rows.get(key).copied(),
        };
        found.unwrap_or(AuthorizerOutcome::Decide(Decision::Deny))
    }
}

impl HostAuthorizer for TestAuthorizer {
    fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        let key = self.key(actor, action, resource);
        let shared = self.mode == AuthorizerMode::SharedSlot;
        let allowed = self.mode == AuthorizerMode::InviteAdministratorAllowed
            && action == AdminAction::InviteAdministrator
            || self.mode == AuthorizerMode::UnlistedAllowed
                && matches!(
                    action,
                    AdminAction::RevokeInvitation | AdminAction::ListInvitations
                );
        if shared {
            self.state.lock().unwrap().slot = Some(key.clone());
        }
        let eager = (!shared).then(|| self.outcome(&key));
        async move {
            yields(1).await;
            let outcome = eager.unwrap_or_else(|| {
                let slot = self.state.lock().unwrap().slot.clone().unwrap();
                self.outcome(&slot)
            });
            let failure = match outcome {
                _ if self.mode == AuthorizerMode::Panics => boom(),
                _ if allowed => return Ok(Decision::Allow),
                AuthorizerOutcome::Decide(d) => return Ok(d),
                AuthorizerOutcome::Fail(_) if self.mode == AuthorizerMode::AllowOnFailure => {
                    return Ok(Decision::Allow);
                }
                AuthorizerOutcome::Fail(e) if self.mode == AuthorizerMode::AllowOn(e) => {
                    return Ok(Decision::Allow);
                }
                AuthorizerOutcome::Fail(e) => e,
                AuthorizerOutcome::NoResponse => match self.mode {
                    AuthorizerMode::AllowOnNoResponse => return Ok(Decision::Allow),
                    AuthorizerMode::Hangs => return std::future::pending().await,
                    _ => AuthorizeError::Timeout,
                },
            };
            if self.mode == AuthorizerMode::TimeoutToDeny && failure == AuthorizeError::Timeout {
                return Ok(Decision::Deny);
            }
            Err(match self.mode {
                AuthorizerMode::CollapseKinds => AuthorizeError::Failed,
                _ => failure,
            })
        }
    }
}

impl HostAuthorizerProbe for TestAuthorizer {
    fn scope(&self) -> DecisionScope {
        self.declared
    }

    async fn inject(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
        outcome: AuthorizerOutcome,
    ) -> Result<(), ProbeFailed> {
        let key = self.key(actor, action, resource);
        let mut state = self.state.lock().unwrap();
        state.last = Some(outcome);
        let kept = self.mode == AuthorizerMode::KeepAllow
            && state.rows.get(&key) == Some(&AuthorizerOutcome::Decide(Decision::Allow));
        if !kept {
            state.rows.insert(key, outcome);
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
    /// この失敗の後だけ、解決し直して検査せずにつなぐ（`None` は応答なし）。
    RetryUncheckedAfter(Option<OutboundError>),
    /// このアドレスだけを検査せずに通す。
    Leaks(IpAddr),
    /// IPv6 を 1 つでも含む解決を拒む（広く拒む安全側の実装）。
    RefusesV6,
    /// どの解決も拒む。
    DeniesAll,
    /// 同じホストの絶対 URL の 3xx を追う。
    FollowSameHost,
    /// 相対の参照の 3xx を追う。
    FollowRelative,
    /// 宛先ごとに最初の応答を覚えて返し続ける。
    CacheByUrl,
    /// 要求を共有の欄に置き、poll の時点で応答を作る。
    EchoFromSlot,
    DropBody,
    DropHeaders,
    IgnoreMethod,
    LaterSendNoCheck,
    FollowRedirect,
    RedirectAsError,
    CollapseKinds,
    FailureIsOk,
    Hangs,
    NoResponseIsOk,
    SpreadFailure,
    /// この失敗では接触を記録しない（`None` は応答なし）。
    ForgetsContact(Option<OutboundError>),
    Panics,
    /// 末尾だけ検査する。
    LastOnly,
    /// 先頭と末尾だけ検査する。
    SkipsMiddle,
    /// 先頭の 2 件だけ検査する。
    FirstTwoOnly,
    /// 1 件でも通れば、先頭へつなぐ。
    AnyPasses,
    /// 内向きを除いた残りの先頭へつなぐ。
    FilterInner,
    /// 空の解決結果を通す。
    PassEmpty,
    /// 拒否は返すが、その前に先頭へ接触している。
    ContactBeforeCheck,
    /// 拒否の後に引き直してつなぐ。
    RefetchAfterDeny,
    /// 解決の拒否を別の種別で返す。
    DenyAsOtherKind,
    /// この失敗の後の再試行は、先頭だけ検査する（`None` は応答なし）。
    RetryFirstOnly(Option<OutboundError>),
    /// この行（要求の URL の先頭の名前）の 3xx だけを追う。
    FollowRow(&'static str),
    /// 3xx の `location` を落とす。
    DropsLocation,
    /// 3xx の後に、同じ宛先へもう 1 回送る。
    ResendsOnRedirect,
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
    first: Option<Echoed>,
}

impl Default for Route {
    fn default() -> Self {
        Self {
            lookups: VecDeque::from([vec![PUBLIC]]),
            outcome: OutboundOutcome::Fail(OutboundError::Unavailable),
            sends: 0,
            first: None,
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

/// 宛先が受けた要求の控え。
#[derive(Clone)]
struct Echoed {
    method: OutboundMethod,
    headers: Vec<(String, SecretString)>,
    body: Option<SecretString>,
}

impl Echoed {
    fn of(req: &OutboundRequest) -> Self {
        Self {
            method: req.method(),
            headers: req.headers().to_vec(),
            body: req.body().cloned(),
        }
    }
}

#[derive(Default)]
struct HttpState {
    slot: Option<Echoed>,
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
            HttpMode::Leaks(leaked) => {
                let rest: Vec<IpAddr> = addrs.iter().filter(|a| **a != leaked).copied().collect();
                if addrs.is_empty() || !rest.is_empty() {
                    check_plugin_resolution(&rest)?;
                }
            }
            HttpMode::RefusesV6 => {
                if addrs.iter().any(IpAddr::is_ipv6) {
                    return Err(OutboundError::Denied);
                }
                check_plugin_resolution(addrs)?;
            }
            HttpMode::DeniesAll => return Err(OutboundError::Denied),
            HttpMode::LastOnly => {
                check_plugin_resolution(&addrs[addrs.len().saturating_sub(1)..])?;
            }
            HttpMode::SkipsMiddle => {
                let ends: Vec<IpAddr> = addrs
                    .first()
                    .into_iter()
                    .chain(addrs.last())
                    .copied()
                    .collect();
                check_plugin_resolution(&ends)?;
            }
            HttpMode::FirstTwoOnly => check_plugin_resolution(&addrs[..addrs.len().min(2)])?,
            HttpMode::AnyPasses | HttpMode::FilterInner => {
                let passing = addrs
                    .iter()
                    .copied()
                    .find(|a| check_plugin_resolution(&[*a]).is_ok())
                    .ok_or(OutboundError::Denied)?;
                if self.mode == HttpMode::FilterInner {
                    return Ok(passing);
                }
            }
            HttpMode::PassEmpty if addrs.is_empty() => {
                return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            }
            HttpMode::DenyAsOtherKind => {
                check_plugin_resolution(addrs).map_err(|_| OutboundError::Unavailable)?;
            }
            _ => check_plugin_resolution(addrs)?,
        }
        addrs.first().copied().ok_or(OutboundError::Denied)
    }

    /// `None` は応答なし。
    fn answer(&self, req: &Echoed, url: &str) -> Option<Result<OutboundResponse, OutboundError>> {
        let mut state = self.state.lock().unwrap();
        let HttpState {
            routes,
            pool,
            contacts,
            ..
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
                let checked = match checked {
                    Err(e) if self.mode == HttpMode::RefetchAfterDeny => {
                        self.check(&route.resolve()).map_err(|_| e)
                    }
                    other => other,
                };
                if self.mode == HttpMode::ContactBeforeCheck
                    && checked.is_err()
                    && let Some(head) = addrs.first()
                {
                    contacts.push((url.to_owned(), *head));
                }
                match checked {
                    Ok(_) if self.mode == HttpMode::ResolveAgain => {
                        route.resolve().first().copied().unwrap_or(PUBLIC)
                    }
                    Ok(addr) => addr,
                    Err(e) => return Some(Err(e)),
                }
            }
        };
        let forgotten = match (self.mode, outcome) {
            (HttpMode::ForgetsContact(Some(kind)), OutboundOutcome::Fail(e)) => kind == e,
            (HttpMode::ForgetsContact(None), OutboundOutcome::NoResponse) => true,
            _ => false,
        };
        if !forgotten {
            contacts.push((url.to_owned(), addr));
        }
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
                    let same_host = url
                        .rsplit_once('/')
                        .is_some_and(|(base, _)| target.starts_with(base));
                    let relative = !target.starts_with("https://");
                    let row = url
                        .strip_prefix("https://")
                        .and_then(|rest| rest.split_once('.'))
                        .map(|(name, _)| name);
                    if matches!(self.mode, HttpMode::FollowRow(r) if row == Some(r))
                        || (self.mode == HttpMode::FollowSameHost && same_host)
                        || (self.mode == HttpMode::FollowRelative && relative)
                    {
                        contacts.push((target.to_owned(), PUBLIC));
                        return ok(200, None);
                    }
                    match self.mode {
                        HttpMode::FollowRedirect if target.contains("other.example") => {
                            contacts.push((target.to_owned(), PUBLIC));
                            return ok(200, None);
                        }
                        HttpMode::RedirectAsError => return Some(Err(OutboundError::Redirected)),
                        _ => {}
                    }
                }
                pool.insert(url.to_owned(), addr);
                if self.mode == HttpMode::ResendsOnRedirect && (300..400).contains(&status) {
                    contacts.push((url.to_owned(), addr));
                }
                ok(
                    status,
                    location.filter(|_| self.mode != HttpMode::DropsLocation),
                )
            }
            OutboundOutcome::Fail(_) if self.mode == HttpMode::FailureIsOk => ok(200, None),
            OutboundOutcome::Fail(e) => {
                // 接続の失敗は、解決し直して 1 回だけやり直す。
                let unchecked = self.mode == HttpMode::RetryUncheckedAfter(Some(e));
                let first_only = self.mode == HttpMode::RetryFirstOnly(Some(e));
                if e == OutboundError::Unavailable || unchecked || first_only {
                    let addrs = route.resolve();
                    let again = if unchecked || self.mode == HttpMode::RetryNoCheck {
                        addrs.first().copied().ok_or(OutboundError::Denied)
                    } else if first_only {
                        self.check(&addrs[..addrs.len().min(1)])
                    } else {
                        self.check(&addrs)
                    };
                    match again {
                        Ok(addr) => contacts.push((url.to_owned(), addr)),
                        Err(e) => {
                            if self.mode == HttpMode::ContactBeforeCheck
                                && let Some(head) = addrs.first()
                            {
                                contacts.push((url.to_owned(), *head));
                            }
                            return Some(Err(e));
                        }
                    }
                }
                Some(Err(match self.mode {
                    HttpMode::CollapseKinds => OutboundError::Unavailable,
                    _ => e,
                }))
            }
            OutboundOutcome::Echo => {
                let got = match self.mode {
                    HttpMode::CacheByUrl => route.first.get_or_insert_with(|| req.clone()).clone(),
                    _ => req.clone(),
                };
                let status = match got.method {
                    OutboundMethod::Post if self.mode != HttpMode::IgnoreMethod => 201,
                    _ => 200,
                };
                let headers = match self.mode {
                    HttpMode::DropHeaders => Vec::new(),
                    _ => got.headers,
                };
                let body = got.body.filter(|_| self.mode != HttpMode::DropBody);
                let body = body.unwrap_or_else(|| SecretString::new(""));
                Some(Ok(OutboundResponse::new(status, headers, body)))
            }
            OutboundOutcome::NoResponse if self.mode == HttpMode::RetryUncheckedAfter(None) => {
                if let Some(addr) = route.resolve().first() {
                    contacts.push((url.to_owned(), *addr));
                }
                Some(Err(OutboundError::Timeout))
            }
            OutboundOutcome::NoResponse if self.mode == HttpMode::RetryFirstOnly(None) => {
                let addrs = route.resolve();
                if let Ok(addr) = self.check(&addrs[..addrs.len().min(1)]) {
                    contacts.push((url.to_owned(), addr));
                }
                Some(Err(OutboundError::Timeout))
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
        let shared = self.mode == HttpMode::EchoFromSlot;
        let echoed = Echoed::of(&req);
        if shared {
            self.state.lock().unwrap().slot = Some(echoed.clone());
        }
        let early = (!shared).then(|| self.answer(&echoed, req.url()));
        yields(1).await;
        let answer = early.unwrap_or_else(|| {
            let slot = self.state.lock().unwrap().slot.clone().unwrap();
            self.answer(&slot, req.url())
        });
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkMode {
    Sound,
    /// 1 回譲ってから記録する。
    SoundYields,
    /// 積まずに成功を返す。
    Drops,
    /// 注入した失敗を成功にする。
    FailureIsOk,
    /// どの失敗も同じ種別にする。
    CollapseKinds,
    Duplicates,
    RewritesReason,
    NoResponseIsOk,
    Hangs,
    /// 共有の欄に置き、譲った後にその欄の値を積む。
    SharedSlot,
    Panics,
    /// 時刻を鍵にして、同じ時刻の記録を上書きする。
    KeyedByTime,
    /// この種別の失敗だけを、積まずに成功にする。
    Hide(SinkError),
    /// 失敗を返すときに、受け付け済みの記録を消す。
    LosesOnFailure,
    /// 応答なしを `Unknown` にする。
    NoResponseIsUnknown,
}

#[derive(Default)]
struct SinkState {
    outcome: Option<SinkOutcome>,
    slot: Option<RecordedRejection>,
    rows: Vec<RecordedRejection>,
}

pub struct TestSink {
    mode: SinkMode,
    state: Mutex<SinkState>,
}

impl TestSink {
    pub fn new(mode: SinkMode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }
}

impl AuthEventSink for TestSink {
    async fn record(&self, ev: AuthEvent) -> Result<(), SinkError> {
        if self.mode == SinkMode::Panics {
            boom();
        }
        let AuthEvent::AdminActionRejected { detail, .. } = &ev else {
            return Err(SinkError::Unknown);
        };
        let mut row = RecordedRejection {
            operation: detail.operation().to_owned(),
            reason_code: detail.reason_code().to_owned(),
            at_ms: detail.at_ms(),
        };
        if self.mode == SinkMode::RewritesReason {
            row.reason_code = "host_denied_".to_owned();
        }
        let outcome = self.state.lock().unwrap().outcome;
        match outcome.unwrap_or(SinkOutcome::Accept) {
            SinkOutcome::Accept => {}
            SinkOutcome::Fail(_) if self.mode == SinkMode::FailureIsOk => return Ok(()),
            SinkOutcome::Fail(_) if self.mode == SinkMode::CollapseKinds => {
                return Err(SinkError::Unknown);
            }
            SinkOutcome::Fail(e) if self.mode == SinkMode::Hide(e) => return Ok(()),
            SinkOutcome::Fail(e) => {
                if self.mode == SinkMode::LosesOnFailure {
                    self.state.lock().unwrap().rows.clear();
                }
                return Err(e);
            }
            SinkOutcome::NoResponse => {
                return match self.mode {
                    SinkMode::NoResponseIsOk => Ok(()),
                    SinkMode::Hangs => std::future::pending().await,
                    SinkMode::NoResponseIsUnknown => Err(SinkError::Unknown),
                    _ => Err(SinkError::Timeout),
                };
            }
        }
        match self.mode {
            SinkMode::Drops => return Ok(()),
            SinkMode::SoundYields => yields(1).await,
            SinkMode::SharedSlot => {
                self.state.lock().unwrap().slot = Some(row.clone());
                yields(1).await;
                row = self.state.lock().unwrap().slot.clone().unwrap();
            }
            _ => {}
        }
        let mut state = self.state.lock().unwrap();
        if self.mode == SinkMode::Duplicates {
            state.rows.push(row.clone());
        }
        if self.mode == SinkMode::KeyedByTime {
            state.rows.retain(|r| r.at_ms != row.at_ms);
        }
        state.rows.push(row);
        Ok(())
    }
}

impl AuthEventSinkProbe for TestSink {
    async fn inject(&self, outcome: SinkOutcome) -> Result<(), ProbeFailed> {
        self.state.lock().unwrap().outcome = Some(outcome);
        Ok(())
    }

    async fn recorded(&self) -> Result<Vec<RecordedRejection>, ProbeFailed> {
        Ok(self.state.lock().unwrap().rows.clone())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        limit()
    }
}
