//! 完了の入口の試験（`PLG-40`・`PLG-3`・`PLG-32`・`HOST-5`・`THRT-25`・`PLG-43`）。口は呼び出しの順を記録する代替で、
//! Plugin の検証は代替の口〔モック〕。本人・セッション・連結の作成は無く、「結果」は続きの関数が呼ばれた回数で数える。
//! 代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。繰り返しの回数は要件の値ではない。

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};
use std::task::{Context, Poll};

use fandhe_auth_secret::SecretString;

use super::accepted_login::AcceptedLogin;
use super::binding::{
    BindingDigest, BindingMatch, BindingPortFailed, BrowserBindingPort, BrowserBindingVerified,
    verify_browser_binding,
};
use super::binding_tests::MapPort;
use super::complete::{
    CompleteInput, CompletePorts, CompleteRequest, PluginCompletePort, complete_external_login,
    complete_with_plugin,
};
use super::complete_error::CompleteRejectReason as R;
use super::completion_target::verify_completion_target;
use super::connection_registry::ConnectionRegistry;
use super::connection_secrets::require_secrets_for_begin;
use super::connection_secrets_tests::poll_once;
use super::connection_status::{
    ConnectionActiveVerified, ConnectionStatus, ConnectionStatusEntry, ConnectionStatusLookup,
    ConnectionStatusUnavailable, verify_connection_active,
};
use super::connection_status_tests::{Answer, SwitchLookup, conn};
use super::connection_validate::ValidConnection;
use super::connection_validate_tests::{descriptor, drifted};
use super::evidence_match_tests::{
    CONN, ISSUER, PLUGIN, matching_assertion, matching_assertion_at, matching_oauth_assertion_of,
    oauth_setup, oidc_connections_of_plugin, oidc_setup, oidc_setup_at,
};
use super::flow_seal::{FlowCipherFailed, FlowCipherPort, SealContext, SealedValue, StoredFlow};
use super::flow_store::{
    ConsumeOutcome, FlowStateStore, FlowStoreError, PutOutcome, StateKey, store_flow_state,
};
use super::flow_store::{StateKeyPort, StateKeyPortFailed};
use super::flow_store_tests::{EXP, KeyMap, presented, run};
use super::memory_flow_store::MemoryFlowStateStore;
use super::nonce::{NonceDigest, NonceDigestPort, NonceMatch, NoncePortFailed};
use super::nonce_tests::{BINDING, MapNoncePort};
use super::pkce_exchange::CodeExchangeAccepted;
use super::pkce_tests::{MapCipher, NullDigest};
use super::state_tests::Seq;
use super::{
    BeginOutcome, BeginPorts, BrowserBinding, CompleteError, ConnectionId, FlowPurpose,
    PluginError, PluginId, pin_begin_flow,
};
use crate::external_assertion::{EvidenceKind, ExternalAssertion, VerificationScope};
use crate::external_login::BeginRequest;
use crate::outbound_http::{ConnectionOutbound, OutboundMethod};
use crate::outbound_http::{OutboundError, OutboundHttp, OutboundRequest, OutboundResponse};
use crate::plugin_registry::{ExternalAuthMethod, PluginDescriptor, PluginRegistry};
use crate::ports::Clock;
use crate::secret_provider::fake::{ALL_FAILURES, FakeSecretProvider, Injected};
use crate::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};

// PLG-40: 検証の印を作る本番の口は、接続が有効だと確かめた印を要る。型が変わるとコンパイルが落ちる。
const _: fn(&ConnectionActiveVerified<'_>) -> VerificationScope = VerificationScope::for_active;

// HOST-6・PLG-6: 秘密と `CodeVerifier` を持つ段は結果と交換の印だけを返す。戻りの型が変わるとコンパイルが落ちる。
const _: () = {
    fn _only_the_result_and_the_mark_leave<'a>(
        bound: &'a BrowserBindingVerified<'a>,
        active: &'a ConnectionActiveVerified<'a>,
        connection: &'a ValidConnection,
        code: &'a SecretString,
        ports: &'a CompletePorts<'a, Env, Env, Env, TagHttp, TagHttp>,
    ) -> impl Future<Output = Result<(ExternalAssertion, CodeExchangeAccepted<'a>), CompleteError>> + 'a
    {
        complete_with_plugin(bound, active, connection, code, ports)
    }
};

/// 受けた要求の数だけを数える通信の口。応答は固定〔モック〕。
#[derive(Default)]
pub(super) struct TagHttp(
    pub(super) AtomicUsize,
    /// 応答の状態。0 は 200。[`NO_ANSWER`] は応答しない。
    pub(super) AtomicUsize,
);

pub(super) const NO_ANSWER: usize = usize::MAX;

impl OutboundHttp for TagHttp {
    async fn send(&self, _: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let status = match self.1.load(Ordering::SeqCst) {
            0 => 200,
            NO_ANSWER => std::future::pending().await,
            status => u16::try_from(status).expect("a status"),
        };
        Ok(OutboundResponse::new(
            status,
            vec![],
            SecretString::new("ok"),
        ))
    }
}

/// 模擬の Plugin が、交換として何を送るか。
#[derive(Clone, Copy, Debug)]
pub(super) enum Exchange {
    /// 登録した `token_endpoint` へ POST する。
    Posts,
    /// 何も送らない。
    Nothing,
    /// 許可リスト内の別の宛先へ POST する。
    OtherUrl,
    /// `token_endpoint` へ GET する。
    Get,
    /// 公開鍵用の口から `token_endpoint` へ POST する。
    KeyPort,
    /// 応答を待たずに打ち切る。
    Abandoned,
}

pub(super) fn token_post() -> OutboundRequest {
    OutboundRequest::new(OutboundMethod::Post, "https://idp.example/token".to_owned())
}

// 交換用の口は、`&ConnectionOutbound<'_, H>` を受ける関数（同梱の Plugin の交換と契約テストの口の形）へ渡せる。
fn takes_connection_outbound<H: OutboundHttp>(_: &ConnectionOutbound<'_, H>) {}

/// 固定の時刻を返す時計。
pub(super) struct At(pub(super) i64);

impl Clock for At {
    fn now(&self) -> i64 {
        self.0
    }
}

pub(super) const CLOCK: At = At(EXP - 2);

/// 呼ばれた段の記録。
#[derive(Default)]
pub(super) struct Log(Mutex<Vec<&'static str>>);

impl Log {
    pub(super) fn push(&self, step: &'static str) {
        self.0.lock().unwrap().push(step);
    }

    pub(super) fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

const FULL: [&str; 8] = [
    "consume", "binding", "status", "secret", "open", "plugin", "nonce", "finish",
];

#[derive(Clone, Copy)]
pub(super) enum PluginAnswer {
    Valid,
    OtherNonce,
    /// 照合の値が全て合う OAuth 2.0 の結果。
    OAuth,
    /// 別の接続の結果。
    OtherConnection,
    /// 前の呼び出しで作った結果をそのまま返す。
    Previous,
    /// 前の呼び出しの結果の中身を、この呼び出しの印で作り直して返す。
    Rewrapped,
    Fail(PluginError),
    /// 応答しない。
    Pending,
}

/// 失敗させる口。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Broken {
    Keys,
    Store,
    Binding,
    Nonce,
}

pub(super) struct Env {
    pub(super) log: Log,
    bind: MapPort,
    nonces: MapNoncePort,
    cipher: MapCipher,
    seq: Seq,
    /// 開始で作られた処理 ID。
    flows: Mutex<Vec<String>>,
    keys: KeyMap,
    store: MemoryFlowStateStore,
    status: SwitchLookup,
    secrets: FakeSecretProvider,
    connections: ConnectionRegistry,
    plugins: PluginRegistry,
    /// 検証の口が申告する記述子。
    declared: PluginDescriptor,
    nonce: Mutex<String>,
    answer: Mutex<PluginAnswer>,
    broken: Mutex<Option<Broken>>,
    /// 開始で保存する結び付けの値。
    binding_value: Mutex<String>,
    /// Plugin が返す結果の subject と、`OtherConnection` の接続 ID。
    subject: Mutex<String>,
    other_connection: Mutex<String>,
    /// OIDC の接続の登録と、Plugin が返す結果の issuer。
    issuer: &'static str,
    /// 登録・開始・秘密の供給・Plugin の結果に使う接続 ID。
    connection: &'static str,
    /// 口の確かめを通さず `Ok` で返す秘密（接続 ID と値）。
    raw_secret: Mutex<Option<(&'static str, &'static str)>>,
    received: Mutex<Vec<SecretString>>,
    /// Plugin が受けた認可コードと client secret。
    received_credentials: Mutex<Vec<(SecretString, SecretString)>>,
    /// コールバックで受けた認可コードの役。
    code: SecretString,
    http: TagHttp,
    key_http: TagHttp,
    /// 直前の呼び出しで返した結果（別の呼び出しの結果を返す Plugin の役に使う）。
    previous: Mutex<Option<ExternalAssertion>>,
    /// Plugin の中で `nonce` の照合の口を呼ぶ。
    probe_nonce: AtomicBool,
    /// Plugin の中で、登録の内と外の宛先へ 2 つの通信の口から送る。
    probe_hosts: AtomicBool,
    exchange: Mutex<Exchange>,
    /// 続きの関数を応答させない。
    stall_finish: AtomicBool,
    finished: AtomicUsize,
}

impl Env {
    pub(super) fn new() -> Self {
        let (connections, plugins) = oidc_setup();
        let secret = SecretString::new((6 * 7).to_string());
        Self {
            log: Log::default(),
            bind: MapPort::new(),
            nonces: MapNoncePort::new(),
            cipher: MapCipher::new(),
            seq: Seq::new(),
            flows: Mutex::default(),
            keys: KeyMap::default(),
            store: MemoryFlowStateStore::default(),
            status: SwitchLookup::new(Answer::Status(ConnectionStatus::Enabled)),
            secrets: FakeSecretProvider::new([(conn(CONN), secret)]),
            connections,
            plugins,
            declared: descriptor(PLUGIN, ExternalAuthMethod::Oidc),
            nonce: Mutex::new(String::new()),
            answer: Mutex::new(PluginAnswer::Valid),
            broken: Mutex::new(None),
            binding_value: Mutex::new(BINDING.to_string()),
            subject: Mutex::new("subject".to_string()),
            other_connection: Mutex::new("other-idp".to_string()),
            issuer: ISSUER,
            connection: CONN,
            raw_secret: Mutex::new(None),
            received: Mutex::new(Vec::new()),
            received_credentials: Mutex::new(Vec::new()),
            code: SecretString::new("code-".to_owned() + &(6 * 7).to_string()),
            http: TagHttp::default(),
            key_http: TagHttp::default(),
            previous: Mutex::new(None),
            probe_nonce: AtomicBool::new(false),
            probe_hosts: AtomicBool::new(false),
            exchange: Mutex::new(Exchange::Posts),
            stall_finish: AtomicBool::new(false),
            finished: AtomicUsize::new(0),
        }
    }

    /// 開始する。保存はしない。
    fn begin(&self) -> BeginOutcome {
        let req = BeginRequest::new(
            conn(self.connection),
            FlowPurpose::Login,
            BrowserBinding::new(SecretString::new(
                self.binding_value.lock().unwrap().clone(),
            )),
        );
        pin_begin_flow(
            &req,
            &self.connections,
            &self.plugins,
            super::flow_ttl_tests::expiry_at(EXP),
            BeginPorts {
                rng: &self.seq,
                binding: &self.bind,
                digest: &NullDigest,
                cipher: &self.cipher,
                nonce: &self.nonces,
            },
        )
        .unwrap()
    }

    fn save(&self, out: &BeginOutcome) {
        let flow = out.flow_state.flow_id().as_str().to_owned();
        self.flows.lock().unwrap().push(flow);
        let secrets = FakeSecretProvider::new([(conn(self.connection), dummy_value())]);
        let verified = run(require_secrets_for_begin(out, &secrets)).unwrap();
        run(store_flow_state(
            &verified,
            &self.keys,
            &self.cipher,
            &self.store,
        ))
        .unwrap();
        // OAuth 2.0 の流れは `nonce` を持たない。
        if let Some(nonce) = out.nonce() {
            *self.nonce.lock().unwrap() = nonce.expose().to_owned();
        }
    }

    /// 開始して保存する。開始の口はログイン以外を拒否するので、目的は保存の前に差し替える〔仮想〕。
    pub(super) fn start_for(&self, purpose: FlowPurpose) -> BeginOutcome {
        let mut out = self.begin();
        out.flow_state.purpose = purpose;
        self.save(&out);
        out
    }

    /// 代替の乱数の初期値を変える。件ごとに `state`・`nonce`・`code_verifier` を変える。
    pub(super) fn seeded(mut self, first: u8) -> Self {
        self.seq = Seq::starting_at(first);
        self
    }

    pub(super) fn set_binding_value(&self, value: &str) {
        *self.binding_value.lock().unwrap() = value.to_string();
    }

    pub(super) fn set_answer(&self, answer: PluginAnswer) {
        *self.answer.lock().unwrap() = answer;
    }

    pub(super) fn set_subject(&self, subject: &str) {
        *self.subject.lock().unwrap() = subject.to_string();
    }

    /// OIDC の接続の issuer を差し替える。開始の前に呼ぶ。
    pub(super) fn set_issuer(&mut self, issuer: &'static str) {
        (self.connections, self.plugins) = oidc_setup_at(self.connection, issuer);
        self.issuer = issuer;
    }

    /// OIDC の接続 ID を差し替える。開始の前に呼び、コールバックも同じ ID で流す。
    pub(super) fn set_connection(&mut self, id: &'static str) {
        (self.connections, self.plugins) = oidc_setup_at(id, self.issuer);
        self.secrets = FakeSecretProvider::new([(conn(id), dummy_value())]);
        self.connection = id;
    }

    pub(super) fn set_other_connection(&self, id: &str) {
        *self.other_connection.lock().unwrap() = id.to_string();
    }

    /// Plugin が返す OIDC の結果の `nonce` を差し替える。
    pub(super) fn set_returned_nonce(&self, nonce: &str) {
        *self.nonce.lock().unwrap() = nonce.to_owned();
    }

    pub(super) fn set_status(&self, answer: Answer) {
        self.status.set(answer);
    }

    /// コールバックの認可コードと接続の秘密を差し替える。
    pub(super) fn set_code_and_secret(&mut self, code: &SecretString, secret: &SecretString) {
        self.code = code.clone();
        self.secrets
            .replace_secret(&conn(self.connection), secret.clone());
    }

    /// 直前に開始した流れの `code_verifier`。
    pub(super) fn last_verifier(&self) -> Option<SecretString> {
        self.cipher.sealed_plaintexts().pop()
    }

    /// Plugin が直前に受けた認可コード・client secret・`code_verifier`。呼ばれていなければ `None`。
    pub(super) fn take_plugin_inputs(&self) -> Option<(SecretString, SecretString, SecretString)> {
        let verifier = self.received.lock().unwrap().pop()?;
        let (code, secret) = self.received_credentials.lock().unwrap().pop()?;
        Some((code, secret, verifier))
    }

    pub(super) fn secret_requests(&self) -> usize {
        self.secrets.requests().len()
    }

    fn breaks(&self, port: Broken) -> bool {
        *self.broken.lock().unwrap() == Some(port)
    }

    pub(super) fn start(&self) -> BeginOutcome {
        self.start_for(FlowPurpose::Login)
    }

    /// 入口へ渡す要求と口の束ね。
    pub(super) fn parts<'a>(
        &'a self,
        call: &'a Call<'a>,
    ) -> (
        CompleteRequest<'a>,
        CompletePorts<'a, Self, Self, Self, TagHttp, TagHttp>,
    ) {
        let request = CompleteRequest {
            state: call.state,
            binding: call.binding.as_ref(),
            callback_connection: &call.connection,
            purpose: call.purpose,
            code: &self.code,
            now_ms: call.now_ms,
        };
        (request, self.ports())
    }

    fn ports(&self) -> CompletePorts<'_, Self, Self, Self, TagHttp, TagHttp> {
        CompletePorts {
            keys: self,
            store: self,
            binding: self,
            status: self,
            secrets: self,
            cipher: self,
            plugin: self,
            http: &self.http,
            key_http: &self.key_http,
            clock: &CLOCK,
            nonce: self,
            connections: &self.connections,
            plugins: &self.plugins,
        }
    }

    fn call<'a>(
        &'a self,
        call: &'a Call<'a>,
    ) -> impl Future<Output = Result<AcceptedLogin, CompleteError>> + Send + 'a {
        let (request, ports) = self.parts(call);
        complete_external_login(request, ports, async move |matched| {
            // 続きが非同期で待っても、入口の future は `Send` のまま（戻り値の型が確かめる）。
            YieldOnce(false).await;
            if self.stall_finish.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.log.push("finish");
            self.finished.fetch_add(1, Ordering::SeqCst);
            Ok(AcceptedLogin::new(matched, None))
        })
    }

    pub(super) fn complete(&self, call: &Call<'_>) -> Result<AcceptedLogin, CompleteError> {
        run(self.call(call))
    }

    pub(super) fn finished(&self) -> usize {
        self.finished.load(Ordering::SeqCst)
    }
}

/// 1 回だけ待つ。
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// 接続の秘密の代わりに渡す、意味の無い値。
fn dummy_value() -> SecretString {
    SecretString::new((6 * 7).to_string())
}

impl StateKeyPort for Env {
    fn derive(&self, state: &SecretString) -> Result<StateKey, StateKeyPortFailed> {
        if self.breaks(Broken::Keys) {
            return Err(StateKeyPortFailed);
        }
        self.keys.derive(state)
    }
}

impl FlowCipherPort for Env {
    fn seal(
        &self,
        context: &SealContext,
        plaintext: &SecretString,
    ) -> Result<SealedValue, FlowCipherFailed> {
        self.cipher.seal(context, plaintext)
    }

    fn open(
        &self,
        context: &SealContext,
        sealed: &SealedValue,
    ) -> Result<SecretString, FlowCipherFailed> {
        // 段の記録の "open" は交換の直前の `code_verifier` の復号。状態の全体の復号は記録しない。
        if super::pkce_tests::for_verifier(context) {
            self.log.push("open");
        }
        self.cipher.open(context, sealed)
    }
}

pub(super) struct Call<'a> {
    state: &'a SecretString,
    binding: Option<BrowserBinding>,
    connection: ConnectionId,
    purpose: FlowPurpose,
    now_ms: i64,
}

impl<'a> Call<'a> {
    pub(super) fn good(state: &'a SecretString) -> Self {
        Self {
            state,
            binding: Some(BrowserBinding::new(SecretString::new(BINDING.to_string()))),
            connection: conn(CONN),
            purpose: FlowPurpose::Login,
            now_ms: EXP - 1,
        }
    }

    pub(super) fn with_binding(mut self, value: &str) -> Self {
        self.binding = Some(BrowserBinding::new(SecretString::new(value.to_string())));
        self
    }

    pub(super) fn with_connection(mut self, id: &str) -> Self {
        self.connection = conn(id);
        self
    }
}

impl FlowStateStore for Env {
    fn put(
        &self,
        key: &StateKey,
        state: StoredFlow,
    ) -> impl Future<Output = Result<PutOutcome, FlowStoreError>> + Send {
        self.store.put(key, state)
    }

    fn consume_once(
        &self,
        key: &StateKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<ConsumeOutcome, FlowStoreError>> + Send {
        self.log.push("consume");
        let broken = self.breaks(Broken::Store);
        let real = self.store.consume_once(key, now_ms);
        async move {
            if broken {
                Err(FlowStoreError::Unknown)
            } else {
                real.await
            }
        }
    }
}

impl BrowserBindingPort for Env {
    fn protect(&self, value: &SecretString) -> Result<BindingDigest, BindingPortFailed> {
        self.bind.protect(value)
    }

    fn matches(
        &self,
        stored: &BindingDigest,
        presented: &SecretString,
    ) -> Result<BindingMatch, BindingPortFailed> {
        self.log.push("binding");
        if self.breaks(Broken::Binding) {
            return Err(BindingPortFailed);
        }
        self.bind.matches(stored, presented)
    }
}

impl ConnectionStatusLookup for Env {
    fn status(
        &self,
        id: &ConnectionId,
    ) -> Result<Option<ConnectionStatusEntry>, ConnectionStatusUnavailable> {
        self.log.push("status");
        self.status.status(id)
    }
}

impl SecretProvider for Env {
    fn connection_secrets(
        &self,
        id: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
        self.log.push("secret");
        let raw = self.raw_secret.lock().unwrap().map(|(id, value)| {
            ConnectionSecrets::new(conn(id), SecretString::new(value.to_string()))
        });
        let fake = raw.is_none().then(|| self.secrets.connection_secrets(id));
        async move {
            match (raw, fake) {
                (Some(secrets), _) => Ok(secrets),
                (None, Some(fake)) => fake.await,
                (None, None) => unreachable!("one of the two is set"),
            }
        }
    }
}

impl PluginCompletePort for Env {
    fn descriptor(&self) -> &PluginDescriptor {
        &self.declared
    }

    async fn complete<H: OutboundHttp + ?Sized, J: OutboundHttp + ?Sized>(
        &self,
        input: CompleteInput<'_, H, J>,
    ) -> Result<ExternalAssertion, PluginError> {
        self.log.push("plugin");
        assert_eq!(input.connection().connection_id().as_str(), self.connection);
        assert_eq!(input.secrets().connection_id().as_str(), self.connection);
        assert_eq!(input.flow().purpose(), FlowPurpose::Login);
        let flow = input.flow().flow_id().as_str();
        assert!(self.flows.lock().unwrap().iter().any(|f| f == flow));
        // OIDC の流れだけが照合の口を持つ。OAuth 2.0 は持たない。
        let oauth = input.connection().method_config().method() == ExternalAuthMethod::OAuth;
        assert_eq!(input.flow().nonce_check().is_none(), oauth);
        // 照合の口の呼び出しは段の記録に残るので、確かめる試験だけが呼ぶ。
        if let Some(check) = input.flow().nonce_check()
            && self.probe_nonce.load(Ordering::SeqCst)
        {
            let issued = SecretString::new(self.nonce.lock().unwrap().clone());
            assert_eq!(check.matches(&issued).unwrap(), NonceMatch::Matched);
            let other = SecretString::new("another-nonce".to_owned());
            assert_eq!(check.matches(&other).unwrap(), NonceMatch::Mismatched);
        }
        assert_eq!(input.http().connection_id().as_str(), self.connection);
        assert_eq!(input.key_http().connection_id().as_str(), self.connection);
        assert_eq!(input.clock().now(), EXP - 2);
        assert!(input.code().expose() == self.code.expose());
        self.received
            .lock()
            .unwrap()
            .push(SecretString::new(input.verifier().expose().to_string()));
        self.received_credentials.lock().unwrap().push((
            input.code().clone(),
            input.secrets().client_secret().clone(),
        ));
        if self.probe_hosts.load(Ordering::SeqCst) {
            let request = |url: &str| OutboundRequest::new(OutboundMethod::Post, url.to_owned());
            for url in [
                "https://elsewhere.example/token",
                "http://idp.example/token",
            ] {
                let sent = input.http().send(request(url)).await;
                assert!(matches!(sent, Err(OutboundError::Denied)), "{url}");
                let sent = input.key_http().send(request(url)).await;
                assert!(matches!(sent, Err(OutboundError::Denied)), "{url}");
            }
            let exchange_post = request("https://idp.example/token");
            assert!(input.http().send(exchange_post).await.is_ok());
            let keys = request("https://keys.example/jwks");
            assert!(input.key_http().send(keys).await.is_ok());
        }
        // 型の固定。`H` は `?Sized` なので、`Sized` を求める形へは、包んだ型が `Sized` であることで渡る。
        takes_connection_outbound(input.http());
        let exchange = *self.exchange.lock().unwrap();
        let other = |method, url: &str| OutboundRequest::new(method, url.to_owned());
        match exchange {
            Exchange::Posts => {
                let _ = input.http().send(token_post()).await;
            }
            Exchange::Nothing => {}
            Exchange::OtherUrl => {
                let url = "https://idp.example/authorize";
                let sent = input.http().send(other(OutboundMethod::Post, url)).await;
                assert!(sent.is_ok());
            }
            Exchange::Get => {
                let url = "https://idp.example/token";
                let sent = input.http().send(other(OutboundMethod::Get, url)).await;
                assert!(sent.is_ok());
            }
            Exchange::KeyPort => {
                assert!(input.key_http().send(token_post()).await.is_ok());
            }
            Exchange::Abandoned => {
                let mut sent = pin!(input.http().send(token_post()));
                std::future::poll_fn(|cx| {
                    assert!(sent.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
        }
        // 結果はこの呼び出しの印で作り直す。
        let made = |a: ExternalAssertion| {
            ExternalAssertion::new(
                input.scope(),
                conn(self.connection),
                a.issuer().clone(),
                a.subject().clone(),
                a.evidence().clone(),
            )
        };
        let answer = *self.answer.lock().unwrap();
        let subject = self.subject.lock().unwrap().clone();
        let valid = || {
            let nonce = self.nonce.lock().unwrap();
            made(matching_assertion_at(self.issuer, &subject, &nonce))
        };
        let remember = |out: ExternalAssertion| {
            *self.previous.lock().unwrap() = Some(out.clone());
            Ok(out)
        };
        match answer {
            PluginAnswer::Valid => remember(valid()),
            PluginAnswer::OAuth => remember(made(matching_oauth_assertion_of(&subject))),
            PluginAnswer::Previous => Ok(self
                .previous
                .lock()
                .unwrap()
                .clone()
                .expect("an earlier result")),
            PluginAnswer::Rewrapped => Ok(made(
                self.previous
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("an earlier result"),
            )),
            PluginAnswer::OtherNonce => Ok(made(matching_assertion("another-nonce"))),
            PluginAnswer::OtherConnection => {
                let ok = if oauth {
                    made(matching_oauth_assertion_of(&subject))
                } else {
                    valid()
                };
                Ok(ExternalAssertion::new(
                    input.scope(),
                    conn(&self.other_connection.lock().unwrap()),
                    ok.issuer().clone(),
                    ok.subject().clone(),
                    ok.evidence().clone(),
                ))
            }
            PluginAnswer::Fail(error) => Err(error),
            PluginAnswer::Pending => std::future::pending().await,
        }
    }
}

impl NonceDigestPort for Env {
    fn protect(&self, value: &SecretString) -> Result<NonceDigest, NoncePortFailed> {
        self.nonces.protect(value)
    }

    fn matches(
        &self,
        stored: &NonceDigest,
        presented: &SecretString,
    ) -> Result<NonceMatch, NoncePortFailed> {
        self.log.push("nonce");
        if self.breaks(Broken::Nonce) {
            return Err(NoncePortFailed);
        }
        self.nonces.matches(stored, presented)
    }
}

#[test]
fn plg40_positive_control_runs_every_step_in_order() {
    let env = Env::new();
    let out = env.start();
    let state = presented(&out);
    let accepted = env.complete(&Call::good(&state)).expect("accepted");
    assert_eq!(accepted.evidence().kind(), EvidenceKind::Oidc);
    assert_eq!(env.log.take(), FULL);
    assert_eq!(env.finished(), 1);
}

/// 1 段だけを失敗させる設定と、期待する内部の理由・呼ばれる段の数。
pub(super) struct Case {
    pub(super) name: &'static str,
    pub(super) purpose: FlowPurpose,
    pub(super) setup: fn(&Env),
    pub(super) call: fn(&mut Call<'_>),
    pub(super) want: R,
    steps: usize,
}

fn case(name: &'static str, want: R, steps: usize) -> Case {
    Case {
        name,
        purpose: FlowPurpose::Login,
        setup: |_| {},
        call: |_| {},
        want,
        steps,
    }
}

/// 消費の後で拒否する全ての場合。
pub(super) fn rejections() -> Vec<Case> {
    let disabled = |env: &Env| {
        env.status.set(Answer::Status(ConnectionStatus::Disabled));
    };
    vec![
        Case {
            call: |c| c.binding = None,
            ..case("no binding", R::BindingMismatch, 1)
        },
        Case {
            call: |c| {
                c.binding = Some(BrowserBinding::new(SecretString::new("other".to_string())));
            },
            ..case("other browser", R::BindingMismatch, 2)
        },
        Case {
            call: |c| c.connection = conn("other-idp"),
            ..case("other connection", R::ConnectionMismatch, 2)
        },
        Case {
            call: |c| c.purpose = FlowPurpose::Link,
            ..case("other purpose", R::PurposeMismatch, 2)
        },
        Case {
            purpose: FlowPurpose::Link,
            call: |c| c.purpose = FlowPurpose::Link,
            ..case("link", R::PurposeMismatch, 2)
        },
        Case {
            purpose: FlowPurpose::StepUp,
            call: |c| c.purpose = FlowPurpose::StepUp,
            ..case("step-up", R::PurposeMismatch, 2)
        },
        Case {
            setup: disabled,
            ..case("disabled", R::ConnectionDisabled, 3)
        },
        Case {
            setup: |env| env.status.set(Answer::Unknown),
            ..case("unknown", R::ConnectionUnknown, 3)
        },
        Case {
            setup: |env| env.status.set(Answer::Fail),
            ..case("status port failure", R::DependencyUnavailable, 3)
        },
        Case {
            setup: |env| env.secrets.set_outcome(&conn(CONN), ALL_FAILURES[0]),
            ..case("secret missing", R::DependencyUnavailable, 4)
        },
        Case {
            setup: |env| {
                env.secrets
                    .replace_secret(&conn(CONN), SecretString::new(String::new()))
            },
            ..case(
                "empty secret reported as missing",
                R::DependencyUnavailable,
                4,
            )
        },
        Case {
            setup: |env| *env.raw_secret.lock().unwrap() = Some((CONN, "")),
            ..case(
                "provider returns an empty secret",
                R::DependencyUnavailable,
                4,
            )
        },
        Case {
            setup: |env| *env.raw_secret.lock().unwrap() = Some(("other-idp", "v")),
            ..case("secret of another connection", R::DependencyUnavailable, 4)
        },
        Case {
            setup: |env| env.cipher.fail_open.store(true, Ordering::SeqCst),
            ..case("verifier cannot be opened", R::DependencyUnavailable, 5)
        },
        Case {
            setup: |env| {
                *env.cipher.tamper_open.lock().unwrap() =
                    Some(SecretString::new("short".to_string()));
            },
            ..case("verifier has a wrong shape", R::DependencyUnavailable, 5)
        },
        Case {
            setup: |env| {
                *env.answer.lock().unwrap() = PluginAnswer::Fail(PluginError::Signature);
            },
            ..case("plugin rejects", R::PluginRejected, 6)
        },
        Case {
            setup: |env| {
                *env.answer.lock().unwrap() = PluginAnswer::Fail(PluginError::IdpUnavailable);
            },
            ..case("idp unavailable", R::PluginRejected, 6)
        },
        Case {
            setup: |env| *env.answer.lock().unwrap() = PluginAnswer::OtherNonce,
            ..case("nonce mismatch", R::PluginRejected, 7)
        },
        Case {
            setup: |env| *env.answer.lock().unwrap() = PluginAnswer::OtherConnection,
            ..case("result of another connection", R::ConnectionMismatch, 6)
        },
        Case {
            setup: |env| *env.broken.lock().unwrap() = Some(Broken::Binding),
            ..case("binding port failure", R::DependencyUnavailable, 2)
        },
        Case {
            setup: |env| *env.broken.lock().unwrap() = Some(Broken::Nonce),
            ..case("nonce port failure", R::DependencyUnavailable, 7)
        },
    ]
}

/// 理由を復元し、呼ばれた段が先頭から `steps` 個であることを確かめる。
fn rejected(env: &Env, c: &Case, state: &SecretString) -> CompleteError {
    let mut call = Call::good(state);
    (c.call)(&mut call);
    let error = env.complete(&call).expect_err(c.name);
    assert_eq!(error.reason(), c.want, "{}", c.name);
    assert_eq!(env.log.take(), FULL[..c.steps], "{}", c.name);
    assert_eq!(env.finished(), 0, "{}", c.name);
    error
}

// PLG-40 (1)(3)・PLG-3・HOST-5: 拒否した段より後は呼ばれず、結果は 0。同じ `state` を直して再提示しても通らない。
#[test]
fn plg40_rejection_stops_later_steps_and_consumes_the_state() {
    for c in rejections() {
        let env = Env::new();
        let out = env.start_for(c.purpose);
        let state = presented(&out);
        (c.setup)(&env);
        rejected(&env, &c, &state);
        env.status.set(Answer::Status(ConnectionStatus::Enabled));
        env.secrets.set_outcome(&conn(CONN), Injected::Provide);
        env.secrets
            .replace_secret(&conn(CONN), SecretString::new("s".to_string()));
        *env.answer.lock().unwrap() = PluginAnswer::Valid;
        *env.broken.lock().unwrap() = None;
        *env.raw_secret.lock().unwrap() = None;
        env.cipher.fail_open.store(false, Ordering::SeqCst);
        *env.cipher.tamper_open.lock().unwrap() = None;
        let replay = env.complete(&Call::good(&state));
        assert_eq!(replay.unwrap_err().reason(), R::StateConsumed, "{}", c.name);
        assert_eq!(env.log.take(), ["consume"], "{}", c.name);
        assert_eq!(env.finished(), 0, "{}", c.name);
    }
}

// HOST-5: 秘密の取得の失敗の種別によらず、検証は呼ばれない。
#[test]
fn host5_every_secret_failure_stops_before_the_plugin() {
    for failure in ALL_FAILURES {
        let env = Env::new();
        let out = env.start();
        env.secrets.set_outcome(&conn(CONN), failure);
        let state = presented(&out);
        let c = case("secret failure", R::DependencyUnavailable, 4);
        rejected(&env, &c, &state);
    }
}

// PLG-3・PLG-4: 消費の段の拒否では、ほかの口を呼ばない。
#[test]
fn plg3_missing_unknown_and_expired_state_stop_at_consume() {
    let env = Env::new();
    let out = env.start();
    let good = presented(&out);
    let empty = SecretString::new(String::new());
    let unknown = SecretString::new("unknown-state".to_string());
    let cases: [(&SecretString, i64, R, &[&str]); 3] = [
        (&empty, EXP - 1, R::StateMissing, &[]),
        (&unknown, EXP - 1, R::StateMissing, &["consume"]),
        (&good, EXP, R::StateExpired, &["consume"]),
    ];
    for (state, now_ms, want, steps) in cases {
        let call = Call {
            now_ms,
            ..Call::good(state)
        };
        assert_eq!(env.complete(&call).unwrap_err().reason(), want);
        assert_eq!(env.log.take(), steps);
        assert_eq!(env.finished(), 0);
    }
}

// PLG-32・THRT-25: 外向きの形は理由によらず同じで、値を含まない。
#[test]
fn plg32_every_rejection_looks_the_same_outside() {
    let want = super::secrecy_scan::error_surface(&CompleteError::new(R::StateMissing));
    for c in rejections() {
        let env = Env::new();
        let out = env.start_for(c.purpose);
        let state = presented(&out);
        (c.setup)(&env);
        let surface = super::secrecy_scan::error_surface(&rejected(&env, &c, &state));
        assert_eq!(surface, want, "{}", c.name);
        for text in &surface {
            for value in [state.expose(), CONN, BINDING] {
                assert!(!text.contains(value), "{}", c.name);
            }
        }
    }
}

// PLG-3・AUDB-2: 同じ `state` の同時の 2 本で、結果は最大 1。
#[test]
fn plg3_two_concurrent_completions_yield_one_result() {
    for round in 0..100 {
        let env = Env::new();
        let out = env.start();
        let state = presented(&out);
        let barrier = Barrier::new(2);
        let accepted = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        env.complete(&Call::good(&state)).is_ok()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| usize::from(h.join().unwrap()))
                .sum::<usize>()
        });
        assert_eq!(accepted, 1, "round {round}");
        assert_eq!(env.finished(), 1, "round {round}");
    }
}

// 続きの関数の誤りはそのまま返り、`state` は消費済みのまま。
#[test]
fn plg3_a_failure_after_the_match_keeps_the_state_consumed() {
    let env = Env::new();
    let out = env.start();
    let state = presented(&out);
    let call = Call::good(&state);
    let request = CompleteRequest {
        state: call.state,
        binding: call.binding.as_ref(),
        callback_connection: &call.connection,
        purpose: call.purpose,
        code: &env.code,
        now_ms: call.now_ms,
    };
    let ports = env.ports();
    let got = run(complete_external_login(request, ports, async |_| {
        Err::<(), _>(CompleteError::new(R::DependencyUnavailable))
    }));
    assert_eq!(got.unwrap_err().reason(), R::DependencyUnavailable);
    let replay = env.complete(&call);
    assert_eq!(replay.unwrap_err().reason(), R::StateConsumed);
    assert_eq!(env.finished(), 0);
}

// PLG-6: Plugin が受ける `code_verifier` は、その流れの開始で暗号化したもの。復号は検証の直前に 1 回。
#[test]
fn plg6_plugin_receives_the_verifier_of_this_flow() {
    let env = Env::new();
    let first = env.start();
    let second = env.start_for(FlowPurpose::Login);
    let made = env.cipher.sealed_plaintexts();
    assert!(
        made[0].expose() != made[1].expose(),
        "flows share a verifier"
    );
    for (out, index) in [(&second, 1), (&first, 0)] {
        *env.nonce.lock().unwrap() = out.nonce().unwrap().expose().to_owned();
        let accepted = env.complete(&Call::good(&presented(out)));
        assert!(accepted.is_ok(), "flow {index}");
        let received = env.received.lock().unwrap().pop().expect("plugin called");
        assert!(received.expose() == made[index].expose(), "flow {index}");
    }
    assert_eq!(env.cipher.open_calls.load(Ordering::SeqCst), 2);
}

// PLG-6: 別の流れの暗号文は復号できず、Plugin を呼ばない。
#[test]
fn plg6_sealed_verifier_of_another_flow_is_rejected() {
    let env = Env::new();
    let other = env.begin();
    let mut out = env.begin();
    out.flow_state.code_verifier = other.flow_state.code_verifier.clone();
    env.save(&out);
    let state = presented(&out);
    let c = case("sealed for another flow", R::DependencyUnavailable, 5);
    rejected(&env, &c, &state);
}

// PLG-7: 実在する別の流れの `nonce` を持つ結果は通らない。
#[test]
fn plg7_nonce_of_another_live_flow_is_rejected() {
    let env = Env::new();
    let other = env.start_for(FlowPurpose::Login);
    let out = env.start();
    *env.nonce.lock().unwrap() = other.nonce().unwrap().expose().to_owned();
    let state = presented(&out);
    let c = case("nonce of another flow", R::PluginRejected, 7);
    rejected(&env, &c, &state);
}

// PLG-6・PLG-43: OAuth 2.0 の結果は、この呼び出しで `token_endpoint` への POST が成功の応答を得れば通る。
#[test]
fn plg6_oauth_result_of_the_same_call_is_accepted() {
    let mut env = Env::new();
    (env.connections, env.plugins) = oauth_setup();
    env.declared = descriptor(PLUGIN, ExternalAuthMethod::OAuth);
    *env.answer.lock().unwrap() = PluginAnswer::OAuth;
    let out = env.start();
    assert!(out.nonce().is_none());
    let accepted = env
        .complete(&Call::good(&presented(&out)))
        .expect("accepted");
    assert_eq!(accepted.evidence().kind(), EvidenceKind::OAuth);
    assert_eq!(env.finished(), 1);
    assert_eq!(env.http.0.load(Ordering::SeqCst), 1);
}

// PLG-6: 別の呼び出し（別の流れ）で作った結果は、この呼び出しの交換の印と組にならない。
#[test]
fn plg6_result_of_an_earlier_call_is_not_paired_with_this_exchange() {
    let mut env = Env::new();
    (env.connections, env.plugins) = oauth_setup();
    env.declared = descriptor(PLUGIN, ExternalAuthMethod::OAuth);
    *env.answer.lock().unwrap() = PluginAnswer::OAuth;
    let first = env.start();
    let _accepted = env
        .complete(&Call::good(&presented(&first)))
        .expect("accepted");
    *env.answer.lock().unwrap() = PluginAnswer::Previous;
    let second = env.start_for(FlowPurpose::Login);
    let error = env.complete(&Call::good(&presented(&second))).unwrap_err();
    assert_eq!(error.reason(), R::FlowMismatch);
    assert_eq!(env.finished(), 1);
}

// PLG-42・PLG-43: 登録簿と記述子が合わない接続には、秘密を引かず Plugin も呼ばない。
#[test]
fn plg43_registry_mismatch_stops_before_the_secret() {
    let unregistered = |env: &mut Env| env.connections = ConnectionRegistry::new();
    let undescribed = |env: &mut Env| env.plugins = PluginRegistry::new();
    type Change = fn(&mut Env);
    let cases: [(Change, bool, R); 3] = [
        (|_| {}, true, R::ConnectionMismatch),
        (unregistered, false, R::ConnectionUnknown),
        (undescribed, false, R::DescriptorMethodMismatch),
    ];
    for (change, repin, want) in cases {
        let mut env = Env::new();
        let mut out = env.begin();
        if repin {
            // 開始で固定した Plugin と、完了の時点の接続の Plugin が違う形。
            out.flow_state.pinned.plugin_id = PluginId::new("plugin-b").unwrap();
        }
        env.save(&out);
        change(&mut env);
        let state = presented(&out);
        rejected(&env, &case("registry", want, 3), &state);
        assert!(env.secrets.requests().is_empty());
        assert_eq!(env.cipher.open_calls.load(Ordering::SeqCst), 0);
    }
}

// PLG-1: 口の申告が登録した記述子とどれか 1 欄でも違えば、秘密を引かず、復号も検証もしない。
#[test]
fn plg1_port_declaring_another_plugin_stops_before_the_secret() {
    let [version, source] = drifted(PLUGIN);
    let cases = [
        (
            descriptor("plugin-b", ExternalAuthMethod::Oidc),
            R::ConnectionMismatch,
        ),
        (
            descriptor(PLUGIN, ExternalAuthMethod::OAuth),
            R::DescriptorMethodMismatch,
        ),
        (version, R::ConnectionMismatch),
        (source, R::ConnectionMismatch),
    ];
    for (declared, want) in cases {
        let mut env = Env::new();
        let out = env.start();
        env.declared = declared;
        let state = presented(&out);
        rejected(&env, &case("declared port", want, 3), &state);
        assert!(env.secrets.requests().is_empty());
        assert_eq!(env.cipher.open_calls.load(Ordering::SeqCst), 0);
    }
}

// PLG-40: 同じ接続の別の流れの印を組み合わせると、秘密を引かず、復号も Plugin の呼び出しもしない。
#[test]
fn plg40_marks_of_two_flows_stop_before_the_secret() {
    let env = Env::new();
    let first = env.start_for(FlowPurpose::Login);
    let second = env.start_for(FlowPurpose::Login);
    let binding = BrowserBinding::new(SecretString::new(BINDING.to_string()));
    let bound = |out| {
        verify_browser_binding(
            super::pkce_tests::restored(BeginOutcome::flow_state(out)),
            Some(&binding),
            &env,
        )
        .unwrap()
    };
    let (mine, other) = (bound(&first), bound(&second));
    let target = verify_completion_target(&other, &conn(CONN), FlowPurpose::Login).unwrap();
    let active = verify_connection_active(&target, &env).unwrap();
    env.log.take();

    let connection = env.connections.connection(&conn(CONN)).unwrap();
    let ports = env.ports();
    let error = run(complete_with_plugin(
        &mine, &active, connection, &env.code, &ports,
    ))
    .unwrap_err();
    assert_eq!(error.reason(), R::FlowMismatch);
    assert!(env.log.take().is_empty());
    assert!(env.secrets.requests().is_empty());
    assert_eq!(env.cipher.open_calls.load(Ordering::SeqCst), 0);

    // 同じ流れの印なら通る（組み合わせ以外は有効であることの確かめ）。
    run(complete_with_plugin(
        &other, &active, connection, &env.code, &ports,
    ))
    .unwrap();
    assert_eq!(env.log.take(), ["secret", "open", "plugin"]);
}

// PLG-1: 流れが固定した接続と違う登録値を渡すと、秘密を引かず、復号も Plugin の呼び出しもしない。
#[test]
fn plg1_values_of_another_connection_stop_before_the_secret() {
    let env = Env::new();
    let out = env.start();
    let binding = BrowserBinding::new(SecretString::new(BINDING.to_string()));
    let bound = verify_browser_binding(
        super::pkce_tests::restored(out.flow_state()),
        Some(&binding),
        &env,
    )
    .unwrap();
    let target = verify_completion_target(&bound, &conn(CONN), FlowPurpose::Login).unwrap();
    let active = verify_connection_active(&target, &env).unwrap();
    env.log.take();

    let (connections, _) = oidc_setup_at("other-idp", ISSUER);
    let other = connections.connection(&conn("other-idp")).unwrap();
    let ports = env.ports();
    let error = run(complete_with_plugin(
        &bound, &active, other, &env.code, &ports,
    ))
    .unwrap_err();
    assert_eq!(error.reason(), R::ConnectionMismatch);
    assert!(env.log.take().is_empty());
    assert!(env.secrets.requests().is_empty());
    assert_eq!(env.cipher.open_calls.load(Ordering::SeqCst), 0);
}

// PLG-1: 接続 ID が同じでも Plugin の識別子が流れの固定した値と違う登録値は、秘密を引かず拒否する。
#[test]
fn plg1_values_of_another_plugin_stop_before_the_secret() {
    let env = Env::new();
    let out = env.start();
    let binding = BrowserBinding::new(SecretString::new(BINDING.to_string()));
    let bound = verify_browser_binding(
        super::pkce_tests::restored(out.flow_state()),
        Some(&binding),
        &env,
    )
    .unwrap();
    let target = verify_completion_target(&bound, &conn(CONN), FlowPurpose::Login).unwrap();
    let active = verify_connection_active(&target, &env).unwrap();
    env.log.take();

    let connections = oidc_connections_of_plugin("plugin-b");
    let other = connections.connection(&conn(CONN)).unwrap();
    let ports = env.ports();
    let error = run(complete_with_plugin(
        &bound, &active, other, &env.code, &ports,
    ))
    .unwrap_err();
    assert_eq!(error.reason(), R::ConnectionMismatch);
    assert!(env.log.take().is_empty());
    assert!(env.secrets.requests().is_empty());
    assert_eq!(env.cipher.open_calls.load(Ordering::SeqCst), 0);
}

// PLG-3: 鍵・保存の口の失敗は通らず、ほかの口を呼ばない。
#[test]
fn plg3_key_and_store_failures_stop_at_consume() {
    for (broken, steps) in [(Broken::Keys, &[][..]), (Broken::Store, &["consume"][..])] {
        let env = Env::new();
        let out = env.start();
        *env.broken.lock().unwrap() = Some(broken);
        let error = env.complete(&Call::good(&presented(&out))).unwrap_err();
        assert_eq!(error.reason(), R::DependencyUnavailable);
        assert_eq!(env.log.take(), steps);
        assert_eq!(env.finished(), 0);
    }
}

// PLG-3: 秘密の取得中・検証中・続きの関数の待ちの間に future を捨てても `state` は消費済みのまま。
#[test]
fn plg3_dropping_the_future_keeps_the_state_consumed() {
    let during_secret = |env: &Env| env.secrets.set_outcome(&conn(CONN), Injected::NoResponse);
    let during_plugin = |env: &Env| *env.answer.lock().unwrap() = PluginAnswer::Pending;
    let during_finish = |env: &Env| env.stall_finish.store(true, Ordering::SeqCst);
    type Stall = fn(&Env);
    // 段の数は、止まった時点までに記録されたもの。
    let cases: [(Stall, usize); 3] = [(during_secret, 4), (during_plugin, 6), (during_finish, 7)];
    for (stall, steps) in cases {
        let env = Env::new();
        let out = env.start();
        stall(&env);
        let state = presented(&out);
        let call = Call::good(&state);
        {
            let mut future = pin!(env.call(&call));
            // 続きの関数は 1 回待ってから止まるので、2 回進める。
            assert!(poll_once(future.as_mut()).is_pending());
            assert!(poll_once(future.as_mut()).is_pending());
        }
        assert_eq!(env.log.take(), FULL[..steps]);
        env.secrets.set_outcome(&conn(CONN), Injected::Provide);
        *env.answer.lock().unwrap() = PluginAnswer::Valid;
        env.stall_finish.store(false, Ordering::SeqCst);
        let replay = env.complete(&call);
        assert_eq!(replay.unwrap_err().reason(), R::StateConsumed);
        assert_eq!(env.finished(), 0);
    }
}

// PLG-7: Plugin には照合の口だけが届き、この流れの `nonce` にだけ一致する。通信の口は呼ばれていない。
#[test]
fn plg7_plugin_gets_only_a_nonce_check_of_this_flow() {
    let env = Env::new();
    env.probe_nonce.store(true, Ordering::SeqCst);
    let out = env.start();
    let _accepted = env
        .complete(&Call::good(&presented(&out)))
        .expect("accepted");
    // 照合の口の 2 回と、本体の照合の 1 回。
    assert_eq!(env.log.take().iter().filter(|s| **s == "nonce").count(), 3);
    assert_eq!(env.http.0.load(Ordering::SeqCst), 1);
    assert_eq!(env.key_http.0.load(Ordering::SeqCst), 0);
}

// HOST-8・PLG-20: 2 つの通信の口はどちらも登録した接続の許可リストで絞られ、外の宛先は内側の口に届かない。
#[test]
fn host8_both_plugin_ports_are_narrowed_to_the_registered_connection() {
    let env = Env::new();
    env.probe_hosts.store(true, Ordering::SeqCst);
    let out = env.start();
    let _accepted = env
        .complete(&Call::good(&presented(&out)))
        .expect("accepted");
    // 内側の口に届いたのは登録の内だけ（`http` は確かめの 1 件と交換の 1 件）。
    assert_eq!(env.http.0.load(Ordering::SeqCst), 2);
    assert_eq!(env.key_http.0.load(Ordering::SeqCst), 1);
}

/// OAuth 2.0 の接続を持つ環境。
pub(super) fn oauth_env() -> Env {
    let mut env = Env::new();
    (env.connections, env.plugins) = oauth_setup();
    env.declared = descriptor(PLUGIN, ExternalAuthMethod::OAuth);
    *env.answer.lock().unwrap() = PluginAnswer::OAuth;
    env
}

// PLG-6・PLG-43: 交換用の口から `token_endpoint` への POST が成功の応答を得ていない呼び出しは、通らない。
#[test]
fn plg6_oauth_without_an_answered_token_post_is_rejected() {
    // 状態は交換用の口の応答。
    let cases = [
        (Exchange::Nothing, 0),
        (Exchange::OtherUrl, 0),
        (Exchange::Get, 0),
        (Exchange::KeyPort, 0),
        (Exchange::Posts, 400),
        (Exchange::Posts, 500),
        (Exchange::Posts, 302),
        (Exchange::Abandoned, NO_ANSWER),
    ];
    for (exchange, status) in cases {
        let env = oauth_env();
        *env.exchange.lock().unwrap() = exchange;
        env.http.1.store(status, Ordering::SeqCst);
        let out = env.start();
        let error = env.complete(&Call::good(&presented(&out))).unwrap_err();
        assert_eq!(error.reason(), R::EvidenceMissing, "{exchange:?} {status}");
        assert_eq!(env.finished(), 0);
    }
}

// PLG-6: OIDC も、`nonce` が合っていても、交換の成功の応答が無ければ通らない。
#[test]
fn plg6_oidc_without_an_answered_token_post_is_rejected() {
    let env = Env::new();
    *env.exchange.lock().unwrap() = Exchange::Nothing;
    let out = env.start();
    let error = env.complete(&Call::good(&presented(&out))).unwrap_err();
    assert_eq!(error.reason(), R::EvidenceMissing);
    assert_eq!(env.finished(), 0);
}

// PLG-6: 前の呼び出しの結果の中身をこの呼び出しの印で作り直しても、交換が無ければ通らない。前の呼び出しの
// 成功の記録は次の呼び出しに残らない。
#[test]
fn plg6_rewrapped_earlier_result_without_an_exchange_is_rejected() {
    let env = oauth_env();
    let first = env.start();
    let _accepted = env
        .complete(&Call::good(&presented(&first)))
        .expect("accepted");
    *env.answer.lock().unwrap() = PluginAnswer::Rewrapped;
    *env.exchange.lock().unwrap() = Exchange::Nothing;
    let second = env.start_for(FlowPurpose::Login);
    let error = env.complete(&Call::good(&presented(&second))).unwrap_err();
    assert_eq!(error.reason(), R::EvidenceMissing);
    assert_eq!(env.finished(), 1);
}
