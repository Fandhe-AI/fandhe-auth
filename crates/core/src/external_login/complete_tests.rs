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
    CompletePorts, CompleteRequest, PluginVerifyPort, complete_external_login, verify_with_plugin,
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
use super::connection_validate_tests::{descriptor, drifted};
use super::evidence_match_tests::{
    CONN, PLUGIN, matching_assertion, matching_oauth_assertion, oauth_setup, oidc_setup,
};
use super::flow_store::{
    ConsumeOutcome, FlowStateStore, FlowStoreError, PutOutcome, StateKey, store_flow_state,
};
use super::flow_store::{StateKeyPort, StateKeyPortFailed};
use super::flow_store_tests::{EXP, KeyMap, One, presented, run};
use super::memory_flow_store::MemoryFlowStateStore;
use super::nonce::{NonceDigest, NonceDigestPort, NonceMatch, NoncePortFailed};
use super::nonce_tests::{BINDING, MapNoncePort};
use super::pkce::{CodeVerifier, CodeVerifierCipherPort, SealedCodeVerifier, VerifierCipherFailed};
use super::pkce_tests::{MapCipher, NullDigest};
use super::state_tests::Seq;
use super::{
    BeginOutcome, BeginPorts, BeginRequest, BrowserBinding, CompleteError, ConnectionId, FlowId,
    FlowPurpose, FlowState, PluginError, PluginId, begin_external_login,
};
use crate::external_assertion::{
    EvidenceKind, ExternalAssertion, ExternalSubject, VerificationScope,
};
use crate::plugin_registry::{ExternalAuthMethod, PluginDescriptor, PluginRegistry};
use crate::secret_provider::fake::{ALL_FAILURES, FakeSecretProvider, Injected};
use crate::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};

// PLG-40: 検証の印を作る本番の口は、接続が有効だと確かめた印を要る。型が変わるとコンパイルが落ちる。
const _: fn(&ConnectionActiveVerified<'_>) -> VerificationScope = VerificationScope::for_active;

// HOST-6・PLG-6: 秘密と `CodeVerifier` を持つ段は結果だけを返す。戻りの型が変わるとコンパイルが落ちる。
const _: () = {
    fn _only_the_assertion_leaves<'a>(
        bound: &'a BrowserBindingVerified<'a>,
        active: &'a ConnectionActiveVerified<'a>,
        env: &'a Env,
    ) -> impl Future<Output = Result<ExternalAssertion, CompleteError>> + 'a {
        verify_with_plugin(bound, active, env, env, env)
    }
};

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
enum PluginAnswer {
    Valid,
    OtherNonce,
    /// 照合の値が全て合う OAuth 2.0 の結果。
    OAuth,
    /// 別の接続の結果。
    OtherConnection,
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
    /// 口の確かめを通さず `Ok` で返す秘密（接続 ID と値）。
    raw_secret: Mutex<Option<(&'static str, &'static str)>>,
    received: Mutex<Vec<SecretString>>,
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
            raw_secret: Mutex::new(None),
            received: Mutex::new(Vec::new()),
            stall_finish: AtomicBool::new(false),
            finished: AtomicUsize::new(0),
        }
    }

    /// 開始する。保存はしない。
    fn begin(&self, flow: &str) -> BeginOutcome {
        let req = BeginRequest::new(
            conn(CONN),
            FlowPurpose::Login,
            BrowserBinding::new(SecretString::new(BINDING.to_string())),
        );
        begin_external_login(
            &req,
            &One,
            &self.plugins,
            FlowId::new(flow).unwrap(),
            super::flow_ttl_tests::expiry_at(EXP),
            BeginPorts {
                rng: &self.seq,
                binding: &self.bind,
                digest: &NullDigest,
                verifier_cipher: &self.cipher,
                nonce: &self.nonces,
            },
        )
        .unwrap()
    }

    fn save(&self, out: &BeginOutcome) {
        let secrets = FakeSecretProvider::new([(conn(CONN), SecretString::new("s".to_string()))]);
        let verified = run(require_secrets_for_begin(out, &secrets)).unwrap();
        run(store_flow_state(&verified, &self.keys, &self.store)).unwrap();
        // OAuth 2.0 の流れは `nonce` を持たない。
        if let Some(nonce) = out.nonce() {
            *self.nonce.lock().unwrap() = nonce.expose().to_owned();
        }
    }

    /// 開始して保存する。開始の口はログイン以外を拒否するので、目的は保存の前に差し替える〔仮想〕。
    pub(super) fn start_for(&self, flow: &str, purpose: FlowPurpose) -> BeginOutcome {
        let mut out = self.begin(flow);
        out.flow_state.purpose = purpose;
        self.save(&out);
        out
    }

    fn breaks(&self, port: Broken) -> bool {
        *self.broken.lock().unwrap() == Some(port)
    }

    pub(super) fn start(&self) -> BeginOutcome {
        self.start_for("flow-1", FlowPurpose::Login)
    }

    /// 入口へ渡す要求と口の束ね。
    pub(super) fn parts<'a>(
        &'a self,
        call: &'a Call<'a>,
    ) -> (CompleteRequest<'a>, CompletePorts<'a, Self, Self, Self>) {
        let request = CompleteRequest {
            state: call.state,
            binding: call.binding.as_ref(),
            callback_connection: &call.connection,
            purpose: call.purpose,
            now_ms: call.now_ms,
        };
        let ports = CompletePorts {
            keys: self,
            store: self,
            binding: self,
            status: self,
            secrets: self,
            cipher: self,
            plugin: self,
            nonce: self,
            connections: &self.connections,
            plugins: &self.plugins,
        };
        (request, ports)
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

    fn complete(&self, call: &Call<'_>) -> Result<AcceptedLogin, CompleteError> {
        run(self.call(call))
    }

    fn finished(&self) -> usize {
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

impl StateKeyPort for Env {
    fn derive(&self, state: &SecretString) -> Result<StateKey, StateKeyPortFailed> {
        if self.breaks(Broken::Keys) {
            return Err(StateKeyPortFailed);
        }
        self.keys.derive(state)
    }
}

impl CodeVerifierCipherPort for Env {
    fn seal(
        &self,
        flow: &FlowId,
        verifier: &SecretString,
    ) -> Result<SealedCodeVerifier, VerifierCipherFailed> {
        self.cipher.seal(flow, verifier)
    }

    fn open(
        &self,
        flow: &FlowId,
        sealed: &SealedCodeVerifier,
    ) -> Result<SecretString, VerifierCipherFailed> {
        self.log.push("open");
        self.cipher.open(flow, sealed)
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
}

impl FlowStateStore for Env {
    fn put(
        &self,
        key: &StateKey,
        state: FlowState,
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

impl PluginVerifyPort for Env {
    fn descriptor(&self) -> &PluginDescriptor {
        &self.declared
    }

    async fn verify(
        &self,
        scope: &VerificationScope,
        active: &ConnectionActiveVerified<'_>,
        secrets: &ConnectionSecrets,
        verifier: &CodeVerifier,
    ) -> Result<ExternalAssertion, PluginError> {
        self.log.push("plugin");
        assert_eq!(active.flow_state().connection_id().as_str(), CONN);
        assert_eq!(secrets.connection_id().as_str(), CONN);
        self.received
            .lock()
            .unwrap()
            .push(SecretString::new(verifier.expose().to_string()));
        let answer = *self.answer.lock().unwrap();
        let valid = || matching_assertion(&self.nonce.lock().unwrap());
        match answer {
            PluginAnswer::Valid => Ok(valid()),
            PluginAnswer::OAuth => Ok(matching_oauth_assertion()),
            PluginAnswer::OtherNonce => Ok(matching_assertion("another-nonce")),
            PluginAnswer::OtherConnection => {
                let ok = valid();
                Ok(ExternalAssertion::new(
                    scope,
                    conn("other-idp"),
                    ok.issuer().clone(),
                    ExternalSubject::new("subject").unwrap(),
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
        let out = env.start_for("flow-1", c.purpose);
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
        let out = env.start_for("flow-1", c.purpose);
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
        now_ms: call.now_ms,
    };
    let ports = CompletePorts {
        keys: &env,
        store: &env,
        binding: &env,
        status: &env,
        secrets: &env,
        cipher: &env,
        plugin: &env,
        nonce: &env,
        connections: &env.connections,
        plugins: &env.plugins,
    };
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
    let second = env.start_for("flow-2", FlowPurpose::Login);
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
    let other = env.begin("flow-2");
    let mut out = env.begin("flow-1");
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
    let other = env.start_for("flow-2", FlowPurpose::Login);
    let out = env.start();
    *env.nonce.lock().unwrap() = other.nonce().unwrap().expose().to_owned();
    let state = presented(&out);
    let c = case("nonce of another flow", R::PluginRejected, 7);
    rejected(&env, &c, &state);
}

// PLG-6・PLG-43: 入口はコード交換の印を渡さないので、値が全て合う OAuth 2.0 の結果も拒否し、結果は 0。
#[test]
fn plg6_oauth_is_rejected_at_the_entry_without_the_exchange_mark() {
    let mut env = Env::new();
    (env.connections, env.plugins) = oauth_setup();
    env.declared = descriptor(PLUGIN, ExternalAuthMethod::OAuth);
    *env.answer.lock().unwrap() = PluginAnswer::OAuth;
    let out = env.start();
    assert!(out.nonce().is_none());
    let state = presented(&out);
    let c = case("oauth without the exchange mark", R::EvidenceMissing, 6);
    rejected(&env, &c, &state);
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
        let mut out = env.begin("flow-1");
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
    let first = env.start_for("flow-1", FlowPurpose::Login);
    let second = env.start_for("flow-2", FlowPurpose::Login);
    let binding = BrowserBinding::new(SecretString::new(BINDING.to_string()));
    let bound =
        |out| verify_browser_binding(BeginOutcome::flow_state(out), Some(&binding), &env).unwrap();
    let (mine, other) = (bound(&first), bound(&second));
    let target = verify_completion_target(&other, &conn(CONN), FlowPurpose::Login).unwrap();
    let active = verify_connection_active(&target, &env).unwrap();
    env.log.take();

    let error = run(verify_with_plugin(&mine, &active, &env, &env, &env)).unwrap_err();
    assert_eq!(error.reason(), R::FlowMismatch);
    assert!(env.log.take().is_empty());
    assert!(env.secrets.requests().is_empty());
    assert_eq!(env.cipher.open_calls.load(Ordering::SeqCst), 0);

    // 同じ流れの印なら通る（組み合わせ以外は有効であることの確かめ）。
    run(verify_with_plugin(&other, &active, &env, &env, &env)).unwrap();
    assert_eq!(env.log.take(), ["secret", "open", "plugin"]);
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
